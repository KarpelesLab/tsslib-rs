//! Seed-based recovery for the FROST key types.
//!
//! Two independent mechanisms let a member whose device is gone rebuild its
//! key share from a wallet seed (for example a BIP39 seed) it already backs
//! up:
//!
//! - **Seeded keygen** (`Keygen::new_seeded` in each FROST module). Every
//!   dealer derives its DKG polynomial from its own seed, the ciphersuite, a
//!   group label, the threshold and the full ordered committee, instead of
//!   sampling it. Re-running the same keygen with the same members, seeds and
//!   label reproduces the same key, shares and group public key, so the only
//!   thing to remember is the parameters. Every original member must take
//!   part; if a seed is lost, use resharing and descriptors instead.
//!
//! - **Descriptors** ([`Descriptor`]), which work for any key, seeded or not,
//!   at any epoch (for example after a resharing). Each member publishes
//!   `δ_i = s_i − r_i`, where `r_i` is a pad only its seed can recreate,
//!   bound to the ciphersuite, label, epoch, group key and its identifier. The
//!   descriptor collects the group key, threshold, every member's
//!   verification share `Y_j` and offset, and optionally a threshold
//!   signature by the group key over all of that. A member holding only its
//!   seed and the descriptor recovers `s_i = r_i + δ_i`, checked against
//!   `Y_i`, with no other party online.
//!
//! # Security
//!
//! An offset reveals nothing about the share without the seed: the pad is a
//! uniform scalar. The seed, however, becomes as sensitive as every share it
//! pads: whoever holds a member's seed and a descriptor holds that member's
//! share for that epoch. Seeded keygen likewise makes the original epoch
//! reproducible forever by the original members, so a member removed by a
//! later resharing can still, together with enough other original seeds,
//! rebuild the key. Use seeded keygen for fixed groups whose seeds are all
//! trusted for the key's lifetime.
//!
//! The pad and the DKG polynomial come from HKDF-SHA512 with distinct salts
//! (`tsslib/seed-pad/v1`, `tsslib/seed-dkg/v1`), so they never collide with
//! each other or with other uses of the seed such as BIP32 derivation.
//! Signing nonces never come from the seed.

use crate::prelude::*;
use crate::tss::CodecError;
use crate::tss::bigint::BigUintDec;
use purecrypto::hash::Sha512;
use purecrypto::kdf::hkdf;
use purecrypto::zeroize::Zeroizing;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The shortest seed accepted (128 bits).
pub const MIN_SEED_LEN: usize = 16;

const PAD_SALT: &[u8] = b"tsslib/seed-pad/v1";
const DKG_SALT: &[u8] = b"tsslib/seed-dkg/v1";
const DESCRIPTOR_TAG: &[u8] = b"tsslib/descriptor/v1";
/// Leading byte of the binary descriptor encoding.
const DESCRIPTOR_ENCODING_VERSION: u8 = 1;

/// One member's published seed offset `δ_i = s_i − r_i`, as produced by the
/// FROST key types' `seed_offset` and collected into a [`Descriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SeedOffset {
    /// The member's identifier (big-endian, `= PartyId.key`).
    #[serde(rename = "ID", with = "dec")]
    pub id: Vec<u8>,
    /// The offset, in the ciphersuite's scalar encoding.
    #[serde(rename = "Offset", with = "crate::tss::b64::vec")]
    pub offset: Vec<u8>,
}

/// One member's entry in a [`Descriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DescriptorParty {
    /// The member's identifier (big-endian, `= PartyId.key`).
    #[serde(rename = "ID", with = "dec")]
    pub id: Vec<u8>,
    /// The verification share `Y_j = s_j·G`, in the ciphersuite's element
    /// encoding.
    #[serde(rename = "PublicShare", with = "crate::tss::b64::vec")]
    pub public_share: Vec<u8>,
    /// The member's seed offset, if it published one. A member without an
    /// offset cannot recover from this descriptor.
    #[serde(rename = "Offset", with = "opt_vec", default)]
    pub offset: Option<Vec<u8>>,
}

/// The public record a member needs, besides its seed, to rebuild its FROST
/// key share: the group key, threshold, every member's verification share
/// and seed offset, and an optional signature by the group key over all of
/// it. See the [module documentation](self).
///
/// Build one with the key type's `descriptor` method, have the group sign
/// [`Descriptor::signing_message`] with an ordinary signing session, store
/// the signature in [`Descriptor::signature`], and keep the result anywhere:
/// it holds no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Descriptor {
    /// The ciphersuite (its RFC 9591 context string).
    #[serde(rename = "Suite")]
    pub suite: String,
    /// Application label the pads are bound to (for example a wallet name).
    #[serde(rename = "Label", with = "crate::tss::b64::vec")]
    pub label: Vec<u8>,
    /// Key epoch the pads are bound to: bump it whenever the shares change
    /// (after a resharing), so no two epochs share a pad.
    #[serde(rename = "Epoch")]
    pub epoch: u64,
    /// The threshold `t` (a `t`-of-`n` key needs `t+1` signers).
    #[serde(rename = "Threshold")]
    pub threshold: u32,
    /// The group public key, in the ciphersuite's element encoding.
    #[serde(rename = "GroupPublicKey", with = "crate::tss::b64::vec")]
    pub group_public_key: Vec<u8>,
    /// The key's BIP32 chain code, for the key types that carry one.
    #[serde(rename = "ChainCode", with = "crate::tss::b64::opt_array32", default)]
    pub chain_code: Option<[u8; 32]>,
    /// Every member, in key order.
    #[serde(rename = "Parties")]
    pub parties: Vec<DescriptorParty>,
    /// A signature by the group key over [`Descriptor::signing_message`]
    /// (Ed25519, Ed448 or BIP340 for those suites; a FROST(ristretto255)
    /// signature `R || S` for that one).
    #[serde(rename = "Signature", with = "opt_vec", default)]
    pub signature: Option<Vec<u8>>,
}

impl Descriptor {
    /// The 32-byte message the group signs to authenticate this descriptor:
    /// `SHA-256("tsslib/descriptor/v1" || binary encoding)` over every field
    /// except [`signature`](Self::signature).
    pub fn signing_message(&self) -> Result<[u8; 32], CodecError> {
        let unsigned = Descriptor {
            signature: None,
            ..self.clone()
        };
        let mut buf = DESCRIPTOR_TAG.to_vec();
        crate::wire::to_writer(&unsigned, &mut buf)?;
        Ok(purecrypto::hash::sha256(&buf))
    }

    /// The descriptor in the compact binary encoding ([`crate::wire`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        let mut out = vec![DESCRIPTOR_ENCODING_VERSION];
        out.extend_from_slice(&crate::wire::to_vec(self)?);
        Ok(out)
    }

    /// Parses a descriptor written by [`to_bytes`](Self::to_bytes). This
    /// checks the encoding only; the key type's `recover` checks the content.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        match bytes.split_first() {
            Some((&DESCRIPTOR_ENCODING_VERSION, rest)) => Ok(crate::wire::from_slice(rest)?),
            _ => Err(crate::wire::Error::Invalid("unsupported descriptor encoding version").into()),
        }
    }

    /// The descriptor as JSON.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> Result<String, CodecError> {
        Ok(serde_json::to_string(self)?)
    }

    /// Parses a descriptor from JSON. This checks the encoding only; the key
    /// type's `recover` checks the content.
    #[cfg(feature = "json")]
    pub fn from_json(s: &str) -> Result<Self, CodecError> {
        Ok(serde_json::from_str(s)?)
    }
}

/// What the generic seed code needs from a FROST ciphersuite.
pub(crate) trait SeedSuite {
    type Scalar: Clone;
    type Point: Clone;
    /// The descriptor `suite` string (the RFC 9591 context string).
    const NAME: &'static str;
    /// Bytes of KDF output reduced into one scalar (at least 128 bits more
    /// than the group order, so the result is uniform).
    const WIDE_LEN: usize;

    fn reduce(wide: &[u8]) -> Self::Scalar;
    fn add(a: &Self::Scalar, b: &Self::Scalar) -> Self::Scalar;
    fn sub(a: &Self::Scalar, b: &Self::Scalar) -> Self::Scalar;
    fn encode_scalar(s: &Self::Scalar) -> Zeroizing<Vec<u8>>;
    /// Canonical scalar decoding.
    fn decode_scalar(b: &[u8]) -> Option<Self::Scalar>;
    fn encode_point(p: &Self::Point) -> Vec<u8>;
    /// Canonical, non-identity element decoding.
    fn decode_point(b: &[u8]) -> Option<Self::Point>;
    fn mul_base(s: &Self::Scalar) -> Self::Point;
    fn point_eq(a: &Self::Point, b: &Self::Point) -> bool;
    /// Rejects identifiers that are zero or congruent mod the group order,
    /// and committees of at most `threshold` members.
    fn check_ids(threshold: usize, ids: &[Vec<u8>]) -> Result<(), String>;
    /// `Σ λ_j(0)·points[j]` over the identifiers `ids`, or `None` if two are
    /// congruent.
    fn interpolate(ids: &[Vec<u8>], points: &[Self::Point]) -> Option<Self::Point>;
    /// Whether `sig` is the suite's signature over `msg` under `gpk`.
    fn verify(gpk: &Self::Point, msg: &[u8], sig: &[u8]) -> bool;
}

/// A [`Descriptor`] decoded and checked against suite `S`.
pub(crate) struct Checked<S: SeedSuite> {
    pub gpk: S::Point,
    pub ids: Vec<Vec<u8>>,
    pub shares: Vec<S::Point>,
}

/// Strips leading zero bytes, the canonical form of an identifier.
fn strip(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

fn lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn check_seed(seed: &[u8]) -> Result<(), String> {
    if seed.len() < MIN_SEED_LEN {
        return Err(format!("seed must be at least {MIN_SEED_LEN} bytes"));
    }
    Ok(())
}

/// The pad `r_i` for member `id` of the key `gpk` at `label`/`epoch`.
fn pad<S: SeedSuite>(
    seed: &[u8],
    label: &[u8],
    epoch: u64,
    gpk: &[u8],
    id: &[u8],
) -> Result<S::Scalar, String> {
    check_seed(seed)?;
    let mut info = Vec::new();
    lp(&mut info, S::NAME.as_bytes());
    lp(&mut info, label);
    info.extend_from_slice(&epoch.to_be_bytes());
    lp(&mut info, gpk);
    lp(&mut info, strip(id));
    let mut wide = Zeroizing::new(vec![0u8; S::WIDE_LEN]);
    hkdf::<Sha512>(PAD_SALT, seed, &info, &mut wide);
    Ok(S::reduce(&wide))
}

/// The seeded DKG polynomial `a_0..a_t` of dealer `self_id` for the
/// committee `ids` (in committee order) and `threshold`, under `label`.
///
/// Every input that defines the sharing is bound in, so the same seed never
/// evaluates one polynomial for two different committees or thresholds
/// (which could hand some recipients more than `t` points of it).
pub(crate) fn dkg_polynomial<S: SeedSuite>(
    seed: &[u8],
    label: &[u8],
    threshold: usize,
    ids: &[Vec<u8>],
    self_id: &[u8],
) -> Result<Vec<S::Scalar>, String> {
    check_seed(seed)?;
    let mut info = Vec::new();
    lp(&mut info, S::NAME.as_bytes());
    lp(&mut info, label);
    info.extend_from_slice(&(threshold as u64).to_be_bytes());
    info.extend_from_slice(&(ids.len() as u64).to_be_bytes());
    for id in ids {
        lp(&mut info, strip(id));
    }
    lp(&mut info, strip(self_id));
    let base = info.len();
    let mut wide = Zeroizing::new(vec![0u8; S::WIDE_LEN]);
    (0..=threshold as u64)
        .map(|k| {
            info.truncate(base);
            info.extend_from_slice(&k.to_be_bytes());
            hkdf::<Sha512>(DKG_SALT, seed, &info, &mut wide);
            Ok(S::reduce(&wide))
        })
        .collect()
}

/// Member `id`'s seed offset `xi − r_i`.
pub(crate) fn offset<S: SeedSuite>(
    seed: &[u8],
    label: &[u8],
    epoch: u64,
    gpk: &S::Point,
    id: &[u8],
    xi: &S::Scalar,
) -> Result<SeedOffset, String> {
    let r = pad::<S>(seed, label, epoch, &S::encode_point(gpk), id)?;
    Ok(SeedOffset {
        id: strip(id).to_vec(),
        offset: S::encode_scalar(&S::sub(xi, &r)).to_vec(),
    })
}

/// Assembles a descriptor from a key's public data and the offsets its
/// members published, then checks it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build<S: SeedSuite>(
    threshold: usize,
    label: &[u8],
    epoch: u64,
    gpk: &S::Point,
    chain_code: Option<[u8; 32]>,
    ids: &[Vec<u8>],
    shares: &[S::Point],
    offsets: &[SeedOffset],
) -> Result<Descriptor, String> {
    let threshold =
        u32::try_from(threshold).map_err(|_| String::from("threshold does not fit in 32 bits"))?;
    let mut parties: Vec<DescriptorParty> = ids
        .iter()
        .zip(shares)
        .map(|(id, y)| DescriptorParty {
            id: strip(id).to_vec(),
            public_share: S::encode_point(y),
            offset: None,
        })
        .collect();
    for o in offsets {
        let slot = parties
            .iter_mut()
            .find(|p| p.id == strip(&o.id))
            .ok_or_else(|| String::from("offset for a party not in the key"))?;
        if slot.offset.is_some() {
            return Err("two offsets for one party".into());
        }
        if S::decode_scalar(&o.offset).is_none() {
            return Err("offset is not a canonical scalar".into());
        }
        slot.offset = Some(o.offset.clone());
    }
    let d = Descriptor {
        suite: S::NAME.into(),
        label: label.to_vec(),
        epoch,
        threshold,
        group_public_key: S::encode_point(gpk),
        chain_code,
        parties,
        signature: None,
    };
    check::<S>(&d)?;
    Ok(d)
}

/// Decodes `d` and checks that it is internally consistent: the suite
/// matches, identifiers are distinct and non-zero, every verification share
/// lies on one polynomial of degree at most `t` through the group key (so a
/// `threshold` below the key's real one is rejected), and the
/// signature (if any) verifies under the group key.
pub(crate) fn check<S: SeedSuite>(d: &Descriptor) -> Result<Checked<S>, String> {
    if d.suite != S::NAME {
        return Err(format!("descriptor is for {}, not {}", d.suite, S::NAME));
    }
    let t = d.threshold as usize;
    if t < 1 || d.parties.len() <= t {
        return Err("descriptor needs threshold >= 1 and more than threshold parties".into());
    }
    let gpk = S::decode_point(&d.group_public_key).ok_or("invalid group public key")?;
    let ids: Vec<Vec<u8>> = d.parties.iter().map(|p| strip(&p.id).to_vec()).collect();
    let shares = d
        .parties
        .iter()
        .map(|p| S::decode_point(&p.public_share).ok_or("invalid verification share"))
        .collect::<Result<Vec<_>, _>>()?;
    S::check_ids(t, &ids)?;
    for p in &d.parties {
        if let Some(o) = &p.offset
            && S::decode_scalar(o).is_none()
        {
            return Err("offset is not a canonical scalar".into());
        }
    }
    // The first t shares plus any other one fix a degree-t polynomial; each
    // such set must interpolate to the group key.
    for j in t..ids.len() {
        let mut sub_ids = ids[..t].to_vec();
        sub_ids.push(ids[j].clone());
        let mut sub_pts = shares[..t].to_vec();
        sub_pts.push(shares[j].clone());
        let at0 = S::interpolate(&sub_ids, &sub_pts).ok_or("duplicate identifier")?;
        if !S::point_eq(&at0, &gpk) {
            return Err("verification shares do not interpolate to the group key".into());
        }
    }
    if let Some(sig) = &d.signature {
        let msg = d.signing_message().map_err(|e| format!("{e}"))?;
        if !S::verify(&gpk, &msg, sig) {
            return Err("descriptor signature does not verify under the group key".into());
        }
    }
    Ok(Checked { gpk, ids, shares })
}

/// Checks `d` and rebuilds member `id`'s share from `seed`: returns the
/// decoded descriptor, the member's slot in it, and the share.
pub(crate) fn recover<S: SeedSuite>(
    d: &Descriptor,
    seed: &[u8],
    id: &[u8],
) -> Result<(Checked<S>, usize, S::Scalar), String> {
    let c = check::<S>(d)?;
    let me = c
        .ids
        .iter()
        .position(|k| k.as_slice() == strip(id))
        .ok_or("party is not in the descriptor")?;
    let off = d.parties[me]
        .offset
        .as_ref()
        .ok_or("descriptor has no offset for this party")?;
    let off = S::decode_scalar(off).ok_or("offset is not a canonical scalar")?;
    let r = pad::<S>(seed, &d.label, d.epoch, &S::encode_point(&c.gpk), id)?;
    let xi = S::add(&r, &off);
    if !S::point_eq(&S::mul_base(&xi), &c.shares[me]) {
        return Err("recovered share does not match the verification share (wrong seed?)".into());
    }
    Ok((c, me, xi))
}

/// `#[serde(with = "dec")]`: a big-endian `Vec<u8>` as a decimal integer
/// in JSON, raw bytes in the binary encoding (like the key types' ids).
mod dec {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        BigUintDec::from_be_bytes(v).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        Ok(BigUintDec::deserialize(d)?.as_be_bytes().to_vec())
    }
}

/// `#[serde(with = "opt_vec", default)]`: an optional byte string.
mod opt_vec {
    use super::*;
    use crate::tss::b64::B64Bytes;

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(|b| B64Bytes(b.clone())).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Ok(Option::<B64Bytes>::deserialize(d)?.map(|b| b.0))
    }
}
