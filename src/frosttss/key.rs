//! A participant's FROST(Ed25519) key share and its persisted JSON form.

use super::Error;
use super::point::{EcPointJson, point_from_json, point_to_json};
use crate::frost::binding::lagrange_coefficient;
use crate::frost::{Ciphersuite, Ed25519, Scalar};
use crate::prelude::*;
use crate::tss::PartyId;
use crate::tss::bigint::BigUintDec;
use purecrypto::ec::edwards25519::hazmat::EdwardsPoint;
use serde::{Deserialize, Serialize};

/// Schema version of a [`Key`].
///
/// - 1: `Xi`, `ShareID`, `Ks`, `BigXj`, `GroupPublicKey`.
/// - 2: + `ChainCode` (optional BIP32 chain code for HD derivation).
pub const KEY_VERSION: u32 = 2;

/// A single participant's share of a FROST(Ed25519, SHA-512) key.
///
/// `xi` is the secret scalar share `s_i`. `share_id` is this participant's
/// identifier (equal to the `PartyId.key`). `ks` lists the identifiers of all
/// keygen participants, in keygen order; `big_xj` holds the matching
/// verification shares `Y_j = s_j·G`. `group_public_key` is the Ed25519 public
/// key `Y` an external verifier uses.
///
/// The field names and JSON shape are a fixed save format: changing them would
/// break loading keys saved by earlier versions.
#[derive(Clone)]
pub struct Key {
    /// Secret scalar share `s_i`.
    pub xi: Scalar,
    /// This participant's identifier (`= PartyId.key`).
    pub share_id: BigUintDec,
    /// Identifiers of all keygen participants, in keygen order.
    pub ks: Vec<BigUintDec>,
    /// Verification shares `Y_j = s_j·G`, aligned with `ks`.
    pub big_xj: Vec<EdwardsPoint>,
    /// Group public key `Y`.
    pub group_public_key: EdwardsPoint,
    /// Optional 32-byte BIP32 chain code (HD derivation). `None` for legacy keys.
    pub chain_code: Option<[u8; 32]>,
}

impl Key {
    /// Validates internal consistency:
    /// non-empty `ks` equal in length to `big_xj`, no duplicate identifier in
    /// `ks`, non-identity group public key and verification shares, and the
    /// local share/commitment binding `xi·G == big_xj[i]` for the slot where
    /// `ks[i] == share_id`.
    ///
    /// Signing, resharing (old side) and key-image ceremonies call this before
    /// using the key.
    pub fn validate_basic(&self) -> Result<(), Error> {
        if self.ks.is_empty() {
            return Err(Error::Validation("Ks is empty".into()));
        }
        if self.ks.len() != self.big_xj.len() {
            return Err(Error::Validation(format!(
                "Ks length {} != BigXj length {}",
                self.ks.len(),
                self.big_xj.len()
            )));
        }
        if Ed25519::is_identity(&self.group_public_key) {
            return Err(Error::Validation(
                "GroupPublicKey is the curve identity".into(),
            ));
        }
        for (i, k) in self.ks.iter().enumerate() {
            let ki = strip_leading_zeros(k.as_be_bytes());
            if self.ks[..i]
                .iter()
                .any(|o| strip_leading_zeros(o.as_be_bytes()) == ki)
            {
                return Err(Error::Validation("duplicate identifier in Ks".into()));
            }
        }
        if self.big_xj.iter().any(Ed25519::is_identity) {
            return Err(Error::Validation(
                "a BigXj verification share is the curve identity".into(),
            ));
        }
        // Local share / commitment binding.
        let my_idx = self
            .ks
            .iter()
            .position(|k| k == &self.share_id)
            .ok_or_else(|| Error::Validation("ShareID not found in Ks".into()))?;
        let expect = Ed25519::mul_base(&self.xi);
        if !Ed25519::eq(&expect, &self.big_xj[my_idx]) {
            return Err(Error::Validation(
                "Xi·G does not equal BigXj[ShareID slot] — share/commitment binding broken".into(),
            ));
        }
        Ok(())
    }

    /// Reorders `ks`/`big_xj` to match `sorted_ids`, matching parties by
    /// `share_id` (the keygen identifier, compared to `PartyId.key`). Required
    /// whenever the active party set is a subset of the keygen participants
    /// (e.g. a signing committee). `xi`, `share_id`, and `group_public_key` are
    /// carried over unchanged.
    pub fn subset_for_parties(&self, sorted_ids: &[PartyId]) -> Result<Key, Error> {
        let mut ks = Vec::with_capacity(sorted_ids.len());
        let mut big_xj = Vec::with_capacity(sorted_ids.len());
        for id in sorted_ids {
            let want = strip_leading_zeros(&id.key);
            let saved = self
                .ks
                .iter()
                .position(|k| k.as_be_bytes() == want)
                .ok_or_else(|| {
                    Error::Validation(format!(
                        "subset_for_parties: party {id} not found in keygen save data"
                    ))
                })?;
            let point = self.big_xj.get(saved).ok_or_else(|| {
                Error::Validation(format!(
                    "subset_for_parties: no BigXj entry for party {id} (Ks/BigXj length mismatch)"
                ))
            })?;
            ks.push(self.ks[saved].clone());
            big_xj.push(*point);
        }
        Ok(Key {
            xi: self.xi.clone(),
            share_id: self.share_id.clone(),
            ks,
            big_xj,
            group_public_key: self.group_public_key,
            chain_code: self.chain_code,
        })
    }

    /// Checks that this key's committee (`ks`/`big_xj`, typically the output
    /// of [`Key::subset_for_parties`]) reconstructs the group public key:
    /// `Σ λ_j·Y_j == group_public_key`. This fails when the committee holds
    /// at most the key's real threshold parties — i.e. the caller passed a
    /// threshold lower than the one the key was generated with — which would
    /// otherwise yield a wrong result (or a late, unattributable failure).
    pub(crate) fn check_committee_reconstructs(&self) -> Result<(), Error> {
        let ids: Vec<Vec<u8>> = self.ks.iter().map(|k| k.as_be_bytes().to_vec()).collect();
        let mut sum = Ed25519::identity();
        for (id, yj) in ids.iter().zip(self.big_xj.iter()) {
            let lambda = lagrange_coefficient::<Ed25519>(id, &ids)
                .ok_or_else(|| Error::Validation("duplicate party identifier".into()))?;
            sum = Ed25519::add(&sum, &Ed25519::scalar_mul(yj, &lambda));
        }
        if !Ed25519::eq(&sum, &self.group_public_key) {
            return Err(Error::Validation(
                "committee does not reconstruct the group public key: the threshold \
                 is lower than the key's (committee too small) or the key is inconsistent"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Serializes the key to its JSON save form.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> Result<String, Error> {
        Ok(serde_json::to_string(&KeyWire::from_key(self))?)
    }

    /// Parses a key from its JSON save form (without validating).
    #[cfg(feature = "json")]
    pub fn from_json(s: &str) -> Result<Key, Error> {
        let wire: KeyWire = serde_json::from_str(s)?;
        wire.into_key()
    }

    /// Overwrites the secret share with zero, rendering the key unusable for
    /// signing or resharing. The chain code (public, but consistent with the
    /// "unusable after zeroize" contract) is also cleared.
    pub fn zeroize(&mut self) {
        self.xi = Scalar::ZERO;
        self.chain_code = None;
    }
}

// --- serde wire form (capitalized field names) ---

crate::wire::key_codec!(Key, Error, KeyWire,
    to_wire: |k| Ok::<_, Error>(KeyWire::from_key(k)),
    from_wire: |w| w.into_key(),
);

#[derive(Serialize, Deserialize)]
struct KeyWire {
    #[serde(rename = "Xi")]
    xi: BigUintDec,
    #[serde(rename = "ShareID")]
    share_id: BigUintDec,
    #[serde(rename = "Ks")]
    ks: Vec<BigUintDec>,
    #[serde(rename = "BigXj")]
    big_xj: Vec<EcPointJson>,
    #[serde(rename = "GroupPublicKey")]
    group_public_key: EcPointJson,
    #[serde(rename = "ChainCode", default, with = "crate::tss::b64::opt_array32")]
    chain_code: Option<[u8; 32]>,
}

impl KeyWire {
    fn from_key(k: &Key) -> Self {
        KeyWire {
            xi: scalar_to_biguint(&k.xi),
            share_id: k.share_id.clone(),
            ks: k.ks.clone(),
            big_xj: k.big_xj.iter().map(point_to_json).collect(),
            group_public_key: point_to_json(&k.group_public_key),
            chain_code: k.chain_code,
        }
    }

    fn into_key(self) -> Result<Key, Error> {
        let big_xj = self
            .big_xj
            .iter()
            .map(point_from_json)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Key {
            xi: biguint_to_scalar(&self.xi)?,
            share_id: self.share_id,
            ks: self.ks,
            big_xj,
            group_public_key: point_from_json(&self.group_public_key)?,
            chain_code: self.chain_code,
        })
    }
}

/// Encodes a scalar as a non-negative integer (its canonical value in `[0, L)`).
fn scalar_to_biguint(s: &Scalar) -> BigUintDec {
    let le = s.to_bytes();
    let mut be = [0u8; 32];
    for (i, &b) in le.iter().rev().enumerate() {
        be[i] = b;
    }
    BigUintDec::from_be_bytes(&be)
}

/// Decodes an integer into a canonical scalar in `[0, L)`.
fn biguint_to_scalar(v: &BigUintDec) -> Result<Scalar, Error> {
    // `to_be_bytes_padded` would silently drop the high bytes of a wider value.
    if strip_leading_zeros(v.as_be_bytes()).len() > 32 {
        return Err(Error::Validation("scalar wider than 32 bytes".into()));
    }
    let be = v.to_be_bytes_padded(32);
    let mut le = [0u8; 32];
    for (i, &b) in be.iter().rev().enumerate() {
        le[i] = b;
    }
    Scalar::from_bytes_canonical(&le).ok_or_else(|| Error::Validation("scalar >= L".into()))
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trivial 1-of-1 key: xi=secret, single share, group key = xi·G.
    fn single_party_key(secret: u8, chain_code: Option<[u8; 32]>) -> Key {
        let mut b = [0u8; 32];
        b[0] = secret;
        let xi = Scalar::from_bytes_canonical(&b).unwrap();
        let pk = Ed25519::mul_base(&xi);
        Key {
            xi,
            share_id: BigUintDec::from_be_bytes(&[1]),
            ks: vec![BigUintDec::from_be_bytes(&[1])],
            big_xj: vec![pk],
            group_public_key: pk,
            chain_code,
        }
    }

    #[test]
    fn biguint_to_scalar_rejects_oversize_values() {
        // 2^256 + 7 used to be truncated to 7.
        let mut wide = vec![0u8; 33];
        wide[0] = 1;
        wide[32] = 7;
        assert!(biguint_to_scalar(&BigUintDec::from_be_bytes(&wide)).is_err());
        let mut padded = vec![0u8; 40];
        padded[39] = 7;
        assert!(biguint_to_scalar(&BigUintDec(padded)).is_ok());
    }

    #[test]
    fn validate_basic_accepts_consistent_key() {
        single_party_key(7, None).validate_basic().unwrap();
    }

    #[test]
    fn validate_basic_rejects_broken_binding() {
        let mut k = single_party_key(7, None);
        k.big_xj[0] = Ed25519::generator(); // != xi·G
        assert!(k.validate_basic().is_err());
    }

    /// A consistent 2-party key (shares of a degree-1 polynomial), for the
    /// multi-entry validation tests.
    fn two_party_key() -> Key {
        let s = |n: u8| {
            let mut b = [0u8; 32];
            b[0] = n;
            Scalar::from_bytes_canonical(&b).unwrap()
        };
        // f(x) = 5 + 3x: f(1) = 8, f(2) = 11.
        let (x1, x2) = (s(8), s(11));
        Key {
            xi: x1.clone(),
            share_id: BigUintDec::from_be_bytes(&[1]),
            ks: vec![
                BigUintDec::from_be_bytes(&[1]),
                BigUintDec::from_be_bytes(&[2]),
            ],
            big_xj: vec![Ed25519::mul_base(&x1), Ed25519::mul_base(&x2)],
            group_public_key: Ed25519::mul_base(&s(5)),
            chain_code: None,
        }
    }

    #[test]
    fn validate_basic_rejects_malformed_keys() {
        let good = two_party_key();
        good.validate_basic().unwrap();
        good.check_committee_reconstructs().unwrap();

        let mut k = good.clone();
        k.big_xj.pop();
        assert!(k.validate_basic().is_err(), "Ks/BigXj length mismatch");

        let mut k = good.clone();
        k.ks[1] = BigUintDec(vec![0, 1]); // same identifier as ks[0], zero-padded
        assert!(k.validate_basic().is_err(), "duplicate identifier");

        let mut k = good.clone();
        k.big_xj[1] = Ed25519::identity();
        assert!(k.validate_basic().is_err(), "identity BigXj");

        // One party alone cannot reconstruct a degree-1 key.
        let mut k = good.clone();
        k.ks.truncate(1);
        k.big_xj.truncate(1);
        assert!(k.check_committee_reconstructs().is_err());
    }

    /// Audit finding FE-2: Ks longer than BigXj used to panic.
    #[test]
    fn subset_for_parties_does_not_panic_on_short_big_xj() {
        let mut k = two_party_key();
        k.big_xj.pop();
        let ids = PartyId::sort(
            vec![
                PartyId::new("1", "P1", vec![1u8]),
                PartyId::new("2", "P2", vec![2u8]),
            ],
            0,
        );
        assert!(k.subset_for_parties(&ids).is_err());
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_roundtrip_preserves_key() {
        let k = single_party_key(9, Some([0x11; 32]));
        let s = k.to_json().unwrap();
        let back = Key::from_json(&s).unwrap();
        back.validate_basic().unwrap();
        assert!(bool::from(k.xi.ct_eq(&back.xi)));
        assert_eq!(k.share_id, back.share_id);
        assert_eq!(k.ks, back.ks);
        assert!(Ed25519::eq(&k.group_public_key, &back.group_public_key));
        assert_eq!(k.chain_code, back.chain_code);
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_shape_is_stable() {
        let k = single_party_key(9, None);
        let v: serde_json::Value = serde_json::from_str(&k.to_json().unwrap()).unwrap();
        let obj = v.as_object().unwrap();
        // Capitalized field names.
        for key in [
            "Xi",
            "ShareID",
            "Ks",
            "BigXj",
            "GroupPublicKey",
            "ChainCode",
        ] {
            assert!(obj.contains_key(key), "missing {key}");
        }
        assert!(v["Xi"].is_number());
        assert!(v["Ks"].is_array());
        assert_eq!(v["GroupPublicKey"]["Curve"], "ed25519");
        assert!(v["ChainCode"].is_null()); // nil chain code -> null
    }

    #[cfg(feature = "json")]
    #[test]
    fn chaincode_serializes_as_base64_string() {
        let k = single_party_key(9, Some([0xab; 32]));
        let v: serde_json::Value = serde_json::from_str(&k.to_json().unwrap()).unwrap();
        assert!(v["ChainCode"].is_string());
    }

    #[cfg(feature = "json")]
    #[test]
    fn legacy_json_without_chaincode_parses() {
        // A Version-1 key JSON has no ChainCode field at all.
        let k = single_party_key(3, None);
        let mut v: serde_json::Value = serde_json::from_str(&k.to_json().unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("ChainCode");
        let s = serde_json::to_string(&v).unwrap();
        let back = Key::from_json(&s).unwrap();
        assert_eq!(back.chain_code, None);
    }

    #[test]
    fn zeroize_clears_secret() {
        let mut k = single_party_key(5, Some([1; 32]));
        k.zeroize();
        assert!(bool::from(k.xi.ct_eq(&Scalar::ZERO)));
        assert_eq!(k.chain_code, None);
    }

    #[test]
    fn key_version_is_two() {
        assert_eq!(KEY_VERSION, 2);
    }

    #[test]
    fn binary_roundtrip() {
        for cc in [None, Some([7u8; 32])] {
            let k = single_party_key(9, cc);
            let bytes = k.to_bytes().unwrap();
            let back = Key::from_bytes(&bytes).unwrap();
            back.validate_basic().unwrap();
            assert!(bool::from(k.xi.ct_eq(&back.xi)));
            assert!(Ed25519::eq(&k.group_public_key, &back.group_public_key));
            assert_eq!(back.chain_code, cc);
            assert!(Key::from_bytes(&bytes[..bytes.len() - 1]).is_err());
            let mut wrong_version = bytes.clone();
            wrong_version[0] = 2;
            assert!(Key::from_bytes(&wrong_version).is_err());
        }
    }

    /// JSON -> key -> binary -> key -> JSON reproduces the original document.
    #[cfg(feature = "json")]
    #[test]
    fn binary_preserves_everything_json_does() {
        let k = single_party_key(11, Some([3u8; 32]));
        let back = Key::from_bytes(&k.to_bytes().unwrap()).unwrap();
        assert_eq!(back.to_json().unwrap(), k.to_json().unwrap());
    }
}

#[cfg(all(test, feature = "json"))]
mod fixture_tests {
    use super::*;

    /// Loads the fixture FROST(Ed25519) keys, round-trips them, and
    /// confirms the shares reconstruct to the group public key.
    #[test]
    fn fixture_keys_load_round_trip_and_reconstruct() {
        let raw = include_str!("testdata/frost.json");
        let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
        let keys: Vec<Key> = doc["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Key::from_json(&serde_json::to_string(v).unwrap()).expect("load fixture key"))
            .collect();
        assert_eq!(keys.len(), 3);

        for k in &keys {
            k.validate_basic().unwrap();
            // All parties agree on the group public key.
            assert!(Ed25519::eq(&k.group_public_key, &keys[0].group_public_key));
            // Lossless JSON round-trip through the Rust writer.
            let back = Key::from_json(&k.to_json().unwrap()).unwrap();
            assert!(bool::from(k.xi.ct_eq(&back.xi)));
            assert!(Ed25519::eq(&k.group_public_key, &back.group_public_key));
            assert_eq!(k.ks, back.ks);
            assert_eq!(k.chain_code, back.chain_code);
        }

        // Any t+1 = 2 shares Lagrange-reconstruct to the group secret.
        let subset = [&keys[0], &keys[1]];
        let ids: Vec<Vec<u8>> = subset
            .iter()
            .map(|k| k.share_id.as_be_bytes().to_vec())
            .collect();
        let mut secret = Scalar::ZERO;
        for k in &subset {
            let lambda = lagrange_coefficient::<Ed25519>(k.share_id.as_be_bytes(), &ids).unwrap();
            secret = secret.add(&lambda.mul(&k.xi));
        }
        assert!(Ed25519::eq(
            &Ed25519::mul_base(&secret),
            &keys[0].group_public_key
        ));
    }
}
