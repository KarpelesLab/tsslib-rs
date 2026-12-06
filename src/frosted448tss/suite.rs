//! FROST(Ed448, SHAKE256) ciphersuite — RFC 9591 §6.3 — and the FROST math
//! over it: binding factors, group commitment, challenge, Lagrange
//! coefficients and nonce generation (RFC 9591 §4).
//!
//! Elements and scalars are 57 bytes (`Ne = Ns = 57`); the hash `H` is
//! SHAKE256 with 114 bytes of output. H2 is RFC 8032's Ed448 challenge with
//! an empty context, so the aggregate verifies under any Ed448 verifier.
//!
//! Identifiers are big-endian integers (`PartyId.key`) reduced mod `L`.

use crate::prelude::*;
use alloc::collections::BTreeMap;
use purecrypto::hash::shake256;
use purecrypto::rng::RngCore;
use purecrypto::zeroize::Zeroizing;

pub use purecrypto::ec::edwards448::hazmat::{EdwardsPoint, Scalar};

/// The RFC 9591 `contextString` for FROST(Ed448, SHAKE256). Mixed into
/// H1/H3/H4/H5 but not H2, which must stay the plain Ed448 challenge.
pub(crate) const CONTEXT_STRING: &[u8] = b"FROST-ED448-SHAKE256-v1";
/// Encoded element length `Ne`.
pub(crate) const ELEMENT_LEN: usize = 57;
/// Encoded scalar length `Ns`.
pub(crate) const SCALAR_LEN: usize = 57;
/// SHAKE256 output length used by every hash of the ciphersuite.
const HASH_LEN: usize = 114;
/// RFC 8032 `dom4(0, "")`: the Ed448 prefix with no prehash and an empty
/// context.
const DOM4_EMPTY: &[u8] = b"SigEd448\x00\x00";

// --- group ---

/// The edwards448 base point.
#[cfg(test)]
pub(crate) fn generator() -> EdwardsPoint {
    EdwardsPoint::generator()
}

/// The group identity.
pub(crate) fn identity() -> EdwardsPoint {
    EdwardsPoint::identity()
}

/// `[s] G`.
pub(crate) fn mul_base(s: &Scalar) -> EdwardsPoint {
    EdwardsPoint::mul_base(s)
}

/// Group equality (constant time).
pub(crate) fn point_eq(a: &EdwardsPoint, b: &EdwardsPoint) -> bool {
    bool::from(a.ct_eq(b))
}

/// Whether `p` is the identity.
pub(crate) fn is_identity(p: &EdwardsPoint) -> bool {
    point_eq(p, &identity())
}

/// The RFC 8032 §5.2.2 57-byte encoding.
pub(crate) fn encode_point(p: &EdwardsPoint) -> [u8; ELEMENT_LEN] {
    p.compress()
}

/// Decodes a 57-byte element (RFC 8032 §5.2.3), rejecting anything outside
/// the prime-order subgroup as RFC 9591 §6.3 `DeserializeElement` requires.
/// Points carrying a torsion component are refused rather than projected, so
/// a decoded element always re-encodes to the bytes it came from.
///
/// The identity decodes successfully; callers that must refuse it (nonce
/// commitments, keys, proof announcements) check [`is_identity`].
pub(crate) fn decode_point(b: &[u8]) -> Option<EdwardsPoint> {
    let arr: [u8; ELEMENT_LEN] = b.try_into().ok()?;
    let p = EdwardsPoint::decompress(&arr)?;
    bool::from(p.is_torsion_free()).then_some(p)
}

// --- scalars ---

/// `SerializeScalar`: 57 bytes little-endian.
pub(crate) fn encode_scalar(s: &Scalar) -> [u8; SCALAR_LEN] {
    s.to_bytes()
}

/// `DeserializeScalar`: a canonical 57-byte little-endian scalar in `[0, L)`.
pub(crate) fn decode_scalar(b: &[u8]) -> Option<Scalar> {
    let arr: [u8; SCALAR_LEN] = b.try_into().ok()?;
    Scalar::from_bytes_canonical(&arr)
}

/// A uniformly random scalar: 114 random bytes reduced mod `L` (the bias
/// is below 2⁻⁴⁶⁰).
pub(crate) fn random_scalar(rng: &mut impl RngCore) -> Scalar {
    let mut b = Zeroizing::new([0u8; 2 * SCALAR_LEN]);
    rng.fill_bytes(&mut *b);
    Scalar::from_bytes_mod_order(&b)
}

/// The scalar's minimal big-endian magnitude (empty for zero).
#[cfg(test)]
pub(crate) fn scalar_to_be(s: &Scalar) -> Zeroizing<Vec<u8>> {
    let le = Zeroizing::new(s.to_bytes());
    let mut be = Zeroizing::new(le.iter().rev().copied().collect::<Vec<u8>>());
    let start = be.iter().position(|&x| x != 0).unwrap_or(be.len());
    be.drain(..start);
    be
}

/// Reduces a big-endian integer of any length mod `L`. Identifiers
/// (`PartyId.key`) may exceed `L` and are always reduced before use.
pub(crate) fn scalar_from_be_mod_l(be: &[u8]) -> Scalar {
    const WIDE: usize = 2 * SCALAR_LEN;
    // 2^912 mod L folds inputs longer than one wide reduction, WIDE bytes
    // at a time; identifiers are normally far shorter and take one pass.
    let mut two456 = [0u8; WIDE];
    two456[SCALAR_LEN] = 1;
    let two456 = Scalar::from_bytes_mod_order(&two456);
    let two912 = two456.mul(&two456);

    let mut acc = Scalar::ZERO;
    let head = be.len() % WIDE;
    let (first, rest) = be.split_at(head);
    for chunk in core::iter::once(first).chain(rest.chunks(WIDE)) {
        let mut le = Zeroizing::new([0u8; WIDE]);
        for (i, &byte) in chunk.iter().rev().enumerate() {
            le[i] = byte;
        }
        acc = acc.mul(&two912).add(&Scalar::from_bytes_mod_order(&le));
    }
    acc
}

// --- hashes (RFC 9591 §6.3) ---

/// `SHAKE256(parts..., 114)`. The input and output are wiped on drop: H3
/// inputs carry the secret share's encoding.
fn h(parts: &[&[u8]]) -> Zeroizing<[u8; HASH_LEN]> {
    let mut buf = Zeroizing::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for p in parts {
        buf.extend_from_slice(p);
    }
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    shake256(&buf, &mut *out);
    out
}

fn hash_to_scalar(parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order(&h(parts))
}

/// H1: the binding-factor hash, domain `"rho"`.
pub(crate) fn h1(m: &[u8]) -> Scalar {
    hash_to_scalar(&[CONTEXT_STRING, b"rho", m])
}

/// H2: the Ed448 challenge, `SHAKE256(dom4(0, "") || m, 114) mod L`. No FROST
/// prefix, for RFC 8032 compatibility.
pub(crate) fn h2(m: &[u8]) -> Scalar {
    hash_to_scalar(&[DOM4_EMPTY, m])
}

/// H3: the nonce hash, domain `"nonce"`.
pub(crate) fn h3(m: &[u8]) -> Scalar {
    hash_to_scalar(&[CONTEXT_STRING, b"nonce", m])
}

/// H4: the message digest, domain `"msg"`.
pub(crate) fn h4(m: &[u8]) -> [u8; HASH_LEN] {
    *h(&[CONTEXT_STRING, b"msg", m])
}

/// H5: the commitment-list digest, domain `"com"`.
pub(crate) fn h5(m: &[u8]) -> [u8; HASH_LEN] {
    *h(&[CONTEXT_STRING, b"com", m])
}

/// A protocol-internal hash to scalar (proofs of knowledge), domain-separated
/// from H1–H5 by `tag`.
pub(crate) fn tagged_hash_to_scalar(tag: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 2);
    all.push(CONTEXT_STRING);
    all.push(tag);
    all.extend_from_slice(parts);
    hash_to_scalar(&all)
}

// --- FROST (RFC 9591 §4) ---

/// One signer's nonce commitments `(D_i, E_i)` (RFC 9591 §5.1).
#[derive(Clone)]
pub(crate) struct NonceCommitment {
    /// Participant identifier (big-endian, as stored in `PartyId.key`).
    pub identifier: Vec<u8>,
    /// Hiding commitment `D_i = d_i·G`.
    pub hiding: EdwardsPoint,
    /// Binding commitment `E_i = e_i·G`.
    pub binding: EdwardsPoint,
}

pub(crate) fn strip(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

/// Compares two big-endian magnitudes numerically.
fn cmp_be(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let (a, b) = (strip(a), strip(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// The commitment list sorted by identifier (RFC 9591 §4.3): per signer,
/// `SerializeScalar(id) || D_i || E_i`.
fn encode_commitment_list(commitments: &[NonceCommitment]) -> Vec<u8> {
    let mut sorted: Vec<&NonceCommitment> = commitments.iter().collect();
    sorted.sort_unstable_by(|a, b| cmp_be(&a.identifier, &b.identifier));
    let mut buf = Vec::with_capacity(sorted.len() * (SCALAR_LEN + 2 * ELEMENT_LEN));
    for c in sorted {
        buf.extend_from_slice(&encode_scalar(&scalar_from_be_mod_l(&c.identifier)));
        buf.extend_from_slice(&encode_point(&c.hiding));
        buf.extend_from_slice(&encode_point(&c.binding));
    }
    buf
}

/// RFC 9591 §4.4 binding factors, keyed by identifier with leading zeros
/// stripped: `rho_i = H1(PK || H4(msg) || H5(commitment list) || id_i)`.
pub(crate) fn compute_binding_factors(
    group_public_key: &EdwardsPoint,
    msg: &[u8],
    commitments: &[NonceCommitment],
) -> BTreeMap<Vec<u8>, Scalar> {
    let mut prefix = Vec::with_capacity(ELEMENT_LEN + 2 * HASH_LEN + SCALAR_LEN);
    prefix.extend_from_slice(&encode_point(group_public_key));
    prefix.extend_from_slice(&h4(msg));
    prefix.extend_from_slice(&h5(&encode_commitment_list(commitments)));
    let mut out = BTreeMap::new();
    for c in commitments {
        let mut input = prefix.clone();
        input.extend_from_slice(&encode_scalar(&scalar_from_be_mod_l(&c.identifier)));
        out.insert(strip(&c.identifier).to_vec(), h1(&input));
    }
    out
}

/// `R = Σ_i (D_i + rho_i·E_i)` (RFC 9591 §4.5). `None` on an empty list or
/// a missing binding factor.
pub(crate) fn compute_group_commitment(
    commitments: &[NonceCommitment],
    binding_factors: &BTreeMap<Vec<u8>, Scalar>,
) -> Option<EdwardsPoint> {
    let mut r: Option<EdwardsPoint> = None;
    for c in commitments {
        let rho = binding_factors.get(strip(&c.identifier))?;
        let term = c.hiding.add(&c.binding.mul(rho));
        r = Some(match r {
            None => term,
            Some(acc) => acc.add(&term),
        });
    }
    r
}

/// `c = H2(R || PK || msg)` (RFC 9591 §4.6), the RFC 8032 Ed448 challenge.
pub(crate) fn compute_group_challenge(
    r: &EdwardsPoint,
    group_public_key: &EdwardsPoint,
    msg: &[u8],
) -> Scalar {
    let mut input = Vec::with_capacity(2 * ELEMENT_LEN + msg.len());
    input.extend_from_slice(&encode_point(r));
    input.extend_from_slice(&encode_point(group_public_key));
    input.extend_from_slice(msg);
    h2(&input)
}

/// The Lagrange coefficient at 0 for `id` within `signers` (RFC 9591 §4.2).
/// `None` if another signer's identifier is congruent to `id` mod `L`.
pub(crate) fn lagrange_coefficient(id: &[u8], signers: &[Vec<u8>]) -> Option<Scalar> {
    let id_s = scalar_from_be_mod_l(id);
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    // `signers` lists `id` itself once; only that entry is skipped, so a
    // second identifier congruent to it reaches the zero-denominator check.
    let mut skipped_self = false;
    for xj in signers {
        let xj_s = scalar_from_be_mod_l(xj);
        if !skipped_self && bool::from(xj_s.ct_eq(&id_s)) {
            skipped_self = true;
            continue;
        }
        num = num.mul(&xj_s);
        den = den.mul(&xj_s.sub(&id_s));
    }
    if bool::from(den.ct_eq(&Scalar::ZERO)) {
        return None;
    }
    Some(num.mul(&den.invert()))
}

/// `nonce_generate` with a domain label folded into the H3 input:
/// `k = H3(random_bytes || SerializeScalar(secret) || label)`. Labeling the
/// hiding and binding derivations keeps `d_i != e_i` even if the RNG
/// repeats (equal nonces would leak the share).
pub(crate) fn nonce_generate_labeled(
    random_bytes: &[u8; 32],
    secret: &Scalar,
    label: &[u8],
) -> Scalar {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + SCALAR_LEN + label.len()));
    input.extend_from_slice(random_bytes);
    input.extend_from_slice(&*Zeroizing::new(encode_scalar(secret)));
    input.extend_from_slice(label);
    h3(&input)
}

/// RFC 9591 §4.1 `nonce_generate`: `k = H3(random_bytes || SerializeScalar(secret))`.
#[cfg(test)]
pub(crate) fn nonce_generate(random_bytes: &[u8; 32], secret: &Scalar) -> Scalar {
    let mut input = Zeroizing::new(Vec::with_capacity(32 + SCALAR_LEN));
    input.extend_from_slice(random_bytes);
    input.extend_from_slice(&*Zeroizing::new(encode_scalar(secret)));
    h3(&input)
}

/// Verifies `sig` (`R || S`, 114 bytes) over `msg` under `group_public_key`
/// with the stock RFC 8032 Ed448 verifier (empty context).
pub(crate) fn ed448_verify(group_public_key: &EdwardsPoint, msg: &[u8], sig: &[u8]) -> bool {
    use purecrypto::ec::{Ed448PublicKey, Ed448Signature};
    let Ok(sig): Result<[u8; 114], _> = sig.try_into() else {
        return false;
    };
    Ed448PublicKey::from_bytes(encode_point(group_public_key))
        .verify(msg, &Ed448Signature::from_bytes(sig))
        .is_ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn small(n: u8) -> Scalar {
        scalar_from_be_mod_l(&[n])
    }

    fn sc(hex: &str) -> Scalar {
        decode_scalar(&hex::decode(hex).unwrap()).unwrap()
    }

    fn pt(hex: &str) -> EdwardsPoint {
        decode_point(&hex::decode(hex).unwrap()).unwrap()
    }

    /// The group order `L`, big-endian.
    pub(crate) fn order_be() -> Vec<u8> {
        hex::decode(
            "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
        )
        .unwrap()
    }

    struct Signer {
        id: u8,
        share: &'static str,
        hiding_randomness: &'static str,
        binding_randomness: &'static str,
        hiding_nonce: &'static str,
        binding_nonce: &'static str,
        hiding_commitment: &'static str,
        binding_commitment: &'static str,
        binding_factor_input: &'static str,
        binding_factor: &'static str,
        sig_share: &'static str,
    }

    /// RFC 9591 Appendix E.2: FROST(Ed448, SHAKE256), 2-of-3, signers 1
    /// and 3, message "test". Every intermediate value must match, and the
    /// signature must verify under the stock Ed448 verifier.
    #[test]
    fn rfc9591_ed448_vector() {
        let group_secret = sc(
            "6298e1eef3c379392caaed061ed8a31033c9e9e3420726f23b404158a401cd9df24632adfe6b418dc942d8a091817dd8bd70e1c72ba52f3c00",
        );
        let gpk = pt(
            "3832f82fda00ff5365b0376df705675b63d2a93c24c6e81d40801ba265632be10f443f95968fadb70d10786827f30dc001c8d0f9b7c1d1b000",
        );
        let a1 = sc(
            "dbd7a514f7a731976620f0436bd135fe8dddc3fadd6e0d13dbd58a1981e587d377d48e0b7ce4e0092967c5e85884d0275a7a740b6abdcd0500",
        );
        assert!(point_eq(&mul_base(&group_secret), &gpk));
        let p2_share = sc(
            "2503d56c4f516444a45b080182b8a2ebbe4d9b2ab509f25308c88c0ea7ccdc44e2ef4fc4f63403a11b116372438a1e287265cadeff1fcb0700",
        );
        assert_eq!(group_secret.add(&a1.mul(&small(2))), p2_share);

        let signers = [
            Signer {
                id: 1,
                share: "4a2b2f5858a932ad3d3b18bd16e76ced3070d72fd79ae4402df201f525e754716a1bc1b87a502297f2a99d89ea054e0018eb55d39562fd0100",
                hiding_randomness: "9cda90c98863ef3141b75f09375757286b4bc323dd61aeb45c07de45e4937bbd",
                binding_randomness: "781bf4881ffe1aa06f9341a747179f07a49745f8cd37d4696f226aa065683c0a",
                hiding_nonce: "f922beb51a5ac88d1e862278d89e12c05263b945147db04b9566acb2b5b0f7422ccea4f9286f4f80e6b646e72143eeaecc0e5988f8b2b93100",
                binding_nonce: "1890f16a120cdeac092df29955a29c7cf29c13f6f7be60e63d63f3824f2d37e9c3a002dfefc232972dc08658a8c37c3ec06a0c5dc146150500",
                hiding_commitment: "3518c2246c874569e54ab254cb1da666ca30f7879605cc43b4d2c47a521f8b5716080ab723d3a0cd04b7e41f3cc1d3031c94ccf3829b23fe80",
                binding_commitment: "11b3d5220c57d02057497de3c4eebab384900206592d877059b0a5f1d5250d002682f0e22dff096c46bb81b46d60fcfe7752ed47cea76c3900",
                binding_factor_input: "3832f82fda00ff5365b0376df705675b63d2a93c24c6e81d40801ba265632be10f443f95968fadb70d10786827f30dc001c8d0f9b7c1d1b000e9a0f30b97fe77ef751b08d4e252a3719ae9135e7f7926f7e3b7dd6656b27089ca354997fe5a633aa0946c89f022462e7e9d50fd6ef313f72d956ea4571089427daa1862f623a41625177d91e4a8f350ce9c8bd3bc7c766515dc1dd3a0eab93777526b616cccb148fe1e5992dc1ae705c8ba2f97ca8983328d41d375ed1e5fde5c9d672121c9e8f177f4a1a9b2575961531b33f054451363c8f27618382cd66ce14ad93b68dac6a09f5edcbccc813906b3fc50b8fef1cc09757b06646f38ceed1674cd6ced28a59c93851b325c6a9ef6a4b3b88860b7138ee246034561c7460db0b3fae5010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                binding_factor: "71966390dfdbed73cf9b79486f3b70e23b243e6c40638fb55998642a60109daecbfcb879eed9fe7dbbed8d9e47317715a5740f772173342e00",
                sig_share: "e1eb9bfbef792776b7103891032788406c070c5c315e3bf5d64acd46ea8855e85b53146150a09149665cbfec71626810b575e6f4dbe9ba3700",
            },
            Signer {
                id: 3,
                share: "00db7a8146f995db0a7cf844ed89d8e94c2b5f259378ff66e39d172828b264185ac4decf7219e4aa4478285b9c0eef4fccdf3eea69dd980d00",
                hiding_randomness: "b3adf97ceea770e703ab295babf311d77e956a20d3452b4b3344aa89a828e6df",
                binding_randomness: "81dbe7742b0920930299197322b255734e52bbb91f50cfe8ce689f56fadbce31",
                hiding_nonce: "ccb5c1e82f23e0a4b966b824dbc7b0ef1cc5f56eeac2a4126e2b2143c5f3a4d890c52d27803abcf94927faf3fc405c0b2123a57a93cefa3b00",
                binding_nonce: "e089df9bf311cf711e2a24ea27af53e07b846d09692fe11035a1112f04d8b7462a62f34d8c01493a22b57a1cbf1f0a46c77d64d46449a90100",
                hiding_commitment: "1254546d7d104c04e4fbcf29e05747e2edd392f6787d05a6216f3713ef859efe573d180d291e48411e5e3006e9f90ee986ccc26b7a42490b80",
                binding_commitment: "3ef0cec20be15e56b3ddcb6f7b956fca0c8f71990f45316b537b4f64c5e8763e6629d7262ff7cd0235d0781f23be97bf8fa8817643ea19cd00",
                binding_factor_input: "3832f82fda00ff5365b0376df705675b63d2a93c24c6e81d40801ba265632be10f443f95968fadb70d10786827f30dc001c8d0f9b7c1d1b000e9a0f30b97fe77ef751b08d4e252a3719ae9135e7f7926f7e3b7dd6656b27089ca354997fe5a633aa0946c89f022462e7e9d50fd6ef313f72d956ea4571089427daa1862f623a41625177d91e4a8f350ce9c8bd3bc7c766515dc1dd3a0eab93777526b616cccb148fe1e5992dc1ae705c8ba2f97ca8983328d41d375ed1e5fde5c9d672121c9e8f177f4a1a9b2575961531b33f054451363c8f27618382cd66ce14ad93b68dac6a09f5edcbccc813906b3fc50b8fef1cc09757b06646f38ceed1674cd6ced28a59c93851b325c6a9ef6a4b3b88860b7138ee246034561c7460db0b3fae5030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                binding_factor: "236a6f7239ac2019334bad21323ec93bef2fead37bd55114356419f3fc1fb59f797f44079f28b1a64f51dd0a113f90f2c3a1c27d2faa4f1300",
                sig_share: "815434eb0b9f9242d54b8baf2141fe28976cabe5f441ccfcd5ee7cdb4b52185b02b99e6de28e2ab086c7764068c5a01b5300986b9f084f3e00",
            },
        ];
        let msg = b"test";

        let mut commitments = Vec::new();
        for s in &signers {
            let share = sc(s.share);
            assert_eq!(
                group_secret.add(&a1.mul(&small(s.id))),
                share,
                "share of P{}",
                s.id
            );
            let rand = |h: &str| -> [u8; 32] { hex::decode(h).unwrap().try_into().unwrap() };
            let d = nonce_generate(&rand(s.hiding_randomness), &share);
            let e = nonce_generate(&rand(s.binding_randomness), &share);
            assert_eq!(d, sc(s.hiding_nonce), "hiding nonce of P{}", s.id);
            assert_eq!(e, sc(s.binding_nonce), "binding nonce of P{}", s.id);
            assert_eq!(
                hex::encode(encode_point(&mul_base(&d))),
                s.hiding_commitment
            );
            assert_eq!(
                hex::encode(encode_point(&mul_base(&e))),
                s.binding_commitment
            );
            commitments.push(NonceCommitment {
                identifier: vec![s.id],
                hiding: mul_base(&d),
                binding: mul_base(&e),
            });
        }

        // The binding-factor input layout, then the factors themselves.
        let list = encode_commitment_list(&commitments);
        for s in &signers {
            let mut input = encode_point(&gpk).to_vec();
            input.extend_from_slice(&h4(msg));
            input.extend_from_slice(&h5(&list));
            input.extend_from_slice(&encode_scalar(&small(s.id)));
            assert_eq!(hex::encode(&input), s.binding_factor_input);
        }
        let bf = compute_binding_factors(&gpk, msg, &commitments);
        let r = compute_group_commitment(&commitments, &bf).unwrap();
        let c = compute_group_challenge(&r, &gpk, msg);
        let ids: Vec<Vec<u8>> = signers.iter().map(|s| vec![s.id]).collect();

        let mut z = Scalar::ZERO;
        for s in &signers {
            let rho = &bf[&vec![s.id]];
            assert_eq!(*rho, sc(s.binding_factor), "rho of P{}", s.id);
            let lambda = lagrange_coefficient(&[s.id], &ids).unwrap();
            let zi = sc(s.hiding_nonce)
                .add(&sc(s.binding_nonce).mul(rho))
                .add(&lambda.mul(&sc(s.share)).mul(&c));
            assert_eq!(zi, sc(s.sig_share), "z of P{}", s.id);
            z = z.add(&zi);
        }
        let mut sig = encode_point(&r).to_vec();
        sig.extend_from_slice(&encode_scalar(&z));
        assert_eq!(
            hex::encode(&sig),
            "cd642cba59c449dad8e896a78a60e8edfcbd9040df524370891ff8077d47ce721d683874483795f0d85efcbd642c4510614328605a19c6ed806ffb773b6956419537cdfdb2b2a51948733de192dcc4b82dc31580a536db6d435e0cb3ce322fbcf9ec23362dda27092c08767e607bf2093600"
        );
        assert!(ed448_verify(&gpk, msg, &sig));
        assert!(!ed448_verify(&gpk, b"tesT", &sig));
    }

    #[test]
    fn decode_point_rejects_torsion_and_bad_lengths() {
        // The order-2 point (0, -1): on the curve, outside the subgroup.
        let mut minus_one = [0u8; ELEMENT_LEN];
        // p - 1 = 2^448 - 2^224 - 2, little-endian.
        minus_one[..56].copy_from_slice(&{
            let mut b = [0xffu8; 56];
            b[0] = 0xfe;
            b[28] = 0xfe;
            b
        });
        let t = EdwardsPoint::decompress(&minus_one).expect("on the curve");
        assert!(!bool::from(t.is_torsion_free()));
        assert!(decode_point(&minus_one).is_none());
        // G + T is on the curve but not in the subgroup either.
        assert!(decode_point(&encode_point(&generator().add(&t))).is_none());
        let g = encode_point(&generator());
        assert!(decode_point(&g).is_some());
        assert!(decode_point(&g[..56]).is_none());
    }

    #[test]
    fn decode_scalar_rejects_non_canonical() {
        let mut l_le = order_be();
        l_le.reverse();
        l_le.push(0);
        assert!(decode_scalar(&l_le).is_none());
        l_le[0] -= 1;
        assert!(decode_scalar(&l_le).is_some());
        assert!(decode_scalar(&l_le[..56]).is_none());
    }

    #[test]
    fn identifier_reduction() {
        assert_eq!(scalar_from_be_mod_l(&[5]), small(5));
        assert_eq!(scalar_from_be_mod_l(&[]), Scalar::ZERO);
        assert_eq!(scalar_from_be_mod_l(&order_be()), Scalar::ZERO);
        // L·2^(8·200) + 7 spans several wide chunks and reduces to 7.
        let mut long = order_be();
        long.extend_from_slice(&[0u8; 200]);
        *long.last_mut().unwrap() = 7;
        assert_eq!(scalar_from_be_mod_l(&long), small(7));
        // Round trip through the big-endian form.
        let s = random_scalar(&mut crate::rng::SystemRng);
        assert_eq!(scalar_from_be_mod_l(&scalar_to_be(&s)), s);
    }

    #[test]
    fn lagrange_reconstructs_and_detects_duplicates() {
        let f = |x: u8| small(11).add(&small(4).mul(&small(x)));
        let signers = vec![vec![3u8], vec![5u8]];
        let l3 = lagrange_coefficient(&[3], &signers).unwrap();
        let l5 = lagrange_coefficient(&[5], &signers).unwrap();
        assert_eq!(l3.mul(&f(3)).add(&l5.mul(&f(5))), small(11));
        assert_eq!(lagrange_coefficient(&[7], &[vec![7]]).unwrap(), Scalar::ONE);

        // L + 3 is byte-distinct from 3 but the same identifier.
        let mut dup = order_be();
        *dup.last_mut().unwrap() += 3;
        assert!(lagrange_coefficient(&[3], &[vec![3], dup, vec![5]]).is_none());
    }

    #[test]
    fn labeled_nonces_differ_under_repeated_randomness() {
        let s = small(9);
        let r = [0x42u8; 32];
        assert_ne!(
            nonce_generate_labeled(&r, &s, b"hiding"),
            nonce_generate_labeled(&r, &s, b"binding")
        );
    }
}
