//! X-Wing hybrid KEM (X25519 + ML-KEM-768), per
//! draft-connolly-cfrg-xwing-kem-11.
//!
//! Used by [`crate::share_aead`] so that a recorded DKG/resharing transcript
//! stays confidential against an attacker who later gains a quantum computer
//! (the X25519 half alone would not), while remaining at least as strong as
//! X25519 if ML-KEM turns out to be weak.
//!
//! The decapsulation key is the 32-byte seed; both component keys are expanded
//! from it with SHAKE256 on demand.

use purecrypto::ec::x25519::x25519;
use purecrypto::hash::{Digest, Sha3_256, shake256};
use purecrypto::mlkem::{MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey};
use purecrypto::rng::RngCore;
use purecrypto::zeroize::{Zeroize, Zeroizing};

/// Decapsulation key (seed) length.
pub const SECRET_KEY_BYTES: usize = 32;
/// Encapsulation key length: ML-KEM-768 key (1184) followed by X25519 key (32).
pub const PUBLIC_KEY_BYTES: usize = MLKEM_EK_BYTES + 32;
/// Ciphertext length: ML-KEM-768 ciphertext (1088) followed by X25519 share (32).
pub const CIPHERTEXT_BYTES: usize = MLKEM_CT_BYTES + 32;

const MLKEM_EK_BYTES: usize = MlKem768DecapsKey::ENCAPS_KEY_BYTES;
const MLKEM_CT_BYTES: usize = MlKem768DecapsKey::CIPHERTEXT_BYTES;
const X25519_BASE: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};
/// `\./` `/^\`
const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// The encapsulation key failed the FIPS 203 §7.2 modulus check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPublicKey;

struct Expanded {
    dk_m: MlKem768DecapsKey,
    ek_m: MlKem768EncapsKey,
    sk_x: Zeroizing<[u8; 32]>,
    pk_x: [u8; 32],
}

fn expand(seed: &[u8; SECRET_KEY_BYTES]) -> Expanded {
    let mut expanded = Zeroizing::new([0u8; 96]);
    shake256(seed, &mut *expanded);
    let d: &[u8; 32] = expanded[0..32].try_into().unwrap();
    let z: &[u8; 32] = expanded[32..64].try_into().unwrap();
    let (dk_m, ek_m) = MlKem768DecapsKey::from_seeds(d, z);
    let sk_x = Zeroizing::new(<[u8; 32]>::try_from(&expanded[64..96]).unwrap());
    let pk_x = x25519(&sk_x, &X25519_BASE);
    Expanded {
        dk_m,
        ek_m,
        sk_x,
        pk_x,
    }
}

fn combiner(ss_m: &[u8; 32], ss_x: &[u8; 32], ct_x: &[u8; 32], pk_x: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ss_m);
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x);
    h.update(&LABEL);
    let out = h.finalize();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(out.as_ref());
    ss
}

/// The encapsulation key for decapsulation key `seed`.
pub fn public_key(seed: &[u8; SECRET_KEY_BYTES]) -> [u8; PUBLIC_KEY_BYTES] {
    let e = expand(seed);
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    pk[..MLKEM_EK_BYTES].copy_from_slice(&e.ek_m.to_bytes());
    pk[MLKEM_EK_BYTES..].copy_from_slice(&e.pk_x);
    pk
}

/// Checks that `pk` is a well-formed encapsulation key.
pub fn check_public_key(pk: &[u8; PUBLIC_KEY_BYTES]) -> Result<(), InvalidPublicKey> {
    parse_ek(pk).map(|_| ())
}

fn parse_ek(pk: &[u8; PUBLIC_KEY_BYTES]) -> Result<MlKem768EncapsKey, InvalidPublicKey> {
    let ek: [u8; MLKEM_EK_BYTES] = pk[..MLKEM_EK_BYTES].try_into().unwrap();
    MlKem768EncapsKey::from_bytes_validated(ek).map_err(|_| InvalidPublicKey)
}

/// Encapsulates to `pk`, returning `(ciphertext, shared_secret)`.
pub fn encapsulate(
    rng: &mut impl RngCore,
    pk: &[u8; PUBLIC_KEY_BYTES],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), InvalidPublicKey> {
    let mut eseed = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *eseed);
    encapsulate_derand(pk, &eseed)
}

/// Deterministic encapsulation (`EncapsulateDerand`) with a 64-byte `eseed`.
pub fn encapsulate_derand(
    pk: &[u8; PUBLIC_KEY_BYTES],
    eseed: &[u8; 64],
) -> Result<([u8; CIPHERTEXT_BYTES], Zeroizing<[u8; 32]>), InvalidPublicKey> {
    let ek_m = parse_ek(pk)?;
    let pk_x: &[u8; 32] = pk[MLKEM_EK_BYTES..].try_into().unwrap();
    let m: &[u8; 32] = eseed[0..32].try_into().unwrap();
    let ek_x: &[u8; 32] = eseed[32..64].try_into().unwrap();

    let ct_x = x25519(ek_x, &X25519_BASE);
    let mut ss_x = x25519(ek_x, pk_x);
    let (ct_m, mut ss_m) = ek_m.encapsulate_deterministic(m);
    let ss = Zeroizing::new(combiner(&ss_m, &ss_x, &ct_x, pk_x));
    ss_x.zeroize();
    ss_m.zeroize();

    let mut ct = [0u8; CIPHERTEXT_BYTES];
    ct[..MLKEM_CT_BYTES].copy_from_slice(&ct_m.to_bytes());
    ct[MLKEM_CT_BYTES..].copy_from_slice(&ct_x);
    Ok((ct, ss))
}

/// Decapsulates `ct` with decapsulation key `seed`. Like ML-KEM, an invalid
/// ciphertext yields an unrelated pseudo-random secret rather than an error.
pub fn decapsulate(
    seed: &[u8; SECRET_KEY_BYTES],
    ct: &[u8; CIPHERTEXT_BYTES],
) -> Zeroizing<[u8; 32]> {
    let e = expand(seed);
    let ct_m: [u8; MLKEM_CT_BYTES] = ct[..MLKEM_CT_BYTES].try_into().unwrap();
    let ct_x: &[u8; 32] = ct[MLKEM_CT_BYTES..].try_into().unwrap();
    let mut ss_m = e.dk_m.decapsulate(&MlKem768Ciphertext::from_bytes(ct_m));
    let mut ss_x = x25519(&e.sk_x, ct_x);
    let ss = Zeroizing::new(combiner(&ss_m, &ss_x, ct_x, &e.pk_x));
    ss_m.zeroize();
    ss_x.zeroize();
    ss
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let v = hex::decode(s).unwrap();
        v.try_into().unwrap()
    }

    /// The three test vectors of draft-connolly-cfrg-xwing-kem-11, Appendix C,
    /// one per line: `seed pk eseed ct ss`.
    #[test]
    fn draft_test_vectors() {
        let data = include_str!("../testdata/xwing-draft-11.txt");
        let mut n = 0;
        for line in data.lines().filter(|l| !l.trim().is_empty()) {
            let f: Vec<&str> = line.split_whitespace().collect();
            let seed: [u8; 32] = unhex(f[0]);
            let pk: [u8; PUBLIC_KEY_BYTES] = unhex(f[1]);
            let eseed: [u8; 64] = unhex(f[2]);
            let ct: [u8; CIPHERTEXT_BYTES] = unhex(f[3]);
            let ss: [u8; 32] = unhex(f[4]);

            assert_eq!(public_key(&seed), pk);
            check_public_key(&pk).unwrap();
            let (got_ct, got_ss) = encapsulate_derand(&pk, &eseed).unwrap();
            assert_eq!(got_ct, ct);
            assert_eq!(*got_ss, ss);
            assert_eq!(*decapsulate(&seed, &ct), ss);
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[test]
    fn rejects_out_of_range_public_key() {
        let mut pk = public_key(&[7u8; 32]);
        // First 12-bit coefficient := 0xFFF (>= q = 3329).
        pk[0] = 0xFF;
        pk[1] |= 0x0F;
        assert_eq!(check_public_key(&pk), Err(InvalidPublicKey));
    }

    #[test]
    fn tampered_ciphertext_changes_secret() {
        let seed = [3u8; 32];
        let pk = public_key(&seed);
        let (mut ct, ss) = encapsulate_derand(&pk, &[5u8; 64]).unwrap();
        ct[0] ^= 1;
        assert_ne!(*decapsulate(&seed, &ct), *ss);
    }
}
