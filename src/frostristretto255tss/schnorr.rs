//! Schnorr proof of knowledge over Ristretto255, with a Fiat-Shamir challenge
//! `SHA-512(ctx || "schnorr-pok" || session || X || R) mod L`.

use super::Error;
use crate::frost::{Ciphersuite, Ristretto255, Scalar, scalar_from_be_mod_l, scalar_to_be};
use crate::prelude::*;
use purecrypto::ec::ristretto255::RistrettoPoint;
use purecrypto::hash::sha512;
use purecrypto::rng::RngCore;
use purecrypto::zeroize::Zeroizing;

/// A Schnorr proof of knowledge of `x` with `X = x·G`.
pub struct ZkProof {
    /// Announcement `R = k·G`.
    pub r: RistrettoPoint,
    /// Response `t = k + c·x` (mod `L`).
    pub t: Scalar,
}

impl ZkProof {
    /// Proves knowledge of `x` (with `x_pub = x·G`), bound to `session`.
    ///
    /// The nonce is hedged: `k = SHA-512(ctx || "schnorr-pok-nonce" || rand
    /// || x || session || X) mod L` with 64 fresh random bytes, so a
    /// repeated or weak RNG output alone cannot make two proofs for
    /// different secrets or sessions share `k` (which would leak `x`).
    pub fn prove(
        session: &[u8],
        x: &Scalar,
        x_pub: &RistrettoPoint,
        rng: &mut impl RngCore,
    ) -> Self {
        let k = hedged_nonce(session, x, x_pub, rng);
        let r = Ristretto255::mul_base(&k);
        let c = challenge(session, x_pub, &r);
        let t = k.add(&c.mul(x));
        ZkProof { r, t }
    }

    /// Verifies the proof for `x_pub`, bound to `session`: `t·G == R + c·X`.
    pub fn verify(&self, session: &[u8], x_pub: &RistrettoPoint) -> bool {
        let c = challenge(session, x_pub, &self.r);
        let lhs = Ristretto255::mul_base(&self.t);
        let rhs = Ristretto255::add(&self.r, &Ristretto255::scalar_mul(x_pub, &c));
        Ristretto255::eq(&lhs, &rhs)
    }

    /// Wire encoding: `(R as 32-byte canonical, t as big-endian minimal)`.
    pub fn to_wire(&self) -> (Vec<u8>, Vec<u8>) {
        (
            Ristretto255::encode_point(&self.r).to_vec(),
            scalar_to_be(&self.t),
        )
    }

    /// Decodes a proof from its wire form, rejecting an identity `R`.
    pub fn from_wire(r_bytes: &[u8], t_bytes: &[u8]) -> Result<Self, Error> {
        let arr: [u8; 32] = r_bytes
            .try_into()
            .map_err(|_| Error::Validation("Schnorr R must be 32 bytes".into()))?;
        let r = Ristretto255::decode_point(&arr)
            .filter(|r| !Ristretto255::is_identity(r))
            .ok_or_else(|| Error::Validation("invalid Schnorr R".into()))?;
        Ok(ZkProof {
            r,
            t: scalar_from_be_mod_l(t_bytes),
        })
    }
}

/// The hedged proof nonce: fresh randomness mixed with the secret and
/// everything the challenge binds. Every buffer holding the secret, the
/// randomness or the digest is wiped on drop, as is the returned nonce.
fn hedged_nonce(
    session: &[u8],
    x: &Scalar,
    x_pub: &RistrettoPoint,
    rng: &mut impl RngCore,
) -> Zeroizing<Scalar> {
    let mut rand = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(&mut *rand);
    let x_bytes = Zeroizing::new(x.to_bytes());
    let ctx = Ristretto255::context_string();
    let tag: &[u8] = b"schnorr-pok-nonce";
    let mut buf = Zeroizing::new(Vec::with_capacity(
        ctx.len() + tag.len() + 64 + 32 + session.len() + 32,
    ));
    buf.extend_from_slice(ctx);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(&*rand);
    buf.extend_from_slice(&*x_bytes);
    buf.extend_from_slice(session);
    buf.extend_from_slice(&Ristretto255::encode_point(x_pub));
    let digest = Zeroizing::new(sha512(&buf));
    Zeroizing::new(Scalar::from_bytes_mod_order(&digest))
}

fn challenge(session: &[u8], x_pub: &RistrettoPoint, r: &RistrettoPoint) -> Scalar {
    let mut buf = Vec::new();
    buf.extend_from_slice(Ristretto255::context_string());
    buf.extend_from_slice(b"schnorr-pok");
    buf.extend_from_slice(session);
    buf.extend_from_slice(&Ristretto255::encode_point(x_pub));
    buf.extend_from_slice(&Ristretto255::encode_point(r));
    Scalar::from_bytes_mod_order(&sha512(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SystemRng;

    #[test]
    fn from_wire_rejects_identity_r() {
        let id = Ristretto255::encode_point(&Ristretto255::identity());
        assert!(ZkProof::from_wire(&id, &[1]).is_err());
    }

    fn rand_scalar() -> Scalar {
        let mut b = [0u8; 64];
        SystemRng.fill_bytes(&mut b);
        Scalar::from_bytes_mod_order(&b)
    }

    #[test]
    fn prove_then_verify() {
        let x = rand_scalar();
        let xp = Ristretto255::mul_base(&x);
        let pf = ZkProof::prove(b"session", &x, &xp, &mut SystemRng);
        assert!(pf.verify(b"session", &xp));
        assert!(!pf.verify(b"other", &xp));
    }

    /// Replays the same bytes on every call, standing in for a stuck RNG.
    struct StuckRng;
    impl RngCore for StuckRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0x42);
        }
    }

    #[test]
    fn hedged_nonce_survives_repeated_rng_output() {
        let (x1, x2) = (rand_scalar(), rand_scalar());
        let (xp1, xp2) = (Ristretto255::mul_base(&x1), Ristretto255::mul_base(&x2));
        let p1 = ZkProof::prove(b"s", &x1, &xp1, &mut StuckRng);
        let p2 = ZkProof::prove(b"s", &x2, &xp2, &mut StuckRng);
        let p3 = ZkProof::prove(b"other", &x1, &xp1, &mut StuckRng);
        assert!(p1.verify(b"s", &xp1) && p2.verify(b"s", &xp2) && p3.verify(b"other", &xp1));
        // Same RNG output, different secret or session: different nonces.
        assert!(!Ristretto255::eq(&p1.r, &p2.r));
        assert!(!Ristretto255::eq(&p1.r, &p3.r));
    }

    #[test]
    fn wire_roundtrip() {
        let x = rand_scalar();
        let xp = Ristretto255::mul_base(&x);
        let pf = ZkProof::prove(b"s", &x, &xp, &mut SystemRng);
        let (r, t) = pf.to_wire();
        assert!(ZkProof::from_wire(&r, &t).unwrap().verify(b"s", &xp));
    }
}
