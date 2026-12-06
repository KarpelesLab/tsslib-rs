//! Schnorr proof of knowledge over edwards448, with the Fiat-Shamir
//! challenge `SHAKE256(ctx || "schnorr-pok" || session || X || R, 114) mod L`.

use super::Error;
use super::suite::{
    EdwardsPoint, Scalar, decode_point, decode_scalar, encode_point, encode_scalar, is_identity,
    mul_base, point_eq, tagged_hash_to_scalar,
};
use crate::prelude::*;
use purecrypto::rng::RngCore;
use purecrypto::zeroize::Zeroizing;

/// A Schnorr proof of knowledge of `x` with `X = x·G`.
pub(crate) struct ZkProof {
    /// Announcement `R = k·G`.
    pub r: EdwardsPoint,
    /// Response `t = k + c·x` (mod `L`).
    pub t: Scalar,
}

impl ZkProof {
    /// Proves knowledge of `x` (with `x_pub = x·G`), bound to `session`.
    ///
    /// The nonce is hedged: `k = H(ctx || "schnorr-pok-nonce" || rand || x
    /// || session || X)` with 64 fresh random bytes, so a repeated or weak
    /// RNG output alone cannot make two proofs for different secrets or
    /// sessions share `k` (which would leak `x`).
    pub fn prove(session: &[u8], x: &Scalar, x_pub: &EdwardsPoint, rng: &mut impl RngCore) -> Self {
        let mut rand = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut *rand);
        let x_bytes = Zeroizing::new(encode_scalar(x));
        let k = Zeroizing::new(tagged_hash_to_scalar(
            b"schnorr-pok-nonce",
            &[&*rand, &*x_bytes, session, &encode_point(x_pub)],
        ));
        let r = mul_base(&k);
        let c = challenge(session, x_pub, &r);
        let t = k.add(&c.mul(x));
        ZkProof { r, t }
    }

    /// Verifies the proof for `x_pub`, bound to `session`: `t·G == R + c·X`.
    pub fn verify(&self, session: &[u8], x_pub: &EdwardsPoint) -> bool {
        let c = challenge(session, x_pub, &self.r);
        point_eq(&mul_base(&self.t), &self.r.add(&x_pub.mul(&c)))
    }

    /// Wire form: `(R as 57-byte element, t as 57-byte scalar)`.
    pub fn to_wire(&self) -> (Vec<u8>, Vec<u8>) {
        (
            encode_point(&self.r).to_vec(),
            encode_scalar(&self.t).to_vec(),
        )
    }

    /// Decodes a proof, rejecting an identity `R` or a non-canonical `t`.
    pub fn from_wire(r_bytes: &[u8], t_bytes: &[u8]) -> Result<Self, Error> {
        let r = decode_point(r_bytes)
            .filter(|r| !is_identity(r))
            .ok_or_else(|| Error::Validation("invalid Schnorr R".into()))?;
        let t =
            decode_scalar(t_bytes).ok_or_else(|| Error::Validation("invalid Schnorr t".into()))?;
        Ok(ZkProof { r, t })
    }
}

fn challenge(session: &[u8], x_pub: &EdwardsPoint, r: &EdwardsPoint) -> Scalar {
    tagged_hash_to_scalar(
        b"schnorr-pok",
        &[session, &encode_point(x_pub), &encode_point(r)],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frosted448tss::suite::{identity, random_scalar};
    use crate::rng::SystemRng;

    #[test]
    fn prove_verify_and_wire() {
        let x = random_scalar(&mut SystemRng);
        let xp = mul_base(&x);
        let pf = ZkProof::prove(b"session", &x, &xp, &mut SystemRng);
        assert!(pf.verify(b"session", &xp));
        assert!(!pf.verify(b"other", &xp));
        assert!(!pf.verify(b"session", &mul_base(&x.add(&Scalar::ONE))));
        let (r, t) = pf.to_wire();
        assert!(ZkProof::from_wire(&r, &t).unwrap().verify(b"session", &xp));
        assert!(ZkProof::from_wire(&encode_point(&identity()), &t).is_err());
        assert!(ZkProof::from_wire(&r, &[0xff; 57]).is_err());
    }

    struct StuckRng;
    impl RngCore for StuckRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0x42);
        }
    }

    #[test]
    fn hedged_nonce_survives_repeated_rng_output() {
        let (x1, x2) = (random_scalar(&mut SystemRng), random_scalar(&mut SystemRng));
        let (xp1, xp2) = (mul_base(&x1), mul_base(&x2));
        let p1 = ZkProof::prove(b"s", &x1, &xp1, &mut StuckRng);
        let p2 = ZkProof::prove(b"s", &x2, &xp2, &mut StuckRng);
        let p3 = ZkProof::prove(b"other", &x1, &xp1, &mut StuckRng);
        assert!(!point_eq(&p1.r, &p2.r));
        assert!(!point_eq(&p1.r, &p3.r));
    }
}
