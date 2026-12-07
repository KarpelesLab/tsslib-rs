//! [`crate::seed`] support for the Curve25519-based FROST suites.

use super::binding::lagrange_coefficient;
use super::{Ciphersuite, Scalar, decode_scalar, encode_scalar, scalar_from_be_mod_l, vss};
use crate::prelude::*;
use crate::seed::SeedSuite;
use purecrypto::zeroize::Zeroizing;

/// Implements [`SeedSuite`] for `$name` over ciphersuite `$c`, with `$verify`
/// checking a signature `(gpk, msg, sig) -> bool`.
macro_rules! frost_seed_suite {
    ($name:ident, $c:ty, $suite:literal, $verify:expr) => {
        pub(crate) struct $name;

        impl SeedSuite for $name {
            type Scalar = Scalar;
            type Point = <$c as Ciphersuite>::Point;
            const NAME: &'static str = $suite;
            const WIDE_LEN: usize = 64;

            fn reduce(wide: &[u8]) -> Scalar {
                scalar_from_be_mod_l(wide)
            }
            fn add(a: &Scalar, b: &Scalar) -> Scalar {
                a.add(b)
            }
            fn sub(a: &Scalar, b: &Scalar) -> Scalar {
                a.sub(b)
            }
            fn encode_scalar(s: &Scalar) -> Zeroizing<Vec<u8>> {
                Zeroizing::new(encode_scalar(s).to_vec())
            }
            fn decode_scalar(b: &[u8]) -> Option<Scalar> {
                decode_scalar(b.try_into().ok()?)
            }
            fn encode_point(p: &Self::Point) -> Vec<u8> {
                <$c>::encode_point(p).to_vec()
            }
            fn decode_point(b: &[u8]) -> Option<Self::Point> {
                <$c>::decode_point(b.try_into().ok()?).filter(|p| !<$c>::is_identity(p))
            }
            fn mul_base(s: &Scalar) -> Self::Point {
                <$c>::mul_base(s)
            }
            fn point_eq(a: &Self::Point, b: &Self::Point) -> bool {
                <$c>::eq(a, b)
            }
            fn check_ids(threshold: usize, ids: &[Vec<u8>]) -> Result<(), String> {
                vss::check_indexes(threshold, ids).map_err(|e| e.to_string())
            }
            fn interpolate(ids: &[Vec<u8>], points: &[Self::Point]) -> Option<Self::Point> {
                let mut acc = <$c>::identity();
                for (id, p) in ids.iter().zip(points) {
                    let l = lagrange_coefficient::<$c>(id, ids)?;
                    acc = <$c>::add(&acc, &<$c>::scalar_mul(p, &l));
                }
                Some(acc)
            }
            fn verify(gpk: &Self::Point, msg: &[u8], sig: &[u8]) -> bool {
                let f: fn(&Self::Point, &[u8], &[u8]) -> bool = $verify;
                f(gpk, msg, sig)
            }
        }
    };
}

#[cfg(feature = "frosttss")]
frost_seed_suite!(
    Ed25519Seed,
    super::Ed25519,
    "FROST-ED25519-SHA512-v1",
    |gpk, msg, sig| {
        use purecrypto::ec::{Ed25519PublicKey, Ed25519Signature};
        let Ok(sig): Result<[u8; 64], _> = sig.try_into() else {
            return false;
        };
        Ed25519PublicKey::from_bytes(<super::Ed25519 as Ciphersuite>::encode_point(gpk))
            .verify(msg, &Ed25519Signature::from_bytes(sig))
            .is_ok()
    }
);

#[cfg(feature = "frostristretto255tss")]
frost_seed_suite!(
    Ristretto255Seed,
    super::Ristretto255,
    "FROST-RISTRETTO255-SHA512-v1",
    |gpk, msg, sig| {
        // FROST(ristretto255) verification: z·G == R + c·A.
        type C = super::Ristretto255;
        if sig.len() != 64 {
            return false;
        }
        let (Some(r), Some(z)) = (
            C::decode_point(sig[..32].try_into().expect("32 bytes")),
            decode_scalar(sig[32..].try_into().expect("32 bytes")),
        ) else {
            return false;
        };
        let c = super::binding::compute_group_challenge::<C>(&r, gpk, msg);
        C::eq(&C::mul_base(&z), &C::add(&r, &C::scalar_mul(gpk, &c)))
    }
);

#[cfg(test)]
mod tests {
    #[test]
    fn suite_names_are_context_strings() {
        use super::*;
        #[cfg(feature = "frosttss")]
        assert_eq!(
            Ed25519Seed::NAME.as_bytes(),
            <super::super::Ed25519 as Ciphersuite>::context_string()
        );
        #[cfg(feature = "frostristretto255tss")]
        assert_eq!(
            Ristretto255Seed::NAME.as_bytes(),
            <super::super::Ristretto255 as Ciphersuite>::context_string()
        );
    }
}
