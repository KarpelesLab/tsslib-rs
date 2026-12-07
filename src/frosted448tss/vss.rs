//! Feldman verifiable secret sharing over edwards448.
//!
//! A degree-`t` polynomial with the secret as its constant term, Feldman
//! commitments `v_i = a_i·G`, and shares `f(id)`. A share verifies against
//! the commitments via `share·G == Σ_j id^j · v_j`.

use super::suite::{EdwardsPoint, Scalar, mul_base, point_eq, random_scalar, scalar_from_be_mod_l};
use crate::prelude::*;
use purecrypto::rng::RngCore;

/// A single Shamir share: the recipient identifier (big-endian,
/// `= PartyId.key`) and the share value `f(id)`.
#[derive(Clone)]
pub(crate) struct Share {
    pub id: Vec<u8>,
    pub value: Scalar,
}

/// Rejects `threshold < 1`, fewer than `threshold + 1` identifiers, and any
/// identifier that is zero or a duplicate mod `L`.
///
/// An identifier of `0 mod L` would be handed `f(0)` — the shared secret
/// itself — and two identifiers congruent mod `L` would hold the same share.
pub(crate) fn check_indexes(threshold: usize, ids: &[Vec<u8>]) -> Result<(), &'static str> {
    if threshold < 1 {
        return Err("threshold must be at least 1");
    }
    check_old_committee(threshold, ids)
}

/// [`check_indexes`] for a committee handing its key on in a resharing,
/// which may also be a 1-of-1 (`threshold == 0`).
pub(crate) fn check_old_committee(threshold: usize, ids: &[Vec<u8>]) -> Result<(), &'static str> {
    if ids.len() <= threshold {
        return Err("fewer than threshold+1 identifiers");
    }
    let mut seen: Vec<Scalar> = Vec::with_capacity(ids.len());
    for id in ids {
        let x = scalar_from_be_mod_l(id);
        if bool::from(x.ct_eq(&Scalar::ZERO)) {
            return Err("identifier is zero mod the group order");
        }
        if seen.iter().any(|y| bool::from(x.ct_eq(y))) {
            return Err("duplicate identifier mod the group order");
        }
        seen.push(x);
    }
    Ok(())
}

/// A degree-`threshold` sharing of `secret` for `ids`: the Feldman
/// commitments `v_0..v_t` (`v_0 = secret·G`) and one [`Share`] per id.
pub(crate) fn create(
    threshold: usize,
    secret: &Scalar,
    ids: &[Vec<u8>],
    rng: &mut impl RngCore,
) -> Result<(Vec<EdwardsPoint>, Vec<Share>), &'static str> {
    let mut poly: Vec<Scalar> = Vec::with_capacity(threshold + 1);
    poly.push(secret.clone());
    for _ in 0..threshold {
        poly.push(random_scalar(rng));
    }
    share_polynomial(&poly, ids)
}

/// The sharing defined by `poly` (`a_0..a_t`, degree `poly.len() - 1`):
/// the Feldman commitments and one [`Share`] per id.
pub(crate) fn share_polynomial(
    poly: &[Scalar],
    ids: &[Vec<u8>],
) -> Result<(Vec<EdwardsPoint>, Vec<Share>), &'static str> {
    if poly.is_empty() {
        return Err("empty polynomial");
    }
    check_indexes(poly.len() - 1, ids)?;
    let commitments = poly.iter().map(mul_base).collect();
    let shares = ids
        .iter()
        .map(|id| Share {
            id: id.clone(),
            value: eval(poly, &scalar_from_be_mod_l(id)),
        })
        .collect();
    Ok((commitments, shares))
}

/// `Σ_j x^j · v_j`: the commitment to `f(x)` implied by `commitments`.
pub(crate) fn eval_commitments(commitments: &[EdwardsPoint], x: &Scalar) -> EdwardsPoint {
    let mut acc = commitments[0];
    let mut xpow = Scalar::ONE;
    for vj in &commitments[1..] {
        xpow = xpow.mul(x);
        acc = acc.add(&vj.mul(&xpow));
    }
    acc
}

/// Whether `value` (claimed `f(id)`) matches the Feldman `commitments`
/// (`v_0..v_t`, length `threshold + 1`).
pub(crate) fn verify(
    id: &[u8],
    value: &Scalar,
    threshold: usize,
    commitments: &[EdwardsPoint],
) -> bool {
    commitments.len() == threshold + 1
        && point_eq(
            &mul_base(value),
            &eval_commitments(commitments, &scalar_from_be_mod_l(id)),
        )
}

fn eval(poly: &[Scalar], x: &Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for c in poly.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}

/// The rogue-key forgery for a 3-party, threshold-2 committee: commitments
/// to the polynomial through `(0, a·G − Σ honest)`, `(xs[0], shares[0]·G)`
/// and `(xs[1], shares[1]·G)`. A dealer that moves last can build them
/// without knowing the constant term's discrete log; only a proof of
/// knowledge of that constant term stops it.
#[cfg(test)]
pub(crate) fn forge_rogue_commitments(
    a: &Scalar,
    xs: &[Scalar; 2],
    shares: &[Scalar; 2],
    honest: &[EdwardsPoint],
) -> Vec<EdwardsPoint> {
    let p0 = honest.iter().fold(mul_base(a), |acc, v| acc.sub(v));
    let nodes = [Scalar::ZERO, xs[0].clone(), xs[1].clone()];
    let ys = [p0, mul_base(&shares[0]), mul_base(&shares[1])];
    let mut vs = vec![EdwardsPoint::identity(); 3];
    for m in 0..3 {
        let (u, w) = match m {
            0 => (&nodes[1], &nodes[2]),
            1 => (&nodes[0], &nodes[2]),
            _ => (&nodes[0], &nodes[1]),
        };
        // ℓ_m(x) = (x − u)(x − w) / d.
        let d_inv = nodes[m].sub(u).mul(&nodes[m].sub(w)).invert();
        let coeffs = [u.mul(w).mul(&d_inv), u.add(w).negate().mul(&d_inv), d_inv];
        for (k, c) in coeffs.iter().enumerate() {
            vs[k] = vs[k].add(&ys[m].mul(c));
        }
    }
    vs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frosted448tss::suite::tests::order_be;
    use crate::frosted448tss::suite::{lagrange_coefficient, scalar_from_be_mod_l};
    use crate::rng::SystemRng;

    #[test]
    fn shares_verify_and_reconstruct() {
        let ids: Vec<Vec<u8>> = (1u8..=4).map(|i| vec![i]).collect();
        let secret = random_scalar(&mut SystemRng);
        let (vs, shares) = create(2, &secret, &ids, &mut SystemRng).unwrap();
        assert!(point_eq(&vs[0], &mul_base(&secret)));
        for sh in &shares {
            assert!(verify(&sh.id, &sh.value, 2, &vs));
            assert!(!verify(&sh.id, &sh.value.add(&Scalar::ONE), 2, &vs));
            assert!(!verify(&sh.id, &sh.value, 1, &vs));
        }
        let signers = ids[1..].to_vec();
        let recon = shares[1..].iter().fold(Scalar::ZERO, |acc, sh| {
            acc.add(
                &lagrange_coefficient(&sh.id, &signers)
                    .unwrap()
                    .mul(&sh.value),
            )
        });
        assert_eq!(recon, secret);
    }

    #[test]
    fn check_indexes_rejects_bad_committees() {
        let ok = vec![vec![1u8], vec![2], vec![3]];
        assert!(check_indexes(1, &ok).is_ok());
        assert!(check_indexes(2, &ok).is_ok());
        assert!(check_indexes(0, &ok).is_err());
        assert!(check_old_committee(0, &ok).is_ok());
        assert!(check_indexes(3, &ok).is_err());
        // Zero, literally or as L.
        for zero in [vec![0u8], vec![], order_be()] {
            assert!(check_indexes(1, &[vec![1], vec![2], zero]).is_err());
        }
        // Congruent mod L: 1 and L + 1.
        let mut one_plus_l = order_be();
        *one_plus_l.last_mut().unwrap() += 1;
        assert_eq!(scalar_from_be_mod_l(&one_plus_l), Scalar::ONE);
        assert!(check_indexes(1, &[vec![1], one_plus_l, vec![3]]).is_err());
        assert!(check_indexes(1, &[vec![1], vec![0, 1], vec![3]]).is_err());
    }
}
