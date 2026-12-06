//! Byte-based hash commitment over a list of group elements.
//!
//! `commit = SHAKE256(tag || randomness(32) || enc(e0) || enc(e1) || …, 64)`
//! where each `enc(e)` is the 57-byte element encoding. The decommitment is
//! `randomness || encodings`.

use super::suite::{CONTEXT_STRING, ELEMENT_LEN, EdwardsPoint, decode_point, encode_point};
use crate::prelude::*;
use purecrypto::hash::shake256;
use purecrypto::rng::RngCore;

const RANDOMNESS_LEN: usize = 32;
const TAG: &[u8] = b"element-commit";

fn digest(decommit: &[u8]) -> [u8; 64] {
    let mut buf = Vec::with_capacity(CONTEXT_STRING.len() + TAG.len() + decommit.len());
    buf.extend_from_slice(CONTEXT_STRING);
    buf.extend_from_slice(TAG);
    buf.extend_from_slice(decommit);
    let mut out = [0u8; 64];
    shake256(&buf, &mut out);
    out
}

/// Commits to `elements`, returning `(commit, decommit)`.
pub(crate) fn commit_elements(
    rng: &mut impl RngCore,
    elements: &[EdwardsPoint],
) -> (Vec<u8>, Vec<u8>) {
    let mut decommit = Vec::with_capacity(RANDOMNESS_LEN + elements.len() * ELEMENT_LEN);
    let mut randomness = [0u8; RANDOMNESS_LEN];
    rng.fill_bytes(&mut randomness);
    decommit.extend_from_slice(&randomness);
    for e in elements {
        decommit.extend_from_slice(&encode_point(e));
    }
    (digest(&decommit).to_vec(), decommit)
}

/// Verifies a `(commit, decommit)` pair and recovers `count` elements.
/// `None` on a length or digest mismatch or an invalid encoding.
pub(crate) fn verify_commit_elements(
    commit: &[u8],
    decommit: &[u8],
    count: usize,
) -> Option<Vec<EdwardsPoint>> {
    if decommit.len() != RANDOMNESS_LEN + count * ELEMENT_LEN {
        return None;
    }
    if digest(decommit).as_slice() != commit {
        return None;
    }
    decommit[RANDOMNESS_LEN..]
        .chunks(ELEMENT_LEN)
        .map(decode_point)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frosted448tss::suite::{mul_base, point_eq, tests::small};
    use crate::rng::SystemRng;

    #[test]
    fn commit_verify_roundtrip_and_tamper() {
        let els = vec![
            mul_base(&small(1)),
            mul_base(&small(2)),
            mul_base(&small(3)),
        ];
        let (c, d) = commit_elements(&mut SystemRng, &els);
        let got = verify_commit_elements(&c, &d, 3).unwrap();
        assert!(els.iter().zip(&got).all(|(a, b)| point_eq(a, b)));
        assert!(verify_commit_elements(&c, &d, 2).is_none());
        let mut bad_c = c.clone();
        bad_c[0] ^= 1;
        assert!(verify_commit_elements(&bad_c, &d, 3).is_none());
        let mut bad_d = d.clone();
        bad_d[40] ^= 1;
        assert!(verify_commit_elements(&c, &bad_d, 3).is_none());
    }
}
