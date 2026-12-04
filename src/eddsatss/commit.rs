//! Hash commitments over big-endian integer "parts":
//! `C = SHA512_256i(r, parts...)`, decommitment `D = [r, parts...]`. Parts are
//! the big-endian magnitudes of the committed integers (e.g. flattened point
//! coordinates).

#![allow(dead_code)]

use crate::prelude::*;
use crate::tss::hashing::sha512_256i;
use purecrypto::rng::RngCore;

/// `(C, D)` for `parts`: a random 256-bit nonce `r` is prepended; `C` is the
/// 32-byte hash, `D = [r, parts...]` (each big-endian, leading zeros stripped).
pub(crate) fn commit<R: RngCore>(parts: &[Vec<u8>], rng: &mut R) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut r = vec![0u8; 32];
    rng.fill_bytes(&mut r);
    let r = strip(&r);
    let mut d = Vec::with_capacity(parts.len() + 1);
    d.push(r);
    d.extend(parts.iter().map(|p| strip(p)));
    let c = hash(&d);
    (c, d)
}

/// Recomputes the commitment and checks it equals `c`; returns the parts
/// `D[1..]` in canonical form (leading zeros stripped).
///
/// The commitment hashes each part as an integer, so zero-padded encodings of
/// the same part open it equally. Returning the canonical form keeps callers
/// that bind the opened bytes into a digest (resharing's round-4 digest) from
/// diverging on padding a dealer chose per recipient. Honest openings are
/// already minimal, so for them this is a no-op.
pub(crate) fn decommit(c: &[u8], d: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    if d.len() < 2 {
        return None;
    }
    if hash(d) == strip(c) {
        Some(d[1..].iter().map(|p| strip(p)).collect())
    } else {
        None
    }
}

fn hash(parts: &[Vec<u8>]) -> Vec<u8> {
    let stripped: Vec<Vec<u8>> = parts.iter().map(|p| strip(p)).collect();
    let refs: Vec<&[u8]> = stripped.iter().map(|p| p.as_slice()).collect();
    strip(&sha512_256i(&refs))
}

/// `be` without its leading zero bytes (the minimal big-endian encoding).
pub(crate) fn strip(be: &[u8]) -> Vec<u8> {
    let off = be.iter().position(|&x| x != 0).unwrap_or(be.len());
    be[off..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SystemRng;

    /// Audit finding ED-1: a zero-padded opening is valid, and yields exactly
    /// the same parts as the minimal one.
    #[test]
    fn padded_opening_returns_canonical_parts() {
        let parts = vec![vec![0u8, 0, 7, 1], vec![9u8; 32]];
        let (c, d) = commit(&parts, &mut SystemRng);
        let honest = decommit(&c, &d).unwrap();
        assert_eq!(honest, vec![vec![7u8, 1], vec![9u8; 32]]);
        let padded: Vec<Vec<u8>> = d
            .iter()
            .map(|p| {
                let mut q = vec![0u8, 0];
                q.extend_from_slice(p);
                q
            })
            .collect();
        assert_eq!(decommit(&c, &padded).unwrap(), honest);
        let mut c_padded = vec![0u8];
        c_padded.extend_from_slice(&c);
        assert_eq!(decommit(&c_padded, &padded).unwrap(), honest);
    }
}
