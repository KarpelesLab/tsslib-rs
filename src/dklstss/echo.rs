//! Echo-broadcast (reliable-broadcast) layer + shared helpers for the
//! broker-driven DKLs party protocols (keygen / refresh / resharing).
//!
//! Each recipient broadcasts `H(received Vᴰ)` for every dealer `D ≠ self`; once
//! everyone's echoes are in, each party cross-checks them against its own view.
//! A digest mismatch over a peer dealer's commitments names the conflicting
//! (dealer, echoer) pair: the dealer may have equivocated or the echoer may have
//! lied, and the recipient cannot tell which. A mismatch over the recipient's
//! own commitments names the echoer alone (the recipient knows what it sent).
//! This catches a peer-code equivocation that the broker contract alone cannot
//! detect (a malicious dealer handing the broker different bytes per recipient
//! under a `To == nil` broadcast).

use super::Error;
use super::secp::{self, ProjectivePoint};
use crate::prelude::*;
use crate::tss::PartyId;
use crate::tss::TssError;
use crate::tss::b64::B64Bytes;
use crate::tss::bigint::be_to_decimal;
use crate::vecmap::VecMap;
use purecrypto::hash::sha256;
use serde::{Deserialize, Serialize};

/// `PartyID.KeyInt().String()` — the decimal string of a party's key, used as
/// the map key in [`EchoMsg`] and for internal per-peer maps.
pub(crate) fn peer_key_str(p: &PartyId) -> String {
    be_to_decimal(strip(&p.key))
}

/// Big-endian magnitude with leading zeros stripped.
pub(crate) fn strip(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

/// Hashes a dealer's VSS commitments into a stable fingerprint for the echo
/// phase. The encoding is length-prefixed so distinct commitment slices cannot
/// collide by byte-alignment coincidence.
pub(crate) fn commit_digest(tag: &str, dealer: &PartyId, vs_bytes: &[Vec<u8>]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(tag.as_bytes());
    data.push(b'|');
    data.extend_from_slice(strip(&dealer.key));
    data.push(b'|');
    data.extend_from_slice(&(vs_bytes.len() as u64).to_le_bytes());
    for c in vs_bytes {
        data.extend_from_slice(&(c.len() as u64).to_le_bytes());
        data.extend_from_slice(c);
    }
    sha256(&data).to_vec()
}

/// Wire form of the echo phase: the echoer's digest of every dealer's
/// commitments it received in round 1. Keys are [`peer_key_str`]; values are
/// [`commit_digest`] outputs. Sent once per echoer as a `To == nil` broadcast.
#[derive(Serialize, Deserialize)]
pub(crate) struct EchoMsg {
    #[serde(rename = "digests")]
    pub digests: VecMap<String, B64Bytes>,
}

/// Cross-checks every echoer's reported digest against the recipient's own view.
///
/// On any mismatch, returns an [`Error::Tss`]:
/// - peer-as-dealer disagreement: culprits are BOTH the dealer and the echoer,
///   ordered by party key. The mismatch proves only that at least one of them
///   misbehaved (the dealer equivocated, or the echoer reported a false
///   digest); naming the dealer alone would let a single lying echoer get an
///   honest dealer blamed.
/// - the echoer disagrees with the recipient's own canonical commitments:
///   culprit is the echoer alone (the recipient knows what it sent, and the
///   broker is trusted to deliver it unaltered).
///
/// Missing / unexpected / self entries are treated as protocol violations
/// attributed to the echoer.
///
/// `my_digests` must hold an entry for every party EXCEPT self (peer-as-dealer
/// cross-checks) plus an entry under `self_key` (the "echoer disagrees with my
/// own V" path). `echoers[n]` is the sender of `msgs[n]`. `all_parties` is the
/// dealer set from the echoer's perspective.
pub(crate) fn verify_echoes(
    my_digests: &VecMap<String, Vec<u8>>,
    self_key: &str,
    echoers: &[PartyId],
    msgs: &[EchoMsg],
    all_parties: &[PartyId],
    source: &str,
) -> Result<(), Error> {
    let by_key: VecMap<String, &PartyId> =
        all_parties.iter().map(|p| (peer_key_str(p), p)).collect();
    let max_digests = all_parties.len();

    let fail_many = |cause: String, culprits: Vec<PartyId>| -> Error {
        Error::Tss(Box::new(TssError::new(cause, source, 0, None, culprits)))
    };
    let fail =
        |cause: String, culprit: &PartyId| -> Error { fail_many(cause, vec![culprit.clone()]) };

    for (n, echoer) in echoers.iter().enumerate() {
        let ec = &msgs[n];
        if ec.digests.is_empty() {
            return Err(fail(
                format!("{source} echo from {echoer} is empty"),
                echoer,
            ));
        }
        if ec.digests.len() > max_digests {
            return Err(fail(
                format!(
                    "{source} echo from {echoer} has {} digests (max {max_digests})",
                    ec.digests.len()
                ),
                echoer,
            ));
        }
        let echoer_key = peer_key_str(echoer);

        // Coverage: every echoer must report a digest for every dealer in
        // `all_parties` except itself. A missing entry would let a malicious
        // dealer + one colluding peer equivocate to a peer who never receives a
        // contradicting echo.
        for p in all_parties {
            let k = peer_key_str(p);
            if k == echoer_key {
                continue;
            }
            if !ec.digests.contains_key(&k) {
                return Err(fail(
                    format!(
                        "echo from {echoer} omitted dealer {p} — would enable an equivocation cover-up"
                    ),
                    echoer,
                ));
            }
        }

        for (dealer_key, their_digest) in &ec.digests {
            if *dealer_key == echoer_key {
                return Err(fail(
                    format!("echo from {echoer} contains a self-entry (protocol violation)"),
                    echoer,
                ));
            }
            let Some(mine) = my_digests.get(dealer_key) else {
                let dealer = by_key.get(dealer_key).copied();
                return Err(fail(
                    format!(
                        "echo from {echoer} mentions unknown dealer (key={dealer_key}){}",
                        dealer.map(|d| format!(" {d}")).unwrap_or_default()
                    ),
                    echoer,
                ));
            };
            if mine == &their_digest.0 {
                continue;
            }
            // Disagreement: choose a culprit.
            if *dealer_key == self_key {
                return Err(fail(
                    format!("echo from {echoer} disagrees with my canonical commitments"),
                    echoer,
                ));
            }
            match by_key.get(dealer_key).copied() {
                Some(dealer) => {
                    // Either the dealer equivocated or the echoer lied; we
                    // cannot tell which, so name both in a fixed order.
                    let mut pair = vec![dealer.clone(), echoer.clone()];
                    pair.sort_by(|a, b| a.cmp_key(b));
                    return Err(fail_many(
                        format!(
                            "echo from {echoer} reports a different commitment for {dealer} than I received: \
                             {dealer} equivocated or {echoer} lied (at least one of the two misbehaved)"
                        ),
                        pair,
                    ));
                }
                None => {
                    return Err(Error::Validation(format!(
                        "{source} echo from {echoer} disagrees on unmapped dealer {dealer_key}"
                    )));
                }
            }
        }
    }
    Ok(())
}

// --- shared point / party helpers (used by every *_party state machine) ----

/// Flattens points to alternating `x`, `y` big-endian-minimal magnitudes.
/// A nil/identity point contributes two empty entries.
pub(crate) fn flatten_point_xy(pts: &[ProjectivePoint]) -> Vec<B64Bytes> {
    let mut out = Vec::with_capacity(2 * pts.len());
    for p in pts {
        let (x, y) = secp::affine_be(p);
        out.push(B64Bytes(x));
        out.push(B64Bytes(y));
    }
    out
}

/// Inverse of [`flatten_point_xy`]: parses `(x, y)` pairs into curve points,
/// rejecting odd-length input and off-curve coordinates.
pub(crate) fn unflatten_point_xy(flat: &[B64Bytes]) -> Result<Vec<ProjectivePoint>, Error> {
    if !flat.len().is_multiple_of(2) {
        return Err(Error::Validation(format!(
            "flat point slice length {} not even",
            flat.len()
        )));
    }
    let mut out = Vec::with_capacity(flat.len() / 2);
    for (i, [x, y]) in flat.as_chunks::<2>().0.iter().enumerate() {
        let p = point_from_be_xy(&x.0, &y.0)
            .ok_or_else(|| Error::Validation(format!("point [{i}] off-curve")))?;
        out.push(p);
    }
    Ok(out)
}

/// Builds a point from big-endian-minimal affine `(x, y)` magnitudes via an
/// uncompressed SEC1 encoding. `None` on off-curve / malformed input.
pub(crate) fn point_from_be_xy(x_be: &[u8], y_be: &[u8]) -> Option<ProjectivePoint> {
    let x = strip(x_be);
    let y = strip(y_be);
    if x.len() > 32 || y.len() > 32 {
        return None;
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1 + (32 - x.len())..33].copy_from_slice(x);
    sec1[33 + (32 - y.len())..65].copy_from_slice(y);
    secp::from_sec1(&sec1)
}

/// The committee excluding this party, in `parties` order.
pub(crate) fn other_parties(parties: &[PartyId], self_id: &PartyId) -> Vec<PartyId> {
    parties
        .iter()
        .filter(|p| p.cmp_key(self_id) != core::cmp::Ordering::Equal)
        .cloned()
        .collect()
}

/// Per-pair base-OT session id: `SHA256(ssid || '|' || min || '|' || max ||
/// '|' || extSenderKey)` over big-endian-minimal party keys.
pub(crate) fn pair_base_sid(ssid: &[u8], a: &[u8], b: &[u8], ext_sender: &[u8]) -> Vec<u8> {
    let (a, b, ext) = (strip(a), strip(b), strip(ext_sender));
    let mut data = Vec::new();
    data.extend_from_slice(ssid);
    data.push(b'|');
    // Order the pair by big-endian-magnitude so both sides agree.
    let (lo, hi) = if be_le(a, b) { (a, b) } else { (b, a) };
    data.extend_from_slice(lo);
    data.push(b'|');
    data.extend_from_slice(hi);
    data.push(b'|');
    data.extend_from_slice(ext);
    sha256(&data).to_vec()
}

/// `a <= b` as non-negative big-endian-minimal magnitudes.
fn be_le(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return a.len() < b.len();
    }
    a <= b
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "test-echo";

    fn ids() -> Vec<PartyId> {
        (1..=3u8)
            .map(|k| PartyId::new(format!("{k}"), format!("P{k}"), vec![k]))
            .collect()
    }

    fn digest_of(p: &PartyId) -> Vec<u8> {
        commit_digest(SRC, p, core::slice::from_ref(&p.key))
    }

    /// Party 0's view plus honest echoes from parties 1 and 2.
    fn honest_setup(all: &[PartyId]) -> (VecMap<String, Vec<u8>>, Vec<PartyId>, Vec<EchoMsg>) {
        let my: VecMap<String, Vec<u8>> = all
            .iter()
            .map(|p| (peer_key_str(p), digest_of(p)))
            .collect();
        let echoers = all[1..].to_vec();
        let msgs = echoers
            .iter()
            .map(|e| EchoMsg {
                digests: all
                    .iter()
                    .filter(|p| p.cmp_key(e) != core::cmp::Ordering::Equal)
                    .map(|p| (peer_key_str(p), B64Bytes(digest_of(p))))
                    .collect(),
            })
            .collect();
        (my, echoers, msgs)
    }

    fn culprits(r: Result<(), Error>) -> Vec<PartyId> {
        match r {
            Err(Error::Tss(e)) => e.culprits().to_vec(),
            other => panic!("expected a tss error, got {other:?}"),
        }
    }

    #[test]
    fn honest_echoes_pass() {
        let all = ids();
        let (my, echoers, msgs) = honest_setup(&all);
        verify_echoes(&my, &peer_key_str(&all[0]), &echoers, &msgs, &all, SRC).unwrap();
    }

    /// DP-1 regression: a lying echoer (party 2) reports a random digest for
    /// honest dealer 1. The mismatch must name the echoer as well as the
    /// dealer, so the liar cannot get an honest dealer blamed alone.
    #[test]
    fn lying_echoer_is_named_alongside_the_dealer() {
        let all = ids();
        let (my, echoers, mut msgs) = honest_setup(&all);
        let k1 = peer_key_str(&all[1]);
        msgs[1].digests.insert(k1, B64Bytes(vec![0xAA; 32]));
        let c = culprits(verify_echoes(
            &my,
            &peer_key_str(&all[0]),
            &echoers,
            &msgs,
            &all,
            SRC,
        ));
        // Deterministic order: by party key.
        assert_eq!(c, vec![all[1].clone(), all[2].clone()]);
    }

    /// The order of the named pair does not depend on which is the dealer.
    #[test]
    fn conflicting_pair_is_ordered_by_key() {
        let all = ids();
        let (my, echoers, mut msgs) = honest_setup(&all);
        let k2 = peer_key_str(&all[2]);
        msgs[0].digests.insert(k2, B64Bytes(vec![0xAA; 32]));
        let c = culprits(verify_echoes(
            &my,
            &peer_key_str(&all[0]),
            &echoers,
            &msgs,
            &all,
            SRC,
        ));
        assert_eq!(c, vec![all[1].clone(), all[2].clone()]);
    }

    /// An echoer disagreeing with the recipient's own commitments is blamed
    /// alone: the recipient knows what it sent.
    #[test]
    fn echoer_disputing_my_own_commitments_is_sole_culprit() {
        let all = ids();
        let (my, echoers, mut msgs) = honest_setup(&all);
        let k0 = peer_key_str(&all[0]);
        msgs[1].digests.insert(k0.clone(), B64Bytes(vec![0xAA; 32]));
        let c = culprits(verify_echoes(&my, &k0, &echoers, &msgs, &all, SRC));
        assert_eq!(c, vec![all[2].clone()]);
    }
}
