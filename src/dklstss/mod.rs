//! Threshold ECDSA on secp256k1 — DKLs23 (ePrint 2023/765).
//!
//! Implements threshold ECDSA following the DKLs23 protocol (Doerner, Kondi,
//! Lee, Shelat, "Threshold ECDSA in Three Rounds"). Built on oblivious-transfer
//! extension rather than Paillier/MtA, sidestepping the RSA/Paillier-proof
//! attack surface (TSSHOCK, Alpha-Rays, …) of GG18 implementations.
//!
//! Planned surface:
//! - n-party t-of-n distributed key generation (Feldman VSS based)
//! - (t+1)-party threshold signing producing standard ECDSA signatures
//! - Pre-signing as a separate offline phase with single-use online sign
//! - Proactive share + OT-extension refresh
//! - Per-pair OT-extension re-setup ([`PairSetupParty`]), so a key's pairwise
//!   state can be stored apart from its core and rebuilt one pair at a time
//! - Resharing to a new committee preserving the public key
//! - HD wallet derivation (BIP32 non-hardened) at sign time
//! - Threshold key images ([`KeyImageParty`]) — a distributed PRF on the shared
//!   secret, the building block for hardened derivation
//! - Versioned key save/load for persistence
//!
//! Peer **authentication** is out of scope (the broker is trusted to
//! authenticate message origin). Peer **equivocation** is caught
//! cryptographically by an echo-broadcast phase in keygen/refresh/reshare
//! (and the signing nonce commitments): disagreeing SHA-256 digests abort.
//! When an echoer disagrees about a third party's commitments,
//! [`crate::tss::TssError::culprits`] names the conflicting pair (the dealer
//! and the echoer, ordered by party key): at least one of the two misbehaved —
//! the dealer equivocated or the echoer lied — but the recipient cannot tell
//! which. When an echoer disagrees about the recipient's own commitments, the
//! echoer alone is named. Do not exclude a party on a single two-party report:
//! a lone malicious echoer can always put an honest dealer in such a pair.
//!
//! Peer **confidentiality** is also the transport's job: keygen, refresh and
//! reshare send each party its VSS share in a point-to-point message without
//! encrypting it, so those messages must travel over a confidential channel
//! (TLS, Noise, ...). Anyone who reads them can rebuild the key.
//!
//! # Security: dealers that move last
//!
//! Keygen round 1 reveals each dealer's Feldman commitments directly (no
//! commit-then-reveal round). Each broadcast carries a Schnorr proof of
//! knowledge of the dealer's constant term `a_0` (`V[0] = a_0·G`), bound to the
//! session, the dealer and its whole commitment vector, and receivers refuse a
//! broadcast whose proof does not verify. Without it, `n − t` colluding dealers
//! that move last could set `V[0] = a·G − Σ V_honest[0]` and, deriving the rest
//! "in the exponent", deal shares consistent with it, ending with a joint key
//! `a·G` they know whenever `n ≤ 2t` (2-of-2, 3-of-3, …). They cannot prove
//! knowledge of such a `V[0]`. As with FROST's DKG, rushing dealers can still
//! bias the key's distribution, not choose it. Resharing dealers prove their
//! constant terms the same way; refresh dealers share zero-constant
//! polynomials and have none to choose. (An identity `ECDSAPub`, the degenerate
//! case, is rejected by [`Key::validate_basic`].)
//!
//! # Security: malicious signers and selective-failure aborts
//!
//! The **default** signing path ([`sign`] / [`SigningParty`]) uses the *plain*
//! OT-based Gilboa multiplication in the `ole` module: Alice's raw secret bits are the
//! OT choice bits and Bob's correction values are unverified. It implements no
//! πMul input-consistency check, so a malicious co-signer can mount a
//! **selective-failure attack**: by corrupting a single chosen OT row or
//! correction value, the session either produces a valid signature or aborts
//! at the final `ecdsa_verify` gate depending on one bit of the victim's
//! secret share/nonce — leaking roughly one bit per aborted signing session.
//! This default path's wire format is fixed (existing peers depend on it), so
//! it is not changed.
//!
//! ## Opt-in malicious-security: the *checked* signing path
//!
//! An **opt-in** Mul-then-check variant (a simplified DKLs23 §5 check) is
//! available. It catches one class of deviation and names the culprit, but it
//! does **not** fully close the selective-failure oracle (see the limitation
//! below), so the operational guidance for the default path still applies:
//! - [`sign_checked`] / [`sign_checked_with_tweak`] — synchronous in-process;
//! - [`CheckedSigningParty`] — broker-driven, the security-relevant one
//!   (a genuinely remote malicious peer can only deviate over the wire).
//!
//! Each cross-term ΠMul is run **twice in parallel** under sub-session-ids
//! `sid|1` and `sid|2` with the same `α`; Bob attaches a cross-run consistency
//! value `Z = u_B1 − u_B2` and Alice rejects unless `Z_A + Z ≡ 0 (mod n)`
//! (see the `ole_check` module). A peer who uses inconsistent `β` across the two runs —
//! the lever of the selective-failure attack — is caught, and in
//! [`CheckedSigningParty`] the offending peer is named in
//! [`crate::tss::TssError::culprits`] (identifiable abort). Cost is roughly
//! 2× the wire/CPU of the default path.
//!
//! **Known limitation:** this simplified check catches an
//! *inconsistent* `β` across the two runs but **not** a deviation applied
//! identically to both. In particular the same offset on one correction value
//! in both runs cancels in the check and corrupts the product only when the
//! corresponding bit of the victim's secret is set — a per-bit
//! selective-failure attack that still surfaces only as an unattributed abort
//! at the final ECDSA verification gate, leaking about one bit per abort. The
//! real DKLs23 check is not implemented: it changes the wire format, so it
//! needs a versioned protocol change. With
//! untrusted co-signers, bound retries and rotate/reshare the key after
//! repeated unexplained signing aborts, on either path.
//!
//! Mitigations that apply to **both** paths: echo-broadcast consistency checks
//! in keygen/refresh/reshare, single-use enforcement of presignatures, the KOS
//! consistency check against a malicious OT-extension *receiver*, and the
//! final verification gate (no invalid signature is ever released).
//!
//! The KOS check publishes linear equations in the OT receiver's choice bits;
//! every ΠMul therefore pads Alice's secret bits with fresh random bits so the
//! check value is independent of her nonce / key share (signing wire
//! version 2 — the `dkls:sign2:*` / `dkls:csign2:*` message types; earlier
//! peers, whose envelopes leaked the weighted key share over a few sessions,
//! cannot interoperate). Conversely, a KOS check *failure* blamed on a peer
//! may have leaked one bit of this party's OT-sender secret Δ per probe: stop
//! signing with that peer over the existing pairwise OT state and rebuild it
//! with [`PairSetupParty`] (or refresh) first.
//!
//! When the **default** (unchecked) path is used with untrusted peers,
//! operators MUST:
//! - treat **repeated signing failures with the same participant set as a
//!   potential attack**, not a transient error;
//! - **not retry indefinitely**: bound retries, and after a small number of
//!   unexplained aborts stop signing with that set;
//! - rotate the key (reshare to exclude the suspect, or generate a fresh key)
//!   once an attack is suspected, since each abort may have leaked a share
//!   bit; when the abort names a pair (an echo mismatch), treat both as
//!   suspects rather than excluding either on that report alone;
//! - or switch to the opt-in checked path above, which closes the
//!   selective-failure oracle for the inconsistent-`β` case.
//!
//! # Status
//!
//! In progress. The secp256k1 group layer and OT stack are built on
//! `purecrypto`'s secp256k1 primitives; higher protocol layers follow.

// dklstss is under active construction: lower layers (secp/OT) are exercised by
// tests and by the not-yet-landed protocol layers. Remove once keygen/signing
// wire everything together.
#![allow(dead_code)]

pub(crate) mod baseot;
mod echo;
mod hd;
mod key;
mod keygen;
mod keygen_party;
mod keyimage_party;
pub(crate) mod ole;
pub(crate) mod ole_check;
pub(crate) mod otext;
mod pair_setup_party;
mod presign;
mod refresh_party;
mod resharing;
mod resharing_party;
pub(crate) mod schnorr;
pub(crate) mod secp;
mod serialize;
mod setup;
mod signing;
mod signing_checked_party;
mod signing_party;
pub(crate) mod vss;

use crate::prelude::*;
pub use hd::{HARDENED_KEY_START, derive_and_sign, derive_child, import_key};
pub use key::{Key, PairOTState, Signature};
pub use keygen::{derive_chain_code, keygen};
pub use keygen_party::KeygenParty;
pub use keyimage_party::{KeyImageParty, KeyImageSecret, hash_to_point};
pub use pair_setup_party::PairSetupParty;
pub use presign::{
    InMemoryPresignStore, PresignOutput, UsedPresignStore, presign, sign_with_presign,
    sign_with_presign_durable,
};
pub use refresh_party::RefreshParty;
pub use resharing::{refresh, reshare};
pub use resharing_party::ResharingParty;
pub use setup::setup_pair;
pub use signing::{sign, sign_checked, sign_checked_with_tweak, sign_with_tweak};
pub use signing_checked_party::CheckedSigningParty;
pub use signing_party::SigningParty;

/// Errors raised by the `dklstss` protocols.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A value failed an internal consistency check.
    Validation(String),
    /// A key or message failed to encode or decode (JSON or binary).
    Serde(crate::tss::CodecError),
    /// A protocol-round error (carries victim / culprits).
    Tss(Box<crate::tss::TssError>),
    /// Signing needs the pairwise OT state between every two signers, and
    /// `party`'s key lacks it for `peers`. Run a
    /// [`PairSetupParty`] (or [`setup_pair`]) with each of them, then retry.
    MissingPairs {
        /// The party whose key lacks the state.
        party: crate::tss::PartyId,
        /// The signers it has no pairwise state with.
        peers: Vec<crate::tss::PartyId>,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Validation(m) => write!(f, "dklstss: {m}"),
            Error::Serde(e) => write!(f, "dklstss: {e}"),
            Error::Tss(e) => write!(f, "{e}"),
            Error::MissingPairs { party, peers } => {
                write!(f, "dklstss: {party} has no pairwise OT state with")?;
                for (i, p) in peers.iter().enumerate() {
                    write!(f, "{}{p}", if i == 0 { " " } else { ", " })?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for Error {}

impl From<crate::tss::CodecError> for Error {
    fn from(e: crate::tss::CodecError) -> Self {
        Error::Serde(e)
    }
}

impl From<crate::wire::Error> for Error {
    fn from(e: crate::wire::Error) -> Self {
        Error::Serde(e.into())
    }
}

#[cfg(feature = "json")]
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Serde(e.into())
    }
}

impl From<crate::tss::TssError> for Error {
    fn from(e: crate::tss::TssError) -> Self {
        Error::Tss(Box::new(e))
    }
}
