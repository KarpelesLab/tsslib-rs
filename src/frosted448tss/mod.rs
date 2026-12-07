//! FROST(Ed448, SHAKE256) threshold signatures — RFC 9591 §6.3.
//!
//! A broker-based keygen, signing and resharing whose output is a standard
//! 114-byte RFC 8032 Ed448 signature (empty context), verifiable by any
//! Ed448 verifier; every aggregate is checked with one before it is returned.
//!
//! The protocol shape mirrors [`crate::frostristretto255tss`]: a Pedersen DKG
//! with Schnorr proofs of knowledge and a round-1 transcript bound into the
//! encrypted round-2 shares, two-round signing with partial-signature
//! verification, and a resharing that preserves the group key and detects
//! equivocating old dealers. The differences come from the group: elements
//! and scalars are 57 bytes, the hash is SHAKE256 (114-byte output), and
//! decoded elements must lie in the prime-order subgroup (edwards448 has
//! cofactor 4). There is no HD derivation.
//!
//! Keys are plain FROST shares of a scalar, not RFC 8032 seeds: an existing
//! Ed448 private key (a seed that is hashed and pruned) cannot be imported.
//! Its wire messages are this crate's own format and are not shared with
//! other FROST implementations.

mod commit;
mod key;
mod keygen;
mod resharing;
mod schnorr;
mod seed;
mod signature;
mod signing;
mod suite;
mod vss;

use crate::prelude::*;
pub use key::{KEY_VERSION, Key};
pub use keygen::Keygen;
pub use resharing::Resharing;
pub use signature::SignatureData;
pub use signing::Signing;
pub use suite::{EdwardsPoint, Scalar};

/// Errors raised by the `frosted448tss` protocols.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A [`Key`] or message failed a consistency check.
    Validation(String),
    /// A key or message failed to encode or decode (JSON or binary).
    Serde(crate::tss::CodecError),
    /// A protocol-round error (carries victim / culprits).
    Tss(Box<crate::tss::TssError>),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Validation(m) => write!(f, "frosted448tss: {m}"),
            Error::Serde(e) => write!(f, "frosted448tss: {e}"),
            Error::Tss(e) => write!(f, "{e}"),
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
