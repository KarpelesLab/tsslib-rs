//! **Experimental**: post-quantum hybrid share envelope (opt-in `hybrid-envelope`
//! feature).
//!
//! A separate system from the envelope the DKG/resharing protocols use today
//! ([`crate::frost::aead`], X25519 + HKDF-SHA256 + ChaCha20-Poly1305), which is
//! unchanged. Nothing in this crate's protocols calls this module yet; it is
//! provided so the hybrid construction can be reviewed, tested and adopted
//! through an explicit upgrade path rather than by changing existing
//! ceremonies.
//!
//! X-Wing ([`xwing`], X25519 + ML-KEM-768) follows
//! draft-connolly-cfrg-xwing-kem-11, an Internet-Draft, and this
//! implementation has not been independently reviewed.
//!
//! # Construction
//!
//! Each participant samples a fresh ephemeral key per run and broadcasts the
//! public part: an X25519 key followed by an X-Wing encapsulation key
//! ([`EPHEMERAL_KEY_BYTES`] in total). To seal a share, the sender
//!
//! 1. computes the X25519 shared secret between its own ephemeral key and the
//!    recipient's (static-ephemeral DH, binding the envelope to the sender), and
//! 2. encapsulates to the recipient's X-Wing key,
//!
//! then derives the AEAD key as
//! `HKDF-SHA256(salt = "", ikm = dh || xwing_ss, info = label || ad)`.
//! A recorded transcript stays confidential against a future quantum attacker
//! as long as ML-KEM-768 holds, and is never weaker than the X25519-only
//! envelope. The sealed payload is
//! `xwing_ct(1120) || nonce(12) || ciphertext || tag(16)`.

pub mod xwing;

use crate::prelude::*;
use purecrypto::cipher::ChaCha20Poly1305;
use purecrypto::ec::x25519::x25519;
use purecrypto::hash::Sha256;
use purecrypto::kdf::hkdf;
use purecrypto::rng::RngCore;
use purecrypto::zeroize::{Zeroize, Zeroizing};

/// Length of an ephemeral public key: X25519 key (32) followed by an X-Wing
/// encapsulation key (1216).
pub const EPHEMERAL_KEY_BYTES: usize = 32 + xwing::PUBLIC_KEY_BYTES;
/// Length of an ephemeral private key: X25519 scalar (32) followed by the
/// X-Wing decapsulation seed (32).
pub const EPHEMERAL_SECRET_BYTES: usize = 32 + xwing::SECRET_KEY_BYTES;
/// Fixed size added by [`seal_share`] on top of the plaintext length.
pub const SEAL_OVERHEAD_BYTES: usize = xwing::CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES;

/// An ephemeral private key: X25519 scalar followed by the X-Wing
/// decapsulation seed (see [`EPHEMERAL_SECRET_BYTES`]). Wiped on drop.
/// `Default` is the all-zero placeholder used before a run samples its key.
#[derive(Clone)]
pub struct EphemeralSecret([u8; EPHEMERAL_SECRET_BYTES]);

impl Default for EphemeralSecret {
    fn default() -> Self {
        Self([0u8; EPHEMERAL_SECRET_BYTES])
    }
}

impl Zeroize for EphemeralSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for EphemeralSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for EphemeralSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EphemeralSecret(..)")
    }
}

/// An ephemeral public key: X25519 key followed by an X-Wing encapsulation
/// key (see [`EPHEMERAL_KEY_BYTES`]). Dereferences to its byte encoding.
/// `Default` is the all-zero placeholder used before a run samples its key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EphemeralPublic([u8; EPHEMERAL_KEY_BYTES]);

impl Default for EphemeralPublic {
    fn default() -> Self {
        Self([0u8; EPHEMERAL_KEY_BYTES])
    }
}

impl core::ops::Deref for EphemeralPublic {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for EphemeralPublic {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for EphemeralPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "EphemeralPublic(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// HKDF `info` prefix; domain-separates this AEAD key from other uses.
const KEY_DERIVATION_INFO: &[u8] = b"tsslib/share-aead-v2/x25519+xwing";
const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// An error sealing or opening a share envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AeadError {
    /// X25519 produced an all-zero shared secret (small-subgroup public key).
    SmallSubgroup,
    /// The ciphertext was shorter than `xwing_ct || nonce || tag`.
    TooShort,
    /// The AEAD tag did not verify (tampered ciphertext or wrong AD).
    TagMismatch,
    /// A public key has the wrong length or a malformed ML-KEM component.
    InvalidPublicKey,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = match self {
            AeadError::SmallSubgroup => "shared secret is all-zero (small-subgroup public key)",
            AeadError::TooShort => "ciphertext too short",
            AeadError::TagMismatch => "AEAD tag verification failed",
            AeadError::InvalidPublicKey => "malformed ephemeral public key",
        };
        write!(f, "share envelope: {m}")
    }
}

impl core::error::Error for AeadError {}

/// Samples a fresh ephemeral keypair, returning `(private, public)`.
pub fn new_ephemeral_key(rng: &mut impl RngCore) -> (EphemeralSecret, EphemeralPublic) {
    let mut priv_key = EphemeralSecret::default();
    rng.fill_bytes(&mut priv_key.0);
    let pub_key = public_key(&priv_key);
    (priv_key, pub_key)
}

/// The public key matching `priv_key`.
pub fn public_key(priv_key: &EphemeralSecret) -> EphemeralPublic {
    let (x_priv, xw_seed) = split_secret(priv_key);
    let mut pub_key = [0u8; EPHEMERAL_KEY_BYTES];
    pub_key[..32].copy_from_slice(&x25519(x_priv, &X25519_BASEPOINT));
    pub_key[32..].copy_from_slice(&xwing::public_key(xw_seed));
    EphemeralPublic(pub_key)
}

/// Parses and validates a peer's ephemeral public key received off the wire.
/// Call this when the key arrives so a malformed key is attributed to its
/// sender rather than surfacing later as a sealing failure.
pub fn parse_public_key(bytes: &[u8]) -> Result<EphemeralPublic, AeadError> {
    let pk = EphemeralPublic(bytes.try_into().map_err(|_| AeadError::InvalidPublicKey)?);
    let (x_pub, xw_pub) = split_public(&pk);
    if x_pub.iter().all(|&b| b == 0) {
        return Err(AeadError::InvalidPublicKey);
    }
    xwing::check_public_key(xw_pub).map_err(|_| AeadError::InvalidPublicKey)?;
    Ok(pk)
}

fn split_secret(k: &EphemeralSecret) -> (&[u8; 32], &[u8; xwing::SECRET_KEY_BYTES]) {
    (k.0[..32].try_into().unwrap(), k.0[32..].try_into().unwrap())
}

fn split_public(k: &EphemeralPublic) -> (&[u8; 32], &[u8; xwing::PUBLIC_KEY_BYTES]) {
    (k.0[..32].try_into().unwrap(), k.0[32..].try_into().unwrap())
}

/// Encrypts `plaintext` for `recipient_pub`, bound to the sender's ephemeral
/// key `sender_priv`. Returns `xwing_ct || nonce || ciphertext || tag`.
pub fn seal_share(
    rng: &mut impl RngCore,
    sender_priv: &EphemeralSecret,
    recipient_pub: &EphemeralPublic,
    ad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let (x_priv, _) = split_secret(sender_priv);
    let (x_pub, xw_pub) = split_public(recipient_pub);
    // Zeroizing wipes the raw shared secrets and the derived AEAD key on every
    // exit path (including early returns and unwinds).
    let dh = Zeroizing::new(shared_secret(x_priv, x_pub)?);
    let (kem_ct, kem_ss) =
        xwing::encapsulate(rng, xw_pub).map_err(|_| AeadError::InvalidPublicKey)?;
    let key = Zeroizing::new(derive_key(&dh, &kem_ss, ad));

    let mut nonce = [0u8; NONCE_BYTES];
    rng.fill_bytes(&mut nonce);

    // `buf` holds the plaintext only until the in-place encrypt below turns it
    // into ciphertext, so no plaintext copy outlives this function.
    let mut buf = plaintext.to_vec();
    let tag = ChaCha20Poly1305::new(&key).encrypt(&nonce, ad, &mut buf);

    let mut out = Vec::with_capacity(SEAL_OVERHEAD_BYTES + buf.len());
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Decrypts a payload produced by [`seal_share`] with the recipient's
/// ephemeral key, checking it was sealed by the holder of `sender_pub`. `ad`
/// must match the value used at seal time.
pub fn open_share(
    recipient_priv: &EphemeralSecret,
    sender_pub: &EphemeralPublic,
    ad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AeadError> {
    if ciphertext.len() < SEAL_OVERHEAD_BYTES {
        return Err(AeadError::TooShort);
    }
    let (x_priv, xw_seed) = split_secret(recipient_priv);
    let (x_pub, _) = split_public(sender_pub);
    let (kem_ct, rest) = ciphertext.split_at(xwing::CIPHERTEXT_BYTES);
    let kem_ct: &[u8; xwing::CIPHERTEXT_BYTES] = kem_ct.try_into().unwrap();

    // Zeroizing wipes the raw shared secrets and the derived AEAD key on every
    // exit path (including the tag-mismatch error return and unwinds).
    let dh = Zeroizing::new(shared_secret(x_priv, x_pub)?);
    let kem_ss = xwing::decapsulate(xw_seed, kem_ct);
    let key = Zeroizing::new(derive_key(&dh, &kem_ss, ad));

    let nonce: [u8; NONCE_BYTES] = rest[..NONCE_BYTES].try_into().unwrap();
    let tag: [u8; TAG_BYTES] = rest[rest.len() - TAG_BYTES..].try_into().unwrap();
    // Decryption happens in place: `buf` starts as a ciphertext copy and is
    // transformed into the plaintext, which is moved (not copied) to the
    // caller, so no intermediate plaintext copy is left behind. It is a secret
    // share, so it is handed back in a `Zeroizing` that wipes it on drop.
    let mut buf = Zeroizing::new(rest[NONCE_BYTES..rest.len() - TAG_BYTES].to_vec());

    ChaCha20Poly1305::new(&key)
        .decrypt(&nonce, ad, &mut buf, &tag)
        .map_err(|_| AeadError::TagMismatch)?;
    Ok(buf)
}

/// X25519 shared secret, rejecting the all-zero (small-subgroup) result.
fn shared_secret(scalar: &[u8; 32], point: &[u8; 32]) -> Result<[u8; 32], AeadError> {
    let shared = x25519(scalar, point);
    if shared.iter().all(|&b| b == 0) {
        return Err(AeadError::SmallSubgroup);
    }
    Ok(shared)
}

/// HKDF-SHA256(salt="", ikm=`dh || kem_ss`, info=`KEY_DERIVATION_INFO || ad`) -> 32-byte key.
fn derive_key(dh: &[u8; 32], kem_ss: &[u8; 32], ad: &[u8]) -> [u8; 32] {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh);
    ikm[32..].copy_from_slice(kem_ss);
    let mut info = Vec::with_capacity(KEY_DERIVATION_INFO.len() + ad.len());
    info.extend_from_slice(KEY_DERIVATION_INFO);
    info.extend_from_slice(ad);
    let mut key = [0u8; 32];
    hkdf::<Sha256>(&[], &*ikm, &info, &mut key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SystemRng;

    #[test]
    fn seal_open_roundtrip() {
        let (a_priv, a_pub) = new_ephemeral_key(&mut SystemRng);
        let (b_priv, b_pub) = new_ephemeral_key(&mut SystemRng);
        let ad = b"frosttss/keygen/r2/v1|context";
        let msg = b"a secret share value";

        let ct = seal_share(&mut SystemRng, &a_priv, &b_pub, ad, msg).unwrap();
        let pt = open_share(&b_priv, &a_pub, ad, &ct).unwrap();
        assert_eq!(pt.as_slice(), msg);
    }

    #[test]
    fn wrong_ad_fails() {
        let (a_priv, a_pub) = new_ephemeral_key(&mut SystemRng);
        let (b_priv, b_pub) = new_ephemeral_key(&mut SystemRng);
        let ct = seal_share(&mut SystemRng, &a_priv, &b_pub, b"ad1", b"x").unwrap();
        assert!(matches!(
            open_share(&b_priv, &a_pub, b"ad2", &ct),
            Err(AeadError::TagMismatch)
        ));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let (a_priv, a_pub) = new_ephemeral_key(&mut SystemRng);
        let (b_priv, b_pub) = new_ephemeral_key(&mut SystemRng);
        let mut ct = seal_share(&mut SystemRng, &a_priv, &b_pub, b"ad", b"hello").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(matches!(
            open_share(&b_priv, &a_pub, b"ad", &ct),
            Err(AeadError::TagMismatch)
        ));
    }

    #[test]
    fn shared_secret_is_symmetric() {
        let (a_priv, a_pub) = new_ephemeral_key(&mut SystemRng);
        let (b_priv, b_pub) = new_ephemeral_key(&mut SystemRng);
        assert_eq!(
            shared_secret(split_secret(&a_priv).0, split_public(&b_pub).0),
            shared_secret(split_secret(&b_priv).0, split_public(&a_pub).0)
        );
    }

    #[test]
    fn wrong_recipient_fails() {
        let (a_priv, a_pub) = new_ephemeral_key(&mut SystemRng);
        let (_, b_pub) = new_ephemeral_key(&mut SystemRng);
        let (c_priv, _) = new_ephemeral_key(&mut SystemRng);
        let ct = seal_share(&mut SystemRng, &a_priv, &b_pub, b"ad", b"x").unwrap();
        assert!(matches!(
            open_share(&c_priv, &a_pub, b"ad", &ct),
            Err(AeadError::TagMismatch)
        ));
    }

    #[test]
    fn wrong_sender_fails() {
        let (a_priv, _) = new_ephemeral_key(&mut SystemRng);
        let (b_priv, b_pub) = new_ephemeral_key(&mut SystemRng);
        let (_, c_pub) = new_ephemeral_key(&mut SystemRng);
        let ct = seal_share(&mut SystemRng, &a_priv, &b_pub, b"ad", b"x").unwrap();
        assert!(matches!(
            open_share(&b_priv, &c_pub, b"ad", &ct),
            Err(AeadError::TagMismatch)
        ));
    }

    #[test]
    fn tampered_kem_ciphertext_fails() {
        let (a_priv, a_pub) = new_ephemeral_key(&mut SystemRng);
        let (b_priv, b_pub) = new_ephemeral_key(&mut SystemRng);
        let mut ct = seal_share(&mut SystemRng, &a_priv, &b_pub, b"ad", b"hello").unwrap();
        ct[5] ^= 0x01;
        assert!(matches!(
            open_share(&b_priv, &a_pub, b"ad", &ct),
            Err(AeadError::TagMismatch)
        ));
    }

    #[test]
    fn envelope_size() {
        let (a_priv, _) = new_ephemeral_key(&mut SystemRng);
        let (_, b_pub) = new_ephemeral_key(&mut SystemRng);
        let ct = seal_share(&mut SystemRng, &a_priv, &b_pub, b"", &[0u8; 32]).unwrap();
        assert_eq!(ct.len(), SEAL_OVERHEAD_BYTES + 32);
        assert!(matches!(
            open_share(&a_priv, &b_pub, b"", &ct[..SEAL_OVERHEAD_BYTES - 1]),
            Err(AeadError::TooShort)
        ));
    }

    #[test]
    fn parse_public_key_validates() {
        let (_, pk) = new_ephemeral_key(&mut SystemRng);
        assert_eq!(parse_public_key(&pk).unwrap(), pk);
        assert_eq!(
            parse_public_key(&pk[..32]),
            Err(AeadError::InvalidPublicKey)
        );
        let mut bad = pk.0;
        bad[32] = 0xFF;
        bad[33] |= 0x0F;
        assert_eq!(parse_public_key(&bad), Err(AeadError::InvalidPublicKey));
        let mut zero = pk.0;
        zero[..32].fill(0);
        assert_eq!(parse_public_key(&zero), Err(AeadError::InvalidPublicKey));
    }

    #[test]
    fn public_key_is_deterministic() {
        let (priv_key, pub_key) = new_ephemeral_key(&mut SystemRng);
        assert_eq!(public_key(&priv_key), pub_key);
    }
}
