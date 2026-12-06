//! A participant's FROST(Ed448) key share.
//!
//! JSON format: arbitrary-precision integers as bare JSON decimal numbers
//! (`tss::bigint`) and group elements as their 57-byte RFC 8032 encoding,
//! base64-encoded.

use super::Error;
use super::suite::{
    EdwardsPoint, SCALAR_LEN, Scalar, decode_point, encode_point, is_identity, mul_base, point_eq,
    scalar_from_be_mod_l, strip,
};
use crate::prelude::*;
use crate::tss::PartyId;
use crate::tss::b64::B64Bytes;
use crate::tss::bigint::BigUintDec;
use purecrypto::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};

/// Schema version of a [`Key`].
pub const KEY_VERSION: u32 = 1;

/// A single participant's share of a FROST(Ed448, SHAKE256) key.
///
/// `xi` is the secret scalar share; `share_id` is this participant's
/// identifier (`= PartyId.key`); `ks` lists keygen identifiers in keygen
/// order; `big_xj` holds the matching verification shares `Y_j = s_j·G`;
/// `group_public_key` is the Ed448 public key signatures verify under.
#[derive(Clone)]
pub struct Key {
    /// Secret scalar share `s_i`.
    pub xi: Scalar,
    /// This participant's identifier (`= PartyId.key`).
    pub share_id: BigUintDec,
    /// Identifiers of all keygen participants, in keygen order.
    pub ks: Vec<BigUintDec>,
    /// Verification shares `Y_j = s_j·G`, aligned with `ks`.
    pub big_xj: Vec<EdwardsPoint>,
    /// Group public key `Y`.
    pub group_public_key: EdwardsPoint,
}

impl Key {
    /// The group public key in its 57-byte RFC 8032 encoding, as an Ed448
    /// verifier takes it.
    pub fn public_key_bytes(&self) -> [u8; 57] {
        encode_point(&self.group_public_key)
    }

    /// Validates internal consistency: non-empty `ks` equal in length to
    /// `big_xj`, a non-identity group key, every `ks` entry a distinct
    /// non-zero identifier, and the local share/commitment binding
    /// `xi·G == big_xj[i]` for the slot where `ks[i] == share_id`.
    pub fn validate_basic(&self) -> Result<(), Error> {
        if self.ks.is_empty() {
            return Err(Error::Validation("Ks is empty".into()));
        }
        if self.ks.len() != self.big_xj.len() {
            return Err(Error::Validation(format!(
                "Ks length {} != BigXj length {}",
                self.ks.len(),
                self.big_xj.len()
            )));
        }
        if is_identity(&self.group_public_key) {
            return Err(Error::Validation(
                "GroupPublicKey is the group identity".into(),
            ));
        }
        let ids: Vec<Scalar> = self
            .ks
            .iter()
            .map(|k| scalar_from_be_mod_l(k.as_be_bytes()))
            .collect();
        for (i, x) in ids.iter().enumerate() {
            if bool::from(x.ct_eq(&Scalar::ZERO)) || ids[..i].iter().any(|y| bool::from(y.ct_eq(x)))
            {
                return Err(Error::Validation(
                    "Ks has a zero or duplicate identifier".into(),
                ));
            }
        }
        let my_idx = self
            .ks
            .iter()
            .position(|k| k == &self.share_id)
            .ok_or_else(|| Error::Validation("ShareID not found in Ks".into()))?;
        if !point_eq(&mul_base(&self.xi), &self.big_xj[my_idx]) {
            return Err(Error::Validation(
                "Xi·G does not equal BigXj[ShareID slot] — share/commitment binding broken".into(),
            ));
        }
        Ok(())
    }

    /// Reorders `ks`/`big_xj` to match `sorted_ids` (matching by `share_id`).
    pub fn subset_for_parties(&self, sorted_ids: &[PartyId]) -> Result<Key, Error> {
        let mut ks = Vec::with_capacity(sorted_ids.len());
        let mut big_xj = Vec::with_capacity(sorted_ids.len());
        for id in sorted_ids {
            let want = strip(&id.key);
            let saved = self
                .ks
                .iter()
                .position(|k| strip(k.as_be_bytes()) == want)
                .ok_or_else(|| {
                    Error::Validation(format!("subset_for_parties: party {id} not in keygen data"))
                })?;
            ks.push(self.ks[saved].clone());
            big_xj.push(self.big_xj[saved]);
        }
        Ok(Key {
            xi: self.xi.clone(),
            share_id: self.share_id.clone(),
            ks,
            big_xj,
            group_public_key: self.group_public_key,
        })
    }

    /// Serializes the key to JSON.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> Result<String, Error> {
        Ok(serde_json::to_string(&KeyWire::from_key(self))?)
    }

    /// Parses and validates a key from JSON.
    #[cfg(feature = "json")]
    pub fn from_json(s: &str) -> Result<Key, Error> {
        let key = serde_json::from_str::<KeyWire>(s)?.to_key()?;
        key.validate_basic()?;
        Ok(key)
    }

    /// Overwrites the secret share with zero.
    pub fn zeroize(&mut self) {
        self.xi = Scalar::ZERO;
    }
}

crate::wire::key_codec!(Key, Error, KeyWire,
    to_wire: |k| Ok::<_, Error>(KeyWire::from_key(k)),
    from_wire: |w| {
        let key = w.to_key()?;
        key.validate_basic()?;
        Ok(key)
    },
);

#[derive(Serialize, Deserialize)]
struct KeyWire {
    #[serde(rename = "Xi")]
    xi: BigUintDec,
    #[serde(rename = "ShareID")]
    share_id: BigUintDec,
    #[serde(rename = "Ks")]
    ks: Vec<BigUintDec>,
    #[serde(rename = "BigXj")]
    big_xj: Vec<B64Bytes>,
    #[serde(rename = "GroupPublicKey")]
    group_public_key: B64Bytes,
}

/// `xi` is a copy of the secret share; wiped when the wire form is dropped.
impl Drop for KeyWire {
    fn drop(&mut self) {
        purecrypto::zeroize::Zeroize::zeroize(&mut self.xi.0);
    }
}

impl KeyWire {
    fn from_key(k: &Key) -> Self {
        let le = Zeroizing::new(k.xi.to_bytes());
        let be = Zeroizing::new(le.iter().rev().copied().collect::<Vec<u8>>());
        KeyWire {
            xi: BigUintDec::from_be_bytes(&be),
            share_id: k.share_id.clone(),
            ks: k.ks.clone(),
            big_xj: k
                .big_xj
                .iter()
                .map(|p| B64Bytes(encode_point(p).to_vec()))
                .collect(),
            group_public_key: B64Bytes(encode_point(&k.group_public_key).to_vec()),
        }
    }

    fn to_key(&self) -> Result<Key, Error> {
        let big_xj = self
            .big_xj
            .iter()
            .map(|b| point(&b.0))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Key {
            xi: biguint_to_scalar(&self.xi)?,
            share_id: self.share_id.clone(),
            ks: self.ks.clone(),
            big_xj,
            group_public_key: point(&self.group_public_key.0)?,
        })
    }
}

fn point(b: &[u8]) -> Result<EdwardsPoint, Error> {
    decode_point(b).ok_or_else(|| Error::Validation("invalid edwards448 element".into()))
}

/// Decodes a big-endian scalar in `[0, L)`; longer or larger values are
/// rejected rather than reduced.
fn biguint_to_scalar(v: &BigUintDec) -> Result<Scalar, Error> {
    if strip(v.as_be_bytes()).len() > SCALAR_LEN {
        return Err(Error::Validation("scalar >= L".into()));
    }
    let be = Zeroizing::new(v.to_be_bytes_padded(SCALAR_LEN));
    let mut le = Zeroizing::new([0u8; SCALAR_LEN]);
    for (i, &b) in be.iter().rev().enumerate() {
        le[i] = b;
    }
    Scalar::from_bytes_canonical(&le).ok_or_else(|| Error::Validation("scalar >= L".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frosted448tss::suite::{generator, tests::small};

    fn single_party_key(secret: u8) -> Key {
        let xi = small(secret);
        let pk = mul_base(&xi);
        Key {
            xi,
            share_id: BigUintDec::from_be_bytes(&[1]),
            ks: vec![BigUintDec::from_be_bytes(&[1])],
            big_xj: vec![pk],
            group_public_key: pk,
        }
    }

    #[test]
    fn validate_basic() {
        single_party_key(7).validate_basic().unwrap();
        let mut k = single_party_key(7);
        k.big_xj[0] = generator();
        assert!(k.validate_basic().is_err());
        let mut k = single_party_key(7);
        k.ks = vec![
            BigUintDec::from_be_bytes(&[1]),
            BigUintDec::from_be_bytes(&[1]),
        ];
        k.big_xj.push(k.big_xj[0]);
        assert!(k.validate_basic().is_err());
        k.ks[1] = BigUintDec::from_be_bytes(&[]);
        assert!(k.validate_basic().is_err());
        k.ks[1] = BigUintDec::from_be_bytes(&[2]);
        k.validate_basic().unwrap();
    }

    #[test]
    fn loading_rejects_bad_xi_and_broken_binding() {
        let mut k = single_party_key(7);
        k.big_xj[0] = generator();
        assert!(Key::from_bytes(&k.to_bytes().unwrap()).is_err());

        let mut w = KeyWire::from_key(&single_party_key(7));
        // 7 with an extra high-order byte: must not truncate back to 7.
        w.xi = BigUintDec::from_be_bytes(&[[1u8].as_slice(), &[0; 57], &[7]].concat());
        assert!(w.to_key().is_err());
        // L itself is out of range.
        w.xi = BigUintDec::from_be_bytes(&crate::frosted448tss::suite::tests::order_be());
        assert!(w.to_key().is_err());
    }

    #[test]
    fn binary_roundtrip() {
        let k = single_party_key(9);
        let bytes = k.to_bytes().unwrap();
        let back = Key::from_bytes(&bytes).unwrap();
        assert_eq!(k.xi, back.xi);
        assert!(point_eq(&k.group_public_key, &back.group_public_key));
        assert!(Key::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_roundtrip() {
        let k = single_party_key(9);
        let s = k.to_json().unwrap();
        let back = Key::from_json(&s).unwrap();
        assert_eq!(k.xi, back.xi);
        assert_eq!(back.public_key_bytes(), k.public_key_bytes());
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(v["GroupPublicKey"].is_string());
        assert!(v["Xi"].is_number());
        let back = Key::from_bytes(&k.to_bytes().unwrap()).unwrap();
        assert_eq!(back.to_json().unwrap(), s);
    }
}
