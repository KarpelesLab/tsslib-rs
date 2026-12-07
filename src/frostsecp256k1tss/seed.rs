//! Seed-based recovery for FROST(secp256k1, SHA-256) keys; see [`crate::seed`].

use super::Error;
use super::key::Key;
use super::suite::{
    Point, Scalar, decode_point, decode_scalar, encode_point, id_scalar, lagrange_coefficient,
    mul_base, point_eq, scalar_from_be_reduce, x_only,
};
use super::vss;
use crate::prelude::*;
use crate::seed::{self, Descriptor, SeedOffset, SeedSuite};
use crate::tss::PartyId;
use crate::tss::bigint::BigUintDec;
use purecrypto::zeroize::Zeroizing;

pub(crate) struct Secp256k1Seed;
use Secp256k1Seed as S;

impl SeedSuite for Secp256k1Seed {
    type Scalar = Scalar;
    type Point = Point;
    const NAME: &'static str = "FROST-secp256k1-SHA256-TR-v1";
    const WIDE_LEN: usize = 64;

    fn reduce(wide: &[u8]) -> Scalar {
        scalar_from_be_reduce(wide)
    }
    fn add(a: &Scalar, b: &Scalar) -> Scalar {
        a.add(b)
    }
    fn sub(a: &Scalar, b: &Scalar) -> Scalar {
        a.sub(b)
    }
    fn encode_scalar(s: &Scalar) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(s.to_bytes_be().to_vec())
    }
    fn decode_scalar(b: &[u8]) -> Option<Scalar> {
        decode_scalar(b)
    }
    fn encode_point(p: &Point) -> Vec<u8> {
        encode_point(p).map_or_else(Vec::new, |b| b.to_vec())
    }
    fn decode_point(b: &[u8]) -> Option<Point> {
        decode_point(b)
    }
    fn mul_base(s: &Scalar) -> Point {
        mul_base(s)
    }
    fn point_eq(a: &Point, b: &Point) -> bool {
        point_eq(a, b)
    }
    fn check_ids(threshold: usize, ids: &[Vec<u8>]) -> Result<(), String> {
        vss::check_indexes(threshold, ids)
    }
    fn interpolate(ids: &[Vec<u8>], points: &[Point]) -> Option<Point> {
        let xs: Vec<Scalar> = ids.iter().map(|k| id_scalar(k)).collect();
        let mut acc = Point::identity();
        for (x, p) in xs.iter().zip(points) {
            acc = acc.add(&p.mul(&lagrange_coefficient(x, &xs)?));
        }
        Some(acc)
    }
    /// A plain BIP340 signature under the group's x-only key (what
    /// [`Key::new_signing`] produces with the default options).
    fn verify(gpk: &Point, msg: &[u8], sig: &[u8]) -> bool {
        let (Some(x), Ok(sig)) = (x_only(gpk), <&[u8; 64]>::try_from(sig)) else {
            return false;
        };
        purecrypto::ec::secp256k1::schnorr::verify(&x, msg, sig).is_ok()
    }
}

fn err(e: String) -> Error {
    Error::Validation(format!("seed: {e}"))
}

impl Key {
    /// This member's seed offset `δ_i = s_i − r_i` for a [`Descriptor`] with
    /// the given `label` and `epoch`, where the pad `r_i` is derived from
    /// `seed` (at least [`seed::MIN_SEED_LEN`] bytes). Publish it; it reveals
    /// nothing about the share without the seed.
    pub fn seed_offset(&self, seed: &[u8], label: &[u8], epoch: u64) -> Result<SeedOffset, Error> {
        self.validate_basic()?;
        seed::offset::<S>(
            seed,
            label,
            epoch,
            &self.group_public_key,
            self.share_id.as_be_bytes(),
            &self.xi,
        )
        .map_err(err)
    }

    /// Builds the [`Descriptor`] for this key at `threshold`, `label` and
    /// `epoch` from the members' [`seed_offset`](Self::seed_offset)s (members
    /// without one are listed without an offset), carrying the chain code. The descriptor
    /// is unsigned; see [`Descriptor::signing_message`].
    pub fn descriptor(
        &self,
        threshold: usize,
        label: &[u8],
        epoch: u64,
        offsets: &[SeedOffset],
    ) -> Result<Descriptor, Error> {
        self.validate_basic()?;
        let ids: Vec<Vec<u8>> = self.ks.iter().map(|k| k.as_be_bytes().to_vec()).collect();
        seed::build::<S>(
            threshold,
            label,
            epoch,
            &self.group_public_key,
            Some(self.chain_code),
            &ids,
            &self.big_xj,
            offsets,
        )
        .map_err(err)
    }

    /// Checks a descriptor's consistency (and its signature, if it has one)
    /// without recovering anything.
    pub fn check_descriptor(descriptor: &Descriptor) -> Result<(), Error> {
        seed::check::<S>(descriptor).map(|_| ()).map_err(err)
    }

    /// Rebuilds `party`'s key from its `seed` and a [`Descriptor`]. The
    /// descriptor is checked first (signature included, if present), and the
    /// recovered share must match `party`'s verification share, so a wrong
    /// seed, party or offset is an error rather than a bad key.
    ///
    /// The caller should also compare the recovered group public key with
    /// the one it expects (for example its address) unless the descriptor
    /// came from a trusted place.
    pub fn recover(descriptor: &Descriptor, seed: &[u8], party: &PartyId) -> Result<Key, Error> {
        let (c, me, xi) = seed::recover::<S>(descriptor, seed, &party.key).map_err(err)?;
        let key = Key {
            xi,
            share_id: BigUintDec::from_be_bytes(&c.ids[me]),
            ks: c.ids.iter().map(|k| BigUintDec::from_be_bytes(k)).collect(),
            big_xj: c.shares,
            group_public_key: c.gpk,
            chain_code: descriptor
                .chain_code
                .ok_or_else(|| err("descriptor has no chain code".into()))?,
        };
        key.validate_basic()?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tss::Parameters;
    use crate::tss::testhub::TestHub;

    fn party_ids(n: u8) -> Vec<PartyId> {
        PartyId::sort(
            (1..=n)
                .map(|k| PartyId::new(k.to_string(), format!("P{k}"), vec![k]))
                .collect(),
            0,
        )
    }

    fn seed_of(i: usize) -> Vec<u8> {
        vec![i as u8 + 1; 32]
    }

    fn keygen(ids: &[PartyId], t: usize, seeded: Option<(&[Vec<u8>], &[u8])>) -> Vec<Key> {
        let hub = TestHub::new(ids);
        let kgs: Vec<super::super::Keygen> = (0..ids.len())
            .map(|i| {
                let params = Parameters::new(ids.to_vec(), &ids[i], t, hub.broker(i));
                match seeded {
                    Some((seeds, label)) => {
                        super::super::Keygen::new_seeded(params, &seeds[i], label).unwrap()
                    }
                    None => super::super::Keygen::new(params).unwrap(),
                }
            })
            .collect();
        kgs.iter().map(|kg| kg.wait().expect("keygen")).collect()
    }

    /// `keys[i]` signs as `committee[i]`.
    fn sign(keys: &[Key], committee: &[PartyId], t: usize, msg: &[u8]) -> Vec<u8> {
        let hub = TestHub::new(committee);
        let sessions: Vec<_> = (0..committee.len())
            .map(|i| {
                let params = Parameters::new(committee.to_vec(), &committee[i], t, hub.broker(i));
                keys[i].new_signing(msg.to_vec(), params).unwrap()
            })
            .collect();
        let sigs: Vec<Vec<u8>> = sessions
            .iter()
            .map(|s| s.wait().expect("signing").signature)
            .collect();
        sigs[0].clone()
    }

    fn gpk(k: &Key) -> Vec<u8> {
        S::encode_point(&k.group_public_key)
    }

    #[test]
    fn recover_from_signed_descriptor() {
        let ids = party_ids(3);
        let keys = keygen(&ids, 1, None);
        let offsets: Vec<SeedOffset> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| k.seed_offset(&seed_of(i), b"wallet", 0).unwrap())
            .collect();
        let mut d = keys[0].descriptor(1, b"wallet", 0, &offsets).unwrap();
        d.signature = Some(sign(
            &keys[1..],
            &ids[1..],
            1,
            &d.signing_message().unwrap(),
        ));
        Key::check_descriptor(&d).unwrap();
        let d = Descriptor::from_bytes(&d.to_bytes().unwrap()).unwrap();
        #[cfg(feature = "json")]
        let d = Descriptor::from_json(&d.to_json().unwrap()).unwrap();

        for (i, k) in keys.iter().enumerate() {
            let back = Key::recover(&d, &seed_of(i), &ids[i]).unwrap();
            assert_eq!(back.to_bytes().unwrap(), k.to_bytes().unwrap());
        }
        assert!(Key::recover(&d, &seed_of(1), &ids[0]).is_err());
        assert!(Key::recover(&d, &[1; 8], &ids[0]).is_err());

        let mut bad = d.clone();
        bad.epoch = 1;
        assert!(Key::check_descriptor(&bad).is_err());
        let mut bad = d.clone();
        bad.signature = None;
        bad.parties[0].offset = d.parties[1].offset.clone();
        assert!(Key::recover(&bad, &seed_of(0), &ids[0]).is_err());
        let mut bad = d.clone();
        bad.signature = None;
        bad.parties[0].public_share = d.parties[1].public_share.clone();
        assert!(Key::check_descriptor(&bad).is_err());
    }

    #[test]
    fn seeded_keygen_is_reproducible() {
        let ids = party_ids(3);
        let seeds: Vec<Vec<u8>> = (0..3).map(seed_of).collect();
        let a = keygen(&ids, 1, Some((&seeds, b"wallet")));
        let b = keygen(&ids, 1, Some((&seeds, b"wallet")));
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.to_bytes().unwrap(), y.to_bytes().unwrap());
        }
        let c = keygen(&ids, 1, Some((&seeds, b"wallet 2")));
        assert_ne!(gpk(&a[0]), gpk(&c[0]));
        let c = keygen(&ids, 2, Some((&seeds, b"wallet")));
        assert_ne!(gpk(&a[0]), gpk(&c[0]));
        sign(&a[..2], &ids[..2], 1, b"seeded key signs");
    }
}
