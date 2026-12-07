//! Seed-based recovery for FROST(Ed448) keys; see [`crate::seed`].

use super::Error;
use super::key::Key;
use super::suite::{
    CONTEXT_STRING, EdwardsPoint, Scalar, decode_point, decode_scalar, ed448_verify, encode_point,
    encode_scalar, is_identity, lagrange_coefficient, mul_base, point_eq, scalar_from_be_mod_l,
};
use super::vss;
use crate::prelude::*;
use crate::seed::{self, Descriptor, SeedOffset, SeedSuite};
use crate::tss::PartyId;
use crate::tss::bigint::BigUintDec;
use purecrypto::zeroize::Zeroizing;

pub(crate) struct Ed448Seed;

impl SeedSuite for Ed448Seed {
    type Scalar = Scalar;
    type Point = EdwardsPoint;
    const NAME: &'static str = "FROST-ED448-SHAKE256-v1";
    const WIDE_LEN: usize = 114;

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
        decode_scalar(b)
    }
    fn encode_point(p: &EdwardsPoint) -> Vec<u8> {
        encode_point(p).to_vec()
    }
    fn decode_point(b: &[u8]) -> Option<EdwardsPoint> {
        decode_point(b).filter(|p| !is_identity(p))
    }
    fn mul_base(s: &Scalar) -> EdwardsPoint {
        mul_base(s)
    }
    fn point_eq(a: &EdwardsPoint, b: &EdwardsPoint) -> bool {
        point_eq(a, b)
    }
    fn check_ids(threshold: usize, ids: &[Vec<u8>]) -> Result<(), String> {
        vss::check_indexes(threshold, ids).map_err(String::from)
    }
    fn interpolate(ids: &[Vec<u8>], points: &[EdwardsPoint]) -> Option<EdwardsPoint> {
        let mut acc = EdwardsPoint::identity();
        for (id, p) in ids.iter().zip(points) {
            acc = acc.add(&p.mul(&lagrange_coefficient(id, ids)?));
        }
        Some(acc)
    }
    fn verify(gpk: &EdwardsPoint, msg: &[u8], sig: &[u8]) -> bool {
        ed448_verify(gpk, msg, sig)
    }
}

// The descriptor suite name is the RFC 9591 context string.
const _: () = assert!(Ed448Seed::NAME.len() == CONTEXT_STRING.len());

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
        seed::offset::<Ed448Seed>(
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
    /// without one are listed without an offset). The descriptor is
    /// unsigned; see [`Descriptor::signing_message`].
    pub fn descriptor(
        &self,
        threshold: usize,
        label: &[u8],
        epoch: u64,
        offsets: &[SeedOffset],
    ) -> Result<Descriptor, Error> {
        self.validate_basic()?;
        let ids: Vec<Vec<u8>> = self.ks.iter().map(|k| k.as_be_bytes().to_vec()).collect();
        seed::build::<Ed448Seed>(
            threshold,
            label,
            epoch,
            &self.group_public_key,
            None,
            &ids,
            &self.big_xj,
            offsets,
        )
        .map_err(err)
    }

    /// Checks a descriptor's consistency (and its signature, if it has one)
    /// without recovering anything.
    pub fn check_descriptor(descriptor: &Descriptor) -> Result<(), Error> {
        seed::check::<Ed448Seed>(descriptor)
            .map(|_| ())
            .map_err(err)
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
        let (c, me, xi) = seed::recover::<Ed448Seed>(descriptor, seed, &party.key).map_err(err)?;
        let key = Key {
            xi,
            share_id: BigUintDec::from_be_bytes(&c.ids[me]),
            ks: c.ids.iter().map(|k| BigUintDec::from_be_bytes(k)).collect(),
            big_xj: c.shares,
            group_public_key: c.gpk,
        };
        key.validate_basic()?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frosted448tss::keygen::tests::{party_ids, run_keygen, run_seeded_keygen};
    use crate::frosted448tss::signing::tests::sign_with;

    fn seed_of(i: usize) -> Vec<u8> {
        vec![i as u8 + 1; 32]
    }

    fn descriptor_for(keys: &[Key], threshold: usize, epoch: u64) -> Descriptor {
        let offsets: Vec<SeedOffset> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| k.seed_offset(&seed_of(i), b"wallet", epoch).unwrap())
            .collect();
        keys[0]
            .descriptor(threshold, b"wallet", epoch, &offsets)
            .unwrap()
    }

    #[test]
    fn recover_from_descriptor() {
        let ids = party_ids(&[1, 2, 3]);
        let keys = run_keygen(&ids, 1);
        let mut d = descriptor_for(&keys, 1, 0);

        // The group signs the descriptor; recovery then checks it.
        let msg = d.signing_message().unwrap();
        d.signature = Some(sign_with(&keys[..2], &ids[..2], 1, &msg));
        Key::check_descriptor(&d).unwrap();

        let d = Descriptor::from_bytes(&d.to_bytes().unwrap()).unwrap();
        #[cfg(feature = "json")]
        let d = Descriptor::from_json(&d.to_json().unwrap()).unwrap();
        for (i, k) in keys.iter().enumerate() {
            let back = Key::recover(&d, &seed_of(i), &ids[i]).unwrap();
            assert_eq!(back.xi, k.xi);
            assert_eq!(back.to_bytes().unwrap(), k.to_bytes().unwrap());
        }
        // Wrong seed, wrong party, short seed.
        assert!(Key::recover(&d, &seed_of(1), &ids[0]).is_err());
        assert!(Key::recover(&d, &seed_of(0), &party_ids(&[9])[0]).is_err());
        assert!(Key::recover(&d, &[1; 8], &ids[0]).is_err());
    }

    #[test]
    fn descriptor_tampering_is_rejected() {
        let ids = party_ids(&[1, 2, 3]);
        let keys = run_keygen(&ids, 1);
        let mut d = descriptor_for(&keys, 1, 0);
        let msg = d.signing_message().unwrap();
        d.signature = Some(sign_with(&keys[..2], &ids[..2], 1, &msg));

        // Any change breaks the signature.
        let mut bad = d.clone();
        bad.epoch = 1;
        assert!(Key::check_descriptor(&bad).is_err());
        let mut bad = d.clone();
        bad.parties[0].offset = d.parties[1].offset.clone();
        assert!(Key::check_descriptor(&bad).is_err());

        // Unsigned, a swapped verification share fails interpolation.
        let mut bad = d.clone();
        bad.signature = None;
        bad.parties.swap(0, 1);
        bad.parties[0].id = d.parties[0].id.clone();
        bad.parties[1].id = d.parties[1].id.clone();
        assert!(Key::check_descriptor(&bad).is_err());

        // A threshold below the key's real one is rejected.
        let ids4 = party_ids(&[1, 2, 3, 4]);
        let keys4 = run_keygen(&ids4, 2);
        let mut bad = descriptor_for(&keys4, 2, 0);
        bad.threshold = 1;
        assert!(Key::check_descriptor(&bad).is_err());
        assert!(keys4[0].descriptor(1, b"wallet", 0, &[]).is_err());

        // The suite is checked.
        let mut bad = d.clone();
        bad.suite = "FROST-ED25519-SHA512-v1".into();
        assert!(Key::check_descriptor(&bad).is_err());

        // An unsigned offset swap is caught by the share check on recovery.
        let mut bad = d.clone();
        bad.signature = None;
        bad.parties[0].offset = d.parties[1].offset.clone();
        assert!(Key::recover(&bad, &seed_of(0), &ids[0]).is_err());
    }

    #[test]
    fn pads_differ_per_epoch_and_label() {
        let ids = party_ids(&[1, 2, 3]);
        let keys = run_keygen(&ids, 1);
        let a = keys[0].seed_offset(&seed_of(0), b"wallet", 0).unwrap();
        let b = keys[0].seed_offset(&seed_of(0), b"wallet", 1).unwrap();
        let c = keys[0].seed_offset(&seed_of(0), b"other", 0).unwrap();
        assert_ne!(a.offset, b.offset);
        assert_ne!(a.offset, c.offset);
        assert_eq!(a, keys[0].seed_offset(&seed_of(0), b"wallet", 0).unwrap());
    }

    #[test]
    fn seeded_keygen_is_reproducible() {
        let ids = party_ids(&[1, 2, 3]);
        let seeds: Vec<Vec<u8>> = (0..3).map(seed_of).collect();
        let a = run_seeded_keygen(&ids, 1, &seeds, b"wallet");
        let b = run_seeded_keygen(&ids, 1, &seeds, b"wallet");
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.to_bytes().unwrap(), y.to_bytes().unwrap());
        }
        // Another label, threshold or committee gives an unrelated key.
        let c = run_seeded_keygen(&ids, 1, &seeds, b"wallet 2");
        assert!(!point_eq(&a[0].group_public_key, &c[0].group_public_key));
        let d = run_seeded_keygen(&ids, 2, &seeds, b"wallet");
        assert!(!point_eq(&a[0].group_public_key, &d[0].group_public_key));
        // One member with a different seed changes the key.
        let mut other = seeds.clone();
        other[2] = vec![0xee; 32];
        let e = run_seeded_keygen(&ids, 1, &other, b"wallet");
        assert!(!point_eq(&a[0].group_public_key, &e[0].group_public_key));
        // The seeded key signs.
        let sig = sign_with(&a[..2], &ids[..2], 1, b"msg");
        assert!(ed448_verify(&a[0].group_public_key, b"msg", &sig));
    }

    #[test]
    fn seeded_keygen_rejects_short_seed() {
        use crate::tss::Parameters;
        use crate::tss::testhub::TestHub;
        let ids = party_ids(&[1, 2, 3]);
        let hub = TestHub::new(&ids);
        let params = Parameters::new(ids.clone(), &ids[0], 1, hub.broker(0));
        assert!(super::super::Keygen::new_seeded(params, &[1; 8], b"wallet").is_err());
    }
}
