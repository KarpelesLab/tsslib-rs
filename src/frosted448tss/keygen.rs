//! FROST(Ed448) Pedersen DKG, broker-driven. Mirrors the
//! [`crate::frostristretto255tss`] keygen over edwards448.
//!
//! Round-1 broadcasts are not echoed in an extra round. Instead every party
//! hashes all parties' round-1 payloads (in committee order) into a
//! transcript and binds it into the associated data of every round-2 share
//! envelope. A dealer that sends different round-1 payloads (for instance
//! different higher-degree commitments) to different parties leaves them with
//! different transcripts, so their round-2 envelopes fail to open and keygen
//! aborts instead of producing inconsistent keys.

use super::Error;
use super::key::Key;
use super::schnorr::ZkProof;
use super::suite::{
    CONTEXT_STRING, ELEMENT_LEN, EdwardsPoint, Scalar, decode_point, decode_scalar, encode_point,
    encode_scalar, is_identity, random_scalar, scalar_from_be_mod_l, strip,
};
use super::vss;
use crate::prelude::*;
use crate::rng::SystemRng;
use crate::share_aead as aead;
use crate::sync::{Mutex, Receiver, Sender, channel};
use crate::tss::b64::B64Bytes;
use crate::tss::bigint::BigUintDec;
use crate::tss::expect::JsonExpect;
use crate::tss::{Message, Parameters, PartyId, decode, encode};
use crate::vecmap::VecMap;
use alloc::sync::Arc;
use purecrypto::hash::sha256;
use purecrypto::rng::RngCore;
use purecrypto::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};

const ROUND1_TYPE: &str = "frost:ed448:keygen:v1:round1";
const ROUND2_TYPE: &str = "frost:ed448:keygen:v1:round2";
const SESSION_NONCE_LEN: usize = 16;
const AD_PREFIX: &[u8] = b"frosted448tss/keygen/r2/v1|";
const TRANSCRIPT_TAG: &[u8] = b"frosted448tss/keygen/r1-transcript/v1";
const POK_TAG: &[u8] = b"dkg-pok";

#[derive(Serialize, Deserialize)]
struct KeygenRound1Msg {
    #[serde(rename = "poly_commitments")]
    poly_commitments: Vec<B64Bytes>,
    #[serde(rename = "session_nonce", with = "crate::tss::b64::vec")]
    session_nonce: Vec<u8>,
    #[serde(rename = "eph_pub", with = "crate::tss::b64::vec")]
    eph_pub: Vec<u8>,
    #[serde(rename = "schnorr_r", with = "crate::tss::b64::vec")]
    schnorr_r: Vec<u8>,
    #[serde(rename = "schnorr_t", with = "crate::tss::b64::vec")]
    schnorr_t: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct KeygenRound2Msg {
    #[serde(rename = "ciphertext", with = "crate::tss::b64::vec")]
    ciphertext: Vec<u8>,
}

/// A running FROST(Ed448) key-generation session.
pub struct Keygen {
    result_rx: Receiver<Result<Key, Error>>,
    _shared: Arc<Shared>,
}

struct Shared {
    params: Parameters,
    /// The seeded polynomial, if any; taken by round 1.
    poly: Mutex<Option<Vec<Scalar>>>,
    state: Mutex<State>,
    result_tx: Mutex<Option<Sender<Result<Key, Error>>>>,
}

struct State {
    vs: Vec<EdwardsPoint>,
    shares: Vec<vss::Share>,
    eph_priv: aead::EphemeralSecret,
    eph_pub: aead::EphemeralPublic,
    my_session_nonce: [u8; SESSION_NONCE_LEN],
    ks: Vec<Vec<u8>>,
    peer_eph_pubs: VecMap<Vec<u8>, aead::EphemeralPublic>,
    peer_session_nonces: VecMap<Vec<u8>, [u8; SESSION_NONCE_LEN]>,
    peer_vs: VecMap<Vec<u8>, Vec<EdwardsPoint>>,
    /// This party's round-1 payload, as hashed into the transcript.
    my_r1_part: Vec<u8>,
    /// Hash of every party's round-1 payload, bound into the round-2 AD.
    transcript: [u8; 32],
}

/// The ephemeral private key opens the share envelopes; wiped with the session.
impl Drop for State {
    fn drop(&mut self) {
        purecrypto::zeroize::Zeroize::zeroize(&mut self.eph_priv);
    }
}

impl Keygen {
    /// Starts the FROST(Ed448) Pedersen DKG for this party.
    pub fn new(params: Parameters) -> Result<Keygen, Error> {
        Self::start(params, None)
    }

    /// Starts the DKG with this party's polynomial derived from `seed` (at
    /// least [`crate::seed::MIN_SEED_LEN`] bytes), `label`, the threshold
    /// and the committee instead of sampled. If every party runs it again
    /// with the same seed, label, committee and threshold, the resulting
    /// keys are identical. All other randomness (session nonces, share
    /// encryption, proofs) stays random. See [`crate::seed`].
    pub fn new_seeded(params: Parameters, seed: &[u8], label: &[u8]) -> Result<Keygen, Error> {
        let ks: Vec<Vec<u8>> = params.parties().iter().map(|p| p.key.clone()).collect();
        let poly = crate::seed::dkg_polynomial::<super::seed::Ed448Seed>(
            seed,
            label,
            params.threshold(),
            &ks,
            &params.party_id().key,
        )
        .map_err(|e| Error::Validation(format!("seed: {e}")))?;
        Self::start(params, Some(poly))
    }

    fn start(params: Parameters, poly: Option<Vec<Scalar>>) -> Result<Keygen, Error> {
        let ks: Vec<Vec<u8>> = params.parties().iter().map(|p| p.key.clone()).collect();
        vss::check_indexes(params.threshold(), &ks)
            .map_err(|e| Error::Validation(format!("keygen committee: {e}")))?;
        let (tx, rx) = channel();
        let shared = Arc::new(Shared {
            params,
            poly: Mutex::new(poly),
            state: Mutex::new(State {
                vs: Vec::new(),
                shares: Vec::new(),
                eph_priv: aead::EphemeralSecret::default(),
                eph_pub: aead::EphemeralPublic::default(),
                my_session_nonce: [0u8; SESSION_NONCE_LEN],
                ks: Vec::new(),
                peer_eph_pubs: VecMap::new(),
                peer_session_nonces: VecMap::new(),
                peer_vs: VecMap::new(),
                my_r1_part: Vec::new(),
                transcript: [0u8; 32],
            }),
            result_tx: Mutex::new(Some(tx)),
        });
        shared.round1();
        Ok(Keygen {
            result_rx: rx,
            _shared: shared,
        })
    }

    /// Non-blocking peek at the ceremony result: `Some(_)` once the result (or
    /// error) is ready, `None` while rounds are still pending. Unlike [`wait`](Self::wait)
    /// it never blocks, so a single-threaded async driver (e.g. wasm/browser) can
    /// poll it after feeding each inbound message.
    pub fn try_result(&self) -> Option<Result<Key, Error>> {
        self.result_rx.try_recv().ok()
    }

    /// Blocks until the DKG completes, returning the generated key.
    #[cfg(any(feature = "std", test))]
    pub fn wait(&self) -> Result<Key, Error> {
        match self.result_rx.recv() {
            Ok(r) => r,
            Err(_) => Err(Error::Validation("keygen dropped without result".into())),
        }
    }
}

impl Shared {
    fn deliver(&self, r: Result<Key, Error>) {
        if let Some(tx) = self.result_tx.lock().take() {
            tx.send(r);
        }
    }

    fn round1(self: &Arc<Self>) {
        let mut rng = SystemRng;
        let threshold = self.params.threshold();
        let ks: Vec<Vec<u8>> = self
            .params
            .parties()
            .iter()
            .map(|p| p.key.clone())
            .collect();
        let me_idx = self.params.party_index();

        let poly = self
            .poly
            .lock()
            .take()
            .unwrap_or_else(|| (0..=threshold).map(|_| random_scalar(&mut rng)).collect());
        let a_i_0 = poly[0].clone();
        let (vs, shares) =
            vss::share_polynomial(&poly, &ks).expect("committee checked in Keygen::new");

        let mut session_nonce = [0u8; SESSION_NONCE_LEN];
        rng.fill_bytes(&mut session_nonce);
        let (eph_priv, eph_pub) = aead::new_ephemeral_key(&mut rng);

        let session = build_keygen_session(&ks[me_idx], &session_nonce);
        let pok = ZkProof::prove(&session, &a_i_0, &vs[0], &mut rng);
        let (schnorr_r, schnorr_t) = pok.to_wire();

        let r1 = KeygenRound1Msg {
            poly_commitments: vs
                .iter()
                .map(|p| B64Bytes(encode_point(p).to_vec()))
                .collect(),
            session_nonce: session_nonce.to_vec(),
            eph_pub: eph_pub.to_vec(),
            schnorr_r,
            schnorr_t,
        };

        {
            let mut st = self.state.lock();
            st.vs = vs;
            st.shares = shares;
            st.eph_priv = eph_priv;
            st.eph_pub = eph_pub;
            st.my_session_nonce = session_nonce;
            st.ks = ks;
            st.my_r1_part = round1_part(&r1);
        }

        if let Err(e) = self.broadcast(ROUND1_TYPE, &r1) {
            return self.deliver(Err(e));
        }

        let me = Arc::clone(self);
        let others = self.params.other_parties();
        let expect = JsonExpect::new(
            ROUND1_TYPE,
            others.clone(),
            Box::new(move |msgs| me.round2(&others, msgs)),
        );
        self.params.broker().connect(ROUND1_TYPE, Arc::new(expect));
    }

    fn round2(self: &Arc<Self>, others: &[PartyId], r1msgs: Vec<Message>) {
        let threshold = self.params.threshold();
        let mut rng = SystemRng;

        let mut parts: VecMap<Vec<u8>, Vec<u8>> = VecMap::new();
        for (pid, msg) in others.iter().zip(r1msgs.iter()) {
            let r1: KeygenRound1Msg = match decode(msg) {
                Ok(v) => v,
                Err(e) => return self.deliver(Err(e.into())),
            };
            let vsj = match verify_peer_round1(pid, &r1, threshold) {
                Ok(v) => v,
                Err(e) => return self.deliver(Err(e)),
            };
            let key = strip(&pid.key).to_vec();
            parts.insert(key.clone(), round1_part(&r1));
            let mut st = self.state.lock();
            st.peer_eph_pubs.insert(
                key.clone(),
                aead::parse_public_key(&r1.eph_pub).expect("validated eph pub"),
            );
            st.peer_session_nonces
                .insert(key.clone(), to_arr(&r1.session_nonce));
            st.peer_vs.insert(key, vsj);
        }

        // Seal under the lock (borrowing the private key and shares instead
        // of copying them out), send after releasing it: a synchronous broker
        // may run this party's handlers from inside `send_to`.
        let mut outbox = Vec::with_capacity(others.len());
        {
            let mut st = self.state.lock();
            let me = strip(&self.params.party_id().key);
            parts.insert(me.to_vec(), core::mem::take(&mut st.my_r1_part));
            st.transcript = round1_transcript(&self.params, &parts);
            for pid in others {
                let Some(share) = st.shares.iter().find(|s| strip(&s.id) == strip(&pid.key)) else {
                    drop(st);
                    return self
                        .deliver(Err(Error::Validation(format!("missing share for {pid}"))));
                };
                let recipient_pub = st
                    .peer_eph_pubs
                    .get(strip(&pid.key))
                    .expect("peer eph pub present");
                let ad = keygen_round2_ad(
                    &st.transcript,
                    &st.my_session_nonce,
                    &st.eph_pub,
                    recipient_pub,
                );
                match aead::seal_share(
                    &mut rng,
                    &st.eph_priv,
                    recipient_pub,
                    &ad,
                    &*Zeroizing::new(encode_scalar(&share.value)),
                ) {
                    Ok(ciphertext) => outbox.push((pid, KeygenRound2Msg { ciphertext })),
                    Err(e) => {
                        drop(st);
                        return self
                            .deliver(Err(Error::Validation(format!("seal share to {pid}: {e}"))));
                    }
                }
            }
        }
        for (pid, r2) in &outbox {
            if let Err(e) = self.send_to(ROUND2_TYPE, r2, pid) {
                return self.deliver(Err(e));
            }
        }

        let me = Arc::clone(self);
        let others_owned = others.to_vec();
        let expect = JsonExpect::new(
            ROUND2_TYPE,
            others_owned.clone(),
            Box::new(move |msgs| me.finalize(&others_owned, msgs)),
        );
        self.params.broker().connect(ROUND2_TYPE, Arc::new(expect));
    }

    fn finalize(self: &Arc<Self>, others: &[PartyId], r2msgs: Vec<Message>) {
        let threshold = self.params.threshold();
        let me_idx = self.params.party_index();
        let st = self.state.lock();

        let mut xi = st.shares[me_idx].value.clone();
        let my_id = &st.ks[me_idx];

        for (pid, msg) in others.iter().zip(r2msgs.iter()) {
            let key = strip(&pid.key);
            let Some(vsj) = st.peer_vs.get(key) else {
                return self.deliver(Err(Error::Validation(format!(
                    "share from {pid} had no matching round-1 commitments"
                ))));
            };
            let r2: KeygenRound2Msg = match decode(msg) {
                Ok(v) => v,
                Err(e) => return self.deliver(Err(e.into())),
            };
            let sender_nonce = st.peer_session_nonces.get(key).expect("peer nonce present");
            let sender_pub = st.peer_eph_pubs.get(key).expect("peer eph pub present");
            let ad = keygen_round2_ad(&st.transcript, sender_nonce, sender_pub, &st.eph_pub);
            let share_bytes = match aead::open_share(&st.eph_priv, sender_pub, &ad, &r2.ciphertext)
            {
                Ok(b) => b,
                Err(e) => {
                    return self.deliver(Err(Error::Validation(format!(
                        "share from {pid} failed to open: {e}"
                    ))));
                }
            };
            let Some(share) = decode_scalar(&share_bytes) else {
                return self.deliver(Err(Error::Validation(format!(
                    "share from {pid} is not a canonical scalar"
                ))));
            };
            if !vss::verify(my_id, &share, threshold, vsj) {
                return self.deliver(Err(Error::Validation(format!(
                    "VSS share verification failed for {pid}"
                ))));
            }
            xi = xi.add(&share);
        }

        let mut vc = st.vs.clone();
        for vsj in st.peer_vs.values() {
            for c in 0..=threshold {
                vc[c] = vc[c].add(&vsj[c]);
            }
        }

        let group_public_key = vc[0];
        if is_identity(&group_public_key) {
            return self.deliver(Err(Error::Validation(
                "joint public key is the group identity".into(),
            )));
        }
        let big_xj = self
            .params
            .parties()
            .iter()
            .map(|p| vss::eval_commitments(&vc, &scalar_from_be_mod_l(&p.key)))
            .collect();

        let ks: Vec<BigUintDec> = st.ks.iter().map(|k| BigUintDec::from_be_bytes(k)).collect();
        let share_id = BigUintDec::from_be_bytes(my_id);
        drop(st);

        self.deliver(Ok(Key {
            xi,
            share_id,
            ks,
            big_xj,
            group_public_key,
        }));
    }

    fn broadcast<T: Serialize>(&self, typ: &str, body: &T) -> Result<(), Error> {
        let msg = encode(
            self.params.wire_format(),
            typ,
            body,
            Some(self.params.party_id().clone()),
            None,
        )?;
        self.params
            .broker()
            .receive(&msg)
            .map_err(|e| Error::Validation(format!("broker delivery failed: {e}")))
    }

    fn send_to<T: Serialize>(&self, typ: &str, body: &T, to: &PartyId) -> Result<(), Error> {
        let msg = encode(
            self.params.wire_format(),
            typ,
            body,
            Some(self.params.party_id().clone()),
            Some(to.clone()),
        )?;
        self.params
            .broker()
            .receive(&msg)
            .map_err(|e| Error::Validation(format!("broker delivery failed: {e}")))
    }
}

/// Checks a peer's round-1 payload and returns its Feldman commitments.
fn verify_peer_round1(
    pid: &PartyId,
    r1: &KeygenRound1Msg,
    threshold: usize,
) -> Result<Vec<EdwardsPoint>, Error> {
    if r1.poly_commitments.len() != threshold + 1 {
        return Err(Error::Validation(format!(
            "party {pid} sent {} commitments, expected {}",
            r1.poly_commitments.len(),
            threshold + 1
        )));
    }
    if r1.session_nonce.len() != SESSION_NONCE_LEN {
        return Err(Error::Validation(format!(
            "party {pid} malformed session nonce"
        )));
    }
    if aead::parse_public_key(&r1.eph_pub).is_err() {
        return Err(Error::Validation(format!("party {pid} malformed eph pub")));
    }
    let mut vsj = Vec::with_capacity(r1.poly_commitments.len());
    for (k, enc) in r1.poly_commitments.iter().enumerate() {
        if enc.0.len() != ELEMENT_LEN {
            return Err(Error::Validation(format!(
                "party {pid} commitment[{k}] wrong length"
            )));
        }
        let p = decode_point(&enc.0)
            .ok_or_else(|| Error::Validation(format!("party {pid} sent invalid commitment {k}")))?;
        vsj.push(p);
    }
    if is_identity(&vsj[0]) {
        return Err(Error::Validation(format!(
            "party {pid} phi_0 is the group identity (rogue-zero contribution)"
        )));
    }
    let session = build_keygen_session(&pid.key, &r1.session_nonce);
    let pok = ZkProof::from_wire(&r1.schnorr_r, &r1.schnorr_t)?;
    if !pok.verify(&session, &vsj[0]) {
        return Err(Error::Validation(format!(
            "party {pid} Schnorr PoK verification failed"
        )));
    }
    Ok(vsj)
}

fn build_keygen_session(party_key: &[u8], session_nonce: &[u8]) -> Vec<u8> {
    let pk = strip(party_key);
    let mut out = Vec::with_capacity(
        CONTEXT_STRING.len() + POK_TAG.len() + 4 + pk.len() + session_nonce.len(),
    );
    out.extend_from_slice(CONTEXT_STRING);
    out.extend_from_slice(POK_TAG);
    lp(&mut out, pk);
    out.extend_from_slice(session_nonce);
    out
}

/// The round-2 AD binds the round-1 transcript, so parties holding different
/// views of the round-1 broadcasts cannot open each other's shares.
fn keygen_round2_ad(
    transcript: &[u8; 32],
    sender_nonce: &[u8],
    sender_pub: &[u8],
    recipient_pub: &[u8],
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(
        AD_PREFIX.len() + sender_nonce.len() + sender_pub.len() + recipient_pub.len() + 35,
    );
    ad.extend_from_slice(AD_PREFIX);
    ad.extend_from_slice(sender_nonce);
    ad.push(b'|');
    ad.extend_from_slice(sender_pub);
    ad.push(b'|');
    ad.extend_from_slice(recipient_pub);
    ad.push(b'|');
    ad.extend_from_slice(transcript);
    ad
}

/// A round-1 payload in length-prefixed form, for the transcript.
fn round1_part(r1: &KeygenRound1Msg) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(r1.poly_commitments.len() as u32).to_be_bytes());
    for c in &r1.poly_commitments {
        lp(&mut buf, &c.0);
    }
    for f in [&r1.session_nonce, &r1.eph_pub, &r1.schnorr_r, &r1.schnorr_t] {
        lp(&mut buf, f);
    }
    buf
}

/// Hash of every party's round-1 payload (`parts`, keyed by stripped party
/// key), in committee order and domain-separated.
fn round1_transcript(params: &Parameters, parts: &VecMap<Vec<u8>, Vec<u8>>) -> [u8; 32] {
    let mut buf = Vec::new();
    lp(&mut buf, TRANSCRIPT_TAG);
    buf.extend_from_slice(&(params.threshold() as u32).to_be_bytes());
    buf.extend_from_slice(&(params.party_count() as u32).to_be_bytes());
    for p in params.parties() {
        let key = strip(&p.key);
        lp(&mut buf, key);
        lp(&mut buf, parts.get(key).map_or(&[][..], |v| v.as_slice()));
    }
    sha256(&buf)
}

/// Appends `b` with a 4-byte big-endian length prefix.
fn lp(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_be_bytes());
    buf.extend_from_slice(b);
}

/// Copies a slice whose length the caller already checked.
fn to_arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    a
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::frosted448tss::suite::{generator, mul_base, point_eq};
    use crate::tss::testhub::TestHub;

    pub(crate) fn party_ids(keys: &[u8]) -> Vec<PartyId> {
        PartyId::sort(
            keys.iter()
                .map(|&k| PartyId::new(k.to_string(), format!("P{k}"), vec![k]))
                .collect(),
            0,
        )
    }

    pub(crate) fn run_seeded_keygen(
        ids: &[PartyId],
        t: usize,
        seeds: &[Vec<u8>],
        label: &[u8],
    ) -> Vec<Key> {
        let hub = TestHub::new(ids);
        let kgs: Vec<Keygen> = (0..ids.len())
            .map(|i| {
                let params = Parameters::new(ids.to_vec(), &ids[i], t, hub.broker(i));
                Keygen::new_seeded(params, &seeds[i], label).unwrap()
            })
            .collect();
        kgs.iter()
            .map(|kg| kg.wait().expect("keygen succeeds"))
            .collect()
    }

    pub(crate) fn run_keygen(ids: &[PartyId], t: usize) -> Vec<Key> {
        let hub = TestHub::new(ids);
        let kgs: Vec<Keygen> = (0..ids.len())
            .map(|i| Keygen::new(Parameters::new(ids.to_vec(), &ids[i], t, hub.broker(i))).unwrap())
            .collect();
        kgs.iter()
            .map(|kg| kg.wait().expect("keygen succeeds"))
            .collect()
    }

    #[test]
    fn keygen_consistent() {
        let ids = party_ids(&[1, 2, 3, 4]);
        let keys = run_keygen(&ids, 2);
        for k in &keys {
            k.validate_basic().unwrap();
            assert!(point_eq(&keys[0].group_public_key, &k.group_public_key));
            assert_eq!(keys[0].ks, k.ks);
            for (a, b) in keys[0].big_xj.iter().zip(&k.big_xj) {
                assert!(point_eq(a, b));
            }
        }
        // Any t+1 shares interpolate to the group secret.
        let signers: Vec<Vec<u8>> = ids[1..].iter().map(|p| p.key.clone()).collect();
        let secret = keys[1..].iter().zip(&signers).fold(
            crate::frosted448tss::Scalar::ZERO,
            |acc, (k, id)| {
                let l = crate::frosted448tss::suite::lagrange_coefficient(id, &signers).unwrap();
                acc.add(&l.mul(&k.xi))
            },
        );
        assert!(point_eq(&mul_base(&secret), &keys[0].group_public_key));
    }

    #[test]
    fn rejects_bad_committee() {
        let ids = party_ids(&[1, 2]);
        let hub = TestHub::new(&ids);
        assert!(Keygen::new(Parameters::new(ids.clone(), &ids[0], 0, hub.broker(0))).is_err());
        assert!(Keygen::new(Parameters::new(ids.clone(), &ids[0], 2, hub.broker(0))).is_err());
    }

    /// A dealer that sends one party a different higher-degree commitment
    /// than the others (the PoK only covers the constant term, so round 1
    /// verifies everywhere) must make keygen fail for every party.
    #[test]
    fn round1_equivocation_aborts_everyone() {
        use crate::tss::testhub::BatchHub;
        let ids = party_ids(&[1, 2, 3]);
        let hub = BatchHub::new(&ids);
        let sessions: Vec<Keygen> = (0..ids.len())
            .map(|i| Keygen::new(Parameters::new(ids.to_vec(), &ids[i], 1, hub.broker(i))).unwrap())
            .collect();
        let tamper = |from: usize, to: usize, msg: &mut Message| {
            if from != 0 || to != 1 || msg.typ != ROUND1_TYPE {
                return;
            }
            let mut r1: KeygenRound1Msg = decode(msg).unwrap();
            let c1 = decode_point(&r1.poly_commitments[1].0).unwrap();
            r1.poly_commitments[1] = B64Bytes(encode_point(&c1.add(&generator())).to_vec());
            *msg = encode(
                msg.format(),
                &msg.typ,
                &r1,
                msg.from.clone(),
                msg.to.clone(),
            )
            .unwrap();
        };
        while hub.flush(Some(&tamper)) > 0 {}
        for (i, s) in sessions.iter().enumerate() {
            let r = s.try_result().expect("keygen finished");
            assert!(r.is_err(), "party {i} accepted an equivocated keygen");
        }
    }

    /// The rogue-key attack on 3-of-3 (`n ≤ 2t`): the last dealer replaces
    /// its commitments with ones whose constant term is `a·G − Σ V_honest[0]`.
    /// It cannot prove knowledge of that constant term, so the honest
    /// parties refuse it.
    #[test]
    fn last_dealer_cannot_choose_the_key() {
        use std::sync::{Arc as StdArc, Mutex as StdMutex};

        let ids = party_ids(&[1, 2, 3]);
        let t = 2;
        let xs = [
            scalar_from_be_mod_l(&ids[0].key),
            scalar_from_be_mod_l(&ids[1].key),
        ];
        let a = scalar_from_be_mod_l(&[0x42; 32]);
        let shares = [scalar_from_be_mod_l(&[7]), scalar_from_be_mod_l(&[9])];
        let honest_v0: StdArc<StdMutex<Vec<EdwardsPoint>>> = StdArc::default();
        let forged: StdArc<StdMutex<Option<Vec<EdwardsPoint>>>> = StdArc::default();

        let tamper = {
            let (honest_v0, forged) = (honest_v0.clone(), forged.clone());
            let (a, xs, shares) = (a.clone(), xs.clone(), shares.clone());
            move |from: usize, _to: usize, msg: &mut Message| {
                if msg.typ != ROUND1_TYPE {
                    return;
                }
                let mut r1: KeygenRound1Msg = msg.decode().unwrap();
                if from != 2 {
                    let v0 = decode_point(&r1.poly_commitments[0].0).unwrap();
                    let mut h = honest_v0.lock().unwrap();
                    if !h.iter().any(|p| point_eq(p, &v0)) {
                        h.push(v0);
                    }
                    return;
                }
                let vs = forged
                    .lock()
                    .unwrap()
                    .get_or_insert_with(|| {
                        vss::forge_rogue_commitments(&a, &xs, &shares, &honest_v0.lock().unwrap())
                    })
                    .clone();
                r1.poly_commitments = vs
                    .iter()
                    .map(|p| B64Bytes(encode_point(p).to_vec()))
                    .collect();
                *msg = Message::encode(
                    msg.format(),
                    &msg.typ,
                    &r1,
                    msg.from.clone(),
                    msg.to.clone(),
                )
                .unwrap();
            }
        };
        let (results, _) = crate::tss::testhub::run_batched(
            &ids,
            t,
            Some(&tamper),
            |params| Keygen::new(params).unwrap(),
            Keygen::try_result,
        );

        let vs = forged.lock().unwrap().clone().expect("attack ran");
        for i in 0..2 {
            assert!(vss::verify(&ids[i].key, &shares[i], t, &vs));
        }
        let joint = honest_v0
            .lock()
            .unwrap()
            .iter()
            .fold(vs[0], |acc, v| acc.add(v));
        assert!(point_eq(&joint, &mul_base(&a)));

        for (i, r) in results.iter().take(2).enumerate() {
            let err = r
                .as_ref()
                .expect("honest parties finish")
                .as_ref()
                .err()
                .unwrap_or_else(|| panic!("honest party {i} accepted"));
            assert!(err.to_string().contains("PoK"), "party {i}: {err}");
        }
    }
}
