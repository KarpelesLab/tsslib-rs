//! Threshold-EdDSA distributed key generation over a `MessageBroker` (3 rounds).
//!
//! Round 1 broadcasts a hash commitment to the
//! dealer's Feldman-VSS commitment points plus a fresh ephemeral (X25519 + X-Wing) key;
//! round 2 unicasts each peer its Shamir share sealed under the pairwise
//! hybrid X25519 + X-Wing (ML-KEM-768) envelope and broadcasts the commitment opening plus a
//! Schnorr proof of knowledge of `u_i` (the secret behind `vs[0]`); the final
//! step verifies every peer's opening, proof, and share, then assembles this
//! party's [`Key`].
//!
//! The round-1 "broadcasts" are point-to-point sends with no echo, so a corrupt
//! dealer could show different commitments to different peers. Every party
//! therefore hashes the full round-1 transcript (all parties' commitments and
//! ephemeral keys, in party order) and binds it into round 2: it is carried in
//! the round-2 broadcast and is part of the share envelope's associated data. Any
//! two honest parties that saw different round-1 messages abort.

#![allow(dead_code)]

use super::commit;
use super::ed;
use super::key::Key;
use super::schnorr::ZkProof;
use super::vss;
use super::{Error, ed::EcPointJson};
use crate::prelude::*;
use crate::rng::SystemRng;
use crate::share_aead as aead;
use crate::sync::{Mutex, Receiver as MpscReceiver, Sender as MpscSender, channel};
use crate::tss::b64::B64Bytes;
use crate::tss::bigint::BigUintDec;
use crate::tss::expect::JsonExpect;
use crate::tss::hashing::{sha512_256i, sha512_256i_tagged};
use crate::tss::{Message, Parameters, PartyId, decode, encode};
use alloc::sync::Arc;
use purecrypto::ec::edwards25519::hazmat::{EdwardsPoint, Scalar};
use purecrypto::zeroize::{Zeroize, Zeroizing};
use serde::{Deserialize, Serialize};

// v2: round 1 carries an ephemeral (X25519 + X-Wing) key, round-2 shares are sealed, and
// round 2 binds the round-1 transcript hash. v1 peers fail on the type string.
const TYPE_R1: &str = "eddsa:keygen:v2:round1";
const TYPE_R2_1: &str = "eddsa:keygen:v2:round2-1";
const TYPE_R2_2: &str = "eddsa:keygen:v2:round2-2";
/// Domain tag for the round-1 transcript hash.
const TRANSCRIPT_TAG: &[u8] = b"eddsatss/keygen/r1-transcript/v2";
/// Associated-data prefix for the sealed round-2 shares.
const AD_PREFIX: &[u8] = b"eddsatss/keygen/r2/v2|";

/// A running threshold-EdDSA keygen session.
pub struct KeygenParty {
    result_rx: MpscReceiver<Result<Key, Error>>,
    _shared: Arc<Shared>,
}

struct Shared {
    params: Parameters,
    ssid: Vec<u8>,
    state: Mutex<State>,
    result_tx: Mutex<Option<MpscSender<Result<Key, Error>>>>,
}

struct State {
    ui: Option<Scalar>,
    vs: Vec<EdwardsPoint>,
    shares: Vec<Scalar>, // one per party index
    decommit: Vec<Vec<u8>>,

    kgcs: Vec<Option<Vec<u8>>>, // commitment C per party index

    eph_priv: aead::EphemeralSecret,
    eph_pub: aead::EphemeralPublic,
    peer_eph: Vec<Option<aead::EphemeralPublic>>, // ephemeral pub per party index
    /// Hash of the full round-1 transcript, as seen by this party.
    transcript: Vec<u8>,

    r2m1: Vec<R2Msg1>,
    r2m1_from: Vec<PartyId>,
    r2m2: Vec<R2Msg2>,
    r2m2_from: Vec<PartyId>,
    r2_join: u8,
}

/// The ephemeral private key opens and seals the share envelopes; wiped with the
/// session.
impl Drop for State {
    fn drop(&mut self) {
        self.eph_priv.zeroize();
    }
}

impl KeygenParty {
    /// Starts keygen for this party. Returns once round 1 is emitted.
    pub fn new(params: Parameters) -> Result<KeygenParty, Error> {
        let (tx, rx) = channel();
        let n = params.party_count();
        let ssid = compute_ssid(&params);
        let shared = Arc::new(Shared {
            params,
            ssid,
            state: Mutex::new(State {
                ui: None,
                vs: Vec::new(),
                shares: Vec::new(),
                decommit: Vec::new(),
                kgcs: (0..n).map(|_| None).collect(),
                eph_priv: aead::EphemeralSecret::default(),
                eph_pub: aead::EphemeralPublic::default(),
                peer_eph: (0..n).map(|_| None).collect(),
                transcript: Vec::new(),
                r2m1: Vec::new(),
                r2m1_from: Vec::new(),
                r2m2: Vec::new(),
                r2m2_from: Vec::new(),
                r2_join: 0,
            }),
            result_tx: Mutex::new(Some(tx)),
        });
        shared.round1()?;
        Ok(KeygenParty {
            result_rx: rx,
            _shared: shared,
        })
    }

    /// Blocks until keygen completes, returning the generated key.
    /// Non-blocking peek at the ceremony result: `Some(_)` once the result (or
    /// error) is ready, `None` while rounds are still pending. Unlike [`wait`](Self::wait)
    /// it never blocks, so a single-threaded async driver (e.g. wasm/browser) can
    /// poll it after feeding each inbound message.
    pub fn try_result(&self) -> Option<Result<Key, Error>> {
        self.result_rx.try_recv().ok()
    }

    #[cfg(any(feature = "std", test))]
    pub fn wait(&self) -> Result<Key, Error> {
        self.result_rx
            .recv()
            .unwrap_or_else(|_| Err(Error::Validation("keygen dropped without result".into())))
    }
}

impl Shared {
    fn deliver(&self, r: Result<Key, Error>) {
        if let Some(tx) = self.result_tx.lock().take() {
            tx.send(r);
        }
    }

    fn fail(&self, m: impl Into<String>) {
        self.deliver(Err(Error::Validation(m.into())));
    }

    fn round1(self: &Arc<Self>) -> Result<(), Error> {
        let mut rng = SystemRng;
        let t = self.params.threshold();
        let ids: Vec<Scalar> = self
            .params
            .parties()
            .iter()
            .map(|p| ed::scalar_from_be(&p.key))
            .collect();

        let ui = vss::random_scalar(&mut rng);
        let (vs, share_objs) = vss::create(t, &ui, &ids, &mut rng)
            .map_err(|e| Error::Validation(format!("keygen committee: {e}")))?;
        let shares: Vec<Scalar> = share_objs.iter().map(|s| s.value.clone()).collect();
        let (c, d) = commit::commit(&flatten_points(&vs), &mut rng);
        let (eph_priv, eph_pub) = aead::new_ephemeral_key(&mut rng);
        let i = self.params.party_index();

        {
            let mut st = self.state.lock();
            st.ui = Some(ui);
            st.vs = vs;
            st.shares = shares;
            st.decommit = d;
            st.kgcs[i] = Some(c.clone());
            st.eph_priv = eph_priv;
            st.eph_pub = eph_pub;
            st.peer_eph[i] = Some(eph_pub);
        }

        let others = self.params.other_parties();
        let msg = R1Msg {
            commitment: B64Bytes(c),
            eph_pub: B64Bytes(eph_pub.to_vec()),
        };
        for p in &others {
            self.send_to(TYPE_R1, &msg, p)?;
        }
        self.connect(TYPE_R1, &others, {
            let me = Arc::clone(self);
            let others = others.clone();
            move |msgs| me.round2(&others, msgs)
        });
        Ok(())
    }

    fn round2(self: &Arc<Self>, others: &[PartyId], msgs: Vec<Message>) {
        let mut rng = SystemRng;
        let i = self.params.party_index();

        // Record peer commitments and ephemeral keys.
        for (k, m) in msgs.iter().enumerate() {
            let r1: R1Msg = match decode(m) {
                Ok(v) => v,
                Err(e) => return self.deliver(Err(e.into())),
            };
            let eph = match aead::parse_public_key(&r1.eph_pub.0) {
                Ok(a) => a,
                Err(_) => return self.fail("keygen: malformed ephemeral key from peer"),
            };
            let jidx = others[k].index as usize;
            let mut st = self.state.lock();
            // Canonical (minimal) form: the commitment opens as an integer, so
            // zero padding is not a different commitment and must not split
            // the round-1 transcript. Honest commitments are already minimal.
            st.kgcs[jidx] = Some(commit::strip(&r1.commitment.0));
            st.peer_eph[jidx] = Some(eph);
        }

        // Hash the whole round-1 transcript (as this party saw it).
        let transcript = {
            let mut st = self.state.lock();
            match round1_transcript(&self.ssid, self.params.parties(), &st) {
                Some(t) => {
                    st.transcript = t.clone();
                    t
                }
                None => {
                    drop(st);
                    return self.fail("keygen: incomplete round-1 transcript");
                }
            }
        };

        // Unicast each peer its Shamir share, sealed to its ephemeral key.
        let (shares, eph_priv, eph_pub, peer_eph) = {
            let st = self.state.lock();
            (
                st.shares.clone(),
                Zeroizing::new(st.eph_priv.clone()),
                st.eph_pub,
                st.peer_eph.clone(),
            )
        };
        let me = self.params.party_id().clone();
        for p in others {
            let jidx = p.index as usize;
            let recipient_pub = match peer_eph[jidx] {
                Some(k) => k,
                None => return self.fail("keygen: missing peer ephemeral key"),
            };
            let ad = keygen_round2_ad(&transcript, &me, p, &eph_pub, &recipient_pub);
            let plaintext = Zeroizing::new(ed::scalar_to_be(&shares[jidx]));
            let ct = match aead::seal_share(&mut rng, &eph_priv, &recipient_pub, &ad, &plaintext) {
                Ok(c) => c,
                Err(e) => return self.fail(format!("keygen: seal share: {e}")),
            };
            let r2m1 = R2Msg1 {
                ciphertext: B64Bytes(ct),
            };
            if let Err(e) = self.send_to(TYPE_R2_1, &r2m1, p) {
                return self.deliver(Err(e));
            }
        }

        // Broadcast the opening + a Schnorr proof of knowledge of u_i.
        let (ui, vs0, decommit) = {
            let st = self.state.lock();
            (st.ui.clone().unwrap(), st.vs[0], st.decommit.clone())
        };
        let context_i = context_bytes(&self.ssid, i);
        let pf = ZkProof::prove(&context_i, &ui, &vs0, &mut rng);
        let (ax, ay) = ed::coords_be(&pf.alpha);
        let r2m2 = R2Msg2 {
            de_commitment: decommit.into_iter().map(B64Bytes).collect(),
            schnorr_proof_alpha_x: B64Bytes(ax),
            schnorr_proof_alpha_y: B64Bytes(ay),
            schnorr_proof_t: B64Bytes(ed::scalar_to_be(&pf.t)),
            transcript: B64Bytes(transcript),
        };
        for p in others {
            if let Err(e) = self.send_to(TYPE_R2_2, &r2m2, p) {
                return self.deliver(Err(e));
            }
        }

        self.connect(TYPE_R2_1, others, {
            let me = Arc::clone(self);
            let others = others.to_vec();
            move |msgs| me.on_r2_1(&others, msgs)
        });
        self.connect(TYPE_R2_2, others, {
            let me = Arc::clone(self);
            let others = others.to_vec();
            move |msgs| me.on_r2_2(&others, msgs)
        });
    }

    fn on_r2_1(self: &Arc<Self>, others: &[PartyId], msgs: Vec<Message>) {
        let decoded: Result<Vec<R2Msg1>, _> = msgs.iter().map(decode).collect();
        let ready = {
            let mut st = self.state.lock();
            match decoded {
                Ok(d) => st.r2m1 = d,
                Err(e) => return self.deliver(Err(e.into())),
            }
            st.r2m1_from = others.to_vec();
            st.r2_join += 1;
            st.r2_join == 2
        };
        if ready {
            self.round3();
        }
    }

    fn on_r2_2(self: &Arc<Self>, others: &[PartyId], msgs: Vec<Message>) {
        let decoded: Result<Vec<R2Msg2>, _> = msgs.iter().map(decode).collect();
        let ready = {
            let mut st = self.state.lock();
            match decoded {
                Ok(d) => st.r2m2 = d,
                Err(e) => return self.deliver(Err(e.into())),
            }
            st.r2m2_from = others.to_vec();
            st.r2_join += 1;
            st.r2_join == 2
        };
        if ready {
            self.round3();
        }
    }

    fn round3(self: &Arc<Self>) {
        let t = self.params.threshold();
        let i = self.params.party_index();
        let me_id = ed::scalar_from_be(&self.params.party_id().key);

        let (r2m1, r2m1_from, r2m2, r2m2_from, vs, my_share) = {
            let mut st = self.state.lock();
            (
                core::mem::take(&mut st.r2m1),
                st.r2m1_from.clone(),
                st.r2m2.clone(),
                st.r2m2_from.clone(),
                st.vs.clone(),
                st.shares[i].clone(),
            )
        };
        let (transcript, eph_priv, eph_pub, peer_eph) = {
            let st = self.state.lock();
            (
                st.transcript.clone(),
                Zeroizing::new(st.eph_priv.clone()),
                st.eph_pub,
                st.peer_eph.clone(),
            )
        };
        let me = self.params.party_id().clone();

        // Every peer must have seen the same round-1 transcript as we did;
        // otherwise some dealer equivocated in round 1.
        for m in &r2m2 {
            if m.transcript.0 != transcript {
                return self.fail("keygen: round-1 transcript mismatch (equivocating dealer)");
            }
        }

        let mut peer_vs: Vec<Vec<EdwardsPoint>> = Vec::new();
        let mut xi = my_share;

        for (k, oid) in r2m1_from.iter().enumerate() {
            let jidx = oid.index as usize;
            let m2pos = match r2m2_from.iter().position(|p| p.index == oid.index) {
                Some(p) => p,
                None => return self.fail("keygen: missing round2-2 from peer"),
            };
            let kgcj = match &self.state.lock().kgcs[jidx] {
                Some(c) => c.clone(),
                None => return self.fail("keygen: missing commitment from peer"),
            };
            let d: Vec<Vec<u8>> = r2m2[m2pos]
                .de_commitment
                .iter()
                .map(|b| b.0.clone())
                .collect();
            let flat = match commit::decommit(&kgcj, &d) {
                Some(v) if v.len() == (t + 1) * 2 => v,
                _ => return self.fail("keygen: decommitment verification failed"),
            };
            let pjvs = match unflatten_points(&flat) {
                Some(v) => v,
                None => return self.fail("keygen: bad VSS commitment points"),
            };

            // Schnorr proof of knowledge of vs[0].
            let context_j = context_bytes(&self.ssid, jidx);
            let alpha = match ed::point_from_affine_be(
                &r2m2[m2pos].schnorr_proof_alpha_x.0,
                &r2m2[m2pos].schnorr_proof_alpha_y.0,
            ) {
                Some(p) => p,
                None => return self.fail("keygen: Schnorr alpha off curve"),
            };
            let pf = ZkProof {
                alpha,
                t: ed::scalar_from_be(&r2m2[m2pos].schnorr_proof_t.0),
            };
            if !pf.verify(&context_j, &pjvs[0]) {
                return self.fail("keygen: Schnorr proof verification failed");
            }

            // VSS share dealt to me, sealed under our pairwise envelope.
            let sender_pub = match peer_eph[jidx] {
                Some(k) => k,
                None => return self.fail("keygen: missing peer ephemeral key"),
            };
            let ad = keygen_round2_ad(&transcript, oid, &me, &sender_pub, &eph_pub);
            let share_be =
                match aead::open_share(&eph_priv, &sender_pub, &ad, &r2m1[k].ciphertext.0) {
                    Ok(b) => b,
                    Err(e) => return self.fail(format!("keygen: open share: {e}")),
                };
            let share = ed::scalar_from_be(&share_be);
            if !vss::verify(&me_id, &share, t, &pjvs) {
                return self.fail("keygen: VSS share verification failed");
            }
            xi = xi.add(&share);
            peer_vs.push(pjvs);
        }

        // Vc[c] = own vs[c] + Σ peers' vs[c].
        let mut vc = vs.clone();
        for pjvs in &peer_vs {
            for (c, slot) in vc.iter_mut().enumerate().take(t + 1) {
                *slot = ed::add(slot, &pjvs[c]);
            }
        }

        // BigXj[j] = Vc[0] + Σ_{c=1..t} k_j^c · Vc[c].
        let parties = self.params.parties().to_vec();
        let mut big_xj = Vec::with_capacity(parties.len());
        for p in &parties {
            let kj = ed::scalar_from_be(&p.key);
            let mut bx = vc[0];
            let mut z = Scalar::ONE;
            for vcc in vc.iter().take(t + 1).skip(1) {
                z = z.mul(&kj);
                bx = ed::add(&bx, &ed::mul(vcc, &z));
            }
            big_xj.push(bx);
        }
        let eddsa_pub = vc[0];

        // Wipe the transient big-endian copy of the secret share once it has
        // been captured by the Key (which zeroizes its own copy on drop).
        let mut xi_be = ed::scalar_to_be(&xi);
        let key = Key {
            xi: BigUintDec::from_be_bytes(&xi_be),
            share_id: BigUintDec::from_be_bytes(&self.params.party_id().key),
            ks: parties
                .iter()
                .map(|p| BigUintDec::from_be_bytes(&p.key))
                .collect(),
            big_xj: big_xj.iter().map(ec_point).collect(),
            eddsa_pub: ec_point(&eddsa_pub),
        };
        xi_be.zeroize();
        self.deliver(Ok(key));
    }

    fn connect<F>(self: &Arc<Self>, typ: &str, others: &[PartyId], cb: F)
    where
        F: FnOnce(Vec<Message>) + Send + 'static,
    {
        let exp = JsonExpect::new(typ, others.to_vec(), Box::new(cb));
        self.params.broker().connect(typ, Arc::new(exp));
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

// --- helpers ---------------------------------------------------------------

fn compute_ssid(params: &Parameters) -> Vec<u8> {
    let (gx, gy) = ed::generator_coords_be();
    let mut list: Vec<Vec<u8>> = vec![ed::field_prime_be(), ed::order_be(), gx, gy];
    for p in params.parties() {
        list.push(p.key.clone());
    }
    list.push(vec![1]); // round number
    list.push(vec![]); // nonce = 0
    let refs: Vec<&[u8]> = list.iter().map(|b| b.as_slice()).collect();
    sha512_256i(&refs).to_vec()
}

/// `SHA512_256i_tagged` over `ssid` and, for every party in party order, its
/// key, round-1 commitment and ephemeral key. `None` if any entry is missing.
fn round1_transcript(ssid: &[u8], parties: &[PartyId], st: &State) -> Option<Vec<u8>> {
    let mut ops: Vec<&[u8]> = Vec::with_capacity(1 + parties.len() * 3);
    ops.push(ssid);
    for p in parties {
        let j = p.index as usize;
        ops.push(&p.key);
        ops.push(st.kgcs.get(j)?.as_ref()?);
        ops.push(st.peer_eph.get(j)?.as_ref()?);
    }
    Some(sha512_256i_tagged(TRANSCRIPT_TAG, &ops).to_vec())
}

/// Associated data for a sealed round-2 share: the round-1 transcript hash,
/// both parties' keys, and both ephemeral (X25519 + X-Wing) keys.
fn keygen_round2_ad(
    transcript: &[u8],
    sender: &PartyId,
    recipient: &PartyId,
    sender_eph: &[u8],
    recipient_eph: &[u8],
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(
        AD_PREFIX.len()
            + transcript.len()
            + 16
            + sender.key.len()
            + recipient.key.len()
            + sender_eph.len()
            + recipient_eph.len(),
    );
    ad.extend_from_slice(AD_PREFIX);
    ad.extend_from_slice(transcript);
    for k in [&sender.key, &recipient.key] {
        ad.extend_from_slice(&(k.len() as u64).to_be_bytes());
        ad.extend_from_slice(k);
    }
    ad.extend_from_slice(sender_eph);
    ad.extend_from_slice(recipient_eph);
    ad
}

fn context_bytes(ssid: &[u8], idx: usize) -> Vec<u8> {
    let mut c = ssid.to_vec();
    // idx as a minimal big-endian magnitude: empty for 0.
    if idx != 0 {
        let b = (idx as u64).to_be_bytes();
        let off = b.iter().position(|&x| x != 0).unwrap();
        c.extend_from_slice(&b[off..]);
    }
    c
}

fn flatten_points(vs: &[EdwardsPoint]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(vs.len() * 2);
    for p in vs {
        let (x, y) = ed::coords_be(p);
        out.push(x);
        out.push(y);
    }
    out
}

fn unflatten_points(flat: &[Vec<u8>]) -> Option<Vec<EdwardsPoint>> {
    if !flat.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(flat.len() / 2);
    for pair in flat.chunks(2) {
        out.push(ed::eight_inv_eight(&ed::point_from_affine_be(
            &pair[0], &pair[1],
        )?));
    }
    Some(out)
}

fn ec_point(p: &EdwardsPoint) -> EcPointJson {
    ed::point_to_json(p)
}

// --- wire types ------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
struct R1Msg {
    #[serde(rename = "commitment")]
    commitment: B64Bytes,
    #[serde(rename = "eph_pub")]
    eph_pub: B64Bytes,
}

#[derive(Clone, Serialize, Deserialize)]
struct R2Msg1 {
    /// The Shamir share, sealed with `share_aead::seal_share`.
    #[serde(rename = "ciphertext")]
    ciphertext: B64Bytes,
}

#[derive(Clone, Serialize, Deserialize)]
struct R2Msg2 {
    #[serde(rename = "de_commitment")]
    de_commitment: Vec<B64Bytes>,
    #[serde(rename = "schnorr_proof_alpha_x")]
    schnorr_proof_alpha_x: B64Bytes,
    #[serde(rename = "schnorr_proof_alpha_y")]
    schnorr_proof_alpha_y: B64Bytes,
    #[serde(rename = "schnorr_proof_t")]
    schnorr_proof_t: B64Bytes,
    /// The sender's round-1 transcript hash.
    #[serde(rename = "transcript")]
    transcript: B64Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eddsatss::vss::Share;
    use crate::tss::testhub::TestHub;

    fn party_ids(n: usize) -> Vec<PartyId> {
        PartyId::sort(
            (1..=n)
                .map(|i| PartyId::new(i.to_string(), format!("P{i}"), vec![i as u8]))
                .collect(),
            0,
        )
    }

    fn run_keygen(ids: &[PartyId], t: usize) -> Vec<Key> {
        let hub = TestHub::new(ids);
        let parties: Vec<KeygenParty> = (0..ids.len())
            .map(|i| {
                let params = Parameters::new(ids.to_vec(), &ids[i], t, hub.broker(i));
                KeygenParty::new(params).unwrap()
            })
            .collect();
        parties
            .iter()
            .map(|p| p.wait().expect("keygen succeeds"))
            .collect()
    }

    #[test]
    fn keygen_2_of_3_consistent_and_reconstructs() {
        let ids = party_ids(3);
        let keys = run_keygen(&ids, 1);

        for k in &keys {
            k.validate_basic().unwrap();
        }
        // Agreement on the group public key and BigXj.
        for k in &keys[1..] {
            assert_eq!(k.eddsa_pub.coords, keys[0].eddsa_pub.coords);
            for (a, b) in k.big_xj.iter().zip(keys[0].big_xj.iter()) {
                assert_eq!(a.coords, b.coords);
            }
        }
        // Xi shares Lagrange-reconstruct to a secret whose public key is EDDSAPub.
        let shares: Vec<Share> = keys
            .iter()
            .map(|k| Share {
                id: ed::scalar_from_be(k.share_id.as_be_bytes()),
                value: k.xi_scalar(),
            })
            .collect();
        let secret = crate::eddsatss::vss::reconstruct(&shares);
        let pk = ed::mul_base(&secret);
        assert!(ed::eq(&pk, &keys[0].eddsa_pub_point().unwrap()));
    }

    /// Runs keygen over a [`BatchHub`](crate::tss::testhub::BatchHub) with an
    /// in-flight `tamper`, returning every party's result.
    fn run_keygen_tampered(
        ids: &[PartyId],
        t: usize,
        tamper: &crate::tss::testhub::Tamper,
    ) -> Vec<Result<Key, Error>> {
        let hub = crate::tss::testhub::BatchHub::new(ids);
        let parties: Vec<KeygenParty> = (0..ids.len())
            .map(|i| {
                let params = Parameters::new(ids.to_vec(), &ids[i], t, hub.broker(i));
                KeygenParty::new(params).unwrap()
            })
            .collect();
        let mut out: Vec<Option<Result<Key, Error>>> = parties.iter().map(|_| None).collect();
        while out.iter().any(Option::is_none) {
            if hub.flush(Some(tamper)) == 0 {
                break;
            }
            for (o, p) in out.iter_mut().zip(&parties) {
                if o.is_none() {
                    *o = p.try_result();
                }
            }
        }
        out.into_iter()
            .map(|o| o.unwrap_or_else(|| Err(Error::Validation("stalled".into()))))
            .collect()
    }

    /// Party 0 shows party 2 a different round-1 commitment than everyone else
    /// (the unicast "broadcast" equivocation). Party 1 received nothing
    /// tampered, yet must abort because party 2's round-1 view differs.
    #[test]
    fn keygen_round1_equivocation_is_detected() {
        let ids = party_ids(3);
        let tamper = |from: usize, to: usize, m: &mut Message| {
            if from == 0 && to == 2 && m.typ == TYPE_R1 {
                crate::eddsatss::rewrite_msg::<R1Msg>(m, |r1| r1.commitment.0[0] ^= 1);
            }
        };
        let res = run_keygen_tampered(&ids, 1, &tamper);
        match &res[1] {
            Err(e) => assert!(format!("{e}").contains("transcript mismatch"), "{e}"),
            Ok(_) => panic!("honest party 1 accepted an equivocated keygen"),
        }
        assert!(res[2].is_err());
    }

    /// Audit finding ED-1: party 0 shows party 2 its round-1 commitment and
    /// round-2 decommitment zero-padded. Both still open to the same values,
    /// so this is not equivocation and must not split the transcript.
    #[test]
    fn keygen_zero_padded_commitment_is_not_equivocation() {
        let ids = party_ids(3);
        let pad = |b: &mut Vec<u8>| b.insert(0, 0);
        let tamper = move |from: usize, to: usize, m: &mut Message| {
            if from == 0 && to == 2 && m.typ == TYPE_R1 {
                crate::eddsatss::rewrite_msg::<R1Msg>(m, |r1| pad(&mut r1.commitment.0));
            }
            if from == 0 && to == 2 && m.typ == TYPE_R2_2 {
                crate::eddsatss::rewrite_msg::<R2Msg2>(m, |r2| {
                    r2.de_commitment.iter_mut().for_each(|d| pad(&mut d.0))
                });
            }
        };
        let keys: Vec<Key> = run_keygen_tampered(&ids, 1, &tamper)
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        for k in &keys[1..] {
            assert_eq!(k.eddsa_pub.coords, keys[0].eddsa_pub.coords);
        }
    }

    /// A sealed share rewritten in flight fails the AEAD tag.
    #[test]
    fn keygen_tampered_sealed_share_is_rejected() {
        let ids = party_ids(3);
        let tamper = |from: usize, to: usize, m: &mut Message| {
            if from == 0 && to == 1 && m.typ == TYPE_R2_1 {
                crate::eddsatss::rewrite_msg::<R2Msg1>(m, |r| r.ciphertext.0[14] ^= 1);
            }
        };
        let res = run_keygen_tampered(&ids, 1, &tamper);
        match &res[1] {
            Err(e) => assert!(format!("{e}").contains("open share"), "{e}"),
            Ok(_) => panic!("tampered share accepted"),
        }
    }

    /// The round-2 unicast carries a sealed envelope, never the bare share.
    #[test]
    fn keygen_share_is_not_sent_in_plaintext() {
        let ids = party_ids(3);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let tamper = move |_: usize, _: usize, m: &mut Message| {
            if m.typ == TYPE_R2_1 {
                let r: R2Msg1 = m.decode().unwrap();
                sink.lock().unwrap().push(r.ciphertext.0);
            }
        };
        let keys: Vec<Key> = run_keygen_tampered(&ids, 1, &tamper)
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 6);
        for ct in seen.iter() {
            // nonce(12) || ciphertext || tag(16).
            assert!(ct.len() > aead::SEAL_OVERHEAD_BYTES);
        }
        for k in &keys {
            k.validate_basic().unwrap();
        }
    }
}
