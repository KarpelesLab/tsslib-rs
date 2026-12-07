//! Two-round FROST(Ed448) signing (RFC 9591 §5), broker-driven.
//!
//! Every partial signature is verified against the signer's verification
//! share, and the aggregate is checked with the stock RFC 8032 Ed448
//! verifier before it is returned.

use super::Error;
use super::key::Key;
use super::signature::SignatureData;
use super::suite::{
    EdwardsPoint, NonceCommitment, Scalar, compute_binding_factors, compute_group_challenge,
    compute_group_commitment, decode_point, decode_scalar, ed448_verify, encode_point,
    encode_scalar, is_identity, lagrange_coefficient, mul_base, nonce_generate_labeled, point_eq,
    strip,
};
use super::vss;
use crate::prelude::*;
use crate::rng::SystemRng;
use crate::sync::{Mutex, Receiver, Sender, channel};
use crate::tss::expect::JsonExpect;
use crate::tss::{Message, Parameters, PartyId, decode, encode};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use purecrypto::rng::RngCore;
use purecrypto::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};

const ROUND1_TYPE: &str = "frost:ed448:sign:v1:round1";
const ROUND2_TYPE: &str = "frost:ed448:sign:v1:round2";
const HIDING_LABEL: &[u8] = b"hiding";
const BINDING_LABEL: &[u8] = b"binding";

#[derive(Serialize, Deserialize)]
struct SignRound1Msg {
    #[serde(rename = "hiding", with = "crate::tss::b64::vec")]
    hiding: Vec<u8>,
    #[serde(rename = "binding", with = "crate::tss::b64::vec")]
    binding: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct SignRound2Msg {
    #[serde(rename = "z", with = "crate::tss::b64::vec")]
    z: Vec<u8>,
}

/// A running FROST(Ed448) signing session. Construct with
/// [`Key::new_signing`]; retrieve the result with [`Signing::wait`] or
/// [`Signing::try_result`].
pub struct Signing {
    result_rx: Receiver<Result<SignatureData, Error>>,
    _shared: Arc<Shared>,
}

struct Shared {
    params: Parameters,
    key: Key,
    msg: Vec<u8>,
    nonces: Mutex<Option<Nonces>>,
    result_tx: Mutex<Option<Sender<Result<SignatureData, Error>>>>,
}

/// The signing nonces; `Scalar` wipes itself on drop.
struct Nonces {
    di: Scalar,
    ei: Scalar,
    big_d: EdwardsPoint,
    big_e: EdwardsPoint,
}

/// What round 2 hands to the aggregation step.
struct Round2Out {
    commitments: Vec<NonceCommitment>,
    binding_factors: BTreeMap<Vec<u8>, Scalar>,
    r: EdwardsPoint,
    c: Scalar,
    zi: Scalar,
}

impl Key {
    /// Starts a FROST(Ed448) signing session over `msg`. The key is
    /// reindexed to the signing committee, which must have at least
    /// `threshold + 1` members.
    pub fn new_signing(&self, msg: Vec<u8>, params: Parameters) -> Result<Signing, Error> {
        let ids: Vec<Vec<u8>> = params.parties().iter().map(|p| p.key.clone()).collect();
        vss::check_indexes(params.threshold(), &ids)
            .map_err(|e| Error::Validation(format!("signing committee: {e}")))?;
        let subset = self.subset_for_parties(params.parties())?;
        let (tx, rx) = channel();
        let shared = Arc::new(Shared {
            params,
            key: subset,
            msg,
            nonces: Mutex::new(None),
            result_tx: Mutex::new(Some(tx)),
        });
        shared.round1();
        Ok(Signing {
            result_rx: rx,
            _shared: shared,
        })
    }
}

impl Signing {
    /// Non-blocking peek at the ceremony result: `Some(_)` once the result (or
    /// error) is ready, `None` while rounds are still pending. Unlike [`wait`](Self::wait)
    /// it never blocks, so a single-threaded async driver (e.g. wasm/browser) can
    /// poll it after feeding each inbound message.
    pub fn try_result(&self) -> Option<Result<SignatureData, Error>> {
        self.result_rx.try_recv().ok()
    }

    /// Blocks until signing completes, returning the signature or first error.
    #[cfg(any(feature = "std", test))]
    pub fn wait(&self) -> Result<SignatureData, Error> {
        match self.result_rx.recv() {
            Ok(r) => r,
            Err(_) => Err(Error::Validation("signing dropped without result".into())),
        }
    }
}

impl Shared {
    fn deliver(&self, r: Result<SignatureData, Error>) {
        if let Some(tx) = self.result_tx.lock().take() {
            tx.send(r);
        }
    }

    fn round1(self: &Arc<Self>) {
        let mut rng = SystemRng;
        let mut rand = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *rand);
        let di = nonce_generate_labeled(&rand, &self.key.xi, HIDING_LABEL);
        rng.fill_bytes(&mut *rand);
        let ei = nonce_generate_labeled(&rand, &self.key.xi, BINDING_LABEL);
        let big_d = mul_base(&di);
        let big_e = mul_base(&ei);
        let r1 = SignRound1Msg {
            hiding: encode_point(&big_d).to_vec(),
            binding: encode_point(&big_e).to_vec(),
        };
        *self.nonces.lock() = Some(Nonces {
            di,
            ei,
            big_d,
            big_e,
        });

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
        let out = match self.sign_share(others, &r1msgs) {
            Ok(v) => v,
            Err(e) => return self.deliver(Err(e)),
        };
        let r2 = SignRound2Msg {
            z: encode_scalar(&out.zi).to_vec(),
        };
        if let Err(e) = self.broadcast(ROUND2_TYPE, &r2) {
            return self.deliver(Err(e));
        }

        let me = Arc::clone(self);
        let others_owned = others.to_vec();
        let expect = JsonExpect::new(
            ROUND2_TYPE,
            others_owned.clone(),
            Box::new(move |msgs| {
                let r = me.aggregate(&others_owned, out, &msgs);
                me.deliver(r);
            }),
        );
        self.params.broker().connect(ROUND2_TYPE, Arc::new(expect));
    }

    /// Collects the nonce commitments and computes this signer's share
    /// `z_i = d_i + e_i·ρ_i + λ_i·s_i·c`. The nonces are consumed: a
    /// session signs at most once.
    fn sign_share(&self, others: &[PartyId], r1msgs: &[Message]) -> Result<Round2Out, Error> {
        let nonces = self
            .nonces
            .lock()
            .take()
            .ok_or_else(|| Error::Validation("round2 without round1 nonces".into()))?;
        let me_id = self.params.party_id().key.clone();

        let mut commitments = Vec::with_capacity(others.len() + 1);
        commitments.push(NonceCommitment {
            identifier: me_id.clone(),
            hiding: nonces.big_d,
            binding: nonces.big_e,
        });
        for (pid, msg) in others.iter().zip(r1msgs) {
            let r1: SignRound1Msg = decode(msg)?;
            let (Some(hiding), Some(binding)) =
                (nonce_commitment(&r1.hiding), nonce_commitment(&r1.binding))
            else {
                return Err(Error::Validation(format!(
                    "party {pid} sent an invalid nonce commitment"
                )));
            };
            commitments.push(NonceCommitment {
                identifier: pid.key.clone(),
                hiding,
                binding,
            });
        }

        let gpk = &self.key.group_public_key;
        let binding_factors = compute_binding_factors(gpk, &self.msg, &commitments);
        let r = compute_group_commitment(&commitments, &binding_factors)
            .ok_or_else(|| Error::Validation("failed to compute group commitment".into()))?;
        let c = compute_group_challenge(&r, gpk, &self.msg);

        let signer_ids: Vec<Vec<u8>> = commitments.iter().map(|cm| cm.identifier.clone()).collect();
        let lambda_i = lagrange_coefficient(&me_id, &signer_ids)
            .ok_or_else(|| Error::Validation("duplicate signer identifier".into()))?;
        let rho_i = &binding_factors[strip(&me_id)];
        let zi = nonces
            .di
            .add(&nonces.ei.mul(rho_i))
            .add(&lambda_i.mul(&self.key.xi).mul(&c));
        Ok(Round2Out {
            commitments,
            binding_factors,
            r,
            c,
            zi,
        })
    }

    /// Verifies every peer's share `z_j·G == D_j + ρ_j·E_j + λ_j·c·Y_j`,
    /// sums them, and checks the result as an Ed448 signature.
    fn aggregate(
        &self,
        others: &[PartyId],
        out: Round2Out,
        r2msgs: &[Message],
    ) -> Result<SignatureData, Error> {
        let signer_ids: Vec<Vec<u8>> = out
            .commitments
            .iter()
            .map(|cm| cm.identifier.clone())
            .collect();
        let mut z = out.zi.clone();
        for (n, pid) in others.iter().enumerate() {
            let cm = &out.commitments[n + 1];
            let r2: SignRound2Msg = decode(&r2msgs[n])?;
            let zj = decode_scalar(&r2.z)
                .ok_or_else(|| Error::Validation(format!("party {pid} sent invalid z")))?;
            let idx = self
                .key
                .ks
                .iter()
                .position(|k| strip(k.as_be_bytes()) == strip(&pid.key))
                .ok_or_else(|| {
                    Error::Validation(format!("missing verification share for {pid}"))
                })?;
            let yj = &self.key.big_xj[idx];
            let rho_j = &out.binding_factors[strip(&cm.identifier)];
            let lambda_j = lagrange_coefficient(&cm.identifier, &signer_ids)
                .ok_or_else(|| Error::Validation("duplicate signer identifier".into()))?;
            let rhs = cm
                .hiding
                .add(&cm.binding.mul(rho_j))
                .add(&yj.mul(&out.c.mul(&lambda_j)));
            if !point_eq(&mul_base(&zj), &rhs) {
                return Err(Error::Validation(format!(
                    "partial signature from {pid} failed verification"
                )));
            }
            z = z.add(&zj);
        }

        let sig = SignatureData::new(
            encode_point(&out.r).to_vec(),
            encode_scalar(&z).to_vec(),
            self.msg.clone(),
        );
        if !ed448_verify(&self.key.group_public_key, &self.msg, &sig.signature) {
            return Err(Error::Validation(
                "aggregated signature failed Ed448 verification".into(),
            ));
        }
        Ok(sig)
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
}

/// Decodes a peer's nonce commitment, rejecting the identity (RFC 9591
/// §4.1: commitments must be non-identity elements).
fn nonce_commitment(b: &[u8]) -> Option<EdwardsPoint> {
    decode_point(b).filter(|p| !is_identity(p))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::frosted448tss::keygen::tests::{party_ids, run_keygen};
    use crate::frosted448tss::suite::{generator, identity};
    use crate::tss::testhub::TestHub;

    #[test]
    fn nonce_commitment_rejects_identity() {
        assert!(nonce_commitment(&encode_point(&identity())).is_none());
        assert!(nonce_commitment(&encode_point(&generator())).is_some());
    }

    fn sign(keys: &[Key], committee: &[PartyId], t: usize, msg: &[u8]) -> Vec<SignatureData> {
        let hub = TestHub::new(committee);
        let sessions: Vec<Signing> = committee
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let key = keys
                    .iter()
                    .find(|k| k.share_id.as_be_bytes() == strip(&p.key))
                    .unwrap();
                let params = Parameters::new(committee.to_vec(), p, t, hub.broker(i));
                key.new_signing(msg.to_vec(), params).unwrap()
            })
            .collect();
        sessions
            .iter()
            .map(|s| s.wait().expect("signing succeeds"))
            .collect()
    }

    /// The aggregate signature `committee` produces over `msg`.
    pub(crate) fn sign_with(keys: &[Key], committee: &[PartyId], t: usize, msg: &[u8]) -> Vec<u8> {
        sign(keys, committee, t, msg).swap_remove(0).signature
    }

    /// The aggregate is a standard Ed448 signature: purecrypto's RFC 8032
    /// verifier accepts it under the group key, for any qualifying
    /// committee.
    #[test]
    fn keygen_then_sign_verifies_as_ed448() {
        use purecrypto::ec::{Ed448PublicKey, Ed448Signature};
        let ids = party_ids(&[1, 2, 3, 4, 5]);
        let t = 2;
        let keys = run_keygen(&ids, t);
        let pk = Ed448PublicKey::from_bytes(keys[0].public_key_bytes());
        for committee in [&ids[..3], &ids[2..], &ids[..]] {
            let msg = b"FROST(Ed448, SHAKE256)";
            let sigs = sign(&keys, committee, t, msg);
            for s in &sigs {
                assert_eq!(s.signature, sigs[0].signature, "all signers agree");
                assert_eq!(s.signature.len(), 114);
            }
            let sig = Ed448Signature::from_bytes(sigs[0].signature.as_slice().try_into().unwrap());
            pk.verify(msg, &sig).unwrap();
            assert!(pk.verify(b"other", &sig).is_err());
            // Pure Ed448 only: a non-empty context must not verify.
            assert!(pk.verify_ctx(msg, &sig, b"ctx").is_err());
        }
    }

    #[test]
    fn committee_below_threshold_is_refused() {
        let ids = party_ids(&[1, 2, 3]);
        let keys = run_keygen(&ids, 1);
        let committee = ids[..1].to_vec();
        let hub = TestHub::new(&committee);
        let params = Parameters::new(committee.clone(), &committee[0], 1, hub.broker(0));
        assert!(keys[0].new_signing(b"m".to_vec(), params).is_err());
    }

    /// A signer that sends a wrong share is caught by partial-signature
    /// verification, not just the final Ed448 check.
    #[test]
    fn bad_partial_signature_is_attributed() {
        use crate::tss::testhub::BatchHub;
        let ids = party_ids(&[1, 2, 3]);
        let keys = run_keygen(&ids, 1);
        let committee = ids[..2].to_vec();
        let hub = BatchHub::new(&committee);
        let sessions: Vec<Signing> = (0..2)
            .map(|i| {
                let params = Parameters::new(committee.clone(), &committee[i], 1, hub.broker(i));
                keys[i].new_signing(b"m".to_vec(), params).unwrap()
            })
            .collect();
        let tamper = |from: usize, _to: usize, msg: &mut Message| {
            if from != 0 || msg.typ != ROUND2_TYPE {
                return;
            }
            let mut r2: SignRound2Msg = decode(msg).unwrap();
            let z = decode_scalar(&r2.z).unwrap().add(&Scalar::ONE);
            r2.z = encode_scalar(&z).to_vec();
            *msg = encode(
                msg.format(),
                &msg.typ,
                &r2,
                msg.from.clone(),
                msg.to.clone(),
            )
            .unwrap();
        };
        while hub.flush(Some(&tamper)) > 0 {}
        let err = sessions[1]
            .try_result()
            .expect("finished")
            .expect_err("refused");
        assert!(err.to_string().contains("partial signature"), "{err}");
    }
}
