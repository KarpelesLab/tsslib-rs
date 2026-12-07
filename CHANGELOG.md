# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.20](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.19...v0.2.20) - 2026-12-07

### Added

- *(hybrid_envelope)* experimental post-quantum hybrid share envelope (X25519 + X-Wing/ML-KEM-768) behind the new opt-in `hybrid-envelope` feature; a separate system not used by any protocol, existing envelopes and wire formats are unchanged

## [0.2.19](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.18...v0.2.19) - 2026-12-07

### Added

- *(frost)* seed-based share recovery (seeded keygen, descriptors)
- *(frosted448tss)* FROST(Ed448, SHAKE256) threshold signatures

### Fixed

- *(tss)* build with serde_json 1.0.157

## [0.2.18](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.17...v0.2.18) - 2026-12-04

### Fixed

- *(frosttss)* validate keys and reject under-sized committees
- *(frosttss)* hedge the Schnorr PoK prover nonce
- *(frost)* wipe secret-share copies in hedged nonce derivation
- *(dklstss)* wipe base-OT and OT-extension secrets after use
- *(frostsecp256k1tss)* hedge the keygen/resharing PoK nonce
- *(frostristretto255tss)* hedge the Schnorr PoK nonce
- *(frostsecp256k1tss)* wipe share bytes and hash buffers in nonce derivation
- *(eddsatss)* canonicalize opened commitments before binding them in digests
- *(dklstss)* name both dealer and echoer on a peer echo mismatch
- *(ecdsatss)* invert Paillier L(Γ^λ) in constant time

## [0.2.17](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.16...v0.2.17) - 2026-10-31

### Fixed

- *(frost)* keep compute_binding_factors' signature; add the RFC form separately
- *(mldsatss)* confirm the whole DKG transcript in round 3
- *(mldsatss)* seal DKG secret shares and wipe DKG plaintext buffers
- *(mldsatss)* wipe signing and hyperball secret intermediates
- *(mldsatss)* verify threshold signatures under FIPS 204 before returning them
- *(mldsatss)* validate ThresholdParams44, branch-free hyperball reductions, fix stale docs
- *(frostristretto255tss)* validate keys on load, reject bad ids and oversized Xi
- *(frostristretto255tss,frostsecp256k1tss)* wipe secret copies
- *(frostristretto255tss)* reject identity nonce commitments and PoK R
- *(frostristretto255tss)* bind round-1 transcript into keygen share AD
- *(frostsecp256k1tss)* bind round-1 transcript into keygen share AD
- *(frostristretto255tss)* detect old-dealer equivocation in resharing
- *(frostsecp256k1tss)* detect old-dealer equivocation in resharing
- *(eddsatss)* reshare digest ACK, sealed shares, wipe retired share
- *(eddsatss)* seal keygen shares and bind the round-1 transcript
- *(eddsatss)* require canonical affine coordinates; bound keygen decommitment
- *(eddsatss)* reject Ks/BigXj length mismatch instead of panicking
- *(frost)* include the group public key in FROST binding factors
- *(frosttss)* confirm a resharing view digest in the round-4 ACK
- *(frosttss)* seal resharing round-3 sub-shares
- *(frosttss)* reject oversize and non-canonical key/point integers
- *(frosttss)* bind keygen round-1 transcript into share AEAD
- *(ecdsatss)* wipe Key secrets on drop
- *(ecdsatss)* constant-time modexp for secret exponents
- *(ecdsatss)* reject reused ring-Pedersen h1/h2 in keygen round 2
- *(ecdsatss)* sanity-check saved peer Paillier/ring-Pedersen params before signing
- *(ecdsatss)* bound peer-supplied proof exponents
- *(ecdsatss)* bound the Paillier proof challenge-generation loop
- *(dklstss)* pad OT-extension choice bits so the KOS check hides the secret (CRITICAL)
- *(dklstss)* reject oversized integers when loading a key
- *(dklstss)* wipe received VSS shares after use
- *(dklstss)* tighten Key::validate_basic
- *(dklstss)* validate thresholds before dealing in broker keygen/reshare
- *(wire)* cap serde size hints so counts can't force preallocation
- *(vecmap)* decode maps in O(n log n) instead of O(n²)

### Other

- *(frost)* pin that the last dealer cannot choose the key (n <= 2t)
- state which protocols catch equivocation and need a confidential transport
- drop the zeroize dependency for purecrypto::zeroize
- allow test-only VecMap helpers no longer used by mldsatss
- *(tss)* note Parameters don't validate and PartyId Eq/Ord differ

## [0.2.16](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.15...v0.2.16) - 2026-10-18

### Other

- raise MSRV to 1.95 to match purecrypto 0.10.1
- update purecrypto to 0.10

## [0.2.15](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.14...v0.2.15) - 2026-10-05

### Fixed

- *(dklstss)* prove knowledge of each dealer's constant term (n <= 2t keygen)
- *(wire)* make serde error text optional (error-messages feature)

## [0.2.14](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.13...v0.2.14) - 2026-10-04

### Other

- *(dklstss)* send signing round 2 with the round-1 echo (one round fewer)
- *(dklstss)* send keygen base-OT responses with the echo (one round fewer)

## [0.2.13](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.12...v0.2.13) - 2026-10-04

### Other

- mark public Error enums #[non_exhaustive]
- add PairSetupParty to rebuild one pair's OT state
- split key core from pairwise OT state; signing names missing pairs

## [0.2.12](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.11...v0.2.12) - 2026-10-03

### Added

- compact streaming binary encoding for keys and messages

### Other

- trim stack, CPU and dependencies for embedded builds

## [0.2.11](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.10...v0.2.11) - 2026-10-02

### Added

- *(frostsecp256k1tss)* FROST threshold signing for Bitcoin Taproot

### Fixed

- *(frost)* let an imported 1-of-1 key be the old committee in a reshare

### Other

- drop references to the Go tss-lib; tsslib is its own library

## [0.2.10](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.9...v0.2.10) - 2026-10-01

### Added

- *(rng)* take a purecrypto RNG in set_entropy_source

### Other

- replace internal per-party BTreeMaps with a sorted-Vec map

## [0.2.9](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.8...v0.2.9) - 2026-10-01

### Added

- make the crate no_std (alloc-only), with std as a default feature

## [0.2.8](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.7...v0.2.8) - 2026-09-18

### Fixed

- *(ecdsatss)* reject reused ring-Pedersen h1/h2 in resharing
- wipe secret byte copies the Go code wipes
- *(dklstss)* name the peer on signing failures; stop over-claiming Mul-then-check
- *(mldsatss)* DKG rogue-key attack, share spoofing, signer-set panics
- panics reachable from peer input and mis-indexed committees
- resharing hangs for a party in both committees (eddsatss, ecdsatss, dklstss)
- port vss.CheckIndexes to eddsatss, ecdsatss and dklstss resharing
- *(frost)* resharing with a party in both committees
- *(frost)* reject zero / duplicate identifiers mod L before sharing
- make every protocol feature build on its own

### Other

- *(dklstss)* document the keygen rogue-key limitation for n <= 2t
- raise MSRV to 1.89 to match purecrypto 0.9
- list the legacy GG18 modules in the crate table, fix README version
- use as_chunks for constant-size chunking (clippy 1.98)
- *(deps)* update purecrypto to 0.9

## [0.2.7](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.6...v0.2.7) - 2026-07-27

### Added

- caller-selected hash + frozen test vectors for key images
- threshold key images for frosttss and dklstss

### Other

- clear clippy warnings unlocked by the 1.88 MSRV
- restore trailing newlines in ceremony party modules

## [0.2.6](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.5...v0.2.6) - 2026-07-27

### Added

- add non-blocking try_result() to all ceremony party types

## [0.2.5](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.4...v0.2.5) - 2026-07-09

### Other

- add SigningParty::new_with_kdd for additive child-key signing
- add SigningParty::new_with_kdd for BIP32 child-key signing

## [0.2.4](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.3...v0.2.4) - 2026-07-09

### Other

- transparently subset the old-committee key in resharing
- transparently subset the key in SigningParty::new
- add Key::subset_for_parties and public_key

## [0.2.3](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.2...v0.2.3) - 2026-06-19

### Fixed

- fix CI: rustfmt + rustdoc private-intra-doc-link errors

### Other

- append Go's #<attempt_id> suffix to round message types
- match Go's echo digest tags in CheckedSigningParty
- add broker-driven CheckedSigningParty + selective-failure negative test
- add synchronous sign_checked / sign_checked_with_tweak
- port opt-in Mul-then-check (CheckedAliceStep2) from Go
- use constant-time modexp for secret exponents
- document plaintext resharing shares require broker confidentiality
- document missing piMul check / selective-failure abort risk
- zeroize secret share and OT seed material on demand
- bounds-check party index in prepare_wi (audit finding 2)
- wipe transient share byte copies in keygen/resharing (audit finding 1)
- zeroize secret share Xi on Key drop (audit finding 1)
- harden parse_secrets length handling
- enforce minimum peer modulus bit length (Go parity)
- reject U-less ProofBob in MtA "with check" verification
- sample signing nonces in [1, q) like Go's GetRandomPositiveInt
- validate per-party round-3 responses before combine
- best-effort zeroization of key/keygen secret material
- zeroize raw X25519 shared secret in share AEAD
- cap decimal_to_be input length to prevent save-data DoS

## [0.2.2](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.1...v0.2.2) - 2026-06-11

### Other

- Go↔Rust save-data round-trip test
- Go byte-compatible save format (Save/Load v4)
- eddsatss P-final: public API, README, interop coverage
- eddsatss P3: resharing (5 rounds) + legacy key import
- eddsatss P2: signing (3 rounds) → standard Ed25519 signature
- eddsatss P1: keygen (3 rounds) + supporting modules
- eddsatss P0: scaffold + key save-data format (Go-compatible)

## [0.2.1](https://github.com/KarpelesLab/tsslib-rs/compare/v0.2.0...v0.2.1) - 2026-06-11

### Other

- use RELEASE_PLZ_TOKEN for release-plz instead of GITHUB_TOKEN
- Go/Rust interop workflow for ecdsatss (GG18) ([#3](https://github.com/KarpelesLab/tsslib-rs/pull/3))
- ecdsatss public API re-exports, docs, README
- GG18 resharing (5 rounds) + legacy key import
- GG18 signing (9 rounds) → standard ECDSA
- GG18 keygen 4-round state machine + supporting modules
- ecdsatss P4a: GG18 key save-data format (Go-compatible, migration linchpin)
- ecdsatss P3: MtA (multiplicative-to-additive) + range proofs
- ecdsatss P2b/c: facproof + modproof (GG18 ZK proofs complete)
- ecdsatss P2a: DLN proof (dlog over safe-prime product)
- ecdsatss P1: Paillier cryptosystem + GG18 key-correctness proof
- ecdsatss P0: scaffold + bn big-int helpers + Go fixture harness

## [0.2.0](https://github.com/KarpelesLab/tsslib-rs/compare/v0.1.0...v0.2.0) - 2026-06-10

### Other

- README — mldsatss broker sign + DKG, dklstss presign
- dealerless distributed key generation (DkgParty44, experimental)
- broker-driven threshold signing (SigningParty44)
- add presign + sign_with_presign (offline/online split)
- update README — all four protocols implemented
- implement threshold ML-DSA-44 signing — 4th protocol complete
- add 23-bit full-range polynomial packing (pack_polyq)
- broker-driven proactive refresh (RefreshParty)
- broker-driven distributed resharing (ResharingParty)
- broker-driven distributed signing (SigningParty)
- broker-driven distributed keygen + echo-broadcast layer
- trusted-dealer keygen for threshold ML-DSA-44
- bump purecrypto to v0.6.1 — unblocks mldsatss
- resharing + proactive refresh (synchronous)
- Key save/load (JSON persistence)
- BIP32 HD derivation + key import
- working DKLs23 threshold ECDSA (keygen + signing)
- OLE / Gilboa multiply-to-additive (ΠMul)
- SoftSpoken/KOS OT extension (otext)
- secp256k1 group + Schnorr PoK + Chou-Orlandi base-OT
- resharing — completes the protocol
- keygen (Pedersen DKG) + Schnorr PoK
- ciphersuite + Key + signing
- resharing (old->new committee, key-preserving)
- HD derivation (BIP32 non-hardened) + key import
- FROST Pedersen DKG (keygen) with encrypted shares
- two-round FROST(Ed25519) signing + broker plumbing
- Go-compatible Key + SignatureData
- shared FROST core (RFC 9591) generic over the group
- bump purecrypto to v0.5.1 + serde_json arbitrary_precision
- wire up purecrypto (git) with per-protocol feature mapping
