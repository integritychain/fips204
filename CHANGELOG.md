# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.5.2 (2026-12-20)

Security release. No API change, and results are unchanged.

### Security
- On some targets the compiler turned sign masks on secret coefficients, and the absolute values taken in bit packing, into branches: Cortex-M0, M0+ and M23, big-endian PowerPC, s390x, RISC-V, i586, and Cortex-M3 and M4 with rustc 1.85 or 1.90 at opt-level `s` or `z`. Signing was affected on all of them, and on some also private-key serialization, `get_public_key` and key generation; the advisory lists which. The masks are now hidden from the optimizer with `core::hint::black_box`, which is a hint and not a guarantee, and bit packing no longer takes an absolute value. On 32-bit PowerPC the comparison that sets each hint bit in signing was also a branch, and is hidden the same way. None of these branches remains on any of those targets at opt-level 3, `s` or `z`, with rustc 1.85 and 1.100, and with rustc 1.90 on the Cortex-M and 32-bit RISC-V targets. Thanks to @ThePatrickStar. (GHSA-p9j3-gfcv-m6fg)

## 0.5.1 (2026-12-13)

Security release. No API change. Results are unchanged except on inputs that overflowed, and none is known.

### Security
- Verifying a crafted public key and signature, or calling `get_public_key` on a crafted private key, could in principle overflow a 32-bit sum: a panic with overflow checks on (debug builds, or `overflow-checks = true`), otherwise a result that may differ from FIPS 204. No such input is known. The inverse NTT now reduces its inputs. Thanks to @AevumBond, @radawson and @1benwheeler. (GHSA-qm6h-6xvj-x26r)
- In release builds with `overflow-checks = true`, signing compiled to branches on secret coefficients: on their sign in the norm check and, on some targets, on a corner case of `Decompose` and on the sign masks of the reductions. The code is rewritten, and none of these branches remains on x86_64 or aarch64 with rustc 1.85 and 1.100. Thanks to @radawson. (GHSA-76g4-mq38-7mcv)

### Changed
- Private-key serialization and `get_public_key` center coefficients with masks.
- The reduction helpers and signing use wrapping arithmetic, so signing is faster with overflow checks on. In default builds signing is about 3–4% slower, because the inverse NTT reduces every input and the norm uses masks.
- `LICENSE-MIT` names the correct copyright holder, and the Python package metadata uses an SPDX license expression. Thanks to @dkg.

## 0.5.0 (2026-10-23)

### Migration from 0.4.x
- MSRV is 1.85 (was 1.70).
- `Ph` is removed. `try_hash_sign`, `try_hash_sign_with_rng`, `try_hash_sign_with_seed` and `hash_verify` take a digest and a DER-encoded OID (see `pre_hash`) instead of the message. A digest of the wrong length for a `pre_hash` OID (SHAKE128: 32 bytes, SHAKE256: 64), a digest over 1024 bytes, or a malformed OID is an error on sign and `false` on verify.
- `KG` no longer implements `Zeroize` or `ZeroizeOnDrop`.

### Added
- `libfips204` (crate `fips204-ffi`): a C library and Python bindings for ML-DSA and HashML-DSA. Thanks to @dkg.
- `pre_hash`: DER-encoded OIDs of the pre-hash functions, for `try_hash_sign` and `hash_verify`.

### Changed
- `Verifier::verify`, `Verifier::hash_verify` and `Signer::get_public_key` are `#[must_use]`.
- Key generation and signing zeroize their randomness and secret intermediate values, best effort: copies of keys that are moved or passed by value can remain on the stack.
- Building the crate itself, as distributions do, no longer fails on new compiler warnings or with no parameter-set feature.

### Removed
- Deprecated `_internal_sign` and `_internal_verify`. Test hooks are behind the `acvp-internal` feature, which is not for applications.

### Fixed
- Signing returns an error after 814 attempts (FIPS 204 Appendix C) instead of looping forever on a malformed private key.
- `PrivateKey::try_from_bytes` rejects a key whose s1 or s2 has a coefficient outside [−η, η].

## 0.4.6 (2024-12-21)

- Added support deterministic signatures via `_seed`
- Trivial typo on signature return error doc

## 0.4.5 (2024-11-08)

- Bug fix in Hash-ML-DSA - thank you @codespree
- Two new fuzzers with tons of new coverage: fuzz_sign and fuzz_verify

## 0.4.4 (2024-10-29)

- Significant shrink of required stack size
- Internal-only refactoring, clean-up and polishing

## 0.4.3 (2024-10-16)

- Adapted ExpandedPrivateKey into PrivateKey and ExpandedPublicKey into PublicKey, removed the former(s)
- Internal revision to align comments with released spec; added try_hash_sign (using OS rng)
- Revisit/revise supporting benchmarks, embedded target, dudect, fuzz and wasm functionality 
- Fixed a bug in verify relating to non-empty contexts; asserts on all doctests

## 0.4.2 (2024-10-05)

- Fixed size of SHAKE128 digest in `hash_message()` 
- Added sk.get_public_key()


## 0.4.1 (2024-09-30)

- Now exports the pre-hash function enum


## 0.4.0 (2024-09-29)

- Now aligned with **released** FIPS 204 including hash sig/verif and keygen with seed.


## 0.2.2 (2024-08-02)

- Bug fix to debug_assert in `power2round` and t_not_reduced in `keygen`; thank you @skilo-sh !! 


## 0.2.1 (2024-06-19)

- Internal revision based on review 2 feedback
- API: try_verify() -> verify() change to prevent usage mistakes


## 0.2.0 (2024-05-25)

- Reworked for constant-time key generation and signature. 
  This necessitated adapting the primary API (removing suffixes).
- Significant internal refinement and increased performance.


## 0.1.2 (2024-05-06)

- Significant internal refinement and increased performance.


## 0.1.1 (2024-03-08)

- Extensive internal refinement.
- Rework of expanded keys (in place of precomputes).
- Benchmarking, constant time checks, embedded sample, fuzz testing, wasm example.


## 0.1.0 (2024-01-01)

- Initial release
