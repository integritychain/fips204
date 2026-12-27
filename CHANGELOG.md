# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.6.0 (unreleased)

Breaking and hardening release. Keys, signatures and verification results are unchanged for every input that is still accepted.

### Migration from 0.5.x
- `SerDes::try_from_bytes` takes the key bytes by reference: `PrivateKey::try_from_bytes(&bytes)`. The argument is a `&[u8; SK_LEN]` or `&[u8; PK_LEN]`; a slice converts with `<&[u8; SK_LEN]>::try_from(slice)`.
- `SerDes::to_bytes(&self)` replaces `into_bytes(self)` and does not consume the key. For a private key it returns `Zeroizing<[u8; SK_LEN]>` (re-exported as `fips204::Zeroizing`), which dereferences to the array and wipes it when dropped; write `*sk.to_bytes()` where a plain array is needed, and wipe that copy yourself. Where a `&[u8]` is expected, pass `&bytes[..]` or `bytes.as_ref()`: for a private key, `&bytes` does not convert. `SerDes` has a new associated type for this return value, `Bytes: AsRef<[u8]>`.
- The traits `KeyGen`, `Signer`, `Verifier` and `SerDes` are sealed: code outside this crate can use them, but cannot implement them.
- `PrivateKey::try_from_bytes` rejects a private key whose parts do not agree: it recomputes `t0` and `tr` from ρ, `s1` and `s2`, and returns an error if they differ from the stored ones. Before, such a key loaded; its signatures could fail to verify, and signing could reach the attempt limit.
- `PublicKey` no longer implements `Zeroize` or `ZeroizeOnDrop`. In a struct that derives either trait, a field holding a public key now needs `#[zeroize(skip)]`.
- The `try_hash_sign` functions and `hash_verify` reject an empty digest.
- Python: `PublicKey` and `PrivateKey` take only `bytes`. Before, they also took a strength level (`PublicKey(44)`) and then held an all-zero key, for which anyone can make a signature that verifies. Use `ML_DSA_44.keygen()` to make a key.
- The C library (`libfips204`, crate `fips204-ffi`) keeps its API, ABI and library name. Its functions that take a private key return `ML_DSA_DESERIALIZATION_ERROR` for one whose parts do not agree; Python raises it when such a key signs, not in `PrivateKey(data)`. For an empty digest, `hash_sign` returns `ML_DSA_SIGN_ERROR` and `hash_verify` returns `ML_DSA_VERIFICATION_FAILURE`.

### Added
- Signing and verifying a message held in several parts, without joining them: `Signer::try_multipart_sign`, `try_multipart_sign_with_rng` and `try_multipart_sign_with_seed`, and `Verifier::multipart_verify`. The signature is the ordinary ML-DSA signature of the parts in order; where one part ends and the next begins is not signed. Thanks to @geraldhmt for the proposal and a reference implementation (#35).
- `PublicKey` implements `Debug` (showing ρ only), `PartialEq` and `Eq`.

### Changed
- `try_from_bytes` no longer copies the encoded key. It took the array by value, which could leave a copy of the caller's private-key bytes on the stack that the crate could not wipe. Thanks to @geraldhmt.
- A call that handles a private key, a seed, a message or a digest overwrites the stack and the registers that it used before it returns, in Rust and in the C library. In a browser and in Node, `try_keygen`, `try_sign`, `try_multipart_sign` and `try_hash_sign` also overwrite the random bytes in the JavaScript buffer that `getrandom` keeps. Before, loading, generating or serializing a private key and `get_public_key` could leave a copy of the key or of parts of it on the stack until later calls overwrote it, and some optimized builds left intermediate values of signing there, from which, with the signature, part of the key can be computed. The new test `tests/wipe.rs` looks at what the calls leave. The README says how to use a key without leaving a copy of your own, and the examples now do so.
- Python: a `Seed` or `PrivateKey` overwrites its memory with zeros when nothing refers to it any more. `sign`, `verify`, `hash_sign` and `hash_verify` no longer copy the message, context, digest and OID; before, each copy stayed in memory until Python's garbage collector ran, which can be thousands of calls later. The `bytes` that a caller passes in or gets back cannot be overwritten.
- A call needs at most 128, 192 and 256 KiB of stack for ML-DSA-44, 65 and 87 in an optimized build. Before, key generation took up to 167, 246 and 358 KiB.
- The hint bit in signing is computed without a comparison, which removes a branch on its value that remained on big-endian 64-bit PowerPC at opt-level 1.
- On Xtensa processors (ESP32, ESP32-S2, ESP32-S3), the Montgomery reduction subtracts only the upper halves of two 64-bit values whose lower halves are equal. Before, optimized builds had a branch there on whether the lower half of a secret product is zero. Other targets compile as before.
- Signing tests z before it computes the norm of r0, so that the time of an attempt that is rejected because of z does not depend on r0. Before, the order of the two tests was up to the compiler.
- Signing gives up after 821 attempts instead of 814. FIPS 204 Appendix C gives 814 as the lowest allowed limit; NIST's list of potential corrections (31 July 2026) gives 821. A valid key needs that many attempts only with negligible probability.
- C library: a message, context, digest or OID length above `PTRDIFF_MAX`, such as `(size_t)-1`, returns `ML_DSA_NULL_PTR_ERROR`, as a null pointer with a nonzero length does; before, it could crash the program. On 32-bit targets this refuses a message of 2 GiB or more.
- The documentation of key generation and signing says that the constant-time claim is at the source level, as the README does.
- The README says more about the limits of that claim. On processors that multiply in a time that depends on the operands (Cortex-M3, ARM7TDMI and ARM920T, some PowerPC cores, and 32-bit RISC-V without the M extension), the operations on a private key are not constant-time. The length of a signing attempt shows which test of FIPS 204 rejected it. Physical attacks, such as power analysis and induced faults, are out of scope, as `SECURITY.md` now says too. The documentation of deterministic signing in Rust, C and Python gives the caution of FIPS 204 (section 3.4).
- The comments in the C header say more. An output must not overlap any other buffer passed to the same call. A received public key or signature is invalid unless its length is exactly the size of its struct, which the caller has to check. A NULL seed means fresh randomness from the OS. `keygen`, `sign`, `hash_sign` and the `_deterministic` functions are inline functions that the library does not export. After an error, an output key or signature is as it was before the call. The header also says how much stack a call needs.
- The documentation of HashML-DSA in C and Python says, as that of `pre_hash` does, how long and how strong a digest has to be to keep the strength of the parameter set; the library does not check this. In all three languages it now says that only the tag and length of an OID that is not listed are checked.
- The Python documentation says that the length of the bytes decides the parameter set of a key.

### Fixed
- With the `dudect` measurement feature on, `dudect_keygen_sign_with_rng` no longer panics in builds with debug assertions.
- Python: the example in the documentation raises an exception if a signature does not verify. Do not check a signature with `assert`, as the example did before: `python -O` removes it.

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
