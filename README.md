# [IntegrityChain]: FIPS 204 Module-Lattice-Based Digital Signature Standard

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]

[FIPS 204] Module-Lattice-Based Digital Signature Standard written in pure Rust for server, desktop, browser and
embedded applications. The source repository includes examples demonstrating formal verification, benchmarking,
code provenance, an embedded target, constant-time statistical measurements, a fuzzing harness, WASM execution,
a C FFI shared library and Python bindings.

This crate implements the released FIPS 204 standard (August 13, 2024) in pure Rust with minimal and mainstream
dependencies, and without any unsafe code. All three security parameter sets are fully functional and tested. Within one
attempt, key generation and signing do not branch on secret data; the first note below says what this claim covers. The
crate does not require the standard library (it is `#![no_std]`), makes no heap allocations (no `alloc` needed), and
exposes the `RNG`, so it suits the full range of applications from server down to bare metal. The code is heavily biased
towards safety and correctness.

See <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf> for a full description of the target functionality.

The functionality is extremely simple to use, as demonstrated by the following example.

~~~rust
// Use the desired target parameter set.
# use std::error::Error;
#
# fn main() -> Result<(), Box<dyn Error>> {
# #[cfg(all(feature = "ml-dsa-44", feature = "default-rng"))] {
use fips204::ml_dsa_44; // Could also be ml_dsa_65 or ml_dsa_87.
use fips204::traits::{SerDes, Signer, Verifier};
let message = [0u8, 1, 2, 3, 4, 5, 6, 7];

// Generate key pair and signature
let keys = ml_dsa_44::try_keygen();  // Generate both public and secret keys
let (pk1, sk) = keys.as_ref().map_err(|e| *e)?;  // Borrow them: a move would leave a copy of the secret key
let sig = sk.try_sign(&message, &[])?;  // Use the secret key to generate a message signature

// Serialize then send the public key, message and signature
let (pk_send, msg_send, sig_send) = (pk1.to_bytes(), message, sig);
let (pk_recv, msg_recv, sig_recv) = (pk_send, msg_send, sig_send);

// Deserialize the public key and signature, then verify the message
let pk2 = ml_dsa_44::PublicKey::try_from_bytes(&pk_recv)?;
let v = pk2.verify(&msg_recv, &sig_recv, &[]); // Use the public key to verify the message signature
assert!(v);

// Note that the last argument to sign() and verify() is the (NIST specified) context
// value which is typically empty for basic signature generation and verification.
# }
# Ok(())
# }
~~~

The Rust [Documentation][docs-link] lives under each **Module** corresponding to the desired
[security parameter][docs-modules].

## Notes

* Constant time: within one attempt, key generation and signing do not branch on secret data. The
  number of attempts varies, because FIPS 204 samples by rejection: in `ExpandS`, in `SampleInBall`
  and in the signing loop. A signing attempt ends at the first test that it fails, so its length
  shows which test that was. Signing gives up with an error after 821 attempts, which a valid key
  reaches with probability about 2^−256 or less.

  This is a claim about the source code, checked by review and with [`dudect`][dudect-readme]. The
  compiler and the processor can still add timing that depends on a secret: the compiled code has
  been checked for branches only on some targets, and mainly with Rust 1.85 and the latest stable
  version (see also the CHANGELOG for 0.5.2). The claim does not cover:
  * Processors that multiply in a time that depends on the operands. On Cortex-M3 (`thumbv7m`),
    ARM7TDMI, ARM920T, the `powerpc` cores 603e, 750 and 7400, and 32-bit RISC-V without the M
    extension, the operations on a private key are not constant-time.
  * Speculative execution. A processor can read a place on the stack before the latest write to it
    has arrived (speculative store bypass), and go on for a moment with what an earlier step of the
    call left there. That can be secret, and it can change the time of a step by nanoseconds.
  * Builds with debug assertions, whose range checks branch on the values they check.
  * Verification, which uses only public data, and a random generator that you pass in.
* Physical attacks are out of scope: the crate has no countermeasures against power or
  electromagnetic analysis, or against faults, including bit flips in memory that other software
  causes (Rowhammer). A fault during signing can give away the private key. Where such attacks are a
  concern, FIPS 204 (section 3.4) advises against deterministic signing, as with a fixed seed.
* Randomness: FIPS 204 (section 3.6.1) has requirements for the generator, so you can pass your own
  to the `_with_rng` functions. It must implement `RngCore` and `CryptoRng` of **`rand_core` 0.6**,
  which this crate re-exports along with `RngError`. Only its `try_fill_bytes` is called, and when
  that fails, so does the call. With a newer `rand`, draw 32 bytes yourself and pass them to
  `keygen_from_seed` or `try_sign_with_seed`.
* Keys: where you can, store the 32-byte seed instead of the private key, and rebuild the key with
  `keygen_from_seed`. The seed is less to protect, and there is no encoded key to parse.
  `try_from_bytes` rejects a private key whose parts do not agree.
* Secrets in memory: before a call that handles a private key, a seed, a message or a digest
  returns, it overwrites the stack and the registers that it used (FIPS 204 section 3.6.3). A
  `PrivateKey` overwrites itself when it is dropped, and so do the `Zeroizing` bytes that its
  `to_bytes` returns. This was tested with Rust 1.85 and the latest stable version. How much stack a
  call uses depends on the compiler, so the crate overwrites more than any tested build used. For
  your own target, compiler and profile, run the test `tests/wipe.rs`: it looks at what the calls
  leave on the stack and, on x86-64 and 64-bit Arm, in the registers. What the crate does not reach:
  * Your own copies. A move is a copy too: `?`, `unwrap()` and destructuring can leave a private key
    where it was before. So keep the result of the call and borrow the key from it, as the example
    above does.
  * A random generator that you pass in can keep the bytes that it gave (`OsRng` does in a browser),
    and from those of key generation anyone can make the key.
  * The vector registers of processors other than x86 and Arm, and the mask registers of AVX-512 and
    SVE. Safe Rust cannot overwrite them, and they can keep parts of the last values.
  * The copies that an operating system makes, as in swap space or a core dump.
* Stack: in an optimized build a call needs at most 128, 192 and 256 KiB of stack for ML-DSA-44, 65
  and 87, and in an unoptimized build up to twice as much, with Rust 1.85 and the latest stable
  version. A thread can have less: on musl a C thread has 128 KiB by default.
* `try_multipart_sign`, its `_with_rng` and `_with_seed` forms, and `multipart_verify` take a
  message as a list of parts (`&[&[u8]]`). The signature is the ordinary one of the joined message:
  where one part ends and the next begins is not signed.
* Errors are text for people to read. Do not match on it: the wording can change in any release.
* The default features enable `default-rng` plus all three parameter sets. That OS RNG path is for
  hosted environments; it will **not** compile on bare-metal targets that lack a `getrandom`
  backend (for example `thumbv7em-none-eabi`). Embedded builds use `default-features = false`,
  the parameter-set feature they need, and the seed-based functions or `*_with_rng`, as in
  [`ct_cm4/`][ct_cm4-dir]:
  `fips204 = { version = "0.6", default-features = false, features = ["ml-dsa-44"] }`.
* HashML-DSA (`try_hash_sign` and `hash_verify`) takes a digest, which you compute, and the
  DER-encoded OID of the hash function. For the OIDs in `pre_hash` the digest must have the output
  length of that function (32 bytes for SHAKE128, 64 for SHAKE256); with any other OID it can have 1
  to 1024 bytes. The library cannot tell a digest from a message of that length, and it does not
  check that the digest is as strong as the parameter set; `pre_hash` says what that takes.
* Test vectors: the NIST ACVP keyGen, sigGen and sigVer vectors (including HashML-DSA and private
  keys given as seeds), the C2SP Wycheproof ML-DSA vectors and the CCTV accumulated tests run in
  the test suite, and the C and Python bindings apply the ACVP files through the C ABI. The vector
  files stay in the repository; the published crate has only the keyGen file, which the bindings'
  tests can use through `FIPS204_NIST_VECTORS`.
* A C shared library (`libfips204`, published as `fips204-ffi`) for the external ML-DSA and
  HashML-DSA interfaces, with Python bindings, and a WASM browser demo, are described in
  [`ffi/README.md`][ffi-readme] and [`wasm/README.md`][wasm-readme].
* Requires Rust **1.85** or higher (Debian stable, trixie). The minimum supported Rust version may
  change in the future, but only with a minor version bump (once the major version is above 0).
  Testing concentrates on this version and the latest stable one, which is 1.101 for release 0.6.0.
  Another version can compile the same source differently.
* All on-by-default features of this library are covered by `SemVer`.

## License

Contents are licensed under either the [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
or [MIT license](http://opensource.org/licenses/MIT) at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/fips204
[crate-link]: https://crates.io/crates/fips204
[docs-image]: https://docs.rs/fips204/badge.svg
[docs-link]: https://docs.rs/fips204/
[docs-modules]: https://docs.rs/fips204/latest/fips204/#modules
[build-image]: https://github.com/integritychain/fips204/workflows/test/badge.svg
[build-link]: https://github.com/integritychain/fips204/actions?query=workflow%3Atest
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg

[//]: # (general links)

[ct_cm4-dir]: https://github.com/integritychain/fips204/tree/main/ct_cm4
[dudect-readme]: https://github.com/integritychain/fips204/blob/main/dudect/README.md
[ffi-readme]: https://github.com/integritychain/fips204/blob/main/ffi/README.md
[wasm-readme]: https://github.com/integritychain/fips204/blob/main/wasm/README.md
[IntegrityChain]: https://github.com/integritychain/
[FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
