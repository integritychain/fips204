# Formal verification of fips204

A machine-checked proof, in Lean 4, that this crate computes what FIPS 204 specifies. It is in the repository only, not in the published crate.

- **Proved for** `src/` with the git tree `00b522840f47751e0cb664cea125ba789d10698c` (`git rev-parse HEAD:src`). The proof found no bug in the crate.
- **Does it hold for the code as it is now?** Run `tools/setup.sh` once: it downloads the tools (15 GB, for Linux x86-64) into this folder, where git
  ignores them. Then run `./check.sh`: 4 minutes.
- **To bring it up to date**, by a person or an AI agent: `FORMAL.md`.

## What is proved

`Claim` (`Fips204/Claim.lean`), for `ml_dsa_44`, `ml_dsa_65` and `ml_dsa_87`: if SHAKE128 and SHAKE256 behave as byte streams, every public function of the module
that makes, loads and writes keys, signs, or verifies returns exactly what FIPS 204 specifies, without panic or overflow. The public constants are right
too. `check.sh` refuses a public function, method or constant that `Claim` does not mention, unless `check/Theorem.lean` or `translate/translate.sh`
excludes it by name; "Not shown" below has them all.

- **Keys.** Generated keys are those of Algorithms 1 and 6. Every string of the right length loads as a public key. A private key loads exactly when it
  passes the crate's own check: s1 and s2 in range, t0 and tr as key generation computes them. `to_bytes` and `get_public_key` give what belongs to the
  key, and `clone` gives the key.
- **Signing.** The result is the signature of Algorithm 2 or 4 for the 32 bytes that the generator gives (the caller's, or `OsRng`), or an error: a
  context over 255 bytes, a refused OID or digest, a random generator that fails, or no signature in 821 rounds.
- **Verifying.** `true` exactly when Algorithm 3 or 5 accepts.
- **Together.** The public key accepts every signature that its private key makes.

The samplers of the standard may in theory never end. Where the algorithm returns, so does the code, with the same answer; where the code returns, so
does the algorithm. Where the algorithm would not end, the proof does not exclude a panic.

**Where the crate has its own rule**, the proof states it: the limit of 821 rounds (Appendix C allows a limit; NIST's list of potential corrections of
31 July 2026 makes 821 the lowest), the check of a loaded private key (`PrivateKeyOk`), and which OIDs and digests the pre-hash functions accept
(`PreHashOk`).

**Not shown:** that SHAKE is right; that the samplers end; constant time; that secrets are wiped (`zeroize`, and what runs when a value is dropped); how much
stack a call takes; that no `debug_assert!` fails; other targets than x86-64 Linux in release mode with the default features, so not the lines that only
Xtensa and WebAssembly have; the features `acvp-internal` and `dudect`; the quality of random bytes; `==`, `clone_from` and debug printing of keys; the text
of an error; the security of ML-DSA.

## What must be trusted, and so read

1. `Fips204/Spec.lean` (500 lines): is it FIPS 204? Its last section has the crate's own rules. It gives the results of 428 test vectors, of NIST and of
   Wycheproof.
2. `Fips204/Claim.lean` (300 lines): what is assumed about SHAKE, and what is proved. The assumptions include four short functions of this crate that call
   `sha3`: `h256_xof`, `h256_xof_two`, `g128_xof` and `shake256_wiped` in `src/hashing.rs`.
3. `Fips204/Models.lean` and `TypeModels.lean` (300 lines): do these functions of Rust's library and of other crates do what their documentation says?
4. `translate/` (250 lines): how the Rust source becomes Lean. Aeneas cannot translate `dyn`, so four rules make the functions that use it generic, in a copy
   of the crate. That this changes no result is not proved; the copy passes the same tests as the crate.
5. `check.sh` and `check/Theorem.lean` (100 lines): do they ask what this page says?

Beyond that, trust goes to Charon and Aeneas, with Aeneas' own models of Rust's library, to the Rust compiler, and to Lean. Lean checks all the rest, and
so does a second kernel, written in Rust: a mistake in the other files of `Fips204/` cannot make the claim wrong. They need a reader only against ill will,
since Lean runs code from them while it compiles.

## Files

| Path | What it is |
|---|---|
| `check.sh` | one command: does the proof hold for this code? |
| `FORMAL.md` | how to bring the proof up to date |
| `Fips204/*.lean` | the standard (`Spec`), what is proved of the crate (`Claim`), library models (`Models`, `TypeModels`), and the theorem (`Correct`) |
| `Fips204/Math/`, `Lib/`, `Code/` | the proof: facts about the standard; tools; one theorem for each function of the crate |
| `Fips204/Rust/` | the translated code. `translate/translate.sh` writes it, and git ignores it |
| `translate/` | Rust to Lean |
| `check/` | what `check.sh` asks beside the proof: does the theorem say what `Claim.lean` says, does that leave out anything public, which axioms are left, can the assumptions be met, are the library models right, and does `Spec.lean` agree with the test vectors |
| `tools/` | setup, and small helpers for a change |
