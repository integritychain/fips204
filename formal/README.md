# Formal verification of fips204

This folder holds a proof, checked by a computer, about the Rust code in `../src`: for every input the code computes what the
standard [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) specifies, and it never panics. The proof takes some
things for granted, above all that SHAKE is right, and it is silent about others, above all about constant-time operation and secrets fully wiped from
memory. This page lists both in detail, amongst others.

1. `Fips204/Spec.lean` is the standard as mathematics, in the language of the proof assistant [Lean 4](https://lean-lang.org).
2. [Charon and Aeneas](https://github.com/AeneasVerif/aeneas) translate the Rust source of the crate into the same language.
3. `Fips204/Claim.lean` says what is assumed, and for each public function how the two agree.
4. `Math/`, `Lib/`, `Code/` and `Correct.lean`, in the same folder, prove that claim. Lean checks every step, and two more programs do so again.

`./check.sh` does all of this for the code as it is now. The proof belongs to one state of `src/`: a change there can break
it, and then it has to be brought up to date again. The second half of this page, [Working on the proof](#working-on-the-proof),
tells a person or an AI agent how to approach this.

The formal proof and its supporting materials are in the repository only, as they would be superfluous to the published crate.

## An example run

Once, before the first run, `tools/setup.sh` downloads the tools for Linux x86-64, 1.7 GB: into this folder, where git ignores
them and they take approximately 13 GB, and one Rust nightly toolchain into rustup.

~~~
January 1, 2027
13th Gen Intel® Core™ i7-13700K × 24  Circa 2022  Aeneas nightly-2026.12.24-e70d34e  Charon 0.1.343  Lean 4.36.0  Rust 1.85.1  fips204 v0.6.0

$ cd formal  # this directory
$ git rev-parse HEAD:src  # The code in question
8d756a39feb6ec5bf26a697fe941df6f78c30488
$ time ./check.sh  # Does the proof hold for it?
1. The crate is translated to Lean; for 64-bit Arm, with Linux and with macOS, that gives the same text; every cfg in src/ is a known one
2. Lean accepts the proof; what it assumes can be met; what it claims leaves no choice; the library models pass their tests, and each has one
3. Claim.lean leaves out nothing public; no axiom says anything; the crate uses no heap, and no function of it calls itself; check/lists.txt has the names
   92 public items: 87 in the claim, 5 under "Not shown"
   the theorem rests on 105 axioms and items without a body; Claim.lean assumes something about 12 of them
4. Lean's judge finds check/Statement.lean proved, from the listed axioms alone; three kernels accept the proof, down to Lean's own library
5. Spec.lean gives the results of test vectors of NIST and Wycheproof, and rounds every number below q as in C2SP's test
   478 tests agree
   rounding: 8380417 results have the hash of C2SP
6. The translated copy of the crate passes its own tests, and those of what the proof assumes: check/models.rs, check/shake.rs
   97 pass, 1 ignored, with rustc 1.85.1
The proof holds for src/ with the git tree 8d756a39feb6ec5bf26a697fe941df6f78c30488.

real	8m13.077s
user	47m17.579s
sys	4m47.129s

$ time check/selftest.sh all  # For a release: ./check.sh all, and then: would it notice a mistake? It plants 148
1. The crate is translated to Lean; for nine other targets that gives the same text, and for twelve other builds a part of it; every cfg in src/ is a known one
2. Lean accepts the proof; what it assumes can be met; what it claims leaves no choice; the library models pass their tests, and each has one
3. Claim.lean leaves out nothing public; no axiom says anything; the crate uses no heap, and no function of it calls itself; check/lists.txt has the names
   92 public items: 87 in the claim, 5 under "Not shown"
   the theorem rests on 105 axioms and items without a body; Claim.lean assumes something about 12 of them
4. Lean's judge finds check/Statement.lean proved, from the listed axioms alone; three kernels accept the proof, down to Lean's own library
5. Spec.lean gives the results of test vectors of NIST and Wycheproof, and rounds every number below q as in C2SP's test
   1305 tests agree
   rounding: 8380417 results have the hash of C2SP
   ML-DSA-44: 100 results have the hash of C2SP
   ML-DSA-65: 100 results have the hash of C2SP
   ML-DSA-87: 100 results have the hash of C2SP
6. The translated copy of the crate passes its own tests, and those of what the proof assumes: check/models.rs, check/shake.rs
   97 pass, 1 ignored, with rustc 1.85.1
The proof holds for src/ with the git tree 8d756a39feb6ec5bf26a697fe941df6f78c30488.

Refused, as it should be:
   a line of the crate that only Arm has
   a line of the crate that only some processors get
   a crate that can name the heap
   a crate that uses the heap, which the translation does not show
   a function with a line less
   a method of an implementation with a line less
   a definition above the first one of a file
   a translation with a file more
   a method twice in an implementation
   a function that is only the beginning of the proved one
   a line of the crate that only builds without default-rng have
   another upper_halves for Xtensa than the one that is proved
   a library that was edited
   a proof with a "sorry"
   an assumption that nothing meets
   a claim that lets signing return an error in place of a signature
   a claim that lets a refused private key load too
   a claim that leaves the text of an error open
   a claim that leaves open which check refused a private key
   a claim that lets a call panic where the algorithm does not end
   a claim that says nothing of a random generator that panics
   a claim that says nothing about the key that get_public_key returns
   a claim that does not say that a signature is accepted
   a claim that forgets the signatures that are made with the generator of the operating system
   a claim that does not say that an accepted signature has one encoding
   a claim that says of three constants only that they are themselves
   17 more claims that say less in one place
   a library model without a test
   an axiom in a file that nothing uses
   a file whose name is not that of its module
   a theorem from a new axiom
   the same, before Lean's judge
   a proof with an axiom of Lean's library in it
   a theorem that says something else
   a claim that is not in Claim.lean
   the same, before check/Theorem.lean
   a claim without ml_dsa_44.try_keygen
   a claim without traits.Signer.try_sign
   a claim without types.PublicKey.Insts.CoreCloneClone.clone
   a public function reInst, named like a part of a trait
   a public function traits.default, named like a part of a trait
   a public function Insts.planted, named like a part of a trait
   a public function traits.Planted.checkInst, named like a part of a trait
   a module of the claim with code around one of its functions
   a crate in which nothing is public
   a list that is not as check/lists.txt has it
   a proof that needs an axiom more than the list has
   a "native_decide" in check/
   a "bv_decide" in check/
   an "example" in check/, which Lean does not keep
   a "sorry" in check/ of which Lean does not warn
   a wrong proof in check/ that Lean's kernel was told to skip
   the same in a file of Fips204/
   a theorem about Xtensa's mont_reduce that says less than the one in the proof
   a function that uses the heap
   a function that calls itself
   a wrong proof that Lean's kernel has not seen
   a theorem that is not in the export
   a wrong digit in a vector
   a test of rounding without the last number
   64 small mistakes in Spec.lean
   a library model that Rust does not agree with
   a hash function that keeps a length in 32 bits
   the message is left out of its hash
   signing gives up after 820 rounds
   verifying accepts a z at its bound
   loading checks s2 twice, and s1 never
   zeroize writes a 1
   a translation that has changed since step 1
check.sh can say no.

real	46m20.545s
user	277m52.722s
sys	19m48.460s
~~~

- The proof holds for the code that the last line of `check.sh` names by its git tree. If `git rev-parse HEAD:src` gives another one today, the code has
  changed since this run: run `./check.sh` again. The same goes for a change of `Cargo.toml`, such as another edition or another `sha3`: that hash covers
  `src/` alone.
- Each numbered line is a question. The script stops at the first one that is answered with no, so then the last of these lines is the one that failed.
- `all` is for a release. Without it `check.sh` takes 7 minutes: step 1 then asks only for 64-bit Arm beside x86-64, and step 5 takes 478 tests. The
  self-test runs `check.sh` first, here with `all`, and then plants its mistakes: a line for each, and two lines for 17 and for 64 of them.
- `check/lists.txt` has the names behind the numbers of step 3. The theorem rests on the three axioms of Lean and on 102 items without a body: types and
  functions of other crates, such as `sha3`, and of Rust's library. The proof knows nothing about them, except what `Claim.lean` assumes about 12 of the
  functions, for SHAKE.
- The ignored test is an endless loop, to be started by hand.

## What we believe this shows

In short: if SHAKE is right, no public function of the crate panics, and what it returns is what FIPS 204 specifies, or what one of the crate's own rules
below says. That is about the source code, within the limits under [Not shown](#not-shown).

### Proved

`Claim` (`Fips204/Claim.lean`), for `ml_dsa_44`, `ml_dsa_65` and `ml_dsa_87`: if SHAKE128 and SHAKE256 behave as byte streams, every public function of the
module that makes, loads and writes keys, signs, or verifies returns exactly what FIPS 204 specifies, without panic or overflow. The public constants are
right too.

- **Keys.** Generated keys are those of Algorithms 1 and 6. Every string of the right length loads as a public key. A private key loads exactly when it
  passes the crate's own check: s1 and s2 in range, t0 and tr as key generation computes them. `to_bytes` and `get_public_key` give what belongs to the key,
  and `clone` gives the key.
- **Signing.** The result is the signature of Algorithm 2 or 4 for 32 bytes from the caller's seed, the caller's generator or `OsRng`, or an error: a
  context over 255 bytes, a refused OID or digest, a random generator that fails, or no signature in 821 rounds.
- **Errors.** Each error has the text that the claim names: for a refused private key, OID or digest that of the first check that fails, and for the limit
  of 821 rounds always the same one.
- **Verifying.** `true` exactly when Algorithm 3 or 5 accepts. A signature that is accepted has one encoding: it is what Algorithm 26 writes for its c̃, z
  and hint, so no other bytes pass for these three.
- **Together.** The public key accepts every signature that its private key makes.
- **Where.** The proof is about the translation for `x86_64-unknown-linux-gnu` with the default features, and `check.sh` runs its tests there only. It does
  not know whether a `usize` has 32 or 64 bits. For other builds, `check.sh` compares their translations with that one:
  - **The same text:** 64-bit Arm with Linux and with macOS; and, with `all`, x86-64 with Windows, with macOS and with musl, 64-bit RISC-V, big-endian 64-bit
    PowerPC, and Linux on 32-bit x86 and Arm (`i686`, `armv7`).
  - **A part of that text,** with `all`: on x86-64 without `default-rng`, with one parameter set, and with both; and without `default-rng` for Cortex-M0 and
    Cortex-M4 (`thumbv6m`, `thumbv7em`), 32-bit RISC-V and WebAssembly. Each function of such a build is a function of the proved text, word for word, so what
    is proved of it holds there too; the build has fewer functions, and its traits fewer methods.
  - **Xtensa,** with `all`, for ESP32 and without `default-rng`: it has its own form of `mont_reduce`. That function and its helper are all that differs
    from the text above, and `check/Xtensa.lean` proves one statement of both forms: the one that the proofs above `mont_reduce` use. That no proof looks
    into the function itself was tried once, on 31 December 2026: with Xtensa's form in place of the other, the whole proof compiled. `check.sh` does not
    repeat that, so Lean has not run the proof on that translation.

The proof assumes nothing about the bytes that SHAKE returns, so it cannot show that the samplers of the standard end. Where the algorithm returns, so does
the code, with the same answer; where the algorithm does not end, the code does not end. No call panics, whatever these bytes are. Only a random
generator can make one panic: when the caller's generator panics, or never returns, the call that asked it does the same.

**Where the crate has its own rule**, the proof states it: the limit of 821 rounds (Appendix C allows a limit; NIST's list of potential corrections of 31
July 2026, on the page of the standard, makes 821 the lowest), the check of a loaded private key (`PrivateKeyOk`), and which OIDs and digests the pre-hash
functions accept (`PreHashOk`).

**About the standard alone**, more is proved than the claim needs. These are statements about `Spec.lean`, with no Rust in them:

- **Algorithms 41 and 42:** eight passes of the outer loop of Algorithm 41 give `NTT` of formula (2.1), and eight of Algorithm 42, with its last
  factor, give `invNTT` (`Layers.ntt`, `Unlayers.inv` in `Math/Ntt.lean`; `Layer` and `Unlayer` are one pass). The proof of the crate's loops rests
  on `Layers.ntt` and `Unlayers.ntt`.
- **Correctness:** for a pair of keys that Algorithm 6 generates, Algorithm 3 accepts what Algorithm 2 returns, and Algorithm 5 what Algorithm 4
  returns (`keygen_sign_verify`, `keygen_hash_sign_verify`).
- **Table 2:** the lengths of the keys that Algorithm 6 returns and of a signature that Algorithm 7 returns (`generated_length`, `signed_length`,
  `table2`).
- **Rounding:** modulo q, r is HighBits·2γ2 + LowBits (`decompose_sum`); HighBits is one of the (q − 1)/(2γ2) numbers from 0 on (`highBits_range`);
  and a hint moves the high bits one step at most: modulo q, r stays within 2γ2 + 1 of UseHint(h, r)·2γ2, and within γ2 where the hint is 0
  (`useHint_near`, `useHint_near_zero`).
- **One encoding:** a hint that Algorithm 21 accepts has ω ones at most (`hint_weight`); and two strings of the length of a signature whose hints it
  accepts, and which Algorithm 27 decodes to the same c̃, z and h, are one string (`sig_unique`).
- **A test that cannot fail:** for ML-DSA-65 and ML-DSA-87 the first test of step 28 in Algorithm 7 never rejects: the norm of c·t0 is below γ2 for
  every t0 that Algorithm 25 decodes and every c that Algorithm 29 samples (`ct0_below`).

All but the first are in `check/Standard.lean`, and the theorem uses none of those. They say nothing about the crate. They are evidence that
`Spec.lean` is the standard: a mistake in rounding, in an encoding or in the order of the steps would break some of them. One in what is hashed, or
in how a sampler reads what the hash gives, would not; the test vectors are for that. Nothing compares the sentences above with the Lean: whoever
builds on one of these has to read its statement.

### Not shown

- **SHAKE:** that it is right, which `check.sh` only tests; that the samplers end.
- **Secrets:** constant time; that secrets are wiped, also by `zeroize()`; what a private key does after `zeroize()`.
- **Destructors:** what runs when a value is dropped. The translation leaves it out, so the proof does not see a panic there; a test would have to hit it.
- **Resources:** how much stack a call takes, and so that the stack is large enough; the quality of random bytes. The translation would show neither a
  stack that is too small nor a request for memory that fails. So `check.sh` refuses what could bring one in without a word: a function of the crate that
  calls itself, and a crate that uses `alloc` or `std`. For the other targets of step 1 only `core` is compiled, so such a crate does not build there.
- **Other builds:** targets and sets of features that "Where" does not name, so not two of the three parameter sets, not Xtensa with `default-rng`, not
  WebAssembly with `default-rng`, which has lines of its own, and not `acvp-internal` and `dudect`; anything but release mode; that no `debug_assert!`
  fails; features that another crate turns on in `sha3`, `zeroize` or `rand_core`. `check.sh` refuses a `cfg` that asks for more, such as for a processor
  feature (`-C target-cpu`), and what reads the version or the environment of the compiler, or another file.
- **Other code:** the C library and the Python bindings (`../ffi`); `==` and debug printing of public keys, `clone_from` of private keys.
- **ML-DSA itself:** that it is secure.

### Why the claim is not empty

A theorem can be true and say little. Against that:

- **Nothing public is missing.** `check.sh` refuses a public function, method or constant that `Claim` does not mention, unless `check/Theorem.lean` or
  `translate/translate.sh` excludes it by name. "Not shown" has all of these. A trait above a trait counts with that trait. And each of the three modules in the
  claim is made of the crate's functions with nothing around them: code there could answer in their place.
- **What it rests on has names.** `check/lists.txt` says what the theorem rests on, which functions `Claim.lean` assumes something about, what is public,
  and what the claim does not name: the destructors and what only they call, what nothing public calls, and the bodies that a trait gives to its methods,
  which the claim meets as the copy in each implementation. `check.sh` refuses other lists, so a change of them has to be written there, and shows in git.
- **Lean's own judge says that it is proved.** `lake comparator` holds the theorem against `check/Statement.lean`, which has the claim and no proof: the same
  statement, and no axiom but the listed ones. Three kernels then replay the proof with all that it uses: Lean's, `lean4lean`, which is written in Lean,
  and `nanoda`, which is written in Rust.
- **The assumptions can be met** (`check/Assumptions.lean`). If they contradicted each other, they would prove anything. `check.sh` also refuses a new one
  beside them. One inside the statement about a function would leave a choice, and the next point excludes that.
- **The claim leaves no choice** (`check/Unique.lean`). Two modules that meet it give the same results for every input, with every random generator, down
  to the text of an error. "Signing returns the signature or an error" would not get through. So a reader of `Claim.lean` has to ask whether what it says
  about the functions is right, and not whether it says enough. And "what the algorithm returns" is one thing: no algorithm that the claim names has two
  results. That comparison cannot see the public constants. Nor can it see that a signature is accepted, and that it has one encoding: both follow from
  the rest. The three are stated there once more, in other words (`constants`, `accepted`, `encoded`), so that a claim that says less about them does
  not get through either.
- **`Spec.lean` is a program, too.** A faster form of it, proved equal, gives the results of 471 test vectors of NIST and Wycheproof, and of seven tests of our
  own for limits that these do not show. It also rounds every number below q as in the test of
  [C2SP](https://github.com/C2SP/CCTV/blob/50a8ecf2a220f4c8bdc4f085789b8e85c26829e7/ML-DSA/accumulated/README.md). `./check.sh all` takes 1,298 vectors, and
  the 100 keys and signatures of C2SP for each parameter set. The crate passes the vectors of NIST and Wycheproof as well.
- **The parts fit together.** That the public key accepts every signature of its private key follows from the rest of the claim, with facts about the
  standard only. So does the one encoding of an accepted signature, with the length of the array.
- **Mistakes are noticed.** `check/selftest.sh all` plants 84, in the code, the claim, the proof, the files of `check/`, the library models and the tests,
  and each is refused; and 64 in `Spec.lean` or its faster form, and each spoils a test. On 29 December 2026, for an earlier version of the proof, 1,564
  small changes were tried in `src/`, one at a time. Lean refused 1,415, but it refuses harmless changes too. What counts are the other 149, and an AI
  agent judged each: it changes no result, or only an assertion, or something that stands under "Not shown" or is assumed. The program for that is not in
  the repository.
- **It sees what tests do not.** A `sample_in_ball` that reads one block of SHAKE256 and no more passes all tests of the crate, and with ML-DSA-87 it would
  panic for about one hash in 2⁸⁸. No proof can exist for it, since the claim holds for whatever bytes SHAKE returns.

## What you still have to trust

1. `Fips204/Spec.lean` (500 lines): is it FIPS 204? It is no transcription: its head says which algorithms have another form there, and what it takes from
   NIST's list. No test settles the limit of 821 rounds, and the crate's own rules, in the last section. In the pre-hash functions, only our own tests ask
   that a context has at most 255 bytes. Where the tests say little about Algorithms 11 and 21, `check/SpecVectors.lean` has a proof; for Algorithms 41
   and 42, in whose place it has formula (2.1), `Math/Ntt.lean` has one.
2. `Fips204/Claim.lean` (360 lines): what is assumed about SHAKE, and what is proved. Nothing is assumed about a function of this crate, only about those of
   `sha3` that it calls: `default`, `update`, `finalize_xof` and `read` of `Shake128` and `Shake256`, and, for secret input, those that hash one block at a
   time. `check/lists.txt` has their names. `check/shake.rs` compares them with a second SHAKE, in pieces of many sizes, and hashes a message of more than 4
   GiB.
3. `Fips204/Models.lean` and `TypeModels.lean` (300 lines): do these functions of Rust's library and of other crates do what their documentation says?
4. `translate/` (250 lines): how the Rust source becomes Lean. Aeneas cannot translate `dyn`, so three rules make the functions that use it generic, in a
   copy of the crate. That this changes no result is not proved; the copy passes the same tests as the crate. `consts.py` and `port.py` change what the
   tools put out, and no test of the copy reaches that.
5. The destructors in `src/` (`impl Drop` and `ZeroizeOnDrop`, in `types.rs` and `helpers.rs`): do they only wipe, and never panic? The same goes for those
   of `sha3` and `zeroize`.
6. `check.sh`, `check/Theorem.lean`, `check/part.py`, `check/Assumptions.lean` and, in `check/Unique.lean` and `check/Xtensa.lean`, the definitions `view`
   and `Stated` and what `view_eq`, `accepted`, `encoded`, `constants`, `one_result` and `same` state (450 lines): do they ask what this page says?
   `check/selftest.sh` shows that they can say no. Is `check/Statement.lean` the claim, and are the lists of `check/lists.txt` ones that you accept? And
   do `tools/`, `lakefile.lean` and `lake-manifest.json` name the real Lean, mathlib and Aeneas, and does `lakefile.lean` build nothing outside `Fips204/`
   and `check/`?

These have to be read. Beyond that, trust goes to Charon and Aeneas, with Aeneas' own models of Rust's library, to the Rust compiler, and to Lean; and, as
Lean, mathlib and Aeneas come already compiled, to those who compiled them. Lean checks all the rest, and two more kernels, one written in Lean and one in
Rust, check the theorem again with all that it uses: a mistake in the other files of `Fips204/` cannot make the claim wrong. They need a reader only
against ill will, since Lean runs code from them while it compiles. The proofs in `check/` meet Lean's kernel alone; `check.sh` runs it once more on
every file of `Fips204/` and `check/` that has a proof, since a file can tell Lean to skip it.

## Fair criticism

- **The translators are young.** Charon and Aeneas are research tools, used here in a nightly version, and not proved themselves. Aeneas' model of
  `Vec::insert` was wrong until the version used here ([issue 1288](https://github.com/AeneasVerif/aeneas/issues/1288)); this crate does not call it. Where
  the output does not compile, `translate/port.py` mends it with text rules, and a wrong rule could hide a mistake.
- **What is proved is not quite what you run.** It is the source, as one nightly compiler reads it, with the three rules for `dyn`. You run what your
  compiler makes of it, perhaps with other versions of `sha3`, `zeroize` and `rand_core` than `translate/versions.lock` has. That is tested, not proved, and
  mainly with two versions of Rust: 1.85, the oldest that the crate supports, and the latest stable one.
- **It is silent about attacks that need no mistake in the code:** timing, power, faults, secrets left in memory. For timing there are `../dudect` and the
  CI job `ct_guard`, for memory `../tests/wipe.rs`. These are tests, not proofs.
- **The code has given way to the tools.** In 21 places `src/` has the form that they need, not the one that a Rust programmer would write first. A comment
  marks each: `Form required by formal verification`.
- **It found no bug.** The crate was well tested before.
- **It is heavy, and it can go stale.** It takes 13 GB of tools, and 10,100 lines of Lean for 5,200 lines of Rust, comments included. No CI job runs it.
  Whoever changes `src/` has to repair the proof as well, or to say that it no longer holds.

## Who meets the rules that the standard states in words

| FIPS 204 | Rule | Met by |
|---|---|---|
| 3.6.1 | the seed of a key is new, from an approved generator that is strong enough for the parameter set | the caller, who passes the generator or accepts that of the operating system (`OsRng`). Proved: its 32 bytes are the seed |
| 3.6.2 | a public key or signature of another length is refused | the types: both are arrays of the right length |
| 3.6.3 | intermediate values are destroyed | the crate. Tested (`tests/wipe.rs`), not proved |
| 3.6.3 | a seed that is kept is guarded like a private key | the caller |
| 3.6.4 | no floating-point arithmetic | the crate: the translated code has none, and Aeneas has no floating-point numbers to translate to; `wipe_registers`, which stays without a body, only moves them |
| 5.4 | the digest of a pre-hash comes from an approved function that is strong enough for the parameter set, run in a validated cryptographic module | the caller: the crate checks only the OID and the length of the digest (`PreHashOk`, proved) |
| 6 | the cryptographic module makes the random values itself; functions that take them are only for tests | the caller: the crate offers such functions to everybody (`…_from_seed`, `…_with_seed`) |
| 7.2 | a private key is decoded only if it comes from a trusted source | the caller. The crate refuses a key whose parts do not fit together (`PrivateKeyOk`, proved) |
| Appendix C | a limit on a loop is not too low, and always ends in the same error | the crate: signing stops after 821 rounds, always with the same error (both proved; `bottom` in `Claim.lean` has its text); the samplers have no limit, as the standard prefers |

## Working on the proof

For the next person or AI agent. Read the first six parts before you start; the last four are for looking things up.

[Rules](#rules) · [Commands](#commands) · [How it is built](#how-it-is-built) · [Reading the Lean](#reading-the-lean) ·
[When the code has changed](#when-the-code-has-changed) · [An example of a change](#an-example-of-a-change) — [What Aeneas refuses](#what-aeneas-refuses) ·
[From Rust to Lean](#from-rust-to-lean) · [Writing a proof](#writing-a-proof) · [Versions](#versions)

### Rules

They come from the owner of the crate.

1. **The crate is verified as it is written.** Look for a translator flag, a script or a library model before you change a line of Rust. If a line has to
   change, propose it for `src/`; the owner decides. It must be as good to read as the old one and add no copy of a secret, and no branch on one. CI checks
   what a call leaves in memory (`tests/wipe.rs`), how much stack it uses (`tests/stack.rs`), and that no branch has taken the place of one of today's masks
   (`.github/scripts/ct_guard.py`; the job `ct_guard` in `.github/workflows/test.yml` shows how). CI sees no other branch on a secret: for that, read the
   compiled code.
2. **Keep the rules for `dyn` few** (step 2 of `translate/translate.sh`), and say what each is for. They only touch a copy, and only do what must not be
   done to `src/`.
3. **No secret may be left on the stack.** That is why `src/` keeps its `dyn`: without it, functions that wipe the stack become generic, and then the user's
   program would compile them, with other settings.
4. **Whether `Spec.lean` is the standard is for the owner to judge.** Do not change it unless the standard or the crate's rules changed, and then say which
   definitions. No Rust names in it.
5. **Claim no more than the theorem says.** "Proved" is for Lean, "tested" for the rest. No `sorry`, no `native_decide`, no axiom that states a property,
   and no new assumption in `Claim.lean`, above all none about the bytes of SHAKE. What `check/` proves is a `theorem` with a name, never an `example`:
   Lean keeps nothing of an `example`, so `check/Theorem.lean` could not see a `sorry` in it. `check.sh` gives that program every file of `Fips204/` and `check/`
   that has a proof, also one that nothing imports. A fact about the standard that the theorem does not need goes into `check/Standard.lean`.

### Commands

`tools/setup.sh` puts the tools into `.tools` and `.lake` here, where the scripts find them; only the Rust nightly of Charon goes to rustup. It needs 15 GB
of disk and 8 GB of memory, and `check.sh` needs `bwrap` (the package bubblewrap), in which Lean's judge runs the kernels. A second clone needs copies of
`.tools` and `.lake/packages`, not links: a build writes there. All commands run in this folder:

```bash
./check.sh                               # the whole question: does the proof hold for this code? 7 minutes; on two threads 17. Change nothing here meanwhile
./check.sh all                           # the same for a release, with the other builds and more test vectors: half an hour
check/selftest.sh                        # ./check.sh, and then: does it refuse what is wrong? 14 minutes; with "all", for a release, 42
COMPARATOR_OPTS=--inadvisably-no-sandbox ./check.sh   # inside a sandbox, where bwrap cannot make another one for the kernels
cp .lake/lists.txt check/lists.txt       # when step 3 has found other lists: renew them, and read what "git diff check/lists.txt" shows
translate/translate.sh                   # only translate the crate, to Fips204/Rust: 1 minute, 2 GB of memory. What cargo prints does not matter
TREE=T translate/translate.sh /tmp/old   # translate the git tree T, or a folder, in place of src/, to /tmp/old, for:
tools/changed.py /tmp/old                # which definitions are different now? With a part of a name after it: how do they differ?
TARGET=aarch64-apple-darwin translate/translate.sh /tmp/arm   # translate for another target; diff -r Fips204/Rust /tmp/arm says what is different there
FEATURES=ml-dsa-65 translate/translate.sh /tmp/65   # translate with other features; "python3 -I check/part.py Fips204/Rust /tmp/65" prints what is no part of the whole
ONLY=fips204::ntt::ntt_into translate/translate.sh   # does this function translate? Which construct is refused, and where?
tools/statements.py Code/Ntt             # what a module proves, without the proofs
. tools/env.sh                           # puts lake into PATH, for:
lake build Fips204.Code.Ntt              # compile what is out of date, up to this module; without a name, everything (from scratch: half a minute to 2)
lake lean tools/unused.lean              # what does the theorem not need? take_all and written_eq are always in this list
lake lean x.lean                         # one file, for example a scratch file with "#print axioms fips204.…"
```

### How it is built

| Path | What it is |
|---|---|
| `check.sh` | one command: does the proof hold for this code? |
| `Fips204/Spec.lean` | FIPS 204, and the crate's own rules; no Rust |
| `Fips204/Math/` | facts about the standard; no Rust |
| `Fips204/Rust/` | the translated crate. `translate/translate.sh` writes it, and git ignores it |
| `Fips204/Models.lean`, `TypeModels.lean` | functions and types of Rust's library and of other crates that Aeneas does not know, by hand |
| `Fips204/Claim.lean` | what is assumed, and what is proved: definitions, and the fact that a call has three outcomes |
| `Fips204/Lib/` | tools for proofs about code: loops, arrays, bytes, arithmetic, hashing, and code that may not end |
| `Fips204/Code/` | one theorem for each Rust function |
| `Fips204/Correct.lean` | the theorem, `correct : Claim` |
| `translate/` | Rust to Lean |
| `check/` | what `check.sh` asks beside the proof: does the claim leave out anything public, which axioms are left, does the crate keep from the heap and from calling itself, and what are the names of all that (`Theorem.lean`, `lists.txt`); does Lean's judge find the claim proved (`Statement.lean`); can the assumptions be met, does the claim leave a choice, are the library models and SHAKE right, does `Spec.lean` pass the tests, and does it have what the standard says of its algorithms (`Standard.lean`); are the other builds parts of this one (`part.py`, `Xtensa.lean`); and `selftest.sh`: does `check.sh` refuse what is wrong? |
| `tools/` | setup, and small helpers for a change |

A fact that mentions no Rust goes to `Math/`: there it is short, and it survives a new translation. A proof in `Code/` steps through the code, turns each
result into the words of `Math/`, and applies a lemma from there. Prove once for all parameter sets; `Args` and `KeyArgs` tie the code's constants to
`Params`.

**How it is developed.** This order has worked, for the whole as for a new function:

1. **The standard:** write `Spec.lean` from the pages of the standard, never from memory, and run it on test vectors before you prove anything about it. It
   says what a result is, not how to compute it: the NTT is the values at the roots, not three loops.
2. **The translation:** find out what Aeneas refuses, and change as little as possible.
3. **The statements,** from the top down: the claim, then what each Rust function returns, with `sorry` for a proof, until they fit together. A wrong
   statement is the most expensive mistake.
4. **The proofs,** from the leaves up, in the order of the next table.
5. **The attack:** in a copy, plant mistakes in the code, the claim and the models. One that `check.sh` does not refuse shows a statement that says too
   little, or a gap in the scripts. Let another agent do this, one who has not seen the work: so far each such review has found something to mend here,
   though no fault in the crate.

**Where the theorem for a function is, and the idea that carries it.** It is called `…_spec`, or `…_sim` if the function samples; for one function,
`grep -rnw 'hashing.expand_mask' Fips204/Code Fips204/Lib` finds the place. What a module is about stands at its top.

| Modules | Rust | Idea |
|---|---|---|
| `Lib/Loop`, `Data`, `Arith`, `Parts` | loops, arrays, slices; `neg_mask`, `bit_length` | One rule for loops, `iterate`, and all others from it. A mask is 0 or −1: split there |
| `Code/Reduce` | `mont_reduce`, `partial_reduce32`, `full_reduce32`, `center_mod` | a − t·q is divisible by 2³², since QINV·q ≡ 1 |
| `Math/Ntt`, `Code/Ntt` | `ntt.rs`, `ZETA_TABLE_MONT` | `blk a n i x` is the value at x of the polynomial in the block of n coefficients around i. A layer halves the blocks and keeps each value at the root of i; backwards the same lemma, times 2, since a pass of Algorithm 42 undoes a layer up to that factor (`Unlayer.layer`). Eight passes give the transform (`Layers`, `Unlayers`). A layer adds q − 1 to the bound forward, and doubles it backward |
| `Code/Mat`, `Vector`, `Row` | `mat_vec_mul_into`, `infinity_norm`, `center`, `undo_ntt`, `expand_a_mul` | Each pass moves an entry by less than q |
| `Math/Round`, `Code/Round` | `high_low.rs` | Take the number u of the interval of width 2γ2 that contains r: then all is linear, and `omega` does it |
| `Math/Bits`, `Code/Pack` | `simple_bit_pack`, `bit_pack` and back | A byte string is one number, and the buffer of the loop is a piece of it |
| `Code/Hint`, `Decode` | `hint_bit_unpack`; `pk_decode`, `sig_decode`, `w1_encode` | Well-formed is a property of the bytes (`HintOk`), for every input: an attacker chooses it |
| `Math/Key`, `Code/KeyBytes` | `pk_encode`, `sk_encode`, `sk_decode` | Decoding undoes encoding, and encoding undoes decoding |
| `Math/Run`, `Math/Sample`, `Lib/Partial`, `Sim`, `Hash`, `Code/Sample`, `Secret` | `hashing.rs` without `expand_mask`; `coeff_from_three_bytes`, `coeff_from_half_byte` | Code and algorithm return together, with the same result (`Sim`). State that at once, not first that a result is in range |
| `Code/Verify`, `PublicVerify` | `expand_public`, `ntt_t1_d2`, `verify_internal`; `mu`, `check_pre_hash`, `digest_len`, the methods of `Verifier` | `IsKey` says what a key object holds. The three modules come from one macro: one body, with the numbers as parameters |
| `Math/Private`, `Code/KeyGen`, `Keys` | `key_gen_internal`, `t_row`; `expand_private`, `private_to_public_key`, writing keys | One theorem about a row of t = A·s1 + s2 serves key generation, loading and `get_public_key`. The code samples a row of A when it needs it: steps that do not depend on each other may change places (`Run.comm`) |
| `Math/Honest`, `Math/Sign`, `Code/SignParts`, `Sign`, `PublicSign` | `challenge_times`, `expand_mask`, `hint_bit_pack`, `sig_encode`; `sign_internal`; `SystemRng`, the methods of `Signer` | First the standard alone: one round as a function of the challenge, and that its result verifies; and that what Algorithm 27 decodes, Algorithm 26 encodes to the same bytes. Then one pass of the code against one round |
| `Correct` | the three modules in `lib.rs`, `clone` | `Module` ties the methods of a module to the bodies above; `open_method` opens each method down to what the three share |

### Reading the Lean

| Rust | Lean |
|---|---|
| a function that can panic | `f : A → Result B`; `Result` is `ok v`, a failure, or it never ends |
| a statement | `let x ← e` |
| a loop | `f_loop`, or `f_loop0`, `f_loop1`, …, calls `loop body start`; the body returns `cont state` or `done result`; nested: `f_loop0_loop0` |
| `&mut a[i]` | the value, and a function that puts a new value back |
| a closure | what it captures, and `f.call_mut`; to open it: `change f.call_mut c i ⦃ _ ⦄` first |
| `[i32; 256]` | `Array Std.I32 256#usize` |

`f x ⦃ r => P r ⦄` says: `f x` returns some r, without failure, and P r holds. Functions that hash are mostly type arguments: read them with
`grep -v 'typenum\|generic_array.GenericArray[ I]'`.

The words of the proof are explained at the top of the modules that define them; `tools/statements.py Lib/Data Lib/Loop Lib/Sim` prints them. In short:

- **`Lib/Data`:** `v⟦i⟧` entry of an array, 0 outside; `co p n`, `cz p n` a coefficient as an integer and modulo q; `Bd B p` within ±B; `Canon p` in [0, q).
  In `Code/Ntt`: `Hat f r`, the array r holds the NTT of the polynomial f.
- **`Lib/Loop`:** every loop goes through one rule, `iterate`, or its forms `for_range`, `for_slice`, `for_mut`, `for_enum`, …; you say what holds before
  pass k; `pass f` opens one pass. `consume` is for `fold`, `sum`, `find_map`; `build` for `from_fn`.
- **`Lib/Sim`:** as far as the proof knows, an algorithm that samples may never end, so it is a `Run`, a function of a round limit. `Sim Q m g`: the code m
  never fails; if m or the algorithm g returns, so does the other, and Q relates the results. One rule for each shape: `step`, `bind`, `loop`, `passes`,
  `fills`, `writes`, `det`, `after`. Every function that hashes for a sampler, and everything above, is stated with it.

Every statement about arithmetic has two halves: a bound, which the caller needs against overflow, and the value modulo q. `Rinv` = 2⁻³² is what
`mont_reduce` leaves; `inv_ntt` brings 2³², and `R_Rinv` cancels the two.

### When the code has changed

| Change in `src/` | What usually follows here |
|---|---|
| comments, formatting, a `debug_assert!` | nothing, except the new tree on this page |
| code moved into a function of its own | a theorem for that function, used where the code stood: the example below |
| another way to compute the same, for every input and whatever bytes SHAKE returns | the proof of that function; its statement stays, and so does everything above |
| another type, constant or argument | its statement, and the calls; perhaps `Args` or `KeyArgs` |
| a library function or a crate that was not used before | perhaps a model, with its tests |
| another version of a dependency | `translate/versions.lock` |
| a new public function | `Claim.lean`: `Api`, its three instances, `ModuleCorrect`; `Correct.lean`: a field of `Module`, and `by_module`; `check/Unique.lean`: `view`. If it handles a secret, `../tests/wipe.rs` needs it too, and no check asks for that |
| a new public constant | `Constants` in `Claim.lean` |
| a function or a closure more or less, another name, a library function that was not called before | `check/lists.txt`, when step 3 asks for it: renew it ([Commands](#commands)) and read what has changed in it |
| `mont_reduce` or `upper_halves` | also `check/Xtensa.lean`: the copies of the two as Xtensa has them, the proof about them, and `Stated` if `mont_reduce_spec` says something else |
| a `cfg` that asks for something new | "Other builds" on this page, and the list in `check.sh` |
| a `cfg` for a feature or a target inside a function | if it changes a build that `./check.sh all` translates, that build is no part of the whole any more, and is refused: see "One build only" below. For the other builds under "Not shown", such as `dudect`, nothing is asked |
| an `extern crate`, or a function that calls itself | `check.sh` refuses both: the translation would not show memory or stack that runs out, and the claim would say too much. First the owner's decision |
| another result, another text of an error, or another order of checks | first the owner's decision: the claim changes, perhaps `Spec.lean` too. The texts are in `bottom`, `preHashError`, `LoadError`, `Signs` and `ModuleCorrect` |

Take the tree T that the example run names: `src/` as it was proved.

1. **Read the change:** `git diff T HEAD:src`, and `git diff HEAD -- ../src` for what is not committed: the scripts take the files as they are. Sort it:
   comments; constants; code moved or renamed; changed code; new functions. Some changes do not show in the translation, so look for them here: in
   `wipe_registers`, which has no body there; in `clone_from`, `==` and debug printing of keys, which it leaves out; in a `debug_assert!` or a `const`
   assertion; in code behind a `cfg` that is off in every build that `check.sh` translates; and in a destructor (`impl Drop`), which may
   only wipe: the translation does not say that a value is dropped.
2. **Translate** the old code, `TREE=T translate/translate.sh /tmp/old`, and the new, `translate/translate.sh`. Compile the new at once,
   `lake build Fips204.Rust.Funs`: some output does not type-check, though Aeneas does not complain. If one of the two stops, find out what is refused
   ([What Aeneas refuses](#what-aeneas-refuses)), and propose the remedy for `src/` (rule 1), with the comment `Form required by formal verification: …`.
   Often the remedy is the old form; then the comment tells the next contributor. Then `tools/changed.py /tmp/old`: this list is your work. New items in
   `FunsExternal` or `TypesExternal` may need a model ([From Rust to Lean](#from-rust-to-lean)).
3. **Decide what the change means before you prove anything.** `lake build` compiles whatever does not depend on a failure, so it shows what still holds.
   Usually `Claim.lean` stays as it is, and only proofs follow the code. Write down each theorem whose statement must change. Four cases need more:
   - **Ending.** A call returns exactly where the algorithm of the standard does, and never panics, whatever bytes SHAKE returns: that is part of the claim.
     Code that samples at another time than the standard, or with a limit, makes it false, though every test passes: a `verify` that rejects a bad z before
     it samples; a public key that expands its matrix when it is loaded; a buffer of fixed length for the bytes of SHAKE, however rarely it runs out. Then
     the owner decides: the old code in `src/`, or a weaker claim, there and on this page.
   - **One build only.** If the translation for another target is another one, or that with other features is no part of the whole, the crate, or a library
     that it calls, has got code for one build. Then the owner decides too: the same code for all; one build less in `check.sh` and on this page; or, for a
     single function, a copy of its other form with a proof of its own, as `check/Xtensa.lean` has for `mont_reduce`.
   - **A new function** of a module goes into `Api` and `ModuleCorrect` in `Claim.lean`; a method of `Signer` into `Signs`, and into `Accepts` if it signs;
     one of `Verifier` into `Verifies`. What is not to be proved goes under [Not shown](#not-shown), and into `notShown` in `check/Theorem.lean` or, if
     Aeneas refuses it, into `--exclude` in `translate.sh`. `check.sh` refuses it until then, and a new destructor too. In `check/Unique.lean` it goes into
     `view`: the proof there shows whether the claim says enough about it.
   - **New code before an outside function,** as `SystemRng` before `OsRng`: the claim stays about the outside function. Prove that the new code passes its
     answer on.
4. **Repair from the leaves up.** A proof breaks at the first statement that differs; read the new function next to the old one, not the error alone. For
   code that moved into a new function, give that function a theorem of its own and use it. **If a proof resists, the code may be wrong:** look for an input
   that shows it, and report that first. In the end remove what the new code no longer needs (`tools/unused.lean`).
5. **Check:** `./check.sh`. In a fresh clone, and after an update of a tool: `check/selftest.sh`. Before a release: `check/selftest.sh all`. When step 3 finds
   other lists than `check/lists.txt` has, renew that file and read its diff: a new item without a body, or a function that the claim no longer reaches,
   has to be meant. A new question in `check.sh` needs a wrong answer there, and a new rule in `translate/` has to be tried on code that it must leave
   alone. If `src/` has changed for the sake of the proof, the crate's own checks come next (rule 1).
6. **Bring this page up to date:** the tree in the example run, and its output, by a new run with `all`; the claims; the tables. A change of this page
   alone needs no run. In the commit message: what changed in `Spec.lean`, `Claim.lean`, the models and `translate/`, since these have to be read again.

### An example of a change

`full_reduce32` in `src/helpers.rs` ends with `x.wrapping_add(neg_mask(x) & Q)`. Say that this becomes a function of its own:

```rust
/// Add Q if `x` is negative
fn add_q(x: i32) -> i32 { x.wrapping_add(neg_mask(x) & Q) }
```

Steps 1 to 3, with the output that matters:

~~~
$ TREE=24540d742823 translate/translate.sh /tmp/old  # the code that was proved
$ translate/translate.sh                             # and the code as it is now
$ tools/changed.py /tmp/old
== Funs: 1 new
  helpers.add_q
== Funs: 1 changed
  helpers.full_reduce32
$ . tools/env.sh
$ lake build
error: Fips204/Code/Reduce.lean:95:2: Step failed: could not find a local assumption or a theorem to apply
~~~

Line 95 is in the proof of `full_reduce32_spec`, where the code now calls `add_q`: no theorem says what that returns. Step 4 writes one, above it. Most of
the proof moves there, too:

```lean
/-- **add_q**: x, plus q if it is negative -/
@[step]
theorem add_q_spec (x : Std.I32) (h1 : -q < x.val) (h2 : x.val < q) :
    helpers.add_q x ⦃ r => r.val = x.val + if x.val < 0 then q else 0 ⦄ := by
  unfold helpers.add_q
  step as ⟨i1, hi1⟩   -- neg_mask
  step as ⟨i2, hi2⟩   -- &
  have hi2' : i2.val = if x.val < 0 then q else 0 := by rw [hi2, hi1, mask_and, q_val]
  rw [← hi2']; apply wadd <;> rw [hi2'] <;> split <;> omega

/-- **full_reduce32**: r mod q, in [0, q) -/
@[step]
theorem full_reduce32_spec (a : Std.I32) (h1 : -2143289344 < a.val) (h2 : a.val < 2143289344) :
    helpers.full_reduce32 a ⦃ r => r.val = a.val % q ⦄ := by
  unfold helpers.full_reduce32
  step as ⟨x, x1, x2, x3⟩   -- partial_reduce32
  step as ⟨r, hr⟩           -- add_q: found by its mark, @[step]
  rw [hr]; split <;> omega
```

The statement of `full_reduce32_spec` is the old one, so nothing above it changes, and `lake build` goes through. `./check.sh` then ends with the new tree,
and with `README.md names another one`: step 6 is left.

### What Aeneas refuses

When Aeneas translates the source and only the types in its Lean are wrong, mend `translate/port.py`, not the Rust.

| You see | Cause | Write |
|---|---|---|
| `Unreachable`, `Could not match the contexts` at a loop | an array is used again after `iter_mut().zip(…)`, or a `&[&[u8]]` was used before the loop | `iter_mut().enumerate()` and an index; `[&[u8]; N]` by value |
| `Nested borrows are not supported yet` | a loop over a slice of slices | the same; or, if only the caller knows the length, a helper that takes `&[impl AsRef<[u8]>]`, as `absorb` in `hashing.rs` |
| `Joining region abstractions containing shared loans…`, `Found a case of unsupported nested borrows` | a slice that was taken out of an array of slices, in or after a loop | each slice as an argument of its own: `for i in [x, y]` |
| `Breaks to outer loops…`, `Continue to outer loops…` | `return` or a check in a loop inside or just after another | `break` and a check after the loop, or a flag |
| `Can't end abstraction … non-endable` | a closure returns a borrow of its argument, as in `flat_map` | a loop over the outer items, and one over the inner ones |
| `Could not read a borrow` | `let [x] = f(…)` moves a polynomial out of an array | keep the array and use `x[0]`; not `[ref x]`, which leaves a copy on the stack |
| `Dynamic trait types…`, `Higher-ranked vtables…`; `Internal error` at a closure | `dyn` outside of a parameter, also by `rng.as_rngcore()`; a closure lent from a `let` | `dyn` only as `&mut dyn RngCore` or `&dyn Fn() -> …` in a parameter: there `translate.sh` makes the function generic, in a copy. In the call, `rng` itself and the closure written out: `&\|\| …` |
| `Unimplemented` at `find` | the signature of `Iterator::find` on a slice | `iter().find_map(…)` |
| `Internal error` after minutes | a closure in a big loop with `continue` | `fold` instead of `map().sum()` |
| `port.py`: `an iterator that writes, without a model` | `zip` or `chain` over `iter_mut()`, or `chunks_exact_mut(n).enumerate()`: Aeneas translates it, but its library has no way back for the borrowed entries | `iter_mut().enumerate()` or `chunks_mut(n).enumerate().take(k)` (not without `take`), and an index; one loop for each array. A model would do too (in `Models.lean`, under "Iterators that write", and a row in `writing_iterators` of `port.py`), but it has to be trusted |
| no error, but Lean finds a wrong type after the first of two loops `for (i, x) in v.iter_mut().enumerate()` | two `&mut` arguments, one loop each | an index loop for the first |
| `Improperly typed constant`, assembler or register tricks | code without a value, such as wiping registers | `--opaque` in `translate/translate.sh` |

`ONLY=… translate/translate.sh` names every refused construct in one function and what it calls, within seconds (all of signing: a minute). So try several
forms, each in a copy of `src/` that `TREE` names, and take the one that changes the fewest lines and the least machine code. What `port.py` or Lean
refuses, this does not show: for that, translate everything and compile it; a function that translates alone can also fail in company. With
`AENEAS_OPTS="-sequential -print-error-emitters"` each error also names its place in the OCaml source of Aeneas, which is on GitHub.

**Find the smallest input that fails, then change only that.** Whoever rewrites loops until the errors stop changes several times as many lines. And look
whether `src/` has such a loop already: that form has a model, and a proof to follow.

**Not a reason for a change:** `debug_assert!` (compiled out), `[T0; K]` and `DIGEST_LENS` (`consts.py`), one loop over `iter_mut().enumerate()` or
`chunks_mut(n).enumerate().take(k)`, `digest_blocks`, closures that hold a `&mut` (`port.py`).

**Where `src/` is written for the proof**, a comment gives the form there and the one that Aeneas, `port.py` or Lean refused:
`grep -rn 'Form required by formal verification' ../src`.

### From Rust to Lean

`translate/translate.sh` says what happens in each of its six steps: a copy of the crate, three rules for `dyn`, **Charon** (Rust to LLBC), `consts.py` (two
rewrites of constants), **Aeneas** (LLBC to Lean), `port.py` (puts the library models in, and mends what does not compile). With `WORK=/tmp/w` all that lies
in between stays in `/tmp/w`. Do not edit the result by hand; change a script, and let it stop when the code is not what it expects.

Types of other crates stand in the translation, so `translate/versions.lock` fixes their versions: it becomes the `Cargo.lock` of the copy. Where it no
longer fits `Cargo.toml`, cargo takes the newest version without a word; `check.sh` tells. Then run `cargo update -w` in a copy (for newer versions of
everything, `cargo update`), save its `Cargo.lock` as `translate/versions.lock`, and run `check.sh` again.

**Library models** (`Fips204/Models.lean`, `TypeModels.lean`, by hand, trusted). For a library function that Aeneas does not know it leaves an axiom. Those
that return `Result …` and are only mentioned (hash, random) stay axioms: they say nothing. For the others write a definition with the name and the
arguments of the axiom; the line starts with `def` or `structure`. Write what the Rust documentation says, failure included, and nothing that is not used.
Add the facts you rely on to `check/models.rs` (about Rust) and `check/Models.lean` (about the model); `check.sh` refuses a model that is not named there.

### Writing a proof

For a first look at one, read `mat_entry` in `Code/Mat.lean`: the innermost loop of `mat_vec_mul_into`. A new module begins like the others: `module`, its
imports, a head that says what it is about, `@[expose] public section`: then a changed proof rebuilds one file. `lake build` takes every file in `Fips204/`.

- Write the statement first, with `sorry`, and use it above before you prove it.
- Run a statement before you prove it, on extreme inputs: Lean can run translated functions that do not hash (`#eval`).
- Compile after every few lines and read the goal. When `omega` fails, its counterexample names the missing fact.
- When a proof fights back: is the statement true? Is it in the right form? Only then look for another tactic.

**Steps:** array accesses are equations, `rw [at_ v i h, bind_ok]`. A call: `refine WP.spec_bind (thm …) fun x hx => ?_`. (`step as ⟨x, hx⟩` finds a theorem
marked `@[step]` itself, but it also rewrites the goal.) `refine via e ?_` by an equation; `runs h with x hx` for several statements that one theorem is
about; `tidy` for those that only move data. Where a function has `if CTEST` parts, `simp only [Bool.false_eq_true, ↓reduceIte]` first. Theorems on machine
operations: `.lake/packages/aeneas/backends/lean/Aeneas/Std/Scalar/`.

**Lean is slow**

- Import single modules of mathlib, never all of it.
- Finite facts: `decide +kernel`. `native_decide` would add an axiom.
- `omega` wants few facts: `have` a bound in its own lemma. `nlinarith` is slow; use `mul_bd`. `simp only [bind_ok, …]` or `tidy`, never `simp` on generated
  code.
- More than 5 seconds for one theorem: `set_option profiler true in` before it. It is usually one tactic.

**Lean complains**

| You see | Cause | What works |
|---|---|---|
| `rw` finds nothing, though the term is there | equal only by definition, or `step` has rewritten it | `have h : (the form you need) := h`; `refine via … ?_` |
| the same, after `rintro ⟨x, y⟩` or at a `match (x, y) with …`; or `omega` has a counterexample that looks fine under `⦃ a b => … ⦄` | `uncurry f (x, y)`, `WP.uncurry'` | `rw [uncurry_apply_pair]` or `tidy`; `rw [WP.uncurry'_pair]` |
| the same, inside a function of Aeneas' library | its bind is `>>=` | `bind_tc_ok` instead of `bind_ok`; in a `simp only`, both |
| "maximum recursion depth" | Lean takes a big literal apart, or computes modulo q | name the argument, `(n := …)`; `congrArg` or `rw`, never `congr`; at `scalar_tac`: only `x.val ≤ Usize.max` by it, first of all, then `omega`; state a hypothesis in the form of the definition it is for |
| Lean dies, or "excessive memory consumption" in the kernel, at an `omega` or `scalar_tac` that succeeds | a fact about a machine operation on a big literal, or terms in Z_q, got into the proof | cut the file in halves until you have the theorem; `clear` the fact first, or a lemma about integer variables |
| `(spec_ok _).mpr …` times out (look at the column of the error) | arrays are opened before the value is known | `rw [spec_ok]; exact …` |
| `unfold` or `change` does not open `(inst).call_once` | the instance is in the way | `dsimp only` first |
| `omega` has a "counterexample" to something true | two quotients, or a number behind a definition; a `?m` in it: it stands in an argument whose numbers are not known yet | linear bounds, split by hand; constants as notations; name the argument, `(z := z)` |
| a `refine` with a loop rule takes 10 s or times out | an argument was elaborated too early | give it only the invariant, with the type of the state, `fun k (p : Poly × Std.I32) => …`, and `?_` for the rest; `apply` instead of `refine` |
| timeout at `isDefEq` or `whnf`, at a call | two calls differ in an argument, and Lean unfolds both | `attribute [local irreducible] f`, or a higher limit; then the wrong argument shows |
| goals fill pages, or a whole theorem times out at its first line | hash calls and reader types | `generalize` them first (`call_in%`) |
| `cases h` fails for `h : ok a = ok b`; `rfl` fails on a function with a `do` | `Result` does not reduce here | `Result.ok_injective h`; `bind_ok x _`, or `simp [f]` |
| two equal `match`es differ: "not exposed", or "did not find an occurrence of the pattern" | the module system | a named predicate, or a disjunction, instead of a `match` in a statement; for something of a library `import all` its module |
| `decide` fails at `I32.min`, `I32.size` | they are irreducible | `simp [I32.size, I32.numBits]`, or `scalar_tac` |
| "ill-formed syntax", "typeclass instance problem is stuck" in a `do` | Aeneas has its own `do` | `match`, `.1` and `.2`, parentheses, types written out |

### Versions

They belong together; do not mix them.

| What | Version | Fixed in |
|---|---|---|
| Aeneas and its Lean library, with Charon 0.1.343 | nightly-2026.12.24-e70d34e | `tools/env.sh`, with the checksum in `tools/setup.sh`; the same commit in `lakefile.lean` |
| the Rust nightly that Charon drives | nightly-2026-11-25 | that release of Aeneas, in `rust-toolchain`; `setup.sh` reads it there |
| Lean, with its judge, the two other kernels and what exports to them | 4.36.0 | `lean-toolchain` |
| mathlib and other Lean libraries | v4.36.0, … | `lake-manifest.json` |
| the crates in the translation | | `translate/versions.lock` |

Step 6 of `check.sh` runs the tests with your default Rust, and says which that is.

A newer Aeneas means new values in the first four rows, as that release wants them. Then come `tools/setup.sh` and `check/selftest.sh`, and a look at
`consts.py`, `port.py` and the models, since it may do some of that itself. Nobody has done this yet. Should this release of Aeneas be gone one day, build
it from its source at commit `e70d34e` and put it in `PATH`.
