# How to keep the proof of fips204

`README.md` says what is proved. This file says how to keep it true when the code changes (section 3). Read 1, 2 and 6 first. Look things up in 4, 5 and 7.

1. Rules · 2. Tools · 3. When the code has changed · 4. What Aeneas refuses · 5. From Rust to Lean · 6. How the proof is built · 7. When something fails

## 1. Rules

They come from the owner of the crate.

1. **The crate is verified as it is written.** Look for a translator flag, a script or a library model before you change a line of Rust.
   If a line has to change, propose it for `src/`; the owner decides. It must be as good to read as the old one and add no copy of a secret, and no branch
   on one. CI checks what a call leaves in memory (`tests/wipe.rs`), how much stack it uses (`tests/stack.rs`), and that no branch has taken the place of one
   of today's masks (`.github/scripts/ct_guard.py`; the job `ct_guard` in `.github/workflows/test.yml` shows how). CI sees no other branch on a secret: for
   that, read the compiled code.
2. **Keep the rules for `dyn` few** (step 2 of `translate/translate.sh`), and say what each is for. They only touch a copy, and only do what must not be done
   to `src/`.
3. **No secret may be left on the stack.** That is why `src/` keeps its `dyn`: without it, functions that wipe the stack become generic, and then the user's
   program would compile them, with other settings.
4. **The owner reads `Spec.lean` against the standard.** Do not change it unless the standard or the crate's rules changed, and then say
   which definitions. No Rust names in it.
5. **Claim no more than the theorem says.** "Proved" is for Lean, "tested" for the rest.

## 2. Tools

They are too large for the repository. `tools/setup.sh` downloads them, once (Linux x86-64, 15 GB of disk, 8 GB of memory), to `.tools` and `.lake` here. Git
ignores both, and the scripts find them there: Aeneas nightly-2026.12.24-e70d34e with Charon 0.1.343, Lean 4.36.0 and mathlib. Only the Rust nightly of Charon
goes elsewhere, to rustup. The versions belong together; do not mix them. A second clone needs copies of `.tools` and `.lake/packages`, not links: a build
writes there. Should that release of Aeneas be gone one day, build Aeneas from its source at commit `e70d34e` and put it in `PATH`.

All commands run in this folder:

```bash
./check.sh                               # the whole question: does the proof hold for this code? 4 minutes; on two threads 12
check/selftest.sh                        # the same, and then: does check.sh refuse what is wrong? 6 minutes
translate/translate.sh                   # only translate the crate, to Fips204/Rust: 1 minute, 2 GB of memory. What cargo prints does not matter
TREE=T translate/translate.sh /tmp/old   # translate src/ as it is in the git tree T, to /tmp/old, for:
tools/changed.py /tmp/old                # which definitions are different now? With a part of a name after it: how do they differ?
ONLY=fips204::ntt::ntt_into translate/translate.sh   # does this function translate? Which construct is refused, and where?
tools/statements.py Code/Ntt             # what a module proves, without the proofs
. tools/env.sh                           # puts lake into PATH, for:
lake build Fips204.Code.Ntt              # compile what is out of date, up to this module; without a name, everything (from scratch: half a minute to 2)
lake env lean --run check/Theorem.lean Fips204.Correct   # after that: is everything public in the claim, and what does the proof rest on? 8 seconds
lake lean x.lean                         # one file, for example a scratch file with "#print axioms fips204.…"
```

## 3. When the code has changed

Take the tree T that `README.md` names: `src/` as it was proved.

1. **Read the change:** `git diff T HEAD:src`. Sort it: comments; constants; code moved or renamed; changed code; new functions. Some changes do
   not show in the translation, so look for them here: in `h256_xof`, `h256_xof_two`, `g128_xof`, `shake256_wiped` and `wipe_registers`, which have no body
   there; in `clone_from`, `==` and debug printing of keys, which it leaves out; in a `debug_assert!` or a `const` assertion; in code behind a `cfg` that is
   off on x86-64 Linux with the default features; and in a destructor (`impl Drop`), which may only wipe: the translation does not say that a value is
   dropped.
2. **Translate** the old code, `TREE=T translate/translate.sh /tmp/old`, and the new, `translate/translate.sh`. Compile the new at once, `lake build
   Fips204.Rust.Funs`: some output does not type-check, though Aeneas does not complain. If one of the two stops, find out what is refused (section 4), and
   propose the remedy for `src/` (rule 1), with the comment `Form required by formal verification: …`.
   Then `tools/changed.py /tmp/old`: this list is your work. New items in `FunsExternal` or `TypesExternal` may need a model (section 5).
3. **Decide what the change means before you prove anything.** `lake build` compiles whatever does not depend on a failure, so it shows what still holds.
   Usually `Claim.lean` stays as it is, and only proofs follow the code. Write down each theorem whose statement must change.
   The claim is also about ending: a call returns only where the algorithm of the standard does. Code that returns before a sampler has run, where the
   standard samples first, makes it false, even if every answer is right (a `verify` that rejects a bad z at once). Then the owner decides: the old order
   in `src/`, or a weaker claim, here and in `README.md`.
   A new function of a module goes into `Api` and `ModuleCorrect` in `Claim.lean`; a method of `Signer` into `Signs`, and into `Accepts` if it signs; one of
   `Verifier` into `Verifies`. What is not to be proved goes under "Not shown" in `README.md`, and into `notShown` in `check/Theorem.lean` or, if Aeneas
   refuses it, into `--exclude` in `translate.sh`. `check.sh` refuses it until then, and a new destructor too. But it only sees that the claim mentions a
   function, not whether it says enough: make the function wrong on purpose, and see Lean refuse it.
   When new code of the crate comes between a claim and an outside function (as `SystemRng` before `OsRng`), the claim stays about the outside function:
   prove that the new code passes its answer on.
4. **Repair from the leaves up.** A proof breaks at the first statement that differs; read the new function next to the old one, not the error alone.
   For code that moved into a new function, give that function a theorem of its own and use it. Then remove what the new code no longer needs:
   `lake lean tools/unused.lean` (`take_all` and `written_eq` are always in its list). Statements in `Math/` do not change: they know nothing of the code.
5. **Check:** `./check.sh`. Before a release, in a fresh clone, and after an update of a tool: `check/selftest.sh`. It runs `check.sh`, and then shows
   it a wrong digit in a vector, a proof with a `sorry`, a mistake in the code and more; each has to be refused. A new question in `check.sh` needs a
   wrong answer there. A lemma that says too little does no harm, since the theorem above it would not go through; only what `README.md` lists under
   "must be trusted" has to be read.
   Then bring `README.md` up to date, which needs no second run: the tree, which the last line of `check.sh` prints, and the claims. In the commit message:
   what changed in `Spec.lean`, `Claim.lean`, the models and `translate/`, since these have to be read again.

## 4. What Aeneas refuses

When Aeneas translates the source and only the types in its Lean are wrong, mend `translate/port.py`, not the Rust.

| You see | Cause | Write |
|---|---|---|
| `Unreachable`, `Could not match the contexts` at a loop | an array is used again after `iter_mut().zip(…)`, or a `&[&[u8]]` was used before the loop | `iter_mut().enumerate()` and an index; `[&[u8]; N]` by value |
| `Nested borrows are not supported yet` | a loop over a slice of slices | the same |
| `Breaks to outer loops…`, `Continue to outer loops…` | `return` or a check in a loop inside or just after another | `break` and a check after the loop, or a flag |
| `Can't end abstraction … non-endable` | a closure returns a borrow of its argument, as in `flat_map` | a loop over the outer items, and one over the inner ones |
| `Could not read a borrow` | `let [x] = f(…)` moves a polynomial out of an array | keep the array and use `x[0]`; not `[ref x]`, which leaves a copy on the stack |
| `Dynamic trait types…`, `Higher-ranked vtables…` | `&dyn Fn`, `&mut dyn RngCore` | `&mut impl RngCore`; `f: impl FnOnce() -> …` with the closure written in the call, not in a `let` before it. `translate.sh` does this, to a copy, if only comments stand between the two; if not: `Internal error` |
| `Unimplemented` at `find` | the signature of `Iterator::find` on a slice | `iter().find_map(…)` |
| `Internal error` after minutes | a closure in a big loop with `continue` | `fold` instead of `map().sum()` |
| `port.py`: `an iterator that writes, without a model` | `zip` or `chain` over `iter_mut()`, or `chunks_exact_mut(n).enumerate()`: Aeneas translates it, but its library has no way back for the borrowed entries | `iter_mut().enumerate()` or `chunks_mut(n).enumerate().take(k)` (not without `take`), and an index; one loop for each array. A model would do too, but it has to be trusted |
| no error, but Lean finds a wrong type after the first of two loops `for (i, x) in v.iter_mut().enumerate()` | two `&mut` arguments, one loop each | an index loop for the first |
| `Improperly typed constant`, assembler or register tricks | code without a value, such as wiping registers | `--opaque` in `translate/translate.sh` |

`ONLY=… translate/translate.sh` names every refused construct in one function and what it calls, within seconds (all of signing: a minute). So try several forms, and take
the one that changes the fewest lines and the least machine code. What `port.py` or Lean refuses, this does not show: for that, translate everything and
compile it; a function that translates alone can also fail in company. For an error without a place: `AENEAS_OPTS="-sequential -print-error-emitters"`, and
read the OCaml source of that place on GitHub.
**Find the smallest input that fails, then change only that.** Whoever rewrites loops until the errors stop changes several times as many lines. And look
whether `src/` has such a loop already: that form has a model, and a proof to follow.

**Not a reason for a change:** `debug_assert!` (compiled out), `[T0; K]` and `DIGEST_LENS` (`consts.py`), one loop over `iter_mut().enumerate()` or
`chunks_mut(n).enumerate().take(k)`, `digest_blocks`, closures that hold a `&mut` (`port.py`).

**Where `src/` is written for the proof**, a comment gives the form there and the one that Aeneas, `port.py` or Lean refused:
`grep -rn 'Form required by formal verification' ../src`.

## 5. From Rust to Lean

`translate/translate.sh` says what happens in each of its six steps: a copy of the crate, four rules for `dyn`, **Charon** (Rust to LLBC), `consts.py` (two rewrites of
constants), **Aeneas** (LLBC to Lean), `port.py` (puts the library models in, and mends what does not compile). With `WORK=/tmp/w` all that lies in between stays in
`/tmp/w`. Do not edit the result by hand; change a script, and let it stop when the code is not what it expects.

Types of other crates stand in the translation, so `translate/versions.lock` fixes their versions: it becomes the `Cargo.lock` of the copy. Where it no longer
fits `Cargo.toml`, cargo takes the newest version without a word; `check.sh` tells. Then run `cargo update -w` in a copy (for newer versions of everything,
`cargo update`), save its `Cargo.lock` as `translate/versions.lock`, and run `check.sh` again.

**Library models** (`Fips204/Models.lean`, `TypeModels.lean`, by hand, trusted). For a library function that Aeneas does not know it leaves an axiom.
Those that return `Result …` and are only mentioned (hash, random) stay axioms: they say nothing. For the others write a definition with the name and
the arguments of the axiom; the line starts with `def` or `structure`. Write what the Rust documentation says, failure included, and nothing that is not used.
Add the facts you rely on to `check/models.rs` (about Rust) and `check/Models.lean` (about the model); `check.sh` refuses a model that is not named there.
Never add an axiom that states a property.

**Reading the output**

| Rust | Lean |
|---|---|
| a function that can panic | `f : A → Result B`; `Result` is `ok v`, a failure, or it never ends |
| a statement | `let x ← e` |
| a loop | `f_loop`, or `f_loop0`, `f_loop1`, …, calls `loop body start`; the body returns `cont state` or `done result`; nested: `f_loop0_loop0` |
| `&mut a[i]` | the value, and a function that puts a new value back |
| a closure | what it captures, and `f.call_mut`; to open it: `change f.call_mut c i ⦃ _ ⦄` first |
| `[i32; 256]` | `Array Std.I32 256#usize` |

`f x ⦃ r => P r ⦄` says: `f x` returns some r, without failure, and P r holds. Functions that hash are mostly type arguments: read them with `grep -v 'typenum\|generic_array'`.

## 6. How the proof is built

```
Spec            FIPS 204, and the rules of the crate; no Rust
Math/           facts about the standard; no Rust
Models, Rust/   the library models, and the translated crate
Claim           what is assumed, and what is proved: definitions only
Lib/            loops, arrays, bytes, arithmetic, hashing, and code that may not end (Sim)
Code/           one theorem for each Rust function; at the top KeyGen, Keys, Verify, Sign, and with the methods of the traits PublicVerify, PublicSign
Correct         the theorem
```

A fact that mentions no Rust goes to `Math/`: there it is short, and it survives a new translation. A proof in `Code/` steps through the code, turns each
result into the words of `Math/`, and applies a lemma from there. Prove once for all parameter sets; `Args` and `KeyArgs` tie the code's constants to `Params`.

The words are explained at the top of the modules that define them; `tools/statements.py Lib/Data Lib/Loop Lib/Sim` prints them. In short:

- **`Lib/Data`:** `v⟦i⟧` entry of an array, 0 outside; `co p n`, `cz p n` a coefficient as an integer and modulo q; `Bd B p` within ±B; `Canon p` in [0, q).
  In `Code/Ntt`: `Hat f r`, the array r holds the NTT of the polynomial f.
- **`Lib/Loop`:** every loop goes through one rule, `iterate`, or its forms `for_range`, `for_slice`, `for_mut`, `for_enum`, …; you say what holds before pass k;
  `pass f` opens one pass. `consume` is for `fold`, `sum`, `find_map`; `build` for `from_fn`.
- **`Lib/Sim`:** as far as the proof knows, an algorithm that samples may never end, so it is a `Run`, a function of a round limit. `Sim Q m g`: the code m
  never fails; if m or the algorithm g returns, so does the other, and Q relates the results. One rule for each shape: `step`, `bind`, `loop`, `passes`,
  `fills`, `writes`, `det`, `after`. Every function that hashes for a sampler, and everything above, is stated with it.

**Steps:** array accesses are equations, `rw [at_ v i h, bind_ok]`. A call: `refine WP.spec_bind (thm …) fun x hx => ?_`. (`step as ⟨x, hx⟩` finds a theorem
marked `@[step]` itself, but it also rewrites the goal.) `refine via e ?_` by an equation; `runs h with x hx` for several statements that one theorem is about;
`tidy` for those that only move data. Where a function has `if CTEST` parts, `simp only [Bool.false_eq_true, ↓reduceIte]` first. Theorems on machine
operations: `.lake/packages/aeneas/backends/lean/Aeneas/Std/Scalar/`.

Every statement about arithmetic has two halves: a bound, which the caller needs against overflow, and the value modulo q. `Rinv` = 2⁻³² is what `mont_reduce`
leaves; `inv_ntt` cancels it, and above `Code/Vector` it does not appear.

**How to work**

- Write the statement first, with `sorry`, and use it above before you prove it. A wrong statement is the most expensive mistake.
- Run a statement before you prove it, on extreme inputs: Lean can run translated functions that do not hash (`#eval`).
- Compile after every few lines and read the goal. When `omega` fails, its counterexample names the missing fact.
- When a proof fights back: is the statement true? Is it in the right form? Only then look for another tactic.

For a first look at a proof, read `mat_entry` in `Code/Mat.lean`: the innermost loop of `mat_vec_mul_into`. What each module is about stands at its top.

## 7. When something fails

**Lean is slow**

- Import single modules of mathlib, never all of it. `module` on the first line and `@[expose] public section`: then a changed proof rebuilds one file.
- Finite facts: `decide +kernel`. Never `native_decide`: it adds an axiom. In `Fips204/`, `check.sh` refuses it.
- `omega` wants few facts: `have` a bound in its own lemma. `nlinarith` is slow; use `mul_bd`. `simp only [bind_ok, …]` or `tidy`, never `simp` on generated code.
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
| goals fill pages | hash calls and reader types | `generalize` them first (`read_in%`, `call_in%`) |
| `cases h` fails for `h : ok a = ok b`; `rfl` fails on a function with a `do` | `Result` does not reduce here | `Result.ok_injective h`; `bind_ok x _`, or `simp [f]` |
| two equal `match`es differ: "not exposed", or "did not find an occurrence of the pattern" | the module system | a named predicate, or a disjunction, instead of a `match` in a statement; for something of a library `import all` its module |
| `decide` fails at `I32.min`, `I32.size` | they are irreducible | `simp [I32.size, I32.numBits]`, or `scalar_tac` |
| "ill-formed syntax", "typeclass instance problem is stuck" in a `do` | Aeneas has its own `do` | `match`, `.1` and `.2`, parentheses, types written out |
