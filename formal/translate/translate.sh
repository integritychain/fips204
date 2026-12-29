#!/bin/bash
# translate.sh [OUT]: translate the crate, as it is now, to Lean files in OUT; without OUT in Fips204/Rust, which the proof is about.
# 1 minute on 24 threads, almost all in Aeneas, which prints nothing meanwhile. Variables that change what it does:
#   TREE   a git tree to translate in place of src/, for example the one that README.md names
#   ONLY   an item: only say whether Aeneas can translate it and what it calls. fips204::ntt::ntt_into, or
#          "{impl fips204::traits::Verifier for _}", or fips204::types::PrivateKey::sign_with for a method without a trait
#   WORK   a folder that keeps what lies in between: the copy of the crate, the output of Charon, and that of Aeneas in WORK/lean
set -e; here=$(CDPATH= cd "$(dirname "$0")" && pwd); . "$here/../tools/env.sh"
out=$here/../Fips204/Rust; [ -z "$1" ] || out=$1; mkdir -p "$out"; out=$(cd "$out" && pwd)
if [ -z "$WORK" ]; then WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; fi; mkdir -p "$WORK"; work=$(cd "$WORK" && pwd)

# 1. Copy the crate, with the versions of other crates that the proof knows. The copy is committed, so that "git diff" there shows step 2
rm -rf "$work/crate" "$work/lean"; mkdir "$work/crate"; cd "$here/../.."
git ls-files -z -c -o --exclude-standard -- . ':!formal' | while IFS= read -r -d '' f; do [ ! -f "$f" ] || cp --parents "$f" "$work/crate"; done
[ -z "$TREE" ] || { rm -r "$work/crate/src"; mkdir "$work/crate/src"; git archive "$TREE" | tar x -C "$work/crate/src"; }
cd "$work/crate"; cp "$here/versions.lock" Cargo.lock
git init -q; git add -Af; git -c core.hooksPath=/dev/null -c user.name=x -c user.email=x commit -q --no-gpg-sign -m original

# 2. Aeneas cannot translate "dyn": where the crate has it, make the functions generic. No result depends on that
perl -0pi -e '
  s/&mut dyn RngCore/&mut (impl RngCore + ?Sized)/g;
  s/&dyn Fn\(\) -> /impl FnOnce() -> /g;
  s/\(rng\.as_rngcore\(\)(?=[,)])/(rng/g;          # no conversion to dyn where rng is an argument
  # a closure is written where it is passed: Aeneas needs it there. Only comments may stand between, so that every name still means the same
  s/ *let mu = (\|\| [^;]*);\n((?: *(?:\/\/.*)?\n)*)( *self\.\w+\([\w, ]*)&mu\b/$2$3$1/g;
' src/*.rs

# 3. Charon, Rust to LLBC: every public item, the methods of the four traits, and all that they call; release code with overflow checks kept on
flags=(--preset=aeneas --no-dedup-serialized-ast --rustc-arg=-Cdebug-assertions=off --rustc-arg=-Coverflow-checks=on)
if [ -n "$ONLY" ]; then flags+=(--start-from "$ONLY"); else flags+=(--start-from-pub)
  for t in KeyGen SerDes Signer Verifier; do flags+=(--start-from "{impl fips204::traits::$t for _}"); done; fi
# without a body: the four functions that call SHAKE, and one that only wipes registers
for f in hashing::h256_xof hashing::h256_xof_two hashing::g128_xof hashing::shake256_wiped helpers::wipe_registers; do flags+=(--opaque "fips204::$f"); done
# not at all: comparing and printing public keys, and clone_from (a closure that writes to what it holds)
flags+=(--exclude "{impl core::cmp::PartialEq<_> for fips204::types::PublicKey<_, _>}" --exclude "{impl core::fmt::Debug for fips204::types::PublicKey<_, _>}"
  --exclude "{impl core::clone::Clone for fips204::types::PrivateKey<_, _>}::clone_from")
# no flags from elsewhere: a config file of cargo or RUSTFLAGS could switch on lines that users of the crate do not get
CARGO_ENCODED_RUSTFLAGS= charon cargo "${flags[@]}" --dest-file "$work/a.llbc"

# 4. Two rewrites of constants
python3 -I "$here/consts.py" "$work/a.llbc" "$work/b.llbc"

# 5. Aeneas, LLBC to Lean. One error is expected: it translates the constant DIGEST_LENS, but cannot print its name; port.py puts that in.
# Other errors are listed, those in the three modules once
aeneas -no-progress-bar -backend lean -filter-trait-methods -split-files $AENEAS_OPTS -dest "$work/lean" "$work/b.llbc" > "$work/aeneas.log" 2>&1 || true
python3 -I - "$work/aeneas.log" <<'P'
import re, sys
log = re.sub(r'ml_dsa_(44|65|87)', 'ml_dsa_…', re.sub(r'\x1b\[[\d;?]*[a-zA-Z]', '', open(sys.argv[1]).read()))
errors = dict.fromkeys(re.findall(r"\[Error\] (.*)\n(?:Source: '(.*)', lines (.*)\n)?", log))
errors = [e for e in errors if e[0] != 'Could not find: fips204::types::pre_hash::DIGEST_LENS']
for text, file, lines in errors: print(f'Aeneas: {text} | {file} {lines}')
sys.exit(bool(errors))
P
[ -f "$work/lean/Funs.lean" ] || { tail "$work/aeneas.log"; exit 1; }
[ -z "$ONLY" ] || { echo "Aeneas can translate $ONLY"; exit; }

# 6. Put the library models in, and mend what does not compile
python3 -I "$here/port.py" "$work/lean" "$here/../Fips204" "$out"
