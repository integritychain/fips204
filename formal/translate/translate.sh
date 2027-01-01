#!/bin/bash
# translate.sh [OUT]: translate the crate, as it is now, to Lean files in OUT; without OUT in Fips204/Rust, which the proof is about.
# 1 minute on 24 threads, almost all in Aeneas, which prints nothing meanwhile. Variables that change what it does:
#   TREE   a git tree, for example the one that README.md names, or a folder, to translate in place of src/
#   TARGET a target to translate for, in place of x86-64 Linux, for example aarch64-apple-darwin
#   FEATURES the features to translate with, in place of the default ones, for example ml-dsa-65 or ml-dsa-44,ml-dsa-65,ml-dsa-87
#   ONLY   an item: only say whether Aeneas can translate it and what it calls. fips204::ntt::ntt_into, or
#          "{impl fips204::traits::Verifier for _}", or fips204::types::PrivateKey::sign_with for a method without a trait
#   WORK   a folder that keeps what lies in between: the copy of the crate, the output of Charon, and that of Aeneas in WORK/lean
set -e; here=$(CDPATH= cd "$(dirname "$0")" && pwd); . "$here/../tools/env.sh"
out=$here/../Fips204/Rust; [ -z "$1" ] || out=$1; mkdir -p "$out"; out=$(cd "$out" && pwd); [ ! -d "$TREE" ] || TREE=$(cd "$TREE" && pwd)
if [ -z "$WORK" ]; then WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; fi; mkdir -p "$WORK"; work=$(cd "$WORK" && pwd)

# 1. Copy the crate, with the versions of other crates that the proof knows. The copy is committed, so that "git diff" there shows step 2
rm -rf "$work/crate" "$work/lean"; mkdir "$work/crate"; cd "$here/../.."
git ls-files -z -c -o --exclude-standard -- . ':!formal' | while IFS= read -r -d '' f; do [ ! -f "$f" ] || cp --parents "$f" "$work/crate"; done
[ -z "$TREE" ] || { rm -r "$work/crate/src"; mkdir "$work/crate/src"
  if [ -d "$TREE" ]; then tar c -C "$TREE" .; else git archive "$TREE"; fi | tar x -C "$work/crate/src"; }
cd "$work/crate"; cp "$here/versions.lock" Cargo.lock
git init -q; git add -Af; git -c core.hooksPath=/dev/null -c user.name=x -c user.email=x commit -q --no-gpg-sign -m original

# 2. Aeneas cannot translate "dyn": where the crate has it, make the functions generic. No result depends on that
perl -pi -e '
  s/&mut dyn RngCore/&mut (impl RngCore + ?Sized)/g;
  s/&dyn Fn\(\) -> /impl FnOnce() -> /g;
  s/&\|\| /|| /g;          # and give them the closure itself: Aeneas cannot borrow one
' src/*.rs

# 3. Charon, Rust to LLBC: every public item, the methods of the four traits, and all that they call; release code with overflow checks kept on
flags=(--preset=aeneas --no-dedup-serialized-ast --rustc-arg=-Cdebug-assertions=off --rustc-arg=-Coverflow-checks=on)
if [ -n "$ONLY" ]; then flags+=(--start-from "$ONLY" --start-from fips204::types::R0)   # R0 for consts.py, which needs a repeat to copy
else flags+=(--start-from-pub)
  for t in KeyGen SerDes Signer Verifier; do flags+=(--start-from "{impl fips204::traits::$t for _}"); done; fi
# without a body: a function that only wipes registers
flags+=(--opaque fips204::helpers::wipe_registers)
# not at all: comparing and printing public keys, and clone_from (a closure that writes to what it holds)
flags+=(--exclude "{impl core::cmp::PartialEq<_> for fips204::types::PublicKey<_, _>}" --exclude "{impl core::fmt::Debug for fips204::types::PublicKey<_, _>}"
  --exclude "{impl core::clone::Clone for fips204::types::PrivateKey<_, _>}::clone_from")
# what cargo gets: another target, other features. For another target the toolchain has no core library, but its source, and compiling that takes seconds.
# Only core is compiled: a crate that uses alloc or std does not build for another target, and check.sh counts on that
build=()
if [ -n "$TARGET" ]; then
  host=$(charon toolchain-path); source=$host/lib/rustlib/src/rust/library; lib=$work/sys/lib/rustlib/$TARGET/lib
  rm -rf "$work/sys"; mkdir -p "$lib"; ln -s "$host/lib/rustlib/x86_64-unknown-linux-gnu" "$work/sys/lib/rustlib"
  compile() { "$host/bin/rustc" --edition 2024 --target "$TARGET" --crate-type rlib --emit metadata -Zalways-encode-mir --out-dir "$lib" "$@"; }
  compile --crate-name core "$source/core/src/lib.rs"
  compile --crate-name compiler_builtins --cfg 'feature="compiler-builtins"' --extern "core=$lib/libcore.rmeta" \
    "$source/compiler-builtins/compiler-builtins/src/lib.rs"
  flags+=(--sysroot "$work/sys"); build=(--target "$TARGET")
fi
[ -z "$FEATURES" ] || build+=(--no-default-features --features "$FEATURES")
# no flags from elsewhere: a config file of cargo or RUSTFLAGS could switch on lines that users of the crate do not get
CARGO_ENCODED_RUSTFLAGS= charon cargo "${flags[@]}" --dest-file "$work/a.llbc" ${build:+-- "${build[@]}"}

# 4. Two rewrites of constants
python3 -I "$here/consts.py" "$work/a.llbc" "$work/b.llbc"

# 5. Aeneas, LLBC to Lean. One error is expected: it translates the constant DIGEST_LENS, but cannot print its name; port.py puts that in.
# Other errors are listed, those in the three modules once
aeneas -no-progress-bar -backend lean -filter-trait-methods -split-files $AENEAS_OPTS -dest "$work/lean" "$work/b.llbc" > "$work/aeneas.log" 2>&1 || true
python3 -I - "$work/aeneas.log" <<'P'
import re, sys
log = re.sub(r'ml_dsa_(44|65|87)', 'ml_dsa_…', re.sub(r'\x1b\[[\d;?]*[a-zA-Z]', '', open(sys.argv[1]).read()))
errors = dict.fromkeys(re.findall(r"\[Error\] (.*(?:\n +\S.*)*)\n(?:Source: '(.*)', lines (.*)\n)?(?:Compiler source: (.*)\n)?", log))
errors = [e for e in errors if e[0] != 'Could not find: fips204::types::pre_hash::DIGEST_LENS']
for text, *place in errors: print('Aeneas:', ' '.join(text.split()), '|', *place)
sys.exit(bool(errors))
P
[ -f "$work/lean/Funs.lean" ] || { tail "$work/aeneas.log"; exit 1; }
[ -z "$ONLY" ] || { echo "Aeneas can translate $ONLY"; exit; }

# 6. Put the library models in, and mend what does not compile
python3 -I "$here/port.py" "$work/lean" "$here/../Fips204" "$out"
