#!/bin/bash
# check.sh [all]: does the proof hold for the code in this repository, as it is now? Run tools/setup.sh once before. It stops at the first thing that is wrong.
# 7 minutes on 24 threads, 17 on two. With "all", for a release, step 1 asks for the other builds and step 5 takes many more tests: half an hour.
# check/selftest.sh runs this file and uses its functions, to see that they can say no. Inside a sandbox, where bwrap cannot make another one for the kernels
# of step 4: COMPARATOR_OPTS=--inadvisably-no-sandbox ./check.sh
[ "$*" = "" ] || [ "$*" = all ] || { echo "usage: $0 [all]"; exit 1; }
set -e; cd "$(dirname "${BASH_SOURCE[0]}")"; . tools/env.sh; unset TREE TARGET FEATURES ONLY AENEAS_OPTS; all=$1
for t in charon aeneas lake; do command -v $t > /dev/null || { echo "$t is missing: run tools/setup.sh first"; exit 1; }; done
command -v bwrap > /dev/null || [ -n "$COMPARATOR_OPTS" ] || { echo "bwrap is missing (package bubblewrap): Lean's judge runs the kernels in it"; exit 1; }
[ -e .lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean ] || { echo "The compiled Lean libraries are missing: run tools/setup.sh first"; exit 1; }
exec 9< check.sh; flock -n 9 || { echo "check.sh runs in this folder already"; exit 1; }   # two runs would write to the same files
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT

builds="for 64-bit Arm, with Linux and with macOS, that gives the same text"
[ -z "$all" ] || builds="for nine other targets that gives the same text, and for twelve other builds a part of it"
echo "1. The crate is translated to Lean; $builds; every cfg in src/ is a known one"
WORK=$w translate/translate.sh > "$w/out" 2>&1 || { tail -20 "$w/out"; echo 'See "What Aeneas refuses" in README.md'; exit 1; }
git -C "$w/crate" diff --quiet HEAD -- Cargo.lock || echo "   cargo had to change translate/versions.lock for this Cargo.toml: see \"From Rust to Lean\" in README.md"
text() { cat Fips204/Rust/*.lean | sha256sum; }; translated=$(text)
other() {   # TARGET FEATURES: the translation for another build, to "$w/$1$2/rust". No target: x86-64 with Linux. No features: the default ones
  TARGET=$1 FEATURES=$2 WORK=$w/$1$2 translate/translate.sh "$w/$1$2/rust" > "$w/out" 2>&1 || { tail -20 "$w/out"; return 1; }
}
same() {   # TARGET: with the default features, the text is the same
  other "$1"
  diff -r Fips204/Rust "$w/$1/rust" > "$w/out" || { head -20 "$w/out"; echo "For $1 the translation is another one"; return 1; }
  rm -rf "$w/$1"
}
part() {   # TARGET FEATURES [FILE NAME…]: each function of this build is one of Fips204/Rust, word for word; or it is NAME, which FILE has, with a proof
  other "$1" "$2"
  python3 -I check/part.py Fips204/Rust "$w/$1$2/rust" "${@:3}" || { echo "With the features $2 the translation${1:+ for $1} is no part of the whole"; return 1; }
  rm -rf "$w/$1$2"
}
for target in aarch64-unknown-linux-gnu aarch64-apple-darwin; do same $target; done
if [ -n "$all" ]; then   # the other builds that README.md names, a minute each
  for target in x86_64-pc-windows-msvc x86_64-apple-darwin x86_64-unknown-linux-musl riscv64gc-unknown-linux-gnu powerpc64-unknown-linux-gnu \
    i686-unknown-linux-gnu armv7-unknown-linux-gnueabihf; do same $target; done
  three=ml-dsa-44,ml-dsa-65,ml-dsa-87
  for features in $three ml-dsa-44 ml-dsa-65 ml-dsa-87 ml-dsa-44,default-rng ml-dsa-65,default-rng ml-dsa-87,default-rng; do part "" $features; done
  for target in thumbv6m-none-eabi thumbv7em-none-eabi riscv32imc-unknown-none-elf wasm32-unknown-unknown; do part $target $three; done
  part xtensa-esp32-none-elf $three check/Xtensa.lean helpers.upper_halves helpers.mont_reduce   # it has its own form of mont_reduce
fi
conditions() {   # FOLDER: the translation does not show the lines of other builds. "Other builds" in README.md says which there are; here they are listed
  find "$1" -type f -exec perl -0777 -ne '
    $known = qr/(?<c>(?:all|any|not)\((?:\s*(?&c)\s*,?)+\s*\)|test|debug_assertions|feature = "[\w-]+"|target_(?:arch = "xtensa"|family = "wasm"|os = "unknown"))/;
    s/\bcfg(?:!|_attr)?\(\s*$known\s*[,)]//g;
    while (/.*\b(?:cfg|(?:option_)?env\b|(?<!doc = )(?:include\w*|file)\s*!|path\s*=|rustversion).*/g) { print "may differ between builds: $ARGV: $&\n"; $bad = 1 }
    END { if ($bad) { print qq(See "When the code has changed" in README.md\n); $? = 1 } }' {} +
}
conditions "$w/crate/src"

echo "2. Lean accepts the proof; what it assumes can be met; what it claims leaves no choice; the library models pass their tests, and each has one"
build() {
  lake build > "$w/out" 2>&1 || { grep -A20 "error" "$w/out" | head -40; echo 'See "When the code has changed" in README.md'; return 1; }
  # Lake and Lean only warn of these: a library in .lake/packages was edited; a proof, also one in check/, has a "sorry"
  ! grep "has local changes\|declaration uses" "$w/out"
}
build
replay() {   # MODULE…: Lean's kernel once more, on every declaration of these modules. A file can tell Lean to skip it, and the other kernels only see
  # what the theorem uses, which is nothing of check/
  (ulimit -s unlimited; printf '%s\n' "$@" | xargs -P "$(nproc)" -I{} lake env leanchecker {}) > "$w/out" 2>&1 || { tail -5 "$w/out"; return 1; }
}
ours() {   # the modules of Fips204/ and of check/, in any folder there; not check/Theorem.lean, a program, nor the statement for the judge. Steps 2 and 3
  # look at these by name. Lake would also build a file behind a link, or one whose path is not the name of its module, and they would not see it
  local odd; odd=$(find Fips204 check -type l -o -name '*.lean' ! -regex '[A-Za-z0-9_/]*\.lean')
  [ -z "$odd" ] || { echo "a link, or not the name of a module: $odd" >&2; return 1; }
  find Fips204 check -name '*.lean' ! -path check/Theorem.lean ! -path check/Statement.lean | sed 's/^check\///; s/\.lean$//' | tr / . | sort
}
modules=$(ours); replay $modules
named() {   # FILE: does check/Models.lean name each model in it?
  local m models; models=$(grep -oP '^(@\[\w+\] )?(def|structure) \K[\w.]+' "$1") || { echo "no model in $1"; return 1; }
  for m in $models; do grep -qwF "$m" check/Models.lean || { echo "check/Models.lean has no test for $m"; return 1; }; done
}
named Fips204/Models.lean; named Fips204/TypeModels.lean

echo "3. Claim.lean leaves out nothing public; no axiom says anything; the crate uses no heap, and no function of it calls itself; check/lists.txt has the names"
plain() {   # FILE…: what check/ proves has a name. Then check/Theorem.lean sees what it rests on, also where Lean does not warn of a "sorry"
  ! grep -n "native\|bv_decide\|\bexample\b" "$@" || { echo 'In check/: no compiled code in a proof, and no "example": see rule 5 in README.md'; return 1; }
}
coreOnly() {   # FOLDER: the crate names no library but core, so it cannot ask for memory; Aeneas would not show a Box. This says it in words. What
  # enforces it is step 1: for another target only core is compiled, so a crate that uses alloc or std does not build there
  grep -q '^#!\[no_std\]' "$1/lib.rs" && ! grep -rnE "extern[[:space:]]+crate" "$1" ||
    { echo 'The crate may use the heap: see "When the code has changed" in README.md'; return 1; }
}
theorem() {   # MODULE…: what check/Theorem.lean finds wrong there, or else its lists
  lake env lean --run check/Theorem.lean "$@"
}
listed() {   # FILE: the lists of check/lists.txt? By name: what the theorem rests on, what is public, what the claim does not reach
  diff check/lists.txt "$1" > "$w/out" ||
    { head -20 "$w/out"; echo 'check/lists.txt (<) has other lists: see "When the code has changed" in README.md'; return 1; }
}
plain $(find check -name '*.lean'); coreOnly "$w/crate/src"
theorem $modules > "$w/lists" || { cat "$w/lists"; exit 1; }; cp "$w/lists" .lake/lists.txt; listed "$w/lists"
awk '/^==/ { k++; next } k { n[k]++ } END { print "   " n[3] + n[4] " public items: " n[3] " in the claim, " n[4] " under \"Not shown\""
  print "   the theorem rests on " n[1] " axioms and items without a body; Claim.lean assumes something about " n[2] " of them" }' "$w/lists"

echo "4. Lean's judge finds check/Statement.lean proved, from the listed axioms alone; three kernels accept the proof, down to Lean's own library"
judge() {   # STATEMENT PROOF THEOREM [LISTS]: lake comparator, on the module with the statement and on that with the proof. The first list has the axioms
  local axioms names; axioms=$(awk '/^==/ { k++; next } k == 1' "${4:-$w/lists}")
  # in both exports: the theorem and the axioms, and what Lean's kernel knows by name, which the judge wants to find there
  names="$3 $axioms Quot Quot.mk Quot.lift Quot.ind Nat.add Nat.sub Nat.mul Nat.pow Nat.gcd Nat.div Nat.mod Nat.beq Nat.ble Nat.land Nat.lor Nat.xor
    Nat.shiftLeft Nat.shiftRight String.ofList Char.ofNat List eagerReduce Nat String String.mk Char optParam autoParam semiOutParam outParam"
  python3 -I -c 'import json, sys; json.dump({"challenge_module": sys.argv[1], "solution_module": sys.argv[2], "theorem_names": [sys.argv[3]],
    "permitted_axioms": sys.argv[4:], "external_kernels": {"lean4lean": ["lean4lean", "--import"], "nanoda": ["nanoda_bin"]}}, sys.stdout)' \
    "$1" "$2" "$3" $axioms > "$w/judge"
  (ulimit -s unlimited; lake env leanexport "$1" -- $names > "$w/statement" && lake env leanexport "$2" -- $names > "$w/proof" &&
    lake env lake comparator --config "$w/judge" --challenge-from-export "$w/statement" --solution-from-export "$w/proof" $COMPARATOR_OPTS) > "$w/out" 2>&1 ||
    { grep -v "^WARNING\|^Running\|accepts the solution" "$w/out" | tail -5; return 1; }
}
lake build Statement > "$w/out" 2>&1 || { tail -20 "$w/out"; exit 1; }   # it has a "sorry" for a proof: that is what it is for
judge Statement Fips204.Correct fips204.correct
[ -z "$COMPARATOR_OPTS" ] || echo "   with COMPARATOR_OPTS=$COMPARATOR_OPTS"

echo "5. Spec.lean gives the results of test vectors of NIST and Wycheproof, and rounds every number below q as in C2SP's test"
vectors() {   # FILE: each test in it has to agree
  rm -f "$w"/part.*; split -n r/16 "$1" "$w/part."
  ls "$w"/part.* | xargs -P "$(nproc)" -I{} lake env lean --run check/SpecVectors.lean {} > "$w/out" 2>&1 || { grep -v agrees "$w/out" | head; return 1; }
  local n; n=$(grep -c agrees "$w/out") && [ $n = $(wc -l < "$1") ] || { echo "not every test was run"; return 1; }; echo "   $n tests agree"
}
python3 -I check/spec_vectors.py $all > "$w/vectors"; vectors "$w/vectors"
python3 -I check/c2sp.py rounding ${all:+ML-DSA-44 ML-DSA-65 ML-DSA-87}

echo "6. The translated copy of the crate passes its own tests, and those of what the proof assumes: check/models.rs, check/shake.rs"
tests() {   # with overflow checks, as in the translation
  (cd "$w/crate"; CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo test --release "$@") > "$w/out" 2>&1 || { grep -E "FAILED|panicked|^error" "$w/out"; return 1; }
}
cp check/models.rs "$w/crate/tests/"; cp check/shake.rs "$w/crate/src/"; echo '#[cfg(test)] mod shake;' >> "$w/crate/src/lib.rs"; tests
rust=$(cd "$w/crate" && rustc --version | cut -d' ' -f1,2)   # the version that cargo took there
awk -v rust="$rust" '/^test result/ {p += $4; i += $8} END {print "   " p " pass, " i " ignored, with " rust}' "$w/out"

untouched() { [ "$(text)" = "$translated" ] || { echo "Fips204/Rust has changed since step 1: did something else run in this folder?"; return 1; }; }
untouched
tree=$(git -C "$w/crate" rev-parse HEAD:src); echo "The proof holds for src/ with the git tree $tree."
grep -q "$tree" README.md || echo "README.md names another one."
