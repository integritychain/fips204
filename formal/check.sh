#!/bin/bash
# check.sh [all]: does the proof hold for the code in this repository, as it is now? Run tools/setup.sh once before. It stops at the first thing that is wrong.
# 7 minutes on 24 threads, 17 on two; with "all", for a release, step 5 takes many more tests, and 5 minutes more. check/selftest.sh runs this file and uses its
# functions, to see that they can say no.
[ "$*" = "" ] || [ "$*" = all ] || { echo "usage: $0 [all]"; exit 1; }
set -e; cd "$(dirname "${BASH_SOURCE[0]}")"; . tools/env.sh; unset TREE TARGET ONLY AENEAS_OPTS; all=$1
for t in charon aeneas lake; do command -v $t > /dev/null || { echo "$t is missing: run tools/setup.sh first"; exit 1; }; done
[ -e .lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean ] || { echo "The compiled Lean libraries are missing: run tools/setup.sh first"; exit 1; }
exec 9< check.sh; flock -n 9 || { echo "check.sh runs in this folder already"; exit 1; }   # two runs would write to the same files
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT

echo "1. The crate is translated to Lean; for 64-bit Arm, with Linux and with macOS, that gives the same text; every cfg in src/ is a known one"
WORK=$w translate/translate.sh > "$w/out" 2>&1 || { tail -20 "$w/out"; echo 'See "What Aeneas refuses" in README.md'; exit 1; }
git -C "$w/crate" diff --quiet HEAD -- Cargo.lock || echo "   cargo had to change translate/versions.lock for this Cargo.toml: see \"From Rust to Lean\" in README.md"
text() { cat Fips204/Rust/*.lean | sha256sum; }; translated=$(text)
same() {   # TARGET
  TARGET=$1 WORK=$w/$1 translate/translate.sh "$w/$1/rust" > "$w/out" 2>&1 || { tail -20 "$w/out"; return 1; }
  diff -r Fips204/Rust "$w/$1/rust" > "$w/out" || { head -20 "$w/out"; echo "For $1 the translation is another one"; return 1; }
}
for target in aarch64-unknown-linux-gnu aarch64-apple-darwin; do same $target; done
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
named() {   # FILE: does check/Models.lean name each model in it?
  local m models; models=$(grep -oP '^(@\[\w+\] )?(def|structure) \K[\w.]+' "$1") || { echo "no model in $1"; return 1; }
  for m in $models; do grep -qwF "$m" check/Models.lean || { echo "check/Models.lean has no test for $m"; return 1; }; done
}
named Fips204/Models.lean; named Fips204/TypeModels.lean

echo "3. The theorem says what Claim.lean says; that leaves out nothing public; nothing is left open"
theorem() {   # MODULE…. An "example" leaves nothing in the compiled files, so what those in check/ rest on has to show in the text
  ! grep -n "native\|bv_decide" check/*.lean && lake env lean --run check/Theorem.lean "$@"
}
theorem Fips204.Correct Assumptions Models SpecVectors Unique

echo "4. A second kernel accepts the proof too, with all that it uses, down to Lean's own library"
kernel() {   # MODULE THEOREM. "pp_declars": an export without the theorem is an error
  echo '{"use_stdin": true, "unsafe_permit_all_axioms": true, "unpermitted_axiom_hard_error": false, "nat_extension": true, "string_extension": true,
    "pp_declars": ["'"$2"'"]}' > "$w/config"
  (set -o pipefail; ulimit -s unlimited; lake env leanexport "$1" -- "$2" | lake env nanoda_bin "$w/config") > "$w/out" 2>&1 || { tail -20 "$w/out"; return 1; }
}
kernel Fips204.Correct fips204.correct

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
awk '/^test result/ {p += $4; i += $8} END {print "   " p " pass, " i " ignored"}' "$w/out"

untouched() { [ "$(text)" = "$translated" ] || { echo "Fips204/Rust has changed since step 1: did something else run in this folder?"; return 1; }; }
untouched
tree=$(git -C "$w/crate" rev-parse HEAD:src); echo "The proof holds for src/ with the git tree $tree."
grep -q "$tree" README.md || echo "README.md names another one."
