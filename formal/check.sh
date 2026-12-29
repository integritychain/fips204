#!/bin/bash
# check.sh: does the proof hold for the code in this repository, as it is now? Run tools/setup.sh once before. It stops at the first thing that is wrong.
# 4 minutes on 24 threads, 11 on two.
set -e; cd "$(dirname "$0")"; . tools/env.sh; unset TREE ONLY AENEAS_OPTS
for t in charon aeneas lake; do command -v $t > /dev/null || { echo "$t is missing: run tools/setup.sh first"; exit 1; }; done
[ -e .lake/packages/mathlib/.lake/build/lib/lean/Mathlib.olean ] || { echo "The compiled Lean libraries are missing: run tools/setup.sh first"; exit 1; }
exec 9< check.sh; flock -n 9 || { echo "check.sh runs in this folder already"; exit 1; }   # two runs would write to the same files
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT

echo "1. The crate is translated to Lean"
WORK=$w translate/translate.sh > "$w/out" 2>&1 || { tail -20 "$w/out"; echo "See FORMAL.md, section 4"; exit 1; }
git -C "$w/crate" diff --quiet HEAD -- Cargo.lock || echo "   cargo had to change translate/versions.lock for this Cargo.toml: see FORMAL.md, section 5"

echo "2. Lean accepts the proof, and what it assumes can be met"
lake build > "$w/out" 2>&1 || { grep -A20 "error" "$w/out" | head -40; echo "See FORMAL.md, section 3"; exit 1; }
# Lake and Lean only warn of these: a library in .lake/packages was edited; a proof, also one in check/, has a "sorry"
! grep "has local changes\|declaration uses" "$w/out" || exit 1

echo "3. The theorem says what Claim.lean says; that leaves out nothing public; nothing is left open"
lake env lean --run check/Theorem.lean

echo "4. A second kernel accepts the proof too, with all that it uses, down to Lean's own library"
echo '{"use_stdin": true, "unsafe_permit_all_axioms": true, "unpermitted_axiom_hard_error": false, "nat_extension": true, "string_extension": true}' > "$w/config"
(set -o pipefail; ulimit -s unlimited; lake env leanexport Fips204.Correct -- fips204.correct | lake env nanoda_bin "$w/config") > "$w/out" 2>&1 ||
  { tail -20 "$w/out"; exit 1; }

echo "5. The library models agree with Rust in the cases of check/models.rs, and Spec.lean with test vectors of NIST and Wycheproof"
rustc --edition 2021 -O -C overflow-checks=on check/models.rs -o "$w/models"; "$w/models"
python3 -I check/spec_vectors.py > "$w/vectors"; split -n r/16 "$w/vectors" "$w/part."
ls "$w"/part.* | xargs -P "$(nproc)" -I{} lake env lean --run check/SpecVectors.lean {} > "$w/out" 2>&1 || { grep -v agrees "$w/out" | head; exit 1; }
n=$(grep -c agrees "$w/out") || { echo "no vector was run"; exit 1; }; echo "   $n vectors agree"

echo "6. The copy of the crate that was translated passes the crate's own tests"
(cd "$w/crate"; cargo test --release) > "$w/out" 2>&1 || { grep -E "FAILED|panicked|^error" "$w/out"; exit 1; }
awk '/^test result/ {p += $4; i += $8} END {print "   " p " pass, " i " ignored"}' "$w/out"

tree=$(git -C "$w/crate" rev-parse HEAD:src); echo "The proof holds for src/ with the git tree $tree."
grep -q "$tree" README.md || echo "README.md names another one."
