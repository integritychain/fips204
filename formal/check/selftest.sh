#!/bin/bash
# selftest.sh [all]: would check.sh notice? It runs check.sh, which has to pass, and then asks the same about things that are wrong. Each has to be refused,
# for the right reason. After an update of a tool; for a release, with "all". 12 minutes on 24 threads. What it writes here, git ignores; at the end all is as
# before.
set -e; . "$(dirname "$0")/../check.sh"
code=Fips204/Rust/Funs.lean; planted=Fips204/Rust/Planted; library=.lake/packages/plausible
back() { cp "$w/Funs.lean" $code; rm -f $planted.lean .lake/build/*/lean/$planted.* .lake/build/ir/$planted.*; git -C $library checkout -q README.md; }
cp $code "$w/"; trap 'back; rm -rf "$w"' EXIT

refused() {   # WHAT WHY COMMAND…: the command has to fail, and to print WHY
  local what=$1 why=$2 status; shift 2
  set +e; (set -e; "$@") > "$w/said" 2>&1; status=$?; set -e   # not in an "if", where bash ignores the inner "set -e"
  [ $status != 0 ] && grep -qF "$why" "$w/said" || { tail "$w/said"; echo "NOT REFUSED, or for another reason: $what"; exit 1; }
  echo "   $what"
}
plant() { printf '%s\n' "$@" > $planted.lean; }
swap() {   # FILE OLD NEW
  OLD=$2 NEW=$3 perl -0pi -e '$n = s/\Q$ENV{OLD}\E/$ENV{NEW}/g; END { $? = $n != 1 }' "$1" || { echo "not one place in $1: $2"; exit 1; }
}
unique() {   # does check/Unique.lean accept the claim in $w/Claim.lean?
  { sed 's/^module$/&\npublic import Fips204.Math.Sample/' "$w/Claim.lean"; grep -v ^import check/Unique.lean; } | lake env lean --stdin
}
weaker() {   # WHAT OLD NEW, in Claim.lean: it still compiles, but check/Unique.lean does not accept it
  cp Fips204/Claim.lean "$w/"; swap "$w/Claim.lean" "$2" "$3"; lake env lean "$w/Claim.lean"
  refused "a claim that $1" "error" unique
}
mistake() {   # WHERE WHAT OLD NEW, in the translated code: it still compiles, but what is in WHERE fails
  back; swap $code "$3" "$4"
  refused "$2" "error: $1" build
}

echo; echo "Refused, as it should be:"
cp -r ../src "$w/src"; sed -i 's/let x = partial_reduce32(a);/& #[cfg(target_arch = "aarch64")] let x = x + 1;/' "$w/src/helpers.rs"
TREE=$w/src refused "a line of the crate that only Arm has" "For aarch64-apple-darwin the translation is another one" same aarch64-apple-darwin
cp ../src/helpers.rs "$w/src/"; sed -i 's/let left = .*/& #[cfg(target_feature = "avx2")] let left = true;/' "$w/src/ml_dsa.rs"
refused "a line of the crate that only some processors get" "may differ between builds" conditions "$w/src"
echo >> $library/README.md
refused "a library that was edited" "has local changes" build
back
plant 'theorem planted : 1 = 2 := sorry'
refused 'a proof with a "sorry"' "declaration uses" build
{ sed 's/^def Claim : Prop := .* IsShakeWiped H →$/& (∀ m i, H m i = 0 ∧ H m i = 1) →/' Fips204/Claim.lean; grep -v ^import check/Assumptions.lean; } > "$w/claim.lean"
refused "an assumption that nothing meets" "Claim ↔" lake env lean "$w/claim.lean"
cp Fips204/Claim.lean "$w/"; unique   # as it is, it passes
weaker "lets signing return an error in place of a signature" "alg.Returns (some σ') → " "alg.Returns (some σ') → (∃ m, call = ok (.Err m)) ∨ "
weaker "lets a refused private key load too" "∃ m, api.privkey.try_from_bytes b = ok (.Err m)" "∃ m, api.privkey.try_from_bytes b = ok m"
weaker "says nothing about the key that get_public_key returns" "get_public_key key = ok k ∧ IsPublicKey p H G api pk k" "get_public_key key = ok k"
echo 'def planted : Nat := 0' > "$w/models"
refused "a library model without a test" "check/Models.lean has no test for planted" named "$w/models"

plant 'import Fips204.Claim' 'axiom planted : fips204.Claim' 'theorem fips204.correct : fips204.Claim := planted'; build
refused "a theorem from a new axiom" "an axiom that says something: planted" theorem Fips204.Rust.Planted
plant 'import Fips204.Claim' 'theorem fips204.correct : True := trivial'; build
refused "a theorem that says something else" "fips204.correct does not say what Claim.lean says" theorem Fips204.Rust.Planted
plant 'import Fips204.Rust.Funs' 'def fips204.Claim := True' 'theorem fips204.correct : fips204.Claim := trivial'; build
refused "a claim that is not in Claim.lean" "fips204.correct does not say what Claim.lean says" theorem Fips204.Rust.Planted
for item in ml_dsa_44.try_keygen traits.Signer.try_sign types.PublicKey.Insts.CoreCloneClone.clone; do
  refused "a claim without $item" "Claim.lean says nothing about fips204.$item" theorem Fips204.Rust.Planted
done

plant 'import Lean' 'open Lean' 'set_option debug.skipKernelTC true in   -- so that only the second kernel can see it' \
  'run_cmd Elab.Command.liftCoreM <| addDecl (.thmDecl { name := `planted, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro })'; build
refused "a wrong proof that Lean's kernel has not seen" "def_eq" kernel Fips204.Rust.Planted planted
refused "a proof that was not exported" "not found in the exported environment" kernel Fips204.Rust.Planted another

# one wrong digit in the result of the first vector of each kind
awk '!seen[$1]++ {n = length($0); print substr($0, 1, n - 1) (substr($0, n) == "0" ? "1" : "0")}' "$w/vectors" > "$w/wrong"
refused "a wrong digit in a vector" DIFFERENT vectors "$w/wrong"
[ "$(grep -c DIFFERENT "$w/out")" = 8 ] || { cat "$w/out"; echo "not in every kind of vector"; exit 1; }
sed 's/8380417/8380416/' check/c2sp.py > "$w/c2sp.py"
refused "a test of rounding without the last number" "not the hash of C2SP" python3 -I "$w/c2sp.py" rounding
python3 -I check/spec_changes.py "$w/vectors"
sed -i 's/== 255/== 254/' "$w/crate/tests/models.rs"
refused "a library model that Rust does not agree with" "test numbers ... FAILED" tests --test models
sed -i 's/hasher.update(part)/hasher.update(\&part[..part.len() \& 0xffff_ffff])/' "$w/crate/src/shake.rs"   # as if sha3 did that
refused "a hash function that keeps a length in 32 bits" "test shake::long_message ... FAILED" tests --lib shake

mistake Fips204/Lib "the message is left out of its hash" "hasher1 w" "hasher1 v"
mistake Fips204/Code "signing gives up after 820 rounds" "821#usize" "820#usize"
mistake Fips204/Code "verifying accepts a z at its bound" "if i < i1
    then ok right" "if i <= i1
    then ok right"
mistake Fips204/Code "loading checks s2 twice, and s1 never" "types.R)) i3 i4" "types.R)) i4 i4"
mistake check/Models.lean "zeroize writes a 1" "DefaultInst := core.default.DefaultI32" "DefaultInst := { default := ok 1#i32 }"
back; echo >> $code; refused "a translation that has changed since step 1" "Fips204/Rust has changed" untouched
back; build; echo "check.sh can say no."
