#!/bin/bash
# selftest.sh [all]: would check.sh notice? It runs check.sh, which has to pass, and then asks the same about things that are wrong. Each has to be refused,
# for the right reason. After an update of a tool; for a release, with "all". 14 minutes on 24 threads, with "all" 42. What it writes here, git ignores; at
# the end all is as before.
set -e; . "$(dirname "$0")/../check.sh"
code=Fips204/Rust/Funs.lean; planted=Fips204/Rust/Planted; library=.lake/packages/plausible
back() {
  cp "$w/Funs.lean" $code; rm -f $planted.lean $planted.x.lean .lake/build/*/lean/$planted.* .lake/build/ir/$planted.*; git -C $library checkout -q README.md
}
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
  { sed 's/^module$/&\npublic import Fips204.Math.Sign/' "$w/Claim.lean"; grep -v ^import check/Unique.lean; } | lake env lean --stdin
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
echo 'extern crate alloc;' >> "$w/src/lib.rs"; cp ../src/ml_dsa.rs "$w/src/"
refused "a crate that can name the heap" "may use the heap" coreOnly "$w/src"
sed -i 's/let x = partial_reduce32(a);/let x = *alloc::boxed::Box::new(partial_reduce32(a));/' "$w/src/helpers.rs"
TREE=$w/src refused "a crate that uses the heap, which the translation does not show" "can't find crate for" same aarch64-apple-darwin
cp ../src/lib.rs ../src/helpers.rs "$w/src/"
less() {   # WHAT WHY COMMAND…, to change the copy "$w/less" of the translation: check/part.py does not take it for a part of the translation
  local what=$1 why=$2; shift 2
  rm -rf "$w/less"; cp -r Fips204/Rust "$w/less"; "$@"
  refused "$what" "$why" python3 -I check/part.py Fips204/Rust "$w/less"
}
less "a function with a line less" "helpers.full_reduce32 is another one" sed -i '/^  let i ← helpers.neg_mask x$/d' "$w/less/Funs.lean"
less "a method of an implementation with a line less" "Block_bufferSealedSealed is another one" sed -i '/^    generic_arrayArrayLengthPU8PInst$/d' "$w/less/Funs.lean"
less "a definition above the first one of a file" "a file begins in another way" sed -i '1i def planted := 0' "$w/less/Funs.lean"
less "a translation with a file more" "does not have the four files" touch "$w/less/More.lean"
less "a method twice in an implementation" "Block_bufferBufferKind is another one" \
  sed -i '/^  sealedSealedInst := block_buffer.Eager.Insts.Block_bufferSealedSealed$/p' "$w/less/Funs.lean"
awk '/^\/-- \[fips204::helpers::mont_reduce\]/ { p = 1 } p && /^$/ { exit } p' $code > "$w/longer.lean"; echo '  ok 0#i32' >> "$w/longer.lean"
refused "a function that is only the beginning of the proved one" "helpers.mont_reduce is not in" \
  python3 -I check/part.py Fips204/Rust Fips204/Rust "$w/longer.lean" helpers.mont_reduce
if [ -n "$all" ]; then   # the other builds, which check.sh asks for with "all" alone
  cp ../src/ml_dsa.rs "$w/src/"; sed -i 's/let x = partial_reduce32(a);/& #[cfg(not(feature = "default-rng"))] let x = x + 1;/' "$w/src/helpers.rs"
  TREE=$w/src refused "a line of the crate that only builds without default-rng have" "is no part of the whole" part "" ml-dsa-44,ml-dsa-65,ml-dsa-87
  cp ../src/helpers.rs "$w/src/"; sed -i 's/((a >> 32) as i32)/((a >> 31) as i32)/' "$w/src/helpers.rs"
  TREE=$w/src refused "another upper_halves for Xtensa than the one that is proved" "is not in check/Xtensa.lean" \
    part xtensa-esp32-none-elf ml-dsa-44,ml-dsa-65,ml-dsa-87 check/Xtensa.lean helpers.upper_halves helpers.mont_reduce
fi
echo >> $library/README.md
refused "a library that was edited" "has local changes" build
back
plant 'theorem planted : 1 = 2 := sorry'
refused 'a proof with a "sorry"' "declaration uses" build
{ sed 's/^def Claim : Prop := .* IsShakeWiped H →$/& (∀ m i, H m i = 0 ∧ H m i = 1) →/' Fips204/Claim.lean; grep -v ^import check/Assumptions.lean; } > "$w/claim.lean"
refused "an assumption that nothing meets" "Claim ↔" lake env lean "$w/claim.lean"
cp Fips204/Claim.lean "$w/"; unique   # as it is, it passes
weaker "lets signing return an error in place of a signature" "alg.Returns (some σ') → " "alg.Returns (some σ') → (∃ m, call = ok (.Err m)) ∨ "
weaker "lets a refused private key load too" "∃ m, api.privkey.try_from_bytes b = ok (.Err m) ∧ LoadError p G (bytes b.val) m" \
  "∃ m, api.privkey.try_from_bytes b = ok m"
weaker "leaves the text of an error open" "alg.Returns none → call = ok (.Err text)" "alg.Returns none → ∃ m, call = ok (.Err m)"
weaker "leaves open which check refused a private key" " ∧ LoadError p G (bytes b.val) m" ""
weaker "lets a call panic where the algorithm does not end" "(∀ b, ¬ alg.Returns b) → call = div" \
  "(∀ b, ¬ alg.Returns b) → call = div ∨ ∃ e, call = fail e"
weaker "says nothing of a random generator that panics" "ask I rng = fail e → random rng = fail e" "ask I rng = fail e → True"
weaker "says nothing about the key that get_public_key returns" "get_public_key key = ok k ∧ IsPublicKey p H G api pk k" "get_public_key key = ok k"
weaker "does not say that a signature is accepted" \
  "accepts : ∀ sk pk key pubkey, IsPrivateKey p H G api sk pk key → IsPublicKey p H G api pk pubkey → Accepts api key pubkey" "accepts : True"
weaker "forgets the signatures that are made with the generator of the operating system" " ∨ os = ok (.Ok σ)" " ∨ os = ok (.Ok σ) ∧ False"
weaker "does not say that an accepted signature has one encoding" "→ OneEncoding p (bytes sig.val)" "→ True"
weaker "says of three constants only that they are themselves" "= (1312#usize, 2560#usize, 2420#usize)" \
  "= (ml_dsa_44.PK_LEN, ml_dsa_44.SK_LEN, ml_dsa_44.SIG_LEN)"
more=0
also() {   # OLD NEW: one more claim that says less, without a line of its own
  local said; said=$(weaker "" "$@") || { echo "$said"; exit 1; }; more=$((more + 1))
}
also " ∧ IsPublicKey p H G api pk a ∧ IsPrivateKey p H G api sk pk b" " ∧ IsPrivateKey p H G api sk pk b"
also "api.keygen.keygen_from_seed ξ = div" "True"
also "Draws True I (api.keygen.try_keygen_with_rng I)
    (fun ξ => (do let r ← api.keygen.keygen_from_seed ξ; ok (.Ok r))) (toStr \"KeyGen: Random number generator failed\")" "True"
also "api.keygen.try_keygen = (do let (r, _) ← api.keygen.try_keygen_with_rng Os (); ok r)" "True"
also "keygen_free : api.try_keygen = api.keygen.try_keygen ∧" "keygen_free : True ∧"
also " ∧ IsPublicKey p H G api (bytes b.val) key" ""
also "∃ key pk, api.privkey.try_from_bytes b = ok (.Ok key) ∧ IsPrivateKey p H G api (bytes b.val) pk key" "∃ key, api.privkey.try_from_bytes b = ok (.Ok key)"
also "api.privkey.try_from_bytes b = div" "True"
also "(∀ key, api.clone_public key = ok key)" "(∀ key, ∃ k, api.clone_public key = ok k)"
also "to_bytes : ∃ b, api.pubkey.to_bytes key = ok b ∧ bytes b.val = pk" "to_bytes : ∃ b, api.pubkey.to_bytes key = ok b"
also "V.hash_verify key digest sig ctx oid = ok false" "∃ b, V.hash_verify key digest sig ctx oid = ok b"
also "S.try_hash_sign_with_seed key rnd digest ctx oid =
    ok (.Err (if ctx.val.length ≤ 255 then preHashError (bytes oid.val) (bytes digest.val) else toStr \"HashML-DSA.Sign: ctx too long\"))" \
  "∃ m, S.try_hash_sign_with_seed key rnd digest ctx oid = ok (.Err m)"
also "Fills I rng rng' rnd → random rng = (do let r ← seeded rnd; ok (r, rng'))" "Fills I rng rng' rnd → ∃ s, random rng = (do let r ← seeded rnd; ok (r, s))"
also "Fails I rng rng' → random rng = ok (.Err text, rng')" "Fails I rng rng' → ∃ m, random rng = ok (.Err m, rng')"
also "ask I rng = div → random rng = div" "ask I rng = div → True"
also "refused : ¬ valid → ∀ rng rnd, random rng = (do let r ← seeded rnd; ok (r, rng))" "refused : ¬ valid → True"
also "∃ s, ask I rng = ok (.Ok (), rng', s) ∧ Array.from_slice" "∃ s, ask I rng = ok (.Ok (), rng', s) ∧ s.val.length = 32 ∧ Array.from_slice"
echo "   $more more claims that say less in one place"
echo 'def planted : Nat := 0' > "$w/models"
refused "a library model without a test" "check/Models.lean has no test for planted" named "$w/models"

plant 'axiom planted : 1 = 2'; build
refused "an axiom in a file that nothing uses" "an axiom that says something: planted" theorem $(ours)
touch $planted.x.lean
refused "a file whose name is not that of its module" "not the name of a module: $planted.x.lean" ours
rm $planted.x.lean
plant 'import Fips204.Claim' 'axiom planted : fips204.Claim' 'theorem fips204.correct : fips204.Claim := planted'; build
refused "a theorem from a new axiom" "an axiom that says something: planted" theorem Fips204.Rust.Planted
refused "the same, before Lean's judge" "Illegal axiom detected: 'planted'" judge Statement Fips204.Rust.Planted fips204.correct
plant 'import Fips204.Claim' 'theorem fips204.correct : fips204.Claim := sorryAx _ false'; lake build > /dev/null 2>&1
refused "a proof with an axiom of Lean's library in it" "an axiom that says something: sorryAx" theorem Fips204.Rust.Planted
plant 'import Fips204.Claim' 'theorem fips204.correct : True := trivial'; build
refused "a theorem that says something else" "statement do not match" judge Statement Fips204.Rust.Planted fips204.correct
plant 'import Fips204.Rust.Funs' 'def fips204.Claim := True' 'theorem fips204.correct : fips204.Claim := trivial'; build
refused "a claim that is not in Claim.lean" "'fips204.Claim'" judge Statement Fips204.Rust.Planted fips204.correct
refused "the same, before check/Theorem.lean" "fips204.Claim is not that of Claim.lean" theorem Fips204.Rust.Planted
for item in ml_dsa_44.try_keygen traits.Signer.try_sign types.PublicKey.Insts.CoreCloneClone.clone; do
  refused "a claim without $item" "Claim.lean says nothing about fips204.$item" theorem Fips204.Rust.Planted
done
plant 'import Fips204.Correct' 'open Aeneas.Std' '/-- [fips204::reInst]:' '    Visibility: public -/' 'def fips204.reInst (x : Nat) : Nat := x' \
  '/-- [fips204::traits::default]:' '    Visibility: public -/' 'def fips204.traits.default : Nat := 0' \
  '/-- [fips204::Insts::planted]:' '    Visibility: public -/' 'def fips204.Insts.planted (x : Nat) : Nat := x' \
  '/-- Trait declaration: [fips204::traits::Planted]' '    Visibility: public -/' 'structure fips204.traits.Planted (Self : Type) where' \
  '  checkInst : Self → Result Unit'; build
for item in reInst traits.default Insts.planted traits.Planted.checkInst; do
  refused "a public function $item, named like a part of a trait" "Claim.lean says nothing about fips204.$item" theorem Fips204.Rust.Planted
done
{ echo 'import Fips204.Claim'; echo 'open Aeneas Aeneas.Std Result'; echo 'namespace fips204'
  sed -n '/^noncomputable abbrev api44 /,/^$/p' Fips204/Claim.lean | sed 's/abbrev api44 /def planted /
    s/clone_public := .*/clone_public := fun k => (fun _ => ok k) (types.PublicKey.Insts.CoreCloneClone.clone k)/'; echo 'end fips204'; } > $planted.lean; build
refused "a module of the claim with code around one of its functions" "planted: its field clone_public is more than a function of the crate" \
  theorem Fips204.Rust.Planted
refused "a crate in which nothing is public" "nothing public found" theorem Fips204.Spec
grep -v OsRng "$w/lists" > "$w/fewer"
refused "a list that is not as check/lists.txt has it" "has other lists" listed "$w/fewer"
refused "a proof that needs an axiom more than the list has" "Illegal axiom detected" judge Statement Fips204.Correct fips204.correct "$w/fewer"
echo 'theorem planted : 1 + 1 = 2 := by native_decide' > "$w/plain.lean"
refused 'a "native_decide" in check/' "native_decide" plain "$w/plain.lean"
echo 'theorem planted (x : BitVec 8) : x &&& x = x := by bv_decide' > "$w/plain.lean"
refused 'a "bv_decide" in check/' "bv_decide" plain "$w/plain.lean"
echo 'example : 1 = 2 := sorry' > "$w/plain.lean"
refused 'an "example" in check/, which Lean does not keep' "example" plain "$w/plain.lean"
outside() {   # LINE…: the module Outside, which is none of Fips204, as those of check/
  printf '%s\n' "$@" > "$w/Outside.lean"; lake env lean --root="$w" -o "$w/Outside.olean" "$w/Outside.lean"
}
outside 'set_option warn.sorry false' 'theorem planted : 1 = 2 := sorry'
LEAN_PATH=$w refused 'a "sorry" in check/ of which Lean does not warn' "an axiom that says something: sorryAx" theorem Fips204.Correct Outside
outside 'import Lean' 'open Lean' 'set_option debug.skipKernelTC true in' \
  'run_cmd Elab.Command.liftCoreM <| addDecl (.thmDecl { «name» := `planted, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro })'
LEAN_PATH=$w refused "a wrong proof in check/ that Lean's kernel was told to skip" "expected to have type" replay Outside
plant 'module' 'meta import Lean' 'open Lean in' 'set_option debug.skipKernelTC true in' \
  'run_cmd Elab.Command.liftCoreM <| addDecl (.thmDecl { «name» := `planted, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro })'; build
refused "the same in a file of Fips204/" "expected to have type" replay $(ours)
cp check/Xtensa.lean "$w/"; swap "$w/Xtensa.lean" " ∧ (r.val : Zq) = a.val * Rinv ⦄ := by
  have ht" " ⦄ := by
  have ht"; swap "$w/Xtensa.lean" ", by rw [hc, e, mul_assoc, R_Rinv, mul_one]⟩" "⟩"
refused "a theorem about Xtensa's mont_reduce that says less than the one in the proof" "Stated helpers.mont_reduce" lake env lean "$w/Xtensa.lean"
plant 'import Fips204.Correct' 'open Aeneas Aeneas.Std' 'def planted (v : alloc.vec.Vec Std.U8) : Nat := v.val.length'; build
refused "a function that uses the heap" "the heap: planted" theorem Fips204.Rust.Planted
plant 'import Fips204.Correct' 'open Aeneas Aeneas.Std Result' 'def planted (n : Std.U32) : Result Std.U32 := do' '  if n = 0#u32 then ok n else do' \
  '    let i ← n - 1#u32' '    planted i' 'partial_fixpoint'; build
refused "a function that calls itself" "a function that calls itself: planted" theorem Fips204.Rust.Planted

plant 'import Lean' 'import Fips204.Claim' 'open Lean' 'set_option debug.skipKernelTC true in   -- so that no kernel has seen it yet' \
  'run_cmd Elab.Command.liftCoreM <| addDecl (.thmDecl { «name» := `planted, levelParams := [], type := mkConst ``False, value := mkConst ``True.intro })'; build
refused "a wrong proof that Lean's kernel has not seen" "Lean default kernel rejected the solution" judge Fips204.Rust.Planted Fips204.Rust.Planted planted
for kernel in lean4lean nanoda; do grep -q "^$kernel kernel rejected the solution" "$w/out" || { echo "NOT REFUSED by $kernel"; exit 1; }; done
refused "a theorem that is not in the export" "not found in challenge: 'another'" judge Fips204.Rust.Planted Fips204.Rust.Planted another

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
