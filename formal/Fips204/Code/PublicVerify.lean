module
public import Fips204.Code.Verify
public import Fips204.Math.Sign
/-!
# The public functions for verifying

`verifies_of_key`: for an object that holds a public key, the methods of `Verifier` are Algorithms 3 and 5 (`Verifies`).
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec
variable {H G : List ℕ → ℕ → ℕ}

/-! ## The message representative -/

theorem mu_spec (hS : IsShake H G) (head tail : Slice (Slice Std.U8)) :
    ml_dsa.mu head tail ⦃ r => bytes r.val = first 64 (H (join head ++ join tail)) ⦄ := by
  obtain ⟨At, -, h1, h2⟩ := hS.shake256
  unfold ml_dsa.mu
  generalize (call_in% ml_dsa.mu DigestXofReader.read 2) = read at h2 ⊢
  simp only [lift, bind_ok, uncurry_apply_pair, Array.to_slice_mut]
  apply WP.spec_bind (h1 head tail)
  intro x hx
  apply WP.spec_bind (h2.array hx _)
  rintro ⟨x1, d⟩ ⟨-, hd⟩
  refine (WP.spec_ok _).mpr ?_
  simp only at hd ⊢
  rw [hd]; simp [first]

/-! ## The checks on a pre-hash -/

theorem table : types.pre_hash.DIGEST_LENS.val.map (fun x => (bytes x.1.val, x.2.val)) = preHash := by
  unfold types.pre_hash.DIGEST_LENS
  simp [Array.make, Array.to_slice, bytes, preHash, types.pre_hash.SHA2_224, types.pre_hash.SHA2_256,
    types.pre_hash.SHA2_384, types.pre_hash.SHA2_512, types.pre_hash.SHA2_512_224, types.pre_hash.SHA2_512_256,
    types.pre_hash.SHA3_224, types.pre_hash.SHA3_256, types.pre_hash.SHA3_384, types.pre_hash.SHA3_512,
    types.pre_hash.SHAKE_128, types.pre_hash.SHAKE_256]

theorem slice_eq (a b : Slice Std.U8) : core.slice.cmp.PartialEqSlice.eq core.cmp.PartialEqU8 a b ⦃ r =>
    r = true ↔ bytes a.val = bytes b.val ⦄ := by
  apply WP.spec_mono (core.slice.cmp.PartialEqSlice.eq_homo_spec core.cmp.PartialEqU8 a b fun x y => by
    simp)
  intro r hr
  rw [hr, Slice.eq_iff]; exact ⟨congrArg _, bytes_inj⟩

/-- `s.iter().find_map(f)`: `J k` holds when `f` has given `None` for entries 0, …, k − 1 -/
theorem find_map_slice {T B F : Type} [Inhabited T] {inst : core.ops.function.FnMut F T (Option B)}
    (s : Slice T) (f : F) (J : ℕ → Prop) {post : Option B → Prop} (h0 : J 0)
    (hs : ∀ k < s.val.length, J k → inst.call_mut f s.val[k]! ⦃ r => r.2 = f ∧ match r.1 with
      | none => J (k+1)
      | some y => post (some y) ⦄) (he : J s.val.length → post none) :
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.find_map inst ⟨s, 0⟩ f ⦃ r => post r.1 ⦄ := by
  refine consume (S := F) (R := Option B) (fun k => (⟨s, k⟩ : core.slice.iter.Iter T)) _ (slice_next s) (slice_end s)
    (fun k g => g = f ∧ J k) ⟨rfl, h0⟩ ?_ fun _ h => he h.2
  rintro k _ hk ⟨rfl, h⟩
  apply WP.spec_bind (hs k hk h)
  rintro ⟨o, _⟩ ⟨rfl, h'⟩
  cases o <;> exact (WP.spec_ok _).mpr (by simpa using h')

theorem digest_len_spec (oid : Slice Std.U8) :
    types.pre_hash.digest_len oid ⦃ o => o.map (·.val) = preHash.lookup (bytes oid.val) ⦄ := by
  unfold types.pre_hash.digest_len
  rw [← table]
  generalize types.pre_hash.DIGEST_LENS = t
  simp only [lift, bind_ok, core.slice.Slice.iter]
  rw [← Array.val_to_slice t]
  have len : (Array.to_slice t).val.length = 12 := by simp
  generalize Array.to_slice t = s at len ⊢
  have : Inhabited (Slice Std.U8 × Std.Usize) := ⟨s.val[0]⟩
  set f := fun x : Slice Std.U8 × Std.Usize => (bytes x.1.val, x.2.val) with hf
  refine WP.spec_bind (find_map_slice s oid (fun k => (s.val.map f).lookup (bytes oid.val) =
    ((s.val.drop k).map f).lookup (bytes oid.val)) (post := fun o => o.map (·.val) = (s.val.map f).lookup (bytes oid.val))
    (by simp) (fun k hk h => ?_) fun h => ?_) fun ⟨o, _⟩ h => (WP.spec_ok _).mpr h
  · rw [List.drop_eq_getElem_cons hk, ← getElem!_pos s.val k hk, List.map_cons, List.lookup_cons] at h
    generalize s.val[k]! = e at h ⊢
    apply WP.spec_bind (slice_eq e.1 oid)
    intro b hb
    refine via (v := if b then some e.2 else none) rfl ((WP.spec_ok _).mpr ⟨rfl, ?_⟩)
    simp only [hf] at h
    cases b
    · rw [h, beq_eq_false_iff_ne.mpr fun h' => by simp [h'] at hb]; rfl
    · rw [h, beq_iff_eq.mpr (hb.mp rfl).symm]; rfl
  · rw [h, List.drop_length]; rfl

/-- `preHashError`, check by check -/
theorem preHashError_eq (oid digest : Slice Std.U8) : preHashError (bytes oid.val) (bytes digest.val) =
    if oid.val.length = 0 then toStr "HashML-DSA.Sign: OID is empty"
    else if ¬ (3 ≤ oid.val.length ∧ (bytes oid.val).getD 0 0 = 0x06 ∧ (bytes oid.val).getD 1 0 < 0x80 ∧ (bytes oid.val).getD 1 0 = oid.val.length - 2) then
      toStr "HashML-DSA.Sign: OID is not DER encoded"
    else if digest.val.length > 1024 then toStr "Hash of message is too long, should not be more than 1KiB"
    else if (preHash.lookup (bytes oid.val)).isSome then toStr "HashML-DSA.Sign: digest length does not match the OID"
    else toStr "HashML-DSA.Sign: digest is empty" := by
  have e : bytes oid.val = [] ↔ oid.val.length = 0 := by rw [← List.length_eq_zero_iff, bytes_length]
  unfold preHashError
  simp only [e, bytes_length]

theorem check_pre_hash_spec (digest oid : Slice Std.U8) : check_pre_hash digest oid ⦃ r => match r with
    | .Ok _ => PreHashOk (bytes oid.val) (bytes digest.val)
    | .Err m => ¬ PreHashOk (bytes oid.val) (bytes digest.val) ∧ m = preHashError (bytes oid.val) (bytes digest.val) ⦄ := by
  unfold check_pre_hash core.slice.Slice.is_empty PreHashOk
  simp only [bytes_length, bind_ok]
  have ho : (Slice.len oid).val = oid.val.length := by simp
  have hd : (Slice.len digest).val = digest.val.length := by simp
  have hm : MAX_PREHASH_LEN.val = 1024 := by unfold MAX_PREHASH_LEN; rfl
  split
  · rename_i h
    have h : oid.val.length = 0 := by simpa using h
    exact (WP.spec_ok _).mpr ⟨fun h' => by omega, by rw [preHashError_eq, ite_eq_left h]⟩
  rename_i ne
  have ne : oid.val.length ≠ 0 := by simpa using ne
  -- the text when the OID is not DER encoded
  have text (no : ¬ (3 ≤ oid.val.length ∧ (bytes oid.val).getD 0 0 = 0x06 ∧ (bytes oid.val).getD 1 0 < 0x80 ∧
      (bytes oid.val).getD 1 0 = oid.val.length - 2)) :
      toStr "HashML-DSA.Sign: OID is not DER encoded" = preHashError (bytes oid.val) (bytes digest.val) := by
    rw [preHashError_eq, ite_eq_right ne, ite_eq_left no]
  split
  swap
  · rename_i h
    have h : ¬ 3 ≤ oid.val.length := fun h' => h (by scalar_tac)
    exact (WP.spec_ok _).mpr ⟨fun h' => by omega, text fun d => h d.1⟩
  rename_i h3
  have h3 : 3 ≤ oid.val.length := by rw [← ho]; exact h3
  rw [show Slice.index_usize oid 0#usize = ok (byt oid 0) from read_ oid _ (by show 0 < _; omega), bind_ok]
  have h0 := byt_val oid 0
  generalize byt oid 0 = b0 at h0 ⊢
  split
  swap
  · rename_i h
    exact (WP.spec_ok _).mpr ⟨fun h' => h (UScalar.eq_of_val_eq (h0.trans h'.1.2.1)), text fun d => h (UScalar.eq_of_val_eq (h0.trans d.2.1))⟩
  rename_i e0
  rw [show Slice.index_usize oid 1#usize = ok (byt oid 1) from read_ oid _ (by show 1 < _; omega), bind_ok]
  have h1 := byt_val oid 1
  generalize byt oid 1 = b1 at h1 ⊢
  split
  swap
  · rename_i h
    exact (WP.spec_ok _).mpr ⟨fun h' => h (by show b1.val < 128; rw [h1]; exact h'.1.2.2.1), text fun d => h (by show b1.val < 128; rw [h1]; exact d.2.2.1)⟩
  rename_i e1
  have e1 : b1.val < 128 := e1
  simp only [lift, bind_ok]
  obtain ⟨n, e, hn⟩ := ex_ok (m := Slice.len oid - 2#usize) (p := fun r => r.val = oid.val.length - 2)
    (by step as ⟨r, hr⟩; omega)
  rw [e, bind_ok]
  have hF : (core.convert.num.FromUsizeU8.from b1).val = b1.val := from_usize b1
  split
  swap
  · rename_i h
    exact (WP.spec_ok _).mpr ⟨fun h' => h (UScalar.eq_of_val_eq (by rw [hF, h1, hn]; exact h'.1.2.2.2)),
      text fun d => h (UScalar.eq_of_val_eq (by rw [hF, h1, hn]; exact d.2.2.2))⟩
  rename_i e2
  have der : 3 ≤ oid.val.length ∧ (bytes oid.val).getD 0 0 = 0x06 ∧ (bytes oid.val).getD 1 0 < 0x80 ∧
      (bytes oid.val).getD 1 0 = oid.val.length - 2 :=
    ⟨h3, by have := h0; rw [e0] at this; exact this.symm, lt_of_eq_of_lt h1.symm e1,
      by have := h1; rw [← hn, ← e2, hF]; exact this.symm⟩
  split
  swap
  · rename_i h
    have long : digest.val.length > 1024 := not_le.mp fun le => h (by show _ ≤ _; rw [UScalar.le_equiv, hd, hm]; exact le)
    exact (WP.spec_ok _).mpr ⟨fun h' => by omega, by rw [preHashError_eq, ite_eq_right ne, ite_eq_right (not_not.mpr der), ite_eq_left long]⟩
  rename_i hl
  have hl : digest.val.length ≤ 1024 := by rw [← hd, ← hm]; exact hl
  -- the texts of the last two checks
  have last : preHashError (bytes oid.val) (bytes digest.val) = if (preHash.lookup (bytes oid.val)).isSome then
      toStr "HashML-DSA.Sign: digest length does not match the OID" else toStr "HashML-DSA.Sign: digest is empty" := by
    rw [preHashError_eq, ite_eq_right ne, ite_eq_right (not_not.mpr der), ite_eq_right (not_lt.mpr hl)]
  apply WP.spec_bind (digest_len_spec oid)
  intro o hlen
  rw [← hlen] at last
  rw [← hlen]
  cases o with
  | none =>
    simp only [Option.map_none]
    split
    · rename_i h
      exact (WP.spec_ok _).mpr ⟨fun h' => h'.2.2 (by simpa [bytes] using h), last.symm⟩
    · rename_i h
      exact (WP.spec_ok _).mpr ⟨der, hl, fun h' => h (by simpa [bytes] using h')⟩
  | some n =>
    simp only [Option.map_some]
    split
    · rename_i h
      exact (WP.spec_ok _).mpr ⟨der, hl, by rw [← hd, h]⟩
    · rename_i h
      exact (WP.spec_ok _).mpr ⟨fun h' => h (UScalar.eq_of_val_eq (by rw [hd]; exact h'.2.2)), last.symm⟩

/-! ## Verifying, for any numbers

The three modules of the crate come from one macro, so their methods differ in numbers only. Here are the bodies of the two methods that the macro writes
out, with the numbers as parameters. `Correct.lean` shows that the methods of each module are these. -/

/-- the body of `multipart_verify`: what is hashed before the message is tr, the domain byte, the length of ctx, and ctx -/
noncomputable def multipart {K L SIG : Std.Usize} (LD W1 : Std.Usize) (β γ1 γ2 ω τ : Std.I32) (key : types.PublicKey K L)
    (message : Slice (Slice Std.U8)) (sig : Std.Array Std.U8 SIG) (ctx : Slice Std.U8) : Result Bool :=
  if Slice.len ctx > 255#usize then ok false else do
    let b ← Array.index_usize (core.num.Usize.to_le_bytes (Slice.len ctx)) 0#usize
    let mu ← ml_dsa.mu (Array.to_slice (Array.make 4#usize [Array.to_slice key.tr, Array.to_slice (Array.make 1#usize [0#u8]),
      Array.to_slice (Array.make 1#usize [b]), ctx])) message
    ml_dsa.verify_internal LD W1 β γ1 γ2 ω τ key mu sig

/-- the body of `hash_verify` -/
noncomputable def hashed {K L SIG : Std.Usize} (LD W1 : Std.Usize) (β γ1 γ2 ω τ : Std.I32) (key : types.PublicKey K L) (digest : Slice Std.U8)
    (sig : Std.Array Std.U8 SIG) (ctx oid : Slice Std.U8) : Result Bool :=
  if Slice.len ctx > 255#usize then ok false else do
    let r ← check_pre_hash digest oid
    let bad ← core.result.Result.is_err r
    if bad then ok false else
      let b ← Array.index_usize (core.num.Usize.to_le_bytes (Slice.len ctx)) 0#usize
      let mu ← ml_dsa.mu (Array.to_slice (Array.make 6#usize [Array.to_slice key.tr, Array.to_slice (Array.make 1#usize [1#u8]),
        Array.to_slice (Array.make 1#usize [b]), ctx, oid, digest])) (Array.to_slice (Std.Array.empty (Slice Std.U8)))
      ml_dsa.verify_internal LD W1 β γ1 γ2 ω τ key mu sig

section
variable {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32}
  (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) (hS : IsShake H G) {pk : List ℕ} {key : types.PublicKey K L}
  (hkey : IsKey p H pk key) (sig : Std.Array Std.U8 SIG)
include hp U hS hkey

/-- hash, then verify: M' is what follows tr in the hash input -/
theorem from_mu (head tail : Slice (Slice Std.U8)) {M' : List ℕ} (h : join head ++ join tail = bytes key.tr.val ++ M') :
    Sim (· = ·) (do let μ ← ml_dsa.mu head tail; ml_dsa.verify_internal LD W1 β γ1 γ2 ω τ key μ sig) (Verify_internal p H G pk M' (bytes sig.val)) := by
  obtain ⟨μ, e, hμ⟩ := ex_ok (mu_spec hS head tail)
  rw [h, hkey.tr] at hμ
  rw [e, bind_ok]
  exact verify_internal_sim hp U hS hkey sig hμ

theorem multipart_verify_sim (message : Slice (Slice Std.U8)) (ctx : Slice Std.U8) :
    Sim (· = ·) (multipart LD W1 β γ1 γ2 ω τ key message sig ctx) (MLDSA_Verify p H G pk (join message) (bytes sig.val) (bytes ctx.val)) := by
  have hl : (Slice.len ctx).val = ctx.val.length := by simp
  unfold multipart MLDSA_Verify
  simp only [bytes_length]
  by_cases h : ctx.val.length > 255
  · rw [ite_eq_left (by show _ < _; rw [UScalar.lt_equiv, hl]; exact h), ite_eq_left h]; exact .ret rfl
  rw [ite_eq_right (by show ¬ _ < _; rw [UScalar.lt_equiv, hl]; exact h), ite_eq_right h]
  obtain ⟨len, e, hlen⟩ := low_byte_usize (Slice.len ctx) (by omega)
  rw [hlen, bind_ok]
  exact from_mu hp U hS hkey sig _ _ (by rw [hl] at e; simp [join, Array.to_slice, bytes, e])

theorem hash_verify_sim (digest ctx oid : Slice Std.U8) :
    (PreHashOk (bytes oid.val) (bytes digest.val) → Sim (· = ·) (hashed LD W1 β γ1 γ2 ω τ key digest sig ctx oid)
      (HashMLDSA_Verify p H G pk (bytes oid.val) (bytes digest.val) (bytes sig.val) (bytes ctx.val))) ∧
    (¬ PreHashOk (bytes oid.val) (bytes digest.val) → hashed LD W1 β γ1 γ2 ω τ key digest sig ctx oid = ok false) := by
  have hl : (Slice.len ctx).val = ctx.val.length := by simp
  unfold hashed HashMLDSA_Verify
  simp only [bytes_length]
  by_cases h : ctx.val.length > 255
  · rw [ite_eq_left (by show _ < _; rw [UScalar.lt_equiv, hl]; exact h), ite_eq_left h]
    exact ⟨fun _ => .ret rfl, fun _ => rfl⟩
  rw [ite_eq_right (by show ¬ _ < _; rw [UScalar.lt_equiv, hl]; exact h), ite_eq_right h]
  obtain ⟨r, e0, hr⟩ := ex_ok (check_pre_hash_spec digest oid)
  rw [e0, bind_ok]
  cases r with
  | Err m =>
    simp only [core.result.Result.is_err, bind_ok, ite_true] at hr ⊢
    exact ⟨fun h => absurd h hr.1, fun _ => by simp⟩
  | Ok u =>
    simp only [core.result.Result.is_err, bind_ok, Bool.false_eq_true, ite_false] at hr ⊢
    refine ⟨fun _ => ?_, fun h => absurd hr h⟩
    obtain ⟨len, e, hlen⟩ := low_byte_usize (Slice.len ctx) (by omega)
    rw [hlen, bind_ok]
    exact from_mu hp U hS hkey sig _ _ (by rw [hl] at e; simp [join, Array.to_slice, bytes, e, Std.Array.empty])
end

/-- what a call returns, the algorithm returns -/
theorem Does.of_ok {T : Type} {c : Result T} {alg : Run T} (h : Does c alg) {b : T} (e : c = ok b) : alg.Returns b := by
  by_contra n
  by_cases x : ∀ b, ¬ alg.Returns b
  · have := h.endless x; rw [e] at this; simp at this
  · obtain ⟨b', hb'⟩ := not_forall_not.mp x
    have := h.returns b' hb'; rw [e] at this
    exact n ((show b = b' by simpa using this) ▸ hb')

/-- **All methods of `Verifier`, for a key object that holds what belongs to `pk`** -/
theorem verifies_of_key (hS : IsShake H G) {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32} (U : Args p K L LD W1 SIG β γ1 γ2 ω τ)
    {V : traits.Verifier (types.PublicKey K L) (Std.Array Std.U8 SIG)} (hv : V.verify = traits.Verifier.verify.default V)
    (hm : ∀ key message sig ctx, V.multipart_verify key message sig ctx = multipart LD W1 β γ1 γ2 ω τ key message sig ctx)
    (hh : ∀ key digest sig ctx oid, V.hash_verify key digest sig ctx oid = hashed LD W1 β γ1 γ2 ω τ key digest sig ctx oid)
    {pk : List ℕ} {key : types.PublicKey K L} (hkey : IsKey p H pk key) : Verifies p H G pk V key := by
  have parts m sig ctx := hm key m sig ctx ▸ multipart_verify_sim hp U hS hkey sig m ctx
  have one m sig ctx : Sim (· = ·) (V.verify key m sig ctx) (MLDSA_Verify p H G pk (bytes m.val) (bytes sig.val) (bytes ctx.val)) := by
    rw [hv]; unfold traits.Verifier.verify.default
    simp only [lift, bind_ok]
    rw [← join_one]; exact parts _ sig ctx
  have hash d sig ctx oid := hh key d sig ctx oid ▸ hash_verify_sim hp U hS hkey sig d ctx oid
  have len (sig : Std.Array Std.U8 SIG) : (bytes sig.val).length = sigLen p := by rw [bytes_length, sigLen, ← U.SIG]; simp
  have f1 m sig ctx := (one m sig ctx).does
  have f2 m sig ctx := (parts m sig ctx).does
  have f3 d sig ctx oid h := ((hash d sig ctx oid).1 h).does
  have f4 d sig ctx oid := (hash d sig ctx oid).2
  refine ⟨f1, f2, f3, f4, fun m ms d sig ctx oid h => ?_⟩
  -- the last field, from the four before it and the length alone: what is accepted, the algorithm accepts; and that has one encoding
  rcases h with e | e | e
  · exact MLDSA_verify_encoded (bytes_ok _) (len sig) ((f1 m sig ctx).of_ok e)
  · exact MLDSA_verify_encoded (bytes_ok _) (len sig) ((f2 ms sig ctx).of_ok e)
  · by_cases x : PreHashOk (bytes oid.val) (bytes d.val)
    · exact HashMLDSA_verify_encoded (bytes_ok _) (len sig) ((f3 d sig ctx oid x).of_ok e)
    · rw [f4 d sig ctx oid x] at e; simp at e
end fips204
