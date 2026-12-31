module
public import Fips204.Lib.Data
/-!
# Using the assumptions about SHAKE

`IsShake`, from `Claim.lean`, for the functions of the crate that make a reader, and for reading into an array; and `IsShakeWiped` for what the functions
that hash secret data have in common.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec (first)

theorem join_one (m : Slice Std.U8) : join (Array.to_slice (Array.make 1#usize [m])) = bytes m.val := by simp [join, Array.to_slice]

/-- reading into an array -/
theorem Reads.array {X : Type} {read : X → Slice Std.U8 → Result (X × Slice Std.U8)} {S : List ℕ → ℕ → ℕ}
    {At : X → List ℕ → ℕ → Prop} (h : Reads read S At) {x : X} {m : List ℕ} {n : ℕ} (hx : At x m n) {N : Std.Usize}
    (a : Std.Array Std.U8 N) : read x (Array.to_slice a) ⦃ r => At r.1 m (n + N.val) ∧
      bytes (Array.from_slice a r.2).val = (List.range N.val).map fun i => S m (n + i) ⦄ := by
  have hl : (Array.to_slice a).val.length = N.val := by simp [Array.to_slice]
  apply WP.spec_mono (h x m n (Array.to_slice a) hx)
  rintro r ⟨h1, h2⟩
  rw [hl] at h1 h2
  have := congrArg List.length h2
  rw [bytes_length, List.length_map, List.length_range] at this
  rw [Array.from_slice_val _ _ this]
  exact ⟨h1, h2⟩

/-- entry i of an array whose bytes are known -/
theorem byte_of {N : Std.Usize} {a : Std.Array Std.U8 N} {f : ℕ → ℕ} (h : bytes a.val = (List.range N.val).map f) (i : ℕ)
    (hi : i < N.val) : (a⟦i⟧).val = f i := by
  have := congrArg (·[i]?) h
  simp only [bytes, List.getElem?_map] at this
  unfold nth
  rw [getElem!_pos _ _ (by simpa using hi)]
  simpa [hi] using this

/-! ## The functions that make a reader -/

instance : Inhabited (Slice Std.U8) := ⟨Slice.new _⟩

/-- **absorb** gives the parts to the hasher, one after the other. `Abs c m`: the hasher c has absorbed m. -/
theorem absorb_spec {Hasher : Type} {U : digest.Update Hasher} {Abs : Hasher → List ℕ → Prop}
    (hU : ∀ c m s, Abs c m → U.update c s ⦃ c => Abs c (m ++ bytes s.val) ⦄) {c : Hasher} {m : List ℕ} (h : Abs c m) (parts : Slice (Slice Std.U8)) :
    hashing.absorb U (Shared0T.Insts.CoreConvertAsRef (Slice.Insts.CoreConvertAsRefSlice Std.U8)) c parts ⦃ c => Abs c (m ++ join parts) ⦄ := by
  unfold hashing.absorb hashing.absorb_loop
  refine via (v := ⟨parts, 0⟩) rfl (for_slice (fun k c => Abs c (m ++ (parts.val.take k).flatMap fun s => bytes s.val)) (by simpa using h)
    (fun k c hk h => ?_) fun c h => ?_) <;> simp only [hashing.absorb_loop.body]
  · rw [slice_next _ _ hk, bind_ok]
    refine via (v := parts.val[k]!) rfl (WP.spec_bind (hU c _ _ h) fun c h => (WP.spec_ok _).mpr ⟨rfl, ?_⟩)
    rw [List.take_succ_eq_append_getElem hk, List.flatMap_append]
    simpa [getElem!_pos parts.val k hk] using h
  · rw [slice_end, bind_ok]
    exact (WP.spec_ok _).mpr (by simpa [join] using h)

/-- **h256_xof** and **h256_xof_two** make a reader for the stream of SHAKE256 on all parts, one after the other -/
theorem IsShake.shake256 {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) : ∃ At, (∀ parts, hashing.h256_xof parts ⦃ x => At x (join parts) 0 ⦄) ∧
    (∀ v w, hashing.h256_xof_two v w ⦃ x => At x (join v ++ join w) 0 ⦄) ∧ Reads (call_in% ml_dsa.mu DigestXofReader.read 2) H At := by
  obtain ⟨⟨Abs, At, T⟩, -⟩ := hS
  exact ⟨At, fun v => WP.spec_bind T.start fun c h => WP.spec_bind (absorb_spec T.absorb h v) fun c h => T.finish c _ h,
    fun v w => WP.spec_bind T.start fun c h => WP.spec_bind (absorb_spec T.absorb h v) fun c h => WP.spec_bind (absorb_spec T.absorb h w) fun c h =>
      T.finish c _ h, T.read⟩

/-- **g128_xof** makes a reader for the stream of SHAKE128 on all parts -/
theorem IsShake.shake128 {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) : ∃ At, (∀ parts, hashing.g128_xof parts ⦃ x => At x (join parts) 0 ⦄) ∧
    Reads (call_in% hashing.rej_ntt_poly_loop.body DigestXofReader.read 2) G At := by
  obtain ⟨-, Abs, At, T⟩ := hS
  exact ⟨At, fun v => WP.spec_bind T.start fun c h => WP.spec_bind (absorb_spec T.absorb h v) fun c h => T.finish c _ h, T.read⟩

/-! ## Hashing into an array -/

/-- `h256_xof(parts).read(&mut a)` -/
theorem IsShake.read_first {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) (parts : Slice (Slice Std.U8)) {N : Std.Usize} (a : Std.Array Std.U8 N) :
    (do let x ← hashing.h256_xof parts; (call_in% ml_dsa.mu DigestXofReader.read 2) x (Array.to_slice a)) ⦃ r =>
      bytes (Array.from_slice a r.2).val = first N.val (H (join parts)) ⦄ := by
  obtain ⟨At, h1, -, h2⟩ := hS.shake256
  apply WP.spec_bind (h1 parts)
  intro x hx
  exact WP.spec_mono (h2.array hx a) fun r h => by rw [h.2]; simp [first]

/-! ## SHAKE256 one block at a time -/

/-- overwriting a slice of bytes returns -/
theorem zeroize_ok (s : Slice Std.U8) :
    Slice.Insts.ZeroizeZeroize.zeroize U8.Insts.ZeroizeDefaultIsZeroes s ⦃ _ => True ⦄ := by
  obtain ⟨z, hz⟩ : ∃ z, U8.Insts.ZeroizeDefaultIsZeroes.coredefaultDefaultInst.default = ok z := ⟨_, rfl⟩
  unfold Slice.Insts.ZeroizeZeroize.zeroize
  rw [hz, bind_ok]
  exact (WP.spec_ok _).mpr trivial

section
variable {Core Buffer Reader Block : Type} {H : List ℕ → ℕ → ℕ} {c0 : Result Core} {b0 : Result Buffer}
  {absorb : Buffer → Slice Std.U8 → Core → Result (Buffer × Core)} {finish : Core → Buffer → Result (Reader × Core × Buffer)}
  {next : Reader → Result (Block × Reader)} {read : Block → Result (Slice Std.U8)} {pad : Buffer → Result (Block × (Block → Buffer))}
  {write : Block → Result (Slice Std.U8 × (Slice Std.U8 → Block))} {Abs : Core → Buffer → List ℕ → Prop} {At : Reader → List ℕ → ℕ → Prop}
  {N : Std.Usize}

variable (absorb N) in
/-- one pass of the loop that absorbs the parts of a message -/
abbrev absorbPart : core.array.iter.IntoIter (Slice Std.U8) N × Core × Buffer →
    Result (ControlFlow (core.array.iter.IntoIter (Slice Std.U8) N × Core × Buffer) (Core × Buffer)) := fun (it, c, b) => do
  let (o, it) ← core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next it
  match o with
  | none => ok (done (c, b))
  | some s =>
    let (b, c) ← absorb b s c
    ok (cont (it, c, b))

/-- A function that hashes secret data starts so: it absorbs the parts, makes a reader x, and wipes the buffer. To show `P` of the function,
    show it of what follows, `k x`. -/
theorem Blocks.begin (B : Blocks H c0 b0 absorb finish next read pad write Abs At) (parts : Std.Array (Slice Std.U8) N) {R : Type}
    (P : Result R → Prop) {k : Reader → Result R} (h : ∀ x, At x (join (Array.to_slice parts)) 0 → P (k x)) : P (do
      let c ← c0
      let b ← b0
      let it ← Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter parts
      let (c, b) ← loop (absorbPart absorb N) (it, c, b)
      let (x, _, b) ← finish c b
      let (g, _) ← pad b
      let (s, _) ← write g
      let _ ← Slice.Insts.ZeroizeZeroize.zeroize U8.Insts.ZeroizeDefaultIsZeroes s
      k x) := by
  obtain ⟨c, b, rfl, rfl, h0⟩ := B.start
  have h1 : loop (absorbPart absorb N) (⟨parts, 0⟩, c, b) ⦃ r => Abs r.1 r.2 (join (Array.to_slice parts)) ⦄ := by
    apply iterate (fun k p => p.1 = ⟨parts, k⟩ ∧ Abs p.2.1 p.2.2 ((parts.val.take k).flatMap fun s => bytes s.val)) (Nat.zero_le N.val)
      ⟨rfl, by simpa using h0⟩
    · rintro k ⟨_, c, b⟩ _ hk ⟨rfl, h⟩
      simp only [absorbPart]
      rw [array_next _ _ hk, bind_ok]
      apply WP.spec_bind (B.absorb c b _ _ h)
      rintro ⟨b', c'⟩ h'
      have hl : k < parts.val.length := by simpa using hk
      refine (WP.spec_ok _).mpr ⟨rfl, ?_⟩
      rw [List.take_succ_eq_append_getElem hl, List.flatMap_append]
      simpa [getElem!_pos parts.val k hl] using h'
    · rintro ⟨_, c, b⟩ ⟨rfl, h⟩
      rw [List.take_of_length_le (by simp)] at h
      simp only [absorbPart]
      rw [array_end, bind_ok]
      exact (WP.spec_ok _).mpr (by simpa [join, Array.to_slice] using h)
  obtain ⟨⟨c, b⟩, e1, h1⟩ := ex_ok h1
  obtain ⟨⟨x, _, b⟩, e2, hx⟩ := ex_ok (B.finish c b _ h1)
  obtain ⟨⟨g, _⟩, e3, _⟩ := ex_ok (B.pad b)
  obtain ⟨⟨s, _⟩, e4, _⟩ := ex_ok (B.write g)
  obtain ⟨_, e5, _⟩ := ex_ok (zeroize_ok s)
  simp only [bind_ok, show Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter parts = ok ⟨parts, 0⟩ from rfl, e1, uncurry_apply_pair,
    e2, e3, e4, e5]
  exact h x hx
end
end fips204
