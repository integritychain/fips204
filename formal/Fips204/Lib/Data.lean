module
public import Fips204.Claim
public import Fips204.Lib.Loop
public import Fips204.Math.Ntt
public import Fips204.Math.Bits
/-!
# How the code's data stands for the specification's

* `v⟦i⟧` is entry i of any array: a coefficient, a polynomial of a vector, a row of a matrix.
* `co p n` is a coefficient as an integer, `cz p n` as an element of Z_q.

Array accesses are given as equations (`at_`, `put_`, `get_mut_`), so that they can be simplified away.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- a polynomial, in either domain -/
abbrev Poly := Std.Array Std.I32 256#usize

def nth {T : Type} [Inhabited T] {N : Std.Usize} (v : Std.Array T N) (i : ℕ) : T := v.val[i]!
scoped notation:max v "⟦" i "⟧" => nth v i

def co (p : Poly) (n : ℕ) : ℤ := (p⟦n⟧).val
def cz (p : Poly) (n : ℕ) : Zq := (co p n : Zq)

/-- every coefficient is at most B in magnitude -/
def Bd (B : ℤ) (p : Poly) : Prop := ∀ n < 256, -B ≤ co p n ∧ co p n ≤ B
/-- every coefficient is in [0, q) -/
def Canon (p : Poly) : Prop := ∀ n < 256, 0 ≤ co p n ∧ co p n < q

theorem Bd.mono {p : Poly} {A B : ℤ} (h : Bd A p) (hAB : A ≤ B) : Bd B p := fun n hn => by have := h n hn; omega

/-- a coefficient in [0, q) is recovered from its residue -/
theorem canon_val {p : Poly} (h : Canon p) (n : ℕ) (hn : n < 256) : ((cz p n).val : ℤ) = co p n := by
  unfold cz; rw [ZMod.val_intCast]; exact Int.emod_eq_of_lt (h n hn).1 (h n hn).2

section
variable {T : Type} [Inhabited T] {N : Std.Usize} (v : Std.Array T N) (i : Std.Usize)

theorem nth_set (x : T) (h : i.val < N.val) (j : ℕ) : (v.set i x)⟦j⟧ = if j = i.val then x else v⟦j⟧ := by
  unfold nth
  have hl : i.val < v.val.length := by simpa using h
  rw [show (v.set i x).val = v.val.set i.val x by simp]
  by_cases e : j = i.val
  · subst e; rw [ite_eq_left rfl, getElem!_pos _ _ (by simpa using hl), List.getElem_set_self]
  · rw [ite_eq_right e]; simp only [List.getElem!_eq_getElem?_getD]; rw [List.getElem?_set_ne (Ne.symm e)]

theorem at_ (h : i.val < N.val) : Array.index_usize v i = ok v⟦i⟧ := by
  obtain ⟨x, e, hx⟩ := ex_ok (Array.index_usize_spec v i (by simpa using h))
  rw [e, hx]; unfold nth; rw [getElem!_pos v.val i.val (by simpa using h)]

omit [Inhabited T] in
theorem put_ (x : T) (h : i.val < N.val) : Array.update v i x = ok (v.set i x) := by
  obtain ⟨r, e, hr⟩ := ex_ok (Array.update_spec v i x (by simpa using h)); rw [e, hr]

theorem get_mut_ (h : i.val < N.val) : Array.index_mut_usize v i = ok (v⟦i⟧, v.set i) := by
  obtain ⟨⟨x, b⟩, e, hx, hb⟩ := ex_ok (Array.index_mut_usize_spec v i (by simpa using h))
  rw [e, hx, hb]; unfold nth; rw [getElem!_pos v.val i.val (by simpa using h)]

/-- `v[i] = x`, for a type with a destructor: the old value is taken out first -/
theorem assign_ {β : Type} (x : T) (h : i.val < N.val) (k : Std.Array T N → Result β) : (do
      massert (i < N)
      let (y, back) ← Array.index_mut_usize v i
      let a ← Array.update (back y) i x
      k a) = k (v.set i x) := by
  rw [show massert (i < N) = ok () from ite_eq_left (by rw [UScalar.lt_equiv]; exact h), bind_ok, get_mut_ v i h, bind_ok]
  simp only [uncurry_apply_pair]
  rw [put_ _ i x h, bind_ok]
  exact congrArg k (Std.Array.eq_iff _ _ |>.mpr (by simp))
end

theorem at256 (p : Poly) (i : Std.Usize) (h : i.val < 256) : Array.index_usize p i = ok p⟦i.val⟧ := at_ p i h
theorem put256 (p : Poly) (i : Std.Usize) (x : Std.I32) (h : i.val < 256) : Array.update p i x = ok (p.set i x) :=
  put_ p i x h

theorem co_set (p : Poly) (i : Std.Usize) (x : Std.I32) (h : i.val < 256) (n : ℕ) :
    co (p.set i x) n = if n = i.val then x.val else co p n := by
  unfold co; rw [nth_set p i x h]; split <;> rfl
set_option maxRecDepth 4096 in
theorem co_zero (n : ℕ) (h : n < 256) : co (Std.Array.repeat 256#usize 0#i32) n = 0 := by
  unfold co nth
  have e : (Std.Array.repeat 256#usize 0#i32).val = List.replicate 256 0#i32 := by
    simp only [Std.Array.repeat]; rfl
  rw [e, getElem!_pos _ _ (by rw [List.length_replicate]; exact h), List.getElem_replicate]; rfl

theorem nth_one {T : Type} [Inhabited T] (x : T) : (Std.Array.make 1#usize [x])⟦0⟧ = x := by simp [nth]
theorem make_one {T : Type} [Inhabited T] (x : T) {k : ℕ} (hk : k < (1#usize : Std.Usize).val) : (Std.Array.make 1#usize [x])⟦k⟧ = x := by
  obtain rfl : k = 0 := by simpa using hk
  exact nth_one x

/-- two nested `from_fn`: a vector of polynomials given by a formula for each coefficient -/
theorem build2 {F G : Type} {N : Std.Usize} {inst : core.ops.function.FnMut F Std.Usize Poly} {f : F}
    {inst' : core.ops.function.FnMut G Std.Usize Std.I32} (g : Std.Usize → G) (R : ℕ → ℕ → ℤ → Prop)
    (h : ∀ i : Std.Usize, inst.call_mut f i = (do let a ← core.array.from_fn 256#usize inst' (g i); ok (a, f)))
    (h' : ∀ i : Std.Usize, i.val < N.val → ∀ n : Std.Usize, n.val < 256 →
      inst'.call_mut (g i) n ⦃ r => R i.val n.val r.1.val ∧ r.2 = g i ⦄) :
    core.array.from_fn N inst f ⦃ a => ∀ i < N.val, ∀ n < 256, R i n (co a⟦i⟧ n) ⦄ := by
  refine build (fun i p => ∀ n < 256, R i n (co p n)) fun i hi => ?_
  rw [h i]
  apply WP.spec_bind (build (T := Std.I32) (N := 256#usize) (fun n x => R i.val n x.val) (h' i hi))
  intro a ha
  exact (WP.spec_ok _).mpr ⟨ha, rfl⟩

theorem T0_zero : types.T0 = Std.Array.repeat 256#usize 0#i32 := by unfold types.T0; rfl
theorem R0_zero : types.R0 = Std.Array.repeat 256#usize 0#i32 := by unfold types.R0; rfl

/-- the start values `[T0; K]` and `[R0; K]`: a vector of zero polynomials -/
theorem zeros {N : Std.Usize} {z : Poly} (hz : z = Std.Array.repeat 256#usize 0#i32) (k : ℕ) (hk : k < N.val)
    (n : ℕ) (hn : n < 256) : co (Std.Array.repeat N z)⟦k⟧ n = 0 := by
  rw [show (Std.Array.repeat N z)⟦k⟧ = z by simp [nth, hk], hz]; exact co_zero n hn

/-- `&a[..]` -/
theorem take_all {N : Std.Usize} (a : Std.Array Std.U8 N) : core.array.Array.index (core.ops.index.IndexSlice
    (core.slice.index.SliceIndexRangeFullSlice Std.U8)) a () = ok (Array.to_slice a) := rfl
/-- `&mut a[..]` -/
theorem put_all {N : Std.Usize} (a : Std.Array Std.U8 N) : core.array.Array.index_mut (core.ops.index.IndexMutSlice
    (core.slice.index.SliceIndexRangeFullSlice Std.U8)) a () = ok (Array.to_slice a, fun o => Array.from_slice a o) := by
  unfold core.array.Array.index_mut
  show Std.bind (core.slice.index.SliceIndexRangeFullSlice.index_mut () _) _ = _
  unfold core.slice.index.SliceIndexRangeFullSlice.index_mut
  rw [bind_ok]

/-- `wipe_after` returns what `work` returns. What it does when it is dropped is not in the translation. -/
theorem wipe_after_ {T F : Type} (n : Std.Usize) (inst : core.ops.function.FnOnce F Unit T) (work : F) :
    helpers.wipe_after n inst work = inst.call_once work () := by
  unfold helpers.wipe_after helpers.wipe_after.below helpers.wipe_after.run core.hint.black_box
  simp only [bind_ok]

/-- carry out the steps that only move data: pairs, borrows, mutable iterators over an array, and the `Zeroizing` wrapper -/
macro "tidy" : tactic => `(tactic| simp only [lift, bind_ok, uncurry_apply_pair, Array.to_slice_mut, take_all, put_all,
  core.slice.Slice.iter_mut, core.slice.iter.IterMut.enumerate, MutAArray.Insts.CoreIterTraitsCollectIntoIteratorMutATIterMut.into_iter,
  written_eq, zeroize.Zeroizing.new, zeroize.Zeroizing.Insts.CoreOpsDerefDeref.deref, zeroize.Zeroizing.Insts.CoreOpsDerefDerefMut.deref_mut])

/-! ## Loops that rewrite an array entry by entry -/

/-- `for i in 0..N { v[i] = … }`, where pass i leaves a value related by `P i` to the old one -/
theorem for_each {T : Type} [Inhabited T] {N : Std.Usize} {v0 : Std.Array T N}
    {body : core.ops.range.Range Std.Usize × Std.Array T N →
      Result (ControlFlow (core.ops.range.Range Std.Usize × Std.Array T N) (Std.Array T N))}
    (P : ℕ → T → T → Prop)
    (hs : ∀ (i j : Std.Usize) v, i.val < N.val → j.val = i.val + 1 → v⟦i.val⟧ = v0⟦i.val⟧ →
      body ({ start := i, «end» := N }, v) ⦃ r =>
        ∃ y, r = .cont ({ start := j, «end» := N }, v.set i y) ∧ P i.val v0⟦i.val⟧ y ⦄)
    (he : ∀ v, body ({ start := N, «end» := N }, v) = ok (.done v)) :
    loop body ({ start := 0#usize, «end» := N }, v0) ⦃ r => ∀ i < N.val, P i v0⟦i⟧ r⟦i⟧ ⦄ := by
  apply for_range (fun k v => (∀ i < k, P i v0⟦i⟧ v⟦i⟧) ∧ ∀ i, k ≤ i → v⟦i⟧ = v0⟦i⟧) (Nat.zero_le _)
    ⟨fun i hi => by simp at hi, fun _ _ => rfl⟩
  · rintro i j v _ h1 hj ⟨a, b⟩
    apply WP.spec_mono (hs i j v h1 hj (b _ (le_refl _)))
    rintro _ ⟨y, rfl, hy⟩
    refine ⟨rfl, fun n hn => ?_, fun n hn => ?_⟩
    · rw [nth_set v i y h1]
      split
      · rename_i e; subst e; exact hy
      · exact a n (by omega)
    · rw [nth_set v i y h1, ite_eq_right (by omega)]; exact b n (by omega)
  · rintro v ⟨a, _⟩; rw [he v]; exact (WP.spec_ok _).mpr a

/-! ## Byte strings -/

theorem bytes_ok (s : List Std.U8) : Bytes (bytes s) := by
  intro x hx; obtain ⟨y, _, rfl⟩ := List.mem_map.mp hx; scalar_tac
@[simp] theorem bytes_length (s : List Std.U8) : (bytes s).length = s.length := by simp [bytes]
theorem bytes_append (a b : List Std.U8) : bytes (a ++ b) = bytes a ++ bytes b := by simp [bytes]
theorem bytes_drop (s : List Std.U8) (n : ℕ) : bytes (s.drop n) = (bytes s).drop n := by simp [bytes, List.map_drop]
theorem bytes_take (s : List Std.U8) (n : ℕ) : bytes (s.take n) = (bytes s).take n := by simp [bytes, List.map_take]
theorem bytes_inj {s t : List Std.U8} (h : bytes s = bytes t) : s = t :=
  List.map_injective_iff.mpr (fun _ _ e => UScalar.eq_of_val_eq e) h
theorem bytes_getD (s : List Std.U8) (i : ℕ) (h : i < s.length) : (bytes s).getD i 0 = (s[i]!).val := by
  simp [bytes, List.getD, h, getElem!_pos]

/-- the code's slice from i·n to (i+1)·n, after an offset, is a `part` -/
theorem bytes_slice (s : List Std.U8) {off n i a b : ℕ} (ha : a = off + i*n) (hb : b = off + (i+1)*n) :
    bytes (s.slice a b) = part off n i (bytes s) := by
  subst ha; subst hb
  unfold part List.slice
  rw [bytes_take, bytes_drop, show off + (i+1)*n - (off + i*n) = n by rw [Nat.succ_mul]; omega]

theorem put_byte (s : Slice Std.U8) (i : Std.Usize) (x : Std.U8) (h : i.val < s.val.length) :
    Slice.update s i x = ok (s.set i x) ∧ (s.set i x).val.length = s.val.length ∧
      ∀ j, (bytes (s.set i x).val).getD j 0 = if j = i.val then x.val else (bytes s.val).getD j 0 := by
  obtain ⟨r, e, hr⟩ := ex_ok (Slice.update_spec s i x h)
  refine ⟨by rw [e, hr], by simp, fun j => ?_⟩
  rw [show (s.set i x).val = s.val.set i.val x by simp]
  unfold bytes List.getD
  by_cases hj : j = i.val
  · subst hj; simp [h]
  · rw [ite_eq_right hj, List.map_set, List.getElem?_set_ne (Ne.symm hj)]

/-- byte n of a slice -/
def byt (s : Slice Std.U8) (n : ℕ) : Std.U8 := s.val[n]!
theorem byt_val (s : Slice Std.U8) (n : ℕ) : (byt s n).val = (bytes s.val).getD n 0 := by
  unfold byt
  by_cases h : n < s.val.length
  · rw [bytes_getD _ _ h]
  · simp [bytes, List.getD, Nat.not_lt.mp h]
theorem read_ (s : Slice Std.U8) (i : Std.Usize) (h : i.val < s.val.length) : Slice.index_usize s i = ok (byt s i.val) := by
  obtain ⟨x, e, hx⟩ := ex_ok (Slice.index_usize_spec s i h)
  rw [e, hx]; unfold byt; rw [getElem!_pos s.val i.val h]

end fips204
