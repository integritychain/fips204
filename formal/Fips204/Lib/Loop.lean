module
public import Fips204.Rust.Funs
/-!
# Rules for loops and array construction

All rules for loops that end follow from `iterate`: a counted `while` loop uses it as it is, a `for` loop through the rule for
its iterator. The tactic `pass` opens one pass of a `for` loop. `loop_dspec` (in `Partial.lean`) and `Sim.loop` are for loops
that may never end.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204

/-- what one pass through a loop leaves: a state to continue from, or a result -/
@[simp] def Then {σ γ : Type} (next : σ → Prop) (post : γ → Prop) : ControlFlow σ γ → Prop
  | .cont s => next s
  | .done y => post y

/-- **Loop rule.** `I k` holds before pass k; passes m, …, n − 1 continue (or return early), and pass n ends. -/
theorem iterate {σ γ : Type} {body : σ → Result (ControlFlow σ γ)} (I : ℕ → σ → Prop) {post : γ → Prop}
    {m n : ℕ} {s0 : σ} (hmn : m ≤ n) (h0 : I m s0)
    (hs : ∀ k s, m ≤ k → k < n → I k s → body s ⦃ r => Then (I (k+1)) post r ⦄)
    (he : ∀ s, I n s → body s ⦃ r => Then (fun _ => False) post r ⦄) : loop body s0 ⦃ r => post r ⦄ := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hmn
  clear hmn
  induction d generalizing m s0 with
  | zero =>
    rw [loop]
    apply WP.spec_bind (he s0 h0)
    rintro (s | y) h
    · exact h.elim
    · exact (WP.spec_ok y).mpr h
  | succ d ih =>
    rw [loop]
    apply WP.spec_bind (hs m s0 (le_refl _) (by omega) h0)
    rintro (s | y) h
    · exact ih h (fun k s h1 h2 => hs k s (by omega) (by omega))
        (fun s h => he s (by rwa [show m + (d+1) = m + 1 + d by omega]))
    · exact (WP.spec_ok y).mpr h

/-- a specification as an equation -/
theorem ex_ok {α : Type} {m : Result α} {p : α → Prop} (h : m ⦃ v => p v ⦄) : ∃ v, m = ok v ∧ p v := by
  revert h
  refine Result.cases (motive := fun m => (m ⦃ v => p v ⦄) → ∃ v, m = ok v ∧ p v) m ?_ ?_ ?_
  · intro v h; exact ⟨v, rfl, (WP.spec_ok v).mp h⟩
  · intro e k h; exact absurd h (by simp)
  · intro h; exact absurd h (by simp)

/-- a step whose result is known; unlike `rw`, it sees through definitions -/
theorem via {α β : Type} {m : Result α} {v : α} {k : α → Result β} {Q : β → Prop} (e : m = ok v) (h : k v ⦃ r => Q r ⦄) :
    Std.bind m k ⦃ r => Q r ⦄ := by rw [e, bind_ok]; exact h

/-- a computation that returns is made of steps that return -/
theorem bind_inv {α β : Type} {m : Result α} {k : α → Result β} {v : β} (h : Std.bind m k = ok v) :
    ∃ x, m = ok x ∧ k x = ok v := by
  revert h
  refine Result.cases (motive := fun m => Std.bind m k = ok v → ∃ x, m = ok x ∧ k x = ok v) m ?_ ?_ ?_
  · intro x h; exact ⟨x, rfl, by simpa using h⟩
  · intro e k' h; simp at h
  · intro h; simp at h

theorem spec_bind_inv {α β : Type} {m : Result α} {k : α → Result β} {p : β → Prop} (h : Std.bind m k ⦃ r => p r ⦄) :
    ∃ x, m = ok x ∧ k x ⦃ r => p r ⦄ := by
  obtain ⟨v, e, hv⟩ := ex_ok h
  obtain ⟨x, e1, e2⟩ := bind_inv e
  exact ⟨x, e1, by rw [e2]; exact (WP.spec_ok _).mpr hv⟩

/-- `runs h with x hx`: the goal starts with the statements that `h : (do …) ⦃ r => … ⦄` is about; step over them -/
syntax "runs " term " with " rintroPat rintroPat : tactic
macro_rules | `(tactic| runs $h with $x $hx) => `(tactic|
  (have h := $h
   repeat ((with_reducible replace h := spec_bind_inv h); obtain ⟨_, e, h⟩ := h; refine via e ?_; clear e)
   refine WP.spec_bind h ?_; clear h; rintro $x $hx))

/-! ## `for` loops -/

/-- A loop with state `v` whose iterator is `at_ i` before pass i, for i from a to b − 1; `j` is the next index. -/
theorem for_at {ty : UScalarTy} {ι β γ : Type} (at_ : UScalar ty → ι) {a b : UScalar ty} {v0 : β} {body : ι × β → Result (ControlFlow (ι × β) γ)}
    (I : ℕ → β → Prop) {post : γ → Prop} (hab : a.val ≤ b.val) (h0 : I a.val v0)
    (hs : ∀ (i j : UScalar ty) v, a.val ≤ i.val → i.val < b.val → j.val = i.val + 1 → I i.val v →
      body (at_ i, v) ⦃ r => Then (fun p => p.1 = at_ j ∧ I (i.val + 1) p.2) post r ⦄)
    (he : ∀ v, I b.val v → body (at_ b, v) ⦃ r => Then (fun _ => False) post r ⦄) : loop body (at_ a, v0) ⦃ r => post r ⦄ := by
  apply iterate (fun k p => ∃ i : UScalar ty, i.val = k ∧ p.1 = at_ i ∧ I k p.2) hab ⟨a, rfl, rfl, h0⟩
  · rintro k ⟨_, v⟩ h1 h2 ⟨i, rfl, rfl, hI⟩
    obtain ⟨j, hj⟩ : ∃ j : UScalar ty, j.val = i.val + 1 :=
      ⟨UScalar.ofNatCore (i.val + 1) (by have := b.hBounds; omega), UScalar.ofNatCore_val_eq _⟩
    apply WP.spec_mono (hs i j v h1 h2 hj hI)
    rintro (⟨_, v⟩ | y) h
    · exact ⟨j, hj, h⟩
    · exact h
  · rintro ⟨_, v⟩ ⟨i, hi, rfl, hI⟩
    obtain rfl : i = b := UScalar.eq_of_val_eq hi
    exact he v hI

/-- `for i in 0..N` before pass i -/
abbrev rangeAt {ty : UScalarTy} (N i : UScalar ty) : core.ops.range.Range (UScalar ty) := { start := i, «end» := N }

/-- `for i in a..b` -/
theorem for_range {ty : UScalarTy} {β γ : Type} {a b : UScalar ty} {v0 : β}
    {body : core.ops.range.Range (UScalar ty) × β → Result (ControlFlow (core.ops.range.Range (UScalar ty) × β) γ)}
    (I : ℕ → β → Prop) {post : γ → Prop} (hab : a.val ≤ b.val) (h0 : I a.val v0)
    (hs : ∀ (i j : UScalar ty) v, a.val ≤ i.val → i.val < b.val → j.val = i.val + 1 → I i.val v →
      body ({ start := i, «end» := b }, v) ⦃ r => Then (fun p => p.1 = { start := j, «end» := b } ∧ I (i.val + 1) p.2) post r ⦄)
    (he : ∀ v, I b.val v → body ({ start := b, «end» := b }, v) ⦃ r => Then (fun _ => False) post r ⦄) :
    loop body ({ start := a, «end» := b }, v0) ⦃ r => post r ⦄ := for_at (rangeAt b) I hab h0 hs he

section
variable {ty : UScalarTy} {C : core.clone.Clone (UScalar ty)} {O : core.cmp.PartialOrd (UScalar ty) (UScalar ty)}
  (hO : ∀ a b, O.lt a b = ok (decide (a.val < b.val)))
include hO

theorem range_next (hC : ∀ x, C.clone x = ok x) {i j b : UScalar ty} (h : i.val < b.val) (hj : j.val = i.val + 1) :
    core.iter.range.IteratorRange.next (core.iter.range.UScalarStep ty C O) (rangeAt b i) = ok (some i, rangeAt b j) := by
  obtain ⟨⟨o, s, e⟩, h0, h1, h2, h3⟩ := ex_ok (core.iter.range.IteratorRange.next_UScalar_some_spec hC hO (rangeAt b i) h)
  obtain rfl : s = j := UScalar.eq_of_val_eq (by rw [hj]; exact h2)
  subst h1; subst h3; exact h0

theorem range_end (b : UScalar ty) : core.iter.range.IteratorRange.next (core.iter.range.UScalarStep ty C O) (rangeAt b b) = ok (none, rangeAt b b) := by
  obtain ⟨⟨o, r⟩, h0, h1, h2⟩ := ex_ok (core.iter.range.IteratorRange.next_UScalar_none_spec hO (rangeAt b b) (le_refl _))
  subst h1; subst h2; exact h0
end

/-- the next step of a range of the type to which the instances `C` and `O` belong -/
macro "range_step" C:ident O:ident : tactic => `(tactic| first
  | rw [range_next (C := $C) (O := $O) (fun _ _ => rfl) (fun _ => rfl) (by assumption) (by assumption), bind_ok]
  | rw [range_end (C := $C) (O := $O) (fun _ _ => rfl), bind_ok])

theorem slice_next {T : Type} [Inhabited T] (s : Slice T) (k : ℕ) (h : k < s.val.length) :
    core.slice.iter.IteratorSliceIter.next ⟨s, k⟩ = ok (some s.val[k]!, ⟨s, k+1⟩) := by
  unfold core.slice.iter.IteratorSliceIter.next
  simp [h, getElem!_pos]; rfl

theorem slice_end {T : Type} (s : Slice T) :
    core.slice.iter.IteratorSliceIter.next ⟨s, s.val.length⟩ = ok (none, ⟨s, s.val.length⟩) := by
  unfold core.slice.iter.IteratorSliceIter.next; simp

/-- iterating over an array is iterating over it as a slice -/
theorem into_iter_eq {T : Type} {N : Std.Usize} (a : Std.Array T N) : ∃ s : Slice T, s.val = a.val ∧
    SharedArray.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter a = ok ⟨s, 0⟩ :=
  ⟨_, by simp, rfl⟩

/-- `for x in s`, for a slice `s` -/
theorem for_slice {T β γ : Type} {s : Slice T} {v0 : β}
    {body : core.slice.iter.Iter T × β → Result (ControlFlow (core.slice.iter.Iter T × β) γ)}
    (I : ℕ → β → Prop) {post : γ → Prop} (h0 : I 0 v0)
    (hs : ∀ k v, k < s.val.length → I k v → body (⟨s, k⟩, v) ⦃ r =>
      Then (fun p => p.1 = ⟨s, k+1⟩ ∧ I (k+1) p.2) post r ⦄)
    (he : ∀ v, I s.val.length v → body (⟨s, s.val.length⟩, v) ⦃ r => Then (fun _ => False) post r ⦄) :
    loop body (⟨s, 0⟩, v0) ⦃ r => post r ⦄ := by
  apply iterate (fun k p => p.1 = ⟨s, k⟩ ∧ I k p.2) (Nat.zero_le s.val.length) ⟨rfl, h0⟩
  · rintro k ⟨it, v⟩ _ h2 ⟨rfl, hI⟩; exact hs k v h2 hI
  · rintro ⟨it, v⟩ ⟨rfl, hI⟩; exact he v hI

/-- a step of `for x in a`, for an array taken by value -/
theorem array_next {T : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) (k : ℕ) (h : k < N.val) :
    core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next ⟨a, k⟩ = ok (some a.val[k]!, ⟨a, k+1⟩) := by
  have hl : k < a.val.length := by simpa using h
  simp [core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next, List.getElem?_eq_getElem hl]

theorem array_end {T : Type} {N : Std.Usize} (a : Std.Array T N) :
    core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next ⟨a, N.val⟩ = ok (none, ⟨a, N.val⟩) := by
  simp [core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next]

/-- A function that uses up an iterator, such as `fold` or `sum`. The iterator stands at `at_ k` before it gives out
    entry k. -/
theorem consume {I X S R : Type} {next : I → Result (Option X × I)} {step : S → X → Result (ControlFlow S R)} {last : S → R}
    (at_ : ℕ → I) (x : ℕ → X) {n : ℕ} (hn : ∀ k < n, next (at_ k) = ok (some (x k), at_ (k+1))) (hl : next (at_ n) = ok (none, at_ n))
    (J : ℕ → S → Prop) {post : R → Prop} {s0 : S} (h0 : J 0 s0)
    (hs : ∀ k s, k < n → J k s → step s (x k) ⦃ r => Then (J (k+1)) post r ⦄) (he : ∀ s, J n s → post (last s)) :
    core.iter.consume next step last s0 (at_ 0) ⦃ r => post r.1 ⦄ := by
  unfold core.iter.consume
  apply iterate (fun k p => p.2 = at_ k ∧ J k p.1) (Nat.zero_le n) ⟨rfl, h0⟩
  · rintro k ⟨s, _⟩ _ hk ⟨rfl, h⟩
    simp only [hn k hk, bind_ok, uncurry_apply_pair]
    apply WP.spec_bind (hs k s hk h)
    rintro (s' | r) h' <;> exact (WP.spec_ok _).mpr (by simpa using h')
  · rintro ⟨s, _⟩ ⟨rfl, h⟩
    simp only [hl, bind_ok, uncurry_apply_pair]
    exact (WP.spec_ok _).mpr (he s h)

/-- `s.iter().fold(init, f)`, for a closure that leaves its captured values alone -/
theorem fold_slice {T B F : Type} [Inhabited T] {inst : core.ops.function.FnMut F (B × T) B} (s : Slice T) {b0 : B} {f : F}
    (J : ℕ → B → Prop) (h0 : J 0 b0)
    (hs : ∀ k b, k < s.val.length → J k b → inst.call_mut f (b, s.val[k]!) ⦃ r => J (k+1) r.1 ∧ r.2 = f ⦄) :
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold inst ⟨s, 0⟩ b0 f ⦃ r => J s.val.length r ⦄ := by
  unfold core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold
  apply WP.spec_bind (consume (fun k => (⟨s, k⟩ : core.slice.iter.Iter T)) _ (slice_next s) (slice_end s)
    (fun k (p : B × F) => J k p.1 ∧ p.2 = f) (post := fun p : B × F => J s.val.length p.1) ⟨h0, rfl⟩ ?_ fun _ h => h.1)
  · intro r h; exact (WP.spec_ok _).mpr h
  · rintro k ⟨b, _⟩ hk ⟨h, rfl⟩
    apply WP.spec_bind (hs k b hk h)
    intro r hr; exact (WP.spec_ok _).mpr hr

/-! ## Loops that write through an iterator

`for x in &mut a` and `for (i, x) in a.iter_mut().enumerate()`. The loop state is the iterator and a function `back`
that holds the writes made so far: it takes an iterator and applies them to it. -/

abbrev Mut (T : Type) := core.slice.iter.IterMut T
abbrev Enum (T : Type) := core.iter.adapters.enumerate.Enumerate (Mut T)

/-- `a.iter_mut()` before pass k, and the same enumerated -/
abbrev mutAt {T : Type} {N : Std.Usize} (a : Std.Array T N) (k : ℕ) : Mut T := ⟨Array.to_slice a, k⟩
abbrev enumAt {T : Type} {N : Std.Usize} (a : Std.Array T N) (k : Std.Usize) : Enum T := ⟨mutAt a k.val, k⟩

/-- writing y to entry k through an iterator -/
def write {T : Type} (k : ℕ) (y : T) (it : Mut T) : Mut T := { it with slice := it.slice.setAtNat k y }
/-- the array once the loop is over and the iterator is dropped -/
def written {T : Type} {N : Std.Usize} (a : Std.Array T N) (it : Mut T) : Std.Array T N := Array.from_slice a it.slice
theorem written_eq {T : Type} {N : Std.Usize} (a : Std.Array T N) (it : Mut T) :
    Array.from_slice a it.slice = written a it := rfl

/-- `back` has written the entries before k, which then satisfy `R`, and leaves the others alone. `view` is the plain iterator in `I`. -/
def Wrote {T I : Type} [Inhabited T] (N : ℕ) (view : I → Mut T) (k : ℕ) (R : ℕ → T → Prop) (back : I → I) : Prop :=
  ∀ e, (view e).slice.val.length = N → (view (back e)).slice.val.length = N ∧ (∀ j < k, R j (view (back e)).slice.val[j]!) ∧
    ∀ j, k ≤ j → (view (back e)).slice.val[j]! = (view e).slice.val[j]!

/-- one more entry -/
theorem Wrote.snoc {T I : Type} [Inhabited T] {N k : ℕ} {view : I → Mut T} {R R' : ℕ → T → Prop} {back put : I → I} (h : Wrote N view k R back)
    (hk : k < N) (y : T) (hp : ∀ e, view (put e) = write k y (view e)) (hR : ∀ j < k, ∀ x, R j x → R' j x) (hy : R' k y) :
    Wrote N view (k+1) R' fun e => back (put e) := by
  intro e he
  have hw : (view (put e)).slice.val.length = N := by rw [hp e]; simpa [write] using he
  have hset := fun j => Slice.getElem!_Nat_setAtNat (view e).slice k j y (by simpa [Slice.length, he] using hk)
  obtain ⟨b1, b2, b3⟩ := h (put e) hw
  refine ⟨b1, fun j hj => ?_, fun j hj => ?_⟩
  · by_cases e' : j = k
    · subst e'; simp only; rw [b3 j (le_refl _), hp e]; simp only [write]; rw [hset, ite_eq_left rfl]; exact hy
    · exact hR j (by omega) _ (b2 j (by omega))
  · simp only; rw [b3 j (by omega), hp e]; simp only [write]; rw [hset, ite_eq_right (by omega)]

/-- at the end of the loop the iterator still holds the old entries, and the array gets the new ones -/
theorem Wrote.written {T I : Type} [Inhabited T] {N : Std.Usize} {a : Std.Array T N} {view : I → Mut T} {R : ℕ → T → Prop} {back : I → I}
    (h : Wrote N.val view N.val R back) {i : I} (hi : (view i).slice = Array.to_slice a) (k : ℕ) (hk : k < N.val) :
    R k (written a (view (back i))).val[k]! := by
  obtain ⟨b1, b2, -⟩ := h i (by rw [hi]; simp [Array.to_slice])
  unfold fips204.written
  rw [Array.from_slice_val _ _ b1]
  exact b2 k hk

/-- One rule for both. `At k` says where the iterator stands before pass k, `view` is the plain iterator inside it,
    `out` applies the writes to the loop's result. Pass k replaces entry k by a value related to it by `P k`. The loop may
    carry more than iterator and writes: `mk` adds it to the state, `J k` holds for it before pass k, and `Q` is what is
    known of the result besides. -/
theorem for_writes {T I E σ γ : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) (mk : E → I × (I → I) → σ)
    {body : σ → Result (ControlFlow σ γ)} (J : ℕ → E → Prop) (P : ℕ → T → T → Prop) (Q : γ → Prop) (At : ℕ → I → Prop)
    (view : I → Mut T) (out : γ → I) {s0 : E} {i0 : I} (hJ : J 0 s0) (h0 : At 0 i0)
    (hv : ∀ i, At N.val i → (view i).slice = Array.to_slice a)
    (hs : ∀ k < N.val, ∀ s i back, J k s → At k i → body (mk s (i, back)) ⦃ r => ∃ (y : T) (s' : E) (i' : I) (put : I → I),
      r = .cont (mk s' (i', fun e => back (put e))) ∧ J (k+1) s' ∧ At (k+1) i' ∧ (∀ e, view (put e) = write k y (view e)) ∧
      P k a.val[k]! y ⦄)
    (he : ∀ s i back, J N.val s → At N.val i → body (mk s (i, back)) ⦃ r => ∃ y : γ, r = .done y ∧ out y = back i ∧ Q y ⦄) :
    loop body (mk s0 (i0, fun e => e)) ⦃ r => Q r ∧ ∀ k < N.val, P k a.val[k]! (written a (view (out r))).val[k]! ⦄ := by
  apply iterate (fun k (s : σ) => ∃ (x : E) (p : I × (I → I)), s = mk x p ∧ J k x ∧ At k p.1 ∧ Wrote N.val view k (fun j => P j a.val[j]!) p.2)
    (Nat.zero_le N.val) ⟨_, _, rfl, hJ, h0, fun e he => ⟨he, fun j hj => by omega, fun _ _ => rfl⟩⟩
  · rintro k _ _ hk ⟨x, ⟨i, back⟩, rfl, h0, h1, h2⟩
    apply WP.spec_mono (hs k hk x i back h0 h1)
    rintro _ ⟨y, x', i', put, rfl, g0, g1, g2, g3⟩
    exact ⟨_, _, rfl, g0, g1, h2.snoc hk y g2 (fun _ _ _ h => h) g3⟩
  · rintro _ ⟨x, ⟨i, back⟩, rfl, h0, h1, h2⟩
    apply WP.spec_mono (he x i back h0 h1)
    rintro _ ⟨y, rfl, e, hq⟩
    exact ⟨hq, fun k hk => by rw [e]; exact h2.written (hv i h1) k hk⟩

/-- `for x in &mut a` -/
theorem for_mut {T γ : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N)
    {body : Mut T × (Mut T → Mut T) → Result (ControlFlow (Mut T × (Mut T → Mut T)) γ)}
    (P : ℕ → T → T → Prop) (out : γ → Mut T)
    (hs : ∀ k < N.val, ∀ back, body (mutAt a k, back) ⦃ r => ∃ y,
      r = .cont (mutAt a (k+1), fun e => back (write k y e)) ∧ P k a.val[k]! y ⦄)
    (he : ∀ back, body (mutAt a N.val, back) ⦃ r => ∃ y, r = .done y ∧ out y = back (mutAt a N.val) ⦄) :
    loop body (mutAt a 0, fun e => e) ⦃ r => ∀ k < N.val, P k a.val[k]! (written a (out r)).val[k]! ⦄ := by
  refine WP.spec_mono (for_writes a (s0 := ()) (fun _ => id) (fun _ _ => True) P (fun _ => True) (fun k i => i = mutAt a k) (fun i => i) out trivial rfl
    (fun i h => by rw [h]) ?_ ?_) fun _ h => h.2
  · rintro k hk _ _ back _ rfl
    apply WP.spec_mono (hs k hk back)
    rintro _ ⟨y, rfl, hy⟩; exact ⟨y, (), _, write k y, rfl, trivial, rfl, fun _ => rfl, hy⟩
  · rintro _ _ back _ rfl
    exact WP.spec_mono (he back) fun _ ⟨y, h1, h2⟩ => ⟨y, h1, h2, trivial⟩

/-- `for (i, x) in a.iter_mut().enumerate()`, in a loop that also changes something else -/
theorem for_enum_state {T E σ γ : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) (mk : E → Enum T × (Enum T → Enum T) → σ)
    {body : σ → Result (ControlFlow σ γ)} (J : ℕ → E → Prop) (P : ℕ → T → T → Prop) (Q : γ → Prop) (out : γ → Enum T) {s0 : E} (hJ : J 0 s0)
    (hs : ∀ (i j : Std.Usize) s back, i.val < N.val → j.val = i.val + 1 → J i.val s → body (mk s (enumAt a i, back)) ⦃ r => ∃ y s',
      r = .cont (mk s' (enumAt a j, fun e => back { e with iter := write i.val y e.iter })) ∧ J (i.val + 1) s' ∧ P i.val a.val[i.val]! y ⦄)
    (he : ∀ s back, J N.val s → body (mk s (enumAt a N, back)) ⦃ r => ∃ y, r = .done y ∧ out y = back (enumAt a N) ∧ Q y ⦄) :
    loop body (mk s0 (enumAt a 0#usize, fun e => e)) ⦃ r => Q r ∧
      ∀ k < N.val, P k a.val[k]! (written a (out r).iter).val[k]! ⦄ := by
  apply for_writes a mk J P Q (fun k i => ∃ n : Std.Usize, n.val = k ∧ i = enumAt a n) (·.iter) out hJ ⟨0#usize, rfl, rfl⟩
    (by rintro _ ⟨_, _, rfl⟩; rfl)
  · rintro _ hk s _ back h0 ⟨n, rfl, rfl⟩
    obtain ⟨m, hm⟩ : ∃ j : Std.Usize, j.val = n.val + 1 :=
      ⟨UScalar.ofNatCore (n.val + 1) (by have := N.hBounds; omega), by simp⟩
    apply WP.spec_mono (hs n m s back hk hm h0)
    rintro _ ⟨y, s', rfl, hj, hy⟩
    exact ⟨y, s', _, fun e => { e with iter := write n.val y e.iter }, rfl, hj, ⟨m, hm, rfl⟩, fun _ => rfl, hy⟩
  · rintro s _ back h0 ⟨n, hn, rfl⟩
    obtain rfl : n = N := UScalar.eq_of_val_eq hn
    exact he s back h0

/-- the same when what it carries besides stays as it is -/
theorem for_enum_with {T σ γ : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) (mk : Enum T × (Enum T → Enum T) → σ)
    {body : σ → Result (ControlFlow σ γ)} (P : ℕ → T → T → Prop) (Q : γ → Prop) (out : γ → Enum T)
    (hs : ∀ (i j : Std.Usize) back, i.val < N.val → j.val = i.val + 1 → body (mk (enumAt a i, back)) ⦃ r => ∃ y,
      r = .cont (mk (enumAt a j, fun e => back { e with iter := write i.val y e.iter })) ∧ P i.val a.val[i.val]! y ⦄)
    (he : ∀ back, body (mk (enumAt a N, back)) ⦃ r => ∃ y, r = .done y ∧ out y = back (enumAt a N) ∧ Q y ⦄) :
    loop body (mk (enumAt a 0#usize, fun e => e)) ⦃ r => Q r ∧
      ∀ k < N.val, P k a.val[k]! (written a (out r).iter).val[k]! ⦄ :=
  for_enum_state a (s0 := ()) (fun _ => mk) (fun _ _ => True) P Q out trivial
    (fun i j _ back hi hj _ => WP.spec_mono (hs i j back hi hj) fun _ ⟨y, h1, h2⟩ => ⟨y, (), h1, trivial, h2⟩) fun _ back _ => he back

/-- the same when the loop carries nothing else -/
theorem for_enum {T γ : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N)
    {body : Enum T × (Enum T → Enum T) → Result (ControlFlow (Enum T × (Enum T → Enum T)) γ)}
    (P : ℕ → T → T → Prop) (out : γ → Enum T)
    (hs : ∀ (i j : Std.Usize) back, i.val < N.val → j.val = i.val + 1 → body (enumAt a i, back) ⦃ r => ∃ y,
      r = .cont (enumAt a j, fun e => back { e with iter := write i.val y e.iter }) ∧ P i.val a.val[i.val]! y ⦄)
    (he : ∀ back, body (enumAt a N, back) ⦃ r => ∃ y, r = .done y ∧ out y = back (enumAt a N) ⦄) :
    loop body (enumAt a 0#usize, fun e => e) ⦃ r =>
      ∀ k < N.val, P k a.val[k]! (written a (out r).iter).val[k]! ⦄ :=
  WP.spec_mono (for_enum_with a id P (fun _ => True) out hs fun back =>
    WP.spec_mono (he back) fun _ ⟨y, h1, h2⟩ => ⟨y, h1, h2, trivial⟩) fun _ h => h.2

theorem mut_next {T : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) (k : ℕ) (h : k < N.val) :
    core.slice.iter.IteratorIterMut.next (mutAt a k) = ok (some a.val[k]!, mutAt a (k+1),
      fun e o => match o with | none => e | some y => write k y e) := by
  have hl : k < a.val.length := by simpa using h
  unfold core.slice.iter.IteratorIterMut.next
  have h' : k < (Array.to_slice a).len := by simpa [Array.to_slice] using hl
  have hx : (Array.to_slice a)[k]'(by simpa [Array.to_slice] using hl) = a.val[k] := by
    show (Array.to_slice a).val[k]'_ = _; simp [Array.to_slice]
  rw [dite_eq_left h', getElem!_pos a.val k hl, ← hx]
  rfl

theorem mut_end {T : Type} {N : Std.Usize} (a : Std.Array T N) :
    core.slice.iter.IteratorIterMut.next (mutAt a N.val) = ok (none, mutAt a N.val, fun e _ => e) := by
  unfold core.slice.iter.IteratorIterMut.next
  have h : ¬ N.val < (Array.to_slice a).len := by simp [Array.to_slice]
  rw [dite_eq_right h]

theorem enum_next {T : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) {i j : Std.Usize} (h : i.val < N.val)
    (hj : j.val = i.val + 1) : core.slice.iter.IterMut.enumerate_next (enumAt a i) = ok (some (i, a.val[i.val]!),
      enumAt a j, fun e o => match o with | none => e | some p => { e with iter := write i.val p.2 e.iter }) := by
  unfold core.slice.iter.IterMut.enumerate_next
  obtain ⟨m, e, hm⟩ := ex_ok (UScalar.add_spec (x := i) (y := 1#usize) (by have := N.hBounds; scalar_tac))
  obtain rfl : m = j := UScalar.eq_of_val_eq (by rw [hj, hm]; rfl)
  simp only [mut_next a _ h, bind_ok, uncurry_apply_pair]
  rw [e, bind_ok, ← hj]
  congr 4
  funext e o; cases o <;> rfl

theorem enum_end {T : Type} {N : Std.Usize} (a : Std.Array T N) :
    core.slice.iter.IterMut.enumerate_next (enumAt a N) = ok (none, enumAt a N, fun e _ => e) := by
  unfold core.slice.iter.IterMut.enumerate_next
  simp only [mut_end a, bind_ok, uncurry_apply_pair]

/-- `for (i, x) in s.iter().enumerate()` before pass i -/
abbrev sliceAt {T : Type} (s : Slice T) (i : Std.Usize) : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T) := ⟨⟨s, i.val⟩, i⟩

theorem slice_enum_next {T : Type} [Inhabited T] (s : Slice T) {i j : Std.Usize} (h : i.val < s.val.length) (hj : j.val = i.val + 1) :
    core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorSliceIter T) (sliceAt s i) =
      ok (some (i, s.val[i.val]!), sliceAt s j) := by
  unfold core.iter.adapters.enumerate.IteratorEnumerate.next
  obtain ⟨m, e, hm⟩ := ex_ok (m := i + 1#usize) (p := fun r => r.val = i.val + 1) (by step as ⟨r, hr⟩; omega)
  obtain rfl : m = j := UScalar.eq_of_val_eq (by omega)
  rw [show (core.iter.traits.iterator.IteratorSliceIter T).next ⟨s, i.val⟩ = _ from slice_next s i.val h, bind_ok]
  simp only [uncurry_apply_pair]
  rw [e, bind_ok, ← hj]

theorem slice_enum_end {T : Type} (s : Slice T) {i : Std.Usize} (h : i.val = s.val.length) :
    core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorSliceIter T) (sliceAt s i) = ok (none, sliceAt s i) := by
  unfold core.iter.adapters.enumerate.IteratorEnumerate.next
  rw [show (core.iter.traits.iterator.IteratorSliceIter T).next ⟨s, i.val⟩ = _ from h ▸ slice_end s, bind_ok]
  simp only [uncurry_apply_pair, sliceAt, h]

/-- where `a.iter().chain(b.iter())` stands before pass k -/
def ChainAt {T : Type} (a b : Slice T) (k : ℕ) (it : core.iter.adapters.chain.Chain (core.slice.iter.Iter T) (core.slice.iter.Iter T)) : Prop :=
  k ≤ a.val.length ∧ it = ⟨some ⟨a, k⟩, some ⟨b, 0⟩⟩ ∨ a.val.length < k ∧ it = ⟨none, some ⟨b, k - a.val.length⟩⟩

theorem chain_start {T : Type} (a b : Slice T) : core.iter.traits.iterator.Iterator.chain.default
    (core.iter.traits.iterator.IteratorSliceIter T) (core.iter.traits.collect.IntoIterator.Blanket
      (core.iter.traits.iterator.IteratorSliceIter T)) ⟨a, 0⟩ ⟨b, 0⟩ = ok ⟨some ⟨a, 0⟩, some ⟨b, 0⟩⟩ := by
  unfold core.iter.traits.iterator.Iterator.chain.default
  simp only [core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok]

theorem chain_next {T : Type} [Inhabited T] (a b : Slice T) {k : ℕ} {it} (h : ChainAt a b k it) (hk : k < (a.val ++ b.val).length) :
    ∃ it', core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next (core.iter.traits.iterator.IteratorSliceIter T)
      (core.iter.traits.iterator.IteratorSliceIter T) it = ok (some (a.val ++ b.val)[k], it') ∧ ChainAt a b (k+1) it' := by
  unfold core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next
  rw [List.length_append] at hk
  rcases h with ⟨h1, rfl⟩ | ⟨h1, rfl⟩
  · simp only
    by_cases c : k < a.val.length
    · rw [slice_next a k c, bind_ok]
      simp only [bind_ok, uncurry_apply_pair, Option.isSome_some, ite_true]
      exact ⟨_, by rw [List.getElem_append_left c, getElem!_pos a.val k c], Or.inl ⟨by omega, rfl⟩⟩
    · obtain rfl : k = a.val.length := by omega
      rw [slice_end a, bind_ok]
      have c' : 0 < b.val.length := by omega
      simp only [bind_ok, uncurry_apply_pair, Option.isSome_none, Bool.false_eq_true, ite_false]
      rw [slice_next b 0 c', bind_ok]
      simp only [uncurry_apply_pair]
      refine ⟨⟨none, some ⟨b, 0 + 1⟩⟩, ?_, Or.inr ⟨by omega, by simp⟩⟩
      rw [List.getElem_append_right (le_refl _), getElem!_pos b.val 0 c']; simp
  · simp only [bind_ok, uncurry_apply_pair]
    have c : k - a.val.length < b.val.length := by omega
    rw [slice_next b _ c, bind_ok]
    simp only [uncurry_apply_pair]
    refine ⟨⟨none, some ⟨b, k - a.val.length + 1⟩⟩, ?_,
      Or.inr ⟨by omega, by rw [show k + 1 - a.val.length = k - a.val.length + 1 by omega]⟩⟩
    rw [List.getElem_append_right (by omega), getElem!_pos b.val _ c]

theorem chain_end {T : Type} (a b : Slice T) (hb : 0 < b.val.length) {it} (h : ChainAt a b (a.val ++ b.val).length it) :
    ∃ it', core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next (core.iter.traits.iterator.IteratorSliceIter T)
      (core.iter.traits.iterator.IteratorSliceIter T) it = ok (none, it') := by
  unfold core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next
  rw [List.length_append] at h
  rcases h with ⟨h1, rfl⟩ | ⟨h1, rfl⟩
  · omega
  · simp only [bind_ok, uncurry_apply_pair]
    rw [show a.val.length + b.val.length - a.val.length = b.val.length by omega, slice_end b, bind_ok]
    exact ⟨_, rfl⟩

/-- `for x in a.iter().chain(b.iter())`, for `b` not empty: `I l v` holds once the entries `l` of a ++ b are done -/
theorem for_chain {T β γ : Type} [Inhabited T] (a b : Slice T) (hb : 0 < b.val.length) {v0 : β}
    {body : core.iter.adapters.chain.Chain (core.slice.iter.Iter T) (core.slice.iter.Iter T) × β →
      Result (ControlFlow (core.iter.adapters.chain.Chain (core.slice.iter.Iter T) (core.slice.iter.Iter T) × β) γ)}
    (I : List T → β → Prop) {post : γ → Prop} (h0 : I [] v0)
    (hs : ∀ it it' v l x, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next (core.iter.traits.iterator.IteratorSliceIter T)
      (core.iter.traits.iterator.IteratorSliceIter T) it = ok (some x, it') → x ∈ a.val ++ b.val → I l v →
      body (it, v) ⦃ r => Then (fun p => p.1 = it' ∧ I (l ++ [x]) p.2) post r ⦄)
    (he : ∀ it it' v, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next (core.iter.traits.iterator.IteratorSliceIter T)
      (core.iter.traits.iterator.IteratorSliceIter T) it = ok (none, it') → I (a.val ++ b.val) v → body (it, v) ⦃ r => Then (fun _ => False) post r ⦄) :
    loop body (⟨some ⟨a, 0⟩, some ⟨b, 0⟩⟩, v0) ⦃ r => post r ⦄ := by
  apply iterate (fun k p => ChainAt a b k p.1 ∧ I ((a.val ++ b.val).take k) p.2) (Nat.zero_le _) ⟨Or.inl ⟨Nat.zero_le _, rfl⟩, by simpa using h0⟩
  · rintro k ⟨it, v⟩ _ hk ⟨h, hI⟩
    obtain ⟨it', e, h'⟩ := chain_next a b h hk
    apply WP.spec_mono (hs it it' v _ _ e (List.getElem_mem hk) hI)
    rintro (⟨_, v'⟩ | y) hr
    · obtain ⟨rfl, hr⟩ := hr
      exact ⟨h', by rwa [List.take_append_getElem hk] at hr⟩
    · exact hr
  · rintro ⟨it, v⟩ ⟨h, hI⟩
    obtain ⟨it', e⟩ := chain_end a b hb h
    exact he it it' v e (by rwa [List.take_length] at hI)

/-! ## Building an array from a closure -/

/-- `core::array::from_fn` with a closure that leaves its captured state unchanged -/
theorem build {T F : Type} [Inhabited T] {N : Std.Usize} {inst : core.ops.function.FnMut F Std.Usize T} {f : F}
    (post : ℕ → T → Prop) (h : ∀ i : Std.Usize, i.val < N.val → inst.call_mut f i ⦃ r => post i.val r.1 ∧ r.2 = f ⦄) :
    core.array.from_fn N inst f ⦃ a => ∀ i < N.val, post i a.val[i]! ⦄ := by
  apply WP.spec_mono (core.array.from_fn.spec N inst f (fun _ g => g = f) post rfl (by
    rintro i g hi rfl
    apply WP.spec_mono (h i hi); rintro ⟨v, g'⟩ hr; exact hr))
  intro a ha i hi
  have hl : i < a.val.length := by simpa using hi
  rw [getElem!_pos a.val i hl]; exact ha i hl

/-- `?` on an error returns an error -/
theorem residual_err (T : Type) {E : Type} (e : E) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual T (core.convert.FromSame E)
      (.Err e) = ok (.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame.from]

/-- Open one pass of a `for` loop whose body is `f`: the iterator takes its step. That there is an entry left, and the next
    index, must be among the hypotheses. -/
macro "pass" f:ident : tactic => `(tactic|
  ((try simp only [uncurry_apply_pair]); unfold $f;
   first
     | range_step core.clone.CloneUsize core.cmp.PartialOrdUsize
     | range_step core.clone.CloneU16 core.cmp.PartialOrdU16
     | range_step core.clone.CloneU8 core.cmp.PartialOrdU8
     | rw [slice_next _ _ (by assumption), bind_ok]
     | rw [slice_end, bind_ok]
     | rw [array_next _ _ (by assumption), bind_ok]
     | rw [array_end, bind_ok]
     | rw [mut_next _ _ (by assumption), bind_ok]
     | rw [mut_end, bind_ok]
     | rw [enum_next _ (by assumption) (by assumption), bind_ok]
     | rw [enum_end, bind_ok]
     | rw [slice_enum_next _ (by assumption) (by assumption), bind_ok]
     | rw [slice_enum_end _ (by assumption), bind_ok]
     | skip
   try simp only [uncurry_apply_pair]))
end fips204
