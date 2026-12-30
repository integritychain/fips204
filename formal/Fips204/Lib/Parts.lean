module
public import Fips204.Lib.Data
/-!
# Parts of a byte array

Reading `a[s..e]` and writing to `&mut a[s..e]`, and loops that go over blocks of equal length.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-! ## Reading -/

/-- `a[s..e]` -/
theorem slice_ {N : Std.Usize} (a : Std.Array Std.U8 N) (s e : Std.Usize) (h : s.val ≤ e.val) (h' : e.val ≤ N.val) :
    ∃ x : Slice Std.U8, core.array.Array.index (core.ops.index.IndexSlice (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) a
      { start := s, «end» := e } = ok x ∧ x.val = a.val.slice s.val e.val ∧ x.val.length = e.val - s.val := by
  have hs : (Array.to_slice a).val = a.val := by simp [Array.to_slice]
  have hl : (Array.to_slice a).length = N.val := by simp [Slice.length, hs]
  obtain ⟨x, h1, h2, h3⟩ := ex_ok (core.slice.index.SliceIndexRangeUsizeSlice.index.step_spec { start := s, «end» := e }
    (Array.to_slice a) h (by rw [hl]; exact h'))
  exact ⟨x, h1, by rw [h2, hs], h3⟩

/-- `a[s..]` -/
theorem slice_from {N : Std.Usize} (a : Std.Array Std.U8 N) (s : Std.Usize) (h : s.val ≤ N.val) :
    ∃ x : Slice Std.U8, core.array.Array.index (core.ops.index.IndexSlice (core.slice.index.SliceIndexRangeFromUsizeSlice Std.U8)) a
      { start := s } = ok x ∧ x.val = a.val.drop s.val ∧ x.val.length = N.val - s.val := by
  have hs : (Array.to_slice a).val = a.val := by simp [Array.to_slice]
  have hl : (Array.to_slice a).length = N.val := by simp [Slice.length, hs]
  obtain ⟨x, h1, h2, h3⟩ := ex_ok (core.slice.index.SliceIndexRangeFromUsizeSlice.index.step_spec { start := s }
    (Array.to_slice a) (by rw [hl]; exact h))
  exact ⟨x, h1, by rw [h2, hs], by rw [← hl]; exact h3⟩

/-- `<&[u8; M]>::try_from(&a[s..e]).expect(…)`, and the same by value -/
theorem array_part {N M : Std.Usize} (a : Std.Array Std.U8 N) (s e : Std.Usize) (h : e.val = s.val + M.val) (h' : e.val ≤ N.val) :
    ∃ (x : Slice Std.U8) (y : Std.Array Std.U8 M), core.array.Array.index (core.ops.index.IndexSlice
        (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) a { start := s, «end» := e } = ok x ∧
      core.array.TryFromSharedArraySlice.try_from M x = ok (.Ok y) ∧
      core.array.TryFromArrayCopySlice.try_from M core.marker.CopyU8 x = ok (.Ok y) ∧
      bytes y.val = ((bytes a.val).drop s.val).take M.val := by
  obtain ⟨x, e1, hx, hl⟩ := slice_ a s e (by omega) h'
  have hl : x.val.length = M.val := by omega
  refine ⟨x, Std.Array.from x.val hl, e1, ?_, ?_, ?_⟩
  · unfold core.array.TryFromSharedArraySlice.try_from
    rw [dite_eq_left (UScalar.eq_of_val_eq (by rw [Slice.len_val]; exact hl))]
  · unfold core.array.TryFromArrayCopySlice.try_from
    rw [dite_eq_left (show x.length = M.val from hl)]
  · rw [Array.from_val, hx, List.slice, bytes_take, bytes_drop, show e.val - s.val = M.val by omega]

theorem expect_ok {T E : Type} (I : core.fmt.Debug E) (x : T) (msg : Str) : core.result.Result.expect I (.Ok x) msg = ok x := rfl

/-! ## Writing -/

/-- writing a block after the first a bytes -/
theorem take_setSlice {α : Type} (l s : List α) (a : ℕ) (h : a + s.length ≤ l.length) :
    (l.setSlice! a s).take (a + s.length) = l.take a ++ s := by
  have : min s.length (l.length - a) = s.length := by omega
  have e : l.setSlice! a s = l.take a ++ (s ++ l.drop (a + s.length)) := by simp [List.setSlice!, this]
  have h1 : (l.take a).length = a := by rw [List.length_take]; omega
  rw [e, ← List.append_assoc, List.take_left' (by rw [List.length_append, h1])]

theorem drop_setSlice {α : Type} (l s : List α) (a : ℕ) (h : a + s.length ≤ l.length) :
    (l.setSlice! a s).drop a = s ++ l.drop (a + s.length) := by
  have : min s.length (l.length - a) = s.length := by omega
  have e : l.setSlice! a s = l.take a ++ (s ++ l.drop (a + s.length)) := by simp [List.setSlice!, this]
  rw [e, List.drop_left' (by rw [List.length_take]; omega)]

/-- `&mut a[s..e]`: what is written there follows the first s bytes -/
theorem put_slice {N : Std.Usize} (a : Std.Array Std.U8 N) (s e : Std.Usize) (h : s.val ≤ e.val) (h' : e.val ≤ N.val) :
    ∃ x back, core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) a
      { start := s, «end» := e } = ok (x, back) ∧ x.val.length = e.val - s.val ∧
      ∀ y : Slice Std.U8, y.val.length = e.val - s.val →
        (bytes (back y).val).take e.val = (bytes a.val).take s.val ++ bytes y.val := by
  have hs : (Array.to_slice a).val = a.val := by simp [Array.to_slice]
  have hl : (Array.to_slice a).length = N.val := by simp [Slice.length, hs]
  have ha : a.val.length = N.val := by simp
  obtain ⟨⟨x, back⟩, e1, _, h2, h3⟩ := ex_ok (core.slice.index.SliceIndexRangeUsizeSlice.index_mut.step_spec
    { start := s, «end» := e } (Array.to_slice a) h (by rw [hl]; exact h'))
  refine ⟨x, fun y => Array.from_slice a (back y), ?_, h2, fun y hy => ?_⟩
  · unfold core.array.Array.index_mut
    show Std.bind (core.slice.index.SliceIndexRangeUsizeSlice.index_mut _ _) _ = _
    rw [e1, bind_ok]
  · have e2 : (back y).val = a.val.setSlice! s.val y.val := by rw [h3 y, Slice.setSlice!_val, hs]
    rw [Array.from_slice_val _ _ (by rw [e2, List.length_setSlice!, ha]), e2, ← bytes_take, ← bytes_take, ← bytes_append,
      show e.val = s.val + y.val.length by omega, take_setSlice _ _ _ (by omega)]

/-- `&mut a[s..]` -/
theorem put_tail {N : Std.Usize} (a : Std.Array Std.U8 N) (s : Std.Usize) (h : s.val ≤ N.val) :
    ∃ x back, core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeFromUsizeSlice Std.U8)) a
      { start := s } = ok (x, back) ∧ x.val.length = N.val - s.val ∧
      ∀ y : Slice Std.U8, y.val.length = N.val - s.val → bytes (back y).val = (bytes a.val).take s.val ++ bytes y.val := by
  have hs : (Array.to_slice a).val = a.val := by simp [Array.to_slice]
  have hl : (Array.to_slice a).length = N.val := by simp [Slice.length, hs]
  have ha : a.val.length = N.val := by simp
  obtain ⟨⟨x, back⟩, e1, _, h2, h3⟩ := ex_ok (core.slice.index.SliceIndexRangeFromUsizeSlice.index_mut.step_spec
    { start := s } (Array.to_slice a) (by rw [hl]; exact h))
  rw [hl] at h2
  refine ⟨x, fun y => Array.from_slice a (back y), ?_, h2, fun y hy => ?_⟩
  · unfold core.array.Array.index_mut
    show Std.bind (core.slice.index.SliceIndexRangeFromUsizeSlice.index_mut _ _) _ = _
    rw [e1, bind_ok]
  · have e2 : (back y).val = a.val.setSlice! s.val y.val := by rw [h3 y, hs]
    have := take_setSlice a.val y.val s.val (by omega)
    rw [List.take_of_length_le (by rw [List.length_setSlice!]; omega)] at this
    rw [Array.from_slice_val _ _ (by rw [e2, List.length_setSlice!, ha]), e2, this, bytes_append, bytes_take]

/-- `a[s..e].copy_from_slice(b)` -/
theorem copy_to {N : Std.Usize} (a : Std.Array Std.U8 N) (b : Slice Std.U8) (s e : Std.Usize) (h : e.val = s.val + b.val.length)
    (h' : e.val ≤ N.val) :
    ∃ x back, core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) a
      { start := s, «end» := e } = ok (x, back) ∧ core.slice.Slice.copy_from_slice core.marker.CopyU8 x b = ok b ∧
      (bytes (back b).val).take e.val = (bytes a.val).take s.val ++ bytes b.val := by
  obtain ⟨x, back, e1, hx, h2⟩ := put_slice a s e (by omega) h'
  obtain ⟨_, e2, rfl⟩ := ex_ok (core.slice.Slice.copy_from_slice.step_spec core.marker.CopyU8 x b
    (by show x.val.length = b.val.length; omega))
  exact ⟨x, back, e1, e2, h2 _ (by omega)⟩

/-! ## Blocks -/

/-- `ChunksMut::next`: the next n bytes, or as many as are left -/
theorem chunks_next (s : Slice Std.U8) (n : Std.Usize) {pos : Std.Usize} (h : pos.val < s.val.length) :
    ∃ (c : Slice Std.U8) (pos' : Std.Usize) (back : core.slice.iter.ChunksMut Std.U8 → Option (Slice Std.U8) → core.slice.iter.ChunksMut Std.U8),
      core.slice.iter.ChunksMut.Insts.CoreIterTraitsIteratorIteratorMutASlice.next ⟨s, n, pos⟩ = ok (some c, ⟨s, n, pos'⟩, back) ∧
      pos'.val = min (pos.val + n.val) s.val.length ∧ c.val.length = pos'.val - pos.val ∧
      ∀ it p, (back it (some p)).slice.val = it.slice.val.setSlice! pos.val p.val := by
  unfold core.slice.iter.ChunksMut.Insts.CoreIterTraitsIteratorIteratorMutASlice.next
  simp only
  rw [ite_eq_right (by omega)]
  obtain ⟨l, e1, hl⟩ := ex_ok (m := s.len - pos) (p := fun r => r.val = s.val.length - pos.val) (by step as ⟨r, hr⟩; rw [hr, Slice.len_val])
  obtain ⟨m, hm⟩ : ∃ m : Std.Usize, m = if l < n then l else n := ⟨_, rfl⟩
  have hm' : m.val = min n.val (s.val.length - pos.val) := by
    rw [hm]; split <;> rename_i c <;> rw [UScalar.lt_equiv] at c <;> omega
  obtain ⟨e, e2, he⟩ := ex_ok (m := pos + m) (p := fun r => r.val = pos.val + m.val) (by step as ⟨r, hr⟩; exact hr)
  obtain ⟨⟨x, back⟩, e3, _, hx, _⟩ := ex_ok (core.slice.index.SliceIndexRangeUsizeSlice.index_mut.step_spec
    { start := pos, «end» := e } s (by show pos.val ≤ e.val; omega) (by show e.val ≤ s.val.length; omega))
  rw [e1, bind_ok, ← hm, e2, bind_ok, e3, bind_ok]
  exact ⟨x, e, _, rfl, by omega, hx, fun it p => by simp [Slice.setSlice!_val]⟩

/-- the bounds of block i, as the code computes them -/
theorem bounds {α : Type} {i start n K N : Std.Usize} {k : Std.Usize → Std.Usize → Result α} {Q : α → Prop} (hi : i.val < K.val)
    (hN : start.val + K.val * n.val ≤ N.val) (h : ∀ x y : Std.Usize, x.val = start.val + i.val * n.val →
      y.val = start.val + (i.val+1) * n.val → y.val = x.val + n.val → y.val ≤ N.val → k x y ⦃ r => Q r ⦄) :
    (do let a ← i * n; let x ← start + a; let b ← i + 1#usize; let c ← b * n; let y ← start + c; k x y) ⦃ r => Q r ⦄ := by
  have b1 : (i.val + 1) * n.val ≤ K.val * n.val := Nat.mul_le_mul_right _ (by omega)
  have b2 : (i.val + 1) * n.val = i.val * n.val + n.val := by ring
  have := N.hBounds
  step as ⟨a, ha⟩
  step as ⟨x, hx⟩
  step as ⟨b, hb⟩
  rw [← hb] at b1 b2
  step as ⟨c, hc⟩
  step as ⟨y, hy⟩
  exact h x y (by omega) (by rw [← hb]; omega) (by omega) (by omega)

/-- `for i in 0..K { … sk[start + i·step .. start + (i+1)·step] … }`: block i of the output is `f i` -/
theorem rows_loop {K N : Std.Usize} {body : core.ops.range.Range Std.Usize × Std.Array Std.U8 N →
      Result (ControlFlow (core.ops.range.Range Std.Usize × Std.Array Std.U8 N) (Std.Array Std.U8 N))}
    (sk0 : Std.Array Std.U8 N) (start step : ℕ) (f : ℕ → List ℕ)
    (hs : ∀ (i j : Std.Usize) sk, i.val < K.val → j.val = i.val + 1 → body ({ start := i, «end» := K }, sk) ⦃ r =>
      ∃ sk', r = .cont ({ start := j, «end» := K }, sk') ∧
        (bytes sk'.val).take (start + (i.val+1) * step) = (bytes sk.val).take (start + i.val * step) ++ f i.val ⦄)
    (he : ∀ sk, body ({ start := K, «end» := K }, sk) = ok (.done sk)) :
    loop body ({ start := 0#usize, «end» := K }, sk0) ⦃ r =>
      (bytes r.val).take (start + K.val * step) = (bytes sk0.val).take start ++ (List.range K.val).flatMap f ⦄ := by
  apply for_range (fun k (sk : Std.Array Std.U8 N) => (bytes sk.val).take (start + k * step) =
    (bytes sk0.val).take start ++ (List.range k).flatMap f) (Nat.zero_le _) (by simp)
  · intro i j sk _ hi hj h
    apply WP.spec_mono (hs i j sk hi hj)
    rintro _ ⟨sk', rfl, h'⟩
    refine ⟨rfl, ?_⟩
    rw [h', h, List.range_succ, List.flatMap_append]; simp
  · intro sk h
    rw [he]; exact (WP.spec_ok _).mpr h

end fips204
