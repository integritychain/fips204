module
public import Fips204.Code.Mat
public import Fips204.Code.Sample
/-!
# One row of the matrix product

`expand_a_mul_sim`: `expand_a_mul` samples row r of the matrix, entry by entry, and multiplies it by û at once.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec Finset

/-- the matrix in which every row is l, for a result that depends on one row only (`keyT_row`) -/
abbrev allRows (l : List (ℕ → ℤ)) : ℕ → ℕ → ℕ → ℤ := fun _ j => l.getD j fun _ => 0

/-- row k of the matrix with the given rows -/
theorem matOf_row {A : List (List (ℕ → ℤ))} {k : ℕ} (h : k < A.length) (j : ℕ) : matOf A k j = A[k].getD j fun _ => 0 := by
  simp [matOf, List.getD, h]

/-- **`expand_a_mul`**, from a row of zeros: row r of Â ∘ û, divided by 2^32 -/
theorem expand_a_mul_sim {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) {p : Params} {L : Std.Usize} (hL : L.val = p.l) (hl : p.l ≤ 255)
    (rho : Std.Array Std.U8 32#usize) (r : Std.Usize) (hr : r.val < 256) (u : Std.Array Poly L) (hU : ∀ j < L.val, Bd (9*(q-1)) u⟦j⟧) :
    Sim (fun w l => Bd (p.l*(q-1)) w⟦0⟧ ∧ ∀ n < 256, cz w⟦0⟧ n = (∑ j ∈ range p.l, (l.getD j (fun _ => 0) n : Zq) * cz u⟦j⟧ n) * Rinv)
      (hashing.expand_a_mul false rho r u (Std.Array.repeat 1#usize types.T0)) (matRow p G (bytes rho.val) r.val) := by
  unfold hashing.expand_a_mul hashing.expand_a_mul_loop matRow
  simp only [lift, bind_ok, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default]
  have hs : (Array.to_slice u).val.length = L.val := by simp [Array.to_slice]
  refine Sim.passes (N := L) (sliceAt (Array.to_slice u)) (fun _ => mono_rejNTTPoly _)
    (fun (s : Std.Array Poly 1#usize × Std.Array (Std.Array Poly 1#usize) 1#usize) l => Bd (l.length*(q-1)) s.1⟦0⟧ ∧
      ∀ n < 256, cz s.1⟦0⟧ n = (∑ j ∈ range l.length, (l.getD j (fun _ => 0) n : Zq) * cz u⟦j⟧ n) * Rinv) hL ?_ ?_ ?_
  · have h := zeros (N := 1#usize) T0_zero 0 (by simp)
    exact ⟨fun n hn => by rw [h n hn]; simp, fun n hn => by unfold cz; rw [h n hn]; simp⟩
  · rintro i j ⟨w, b⟩ l hi hj hl ⟨h1, h2⟩
    simp only at h1 h2
    have hi' : i.val < (Array.to_slice u).val.length := by omega
    pass hashing.expand_a_mul_loop.body
    tidy
    -- the entry is sampled into the one polynomial of the buffer b
    rw [get_mut_ b 0#usize (by simp), bind_ok]
    simp only [uncurry_apply_pair]
    rw [get_mut_ _ 0#usize (by simp), bind_ok]
    simp only [uncurry_apply_pair]
    refine (entry_sim hS rho r i hr (by omega) _).keep.after ?_
    rintro a c ⟨rfl, hret⟩
    generalize hb : b.set 0#usize _ = b'
    have hb : b'⟦0⟧⟦0⟧ = a := by rw [← hb, nth_set _ _ _ (by simp), ite_eq_left (by simp), nth_set _ _ _ (by simp), ite_eq_left (by simp)]
    have hc := rejNTTPoly_range hret
    have e : (Array.to_slice u).val[i.val]! = u⟦i.val⟧ := by simp [Array.to_slice, nth]
    rw [e, show core.array.from_ref u⟦i.val⟧ = ok (Std.Array.make 1#usize [u⟦i.val⟧]) from rfl, bind_ok]
    have hw : l.length + 1 ≤ 255 := by omega
    apply WP.spec_bind (mat_vec_mul_into_spec b' (Std.Array.make 1#usize [u⟦i.val⟧]) w
      (l.length*(q-1)) (fun k hk j hj n _ => by
        obtain rfl : k = 0 := (by simpa using hk); obtain rfl : j = 0 := (by simpa using hj); rw [hb]; have := hc n; omega)
      (fun j hj => by rw [make_one _ hj]; exact hU i.val hi) (fun k hk => by obtain rfl : k = 0 := (by simpa using hk); exact h1) (by simp; omega))
    intro w' hw'
    obtain ⟨g1, g2⟩ := hw' 0 (by simp)
    refine (WP.spec_ok _).mpr ⟨(w', b'), rfl, by simpa [add_mul] using g1, fun n hn => ?_⟩
    simp only
    rw [g2 n hn, h2 n hn, show (l ++ [co a]).length = l.length + 1 by simp, sum_range_succ, add_mul]
    refine congrArg₂ (· + ·) (congrArg (· * Rinv) (sum_congr rfl fun j hj => ?_)) (congrArg (· * Rinv) ?_)
    · rw [List.getD_append _ _ _ _ (mem_range.mp hj)]
    · simp [dot, nth_one, hb, hl, cz]
  · rintro ⟨w, b⟩ l hl h
    have hs' := hs.symm
    pass hashing.expand_a_mul_loop.body
    exact (WP.spec_ok _).mpr ⟨w, rfl, by rwa [hl, hL] at h⟩
end fips204
