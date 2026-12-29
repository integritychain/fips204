module
public import Fips204.Lib.Arith
/-!
# Decoding the hint (Algorithm 21)

`hint_bit_unpack` accepts exactly the byte strings that satisfy `Spec.HintOk`, and returns `Spec.hint`.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- `r` is `Ok` exactly when `P` holds, and then its value satisfies `Q` -/
def Answer {α : Type} (P : Prop) (Q : α → Prop) : core.result.Result α Str → Prop
  | .Ok a => P ∧ Q a
  | .Err _ => ¬ P

section
variable (y : List ℕ)

/-- bytes a, …, b − 1 are strictly increasing -/
def Inc (a b : ℕ) : Prop := ∀ j < b, a < j → y.getD (j-1) 0 < y.getD j 0

theorem inc_succ {y : List ℕ} {a b : ℕ} (h : Inc y a b) (hb : a < b → y.getD (b-1) 0 < y.getD b 0) : Inc y a (b+1) :=
  fun j j2 j1 => by
    rcases Nat.lt_succ_iff_lt_or_eq.mp j2 with h' | rfl
    · exact h j h' j1
    · exact hb j1

/-- 1 at the positions listed in bytes a, …, b − 1 -/
def marks (a b n : ℕ) : ℤ := if Listed y a b n then 1 else 0

theorem marks_self (a n : ℕ) : marks y a a n = 0 := by
  unfold marks; rw [ite_eq_right]; rintro ⟨j, _, _, _⟩; omega
theorem marks_succ {a b : ℕ} (n : ℕ) (h : a ≤ b) : marks y a (b+1) n = if n = y.getD b 0 then 1 else marks y a b n := by
  unfold marks
  by_cases hn : n = y.getD b 0
  · rw [ite_eq_left hn, ite_eq_left ⟨b, by omega, h, hn.symm⟩]
  · rw [ite_eq_right hn]
    refine if_congr ⟨fun ⟨j, j2, j1, j3⟩ => ⟨j, ?_, j1, j3⟩, fun ⟨j, j2, j1, j3⟩ => ⟨j, by omega, j1, j3⟩⟩ rfl rfl
    rcases Nat.lt_succ_iff_lt_or_eq.mp j2 with h | rfl
    · exact h
    · exact absurd j3.symm hn
end

/-- One row. The loop stops at b, or earlier if the bytes stop increasing. -/
theorem hint_row_spec {K : Std.Usize} (y : Slice Std.U8) (omu i : Std.Usize) (a b : Std.U8) (h0 : Std.Array Poly K)
    (hi : i.val < K.val) (hlen : omu.val + i.val < y.val.length) (he : byt y (omu.val + i.val) = b)
    (hb : b.val ≤ y.val.length) (hab : a.val ≤ b.val) (hz : ∀ n < 256, co h0⟦i.val⟧ n = 0) :
    conversion.hint_bit_unpack_loop0_loop1 y omu h0 a i a ⦃ r => (∀ k, k ≠ i.val → r.1⟦k⟧ = h0⟦k⟧) ∧
      if r.2.val = b.val then Inc (bytes y.val) a.val b.val ∧ ∀ n < 256, co r.1⟦i.val⟧ n = marks (bytes y.val) a.val b.val n
      else r.2.val < b.val ∧ ¬ Inc (bytes y.val) a.val b.val ⦄ := by
  have hb' : b.val ≤ 255 := by scalar_tac
  unfold conversion.hint_bit_unpack_loop0_loop1
  apply iterate (fun m (p : Std.Array Poly K × Std.U8) => p.2.val = m ∧ Inc (bytes y.val) a.val m ∧
    (∀ n < 256, co p.1⟦i.val⟧ n = marks (bytes y.val) a.val m n) ∧ ∀ k, k ≠ i.val → p.1⟦k⟧ = h0⟦k⟧) hab
    ⟨rfl, fun j _ _ => by omega, fun n hn => by rw [marks_self]; exact hz n hn, fun _ _ => rfl⟩
  · rintro m ⟨w, j⟩ h1 h2 ⟨rfl, h3, h4, h5⟩
    simp only at h1 h2 h3 h4 h5 ⊢
    unfold conversion.hint_bit_unpack_loop0_loop1.body
    step as ⟨i1, hi1⟩
    rw [read_ y i1 (by omega), hi1, he, bind_ok, ite_eq_left (by scalar_tac)]
    have c1 : (core.convert.num.FromUsizeU8.from j).val = j.val := by simp
    have c2 : (UScalar.cast .Usize j : Std.Usize).val = j.val := by simp
    have hx := byt_val y j.val
    have c3 : (UScalar.cast .Usize (byt y j.val) : Std.Usize).val = (byt y j.val).val := by simp
    have hx' : (byt y j.val).val < 256 := by scalar_tac
    simp only [lift, bind_ok, read_ y (core.convert.num.FromUsizeU8.from j) (by omega),
      read_ y (UScalar.cast .Usize j) (by omega), c1, c2, get_mut_ w i hi, uncurry_apply_pair]
    generalize byt y j.val = x at hx c3 hx' ⊢
    simp only [bind_ok, put_ _ _ _ (show (UScalar.cast .Usize x : Std.Usize).val < (256#usize : Std.Usize).val by rw [c3]; exact hx')]
    -- the write, common to both branches
    have store (hI : Inc (bytes y.val) a.val (j.val + 1)) : (do
        let j' ← j + 1#u8
        ok (cont (w.set i (w⟦i.val⟧.set (UScalar.cast .Usize x) 1#i32), j'))) ⦃ r => Then (fun p => p.2.val = j.val + 1 ∧
          Inc (bytes y.val) a.val (j.val + 1) ∧ (∀ n < 256, co p.1⟦i.val⟧ n = marks (bytes y.val) a.val (j.val + 1) n) ∧
          ∀ k, k ≠ i.val → p.1⟦k⟧ = h0⟦k⟧) (fun (r : Std.Array Poly K × Std.U8) => (∀ k, k ≠ i.val → r.1⟦k⟧ = h0⟦k⟧) ∧ if r.2.val = b.val
            then Inc (bytes y.val) a.val b.val ∧ ∀ n < 256, co r.1⟦i.val⟧ n = marks (bytes y.val) a.val b.val n
            else r.2.val < b.val ∧ ¬ Inc (bytes y.val) a.val b.val) r ⦄ := by
      step as ⟨j', hj'⟩
      refine ⟨hj', hI, fun n hn => ?_, fun k hk => by rw [nth_set _ _ _ hi, ite_eq_right hk]; exact h5 k hk⟩
      rw [nth_set _ _ _ hi, ite_eq_left rfl, co_set _ _ _ (by rw [c3]; exact hx'), c3, hx, marks_succ _ _ h1, h4 n hn]; rfl
    split
    · rename_i hgt
      have hgt : a.val < j.val := by scalar_tac
      step as ⟨i4, hi4⟩
      rw [read_ y i4 (by omega), bind_ok]
      have hz := byt_val y i4.val
      rw [show i4.val = j.val - 1 by omega] at hz ⊢
      split
      · rename_i hc
        have hc : x.val ≤ (byt y (j.val - 1)).val := by scalar_tac
        refine (WP.spec_ok _).mpr ⟨h5, ?_⟩
        simp only
        rw [ite_eq_right (by omega)]
        exact ⟨h2, fun hI => by have := hI j.val h2 hgt; omega⟩
      · rename_i hc
        have hc : ¬ x.val ≤ (byt y (j.val - 1)).val := by scalar_tac
        exact store (inc_succ h3 fun _ => by omega)
    · rename_i hgt
      have hgt : ¬ a.val < j.val := by scalar_tac
      exact store (inc_succ h3 fun h => absurd h hgt)
  · rintro ⟨w, j⟩ ⟨hj, h3, h4, h5⟩
    simp only at hj h4 h5 ⊢
    unfold conversion.hint_bit_unpack_loop0_loop1.body
    step as ⟨i1, hi1⟩
    rw [read_ y i1 (by omega), hi1, he, bind_ok, ite_eq_right (by scalar_tac)]
    refine (WP.spec_ok _).mpr ⟨h5, ?_⟩
    simp only
    rw [ite_eq_left hj]; exact ⟨h3, h4⟩

/-- the unused positions are zero -/
theorem rest_zero_spec (y : Slice Std.U8) (a b : Std.U8) (hb : b.val ≤ y.val.length) (hab : a.val ≤ b.val) :
    conversion.hint_bit_unpack_loop0_loop0 { start := a, «end» := b } y true ⦃ r =>
      r = true ↔ ∀ j < b.val, a.val ≤ j → (bytes y.val).getD j 0 = 0 ⦄ := by
  unfold conversion.hint_bit_unpack_loop0_loop0
  apply for_range (fun m z => z = true ↔ ∀ j < m, a.val ≤ j → (bytes y.val).getD j 0 = 0) hab (by simp only [true_iff]; intro j _ _; omega)
  · intro i i' z h1 h2 hi' h3
    pass conversion.hint_bit_unpack_loop0_loop0.body
    have c : (UScalar.cast .Usize i : Std.Usize).val = i.val := by simp
    have hx := byt_val y i.val
    simp only [lift, bind_ok, read_ y (UScalar.cast .Usize i) (by omega), c]
    have all : (∀ j < i.val + 1, a.val ≤ j → (bytes y.val).getD j 0 = 0) ↔ z = true ∧ byt y i.val = 0#u8 := by
      rw [h3]
      refine ⟨fun h => ⟨fun j j2 j1 => h j (by omega) j1, UScalar.eq_of_val_eq (hx.trans (h _ (by omega) h1))⟩, fun h j j2 j1 => ?_⟩
      rcases Nat.lt_succ_iff_lt_or_eq.mp j2 with h' | rfl
      · exact h.1 j h' j1
      · rw [← hx, h.2]; rfl
    split <;> rename_i hc <;> refine (WP.spec_ok _).mpr ⟨rfl, ?_⟩ <;> simp only [all] <;>
      simp only [bne_iff_ne, ne_eq, not_not] at hc <;> simp [hc]
  · intro z h3
    pass conversion.hint_bit_unpack_loop0_loop0.body
    exact (WP.spec_ok _).mpr h3

/-- rows 0, …, m − 1 are well formed; this is the first half of `HintOk` -/
def RowsOk (ω : ℕ) (y : List ℕ) (m : ℕ) : Prop :=
  ∀ i < m, cut ω y i ≤ cut ω y (i+1) ∧ cut ω y (i+1) ≤ ω ∧ Inc y (cut ω y i) (cut ω y (i+1))

/-- **`hint_bit_unpack`** is Algorithm 21; no input bytes make it panic -/
theorem hint_bit_unpack_spec (K : Std.Usize) (omega : Std.I32) (y : Slice Std.U8) {ω : ℕ} (ho : omega.val = ω)
    (hω : ω + K.val < 256) (hlen : y.val.length = ω + K.val) :
    conversion.hint_bit_unpack K omega y ⦃ r =>
      Answer (HintOk K.val ω (bytes y.val)) (fun h =>
        ∀ k < K.val, ∀ n < 256, co h⟦k⟧ n = hint ω (bytes y.val) k n) r ⦄ := by
  obtain ⟨om, hom, eom⟩ := low_byte_i32 omega (by omega)
  obtain ⟨ou, hou, eou⟩ := to_usize omega (by omega)
  have hom : om.val = ω := by omega
  have hou : ou.val = ω := by omega
  unfold conversion.hint_bit_unpack
  simp only [eou, bind_ok, core.result.Result.expect]
  have hz : ∀ k < K.val, ∀ n < 256, co (Std.Array.repeat K types.R0)⟦k⟧ n = 0 := zeros R0_zero
  generalize Std.Array.repeat K types.R0 = h0 at hz ⊢
  unfold conversion.hint_bit_unpack_loop0
  apply for_range (fun m (p : Std.Array Poly K × Std.U8) => RowsOk ω (bytes y.val) m ∧ p.2.val ≤ ω ∧
    p.2.val = cut ω (bytes y.val) m ∧ (∀ k < m, ∀ n < 256, co p.1⟦k⟧ n = hint ω (bytes y.val) k n) ∧
    ∀ k, m ≤ k → p.1⟦k⟧ = h0⟦k⟧) (Nat.zero_le _)
    ⟨fun i hi => by simp at hi, by simp, by simp [cut], fun k hk => by simp at hk, fun _ _ => rfl⟩
  · rintro i i' ⟨h, ix⟩ _ hi hi' ⟨h1, h1', h2, h3, h4⟩
    simp only at h1' h2 h3 h4
    pass conversion.hint_bit_unpack_loop0.body
    obtain ⟨i1, e1, hi1⟩ := ex_ok (m := ou + i) (p := fun r => r.val = ou.val + i.val) (by step as ⟨r, hr⟩; exact hr)
    have he : (byt y (ou.val + i.val)).val = cut ω (bytes y.val) (i.val + 1) := by
      rw [byt_val, hou]; unfold cut; rw [ite_eq_right (by omega)]; rfl
    generalize h6 : byt y (ou.val + i.val) = e at he
    simp only [lift, bind_ok, e1, read_ y i1 (by omega), hi1, h6, eom]
    -- what the three checks say about row i
    have bad (h : ¬ (ix.val ≤ e.val ∧ e.val ≤ ω ∧ Inc (bytes y.val) ix.val e.val)) : ¬ HintOk K.val ω (bytes y.val) :=
      fun hR => h (by rw [h2, he]; exact hR.1 i.val hi)
    split
    · rename_i c
      have c : e.val < ix.val := c
      exact (WP.spec_ok _).mpr (bad (by omega))
    · rename_i c1
      have c1 : ix.val ≤ e.val := Nat.not_lt.mp c1
      split
      · rename_i c
        have c : om.val < e.val := c
        exact (WP.spec_ok _).mpr (bad (by omega))
      · rename_i c2
        have c2 : e.val ≤ om.val := Nat.not_lt.mp c2
        apply WP.spec_bind (hint_row_spec y ou i ix e h hi (by omega) h6 (by omega) c1
          (by rw [h4 _ (le_refl _)]; exact hz _ hi))
        rintro ⟨w, j⟩ ⟨g1, g2⟩
        simp only [uncurry_apply_pair] at g1 g2 ⊢
        split <;> rename_i c
        · have c : e.val ≤ j.val := c
          have hj : j.val = e.val := by split at g2 <;> omega
          rw [ite_eq_left hj] at g2
          have hr : ∀ k < i.val + 1, k < i.val ∨ k = i.val := fun k hk => Nat.lt_succ_iff_lt_or_eq.mp hk
          refine (WP.spec_ok _).mpr ⟨rfl, fun k hk => ?_, ?_, ?_, fun k hk n hn => ?_, fun k hk => ?_⟩
          · rcases hr k hk with h | rfl
            · exact h1 k h
            · rw [← h2, ← he]; exact ⟨c1, by omega, g2.1⟩
          · simp only; omega
          · simp only; omega
          · rcases hr k hk with h | rfl
            · simp only; rw [g1 k (by omega)]; exact h3 k h n hn
            · simp only; rw [g2.2 n hn, h2, he]; rfl
          · simp only; rw [g1 k (by omega)]; exact h4 k (by omega)
        · have c : ¬ e.val ≤ j.val := c
          rw [ite_eq_right (by omega)] at g2
          exact (WP.spec_ok _).mpr (bad fun h => g2.2 h.2.2)
  · rintro ⟨h, ix⟩ ⟨h1, h1', h2, h3, _⟩
    simp only at h1' h2 h3
    pass conversion.hint_bit_unpack_loop0.body
    simp only [lift, bind_ok, eom]
    apply WP.spec_bind (rest_zero_spec y ix om (by omega) (by omega))
    intro z hz
    rw [h2, hom] at hz
    split
    · rename_i c; exact (WP.spec_ok _).mpr ⟨⟨h1, hz.mp c⟩, h3⟩
    · rename_i c; exact (WP.spec_ok _).mpr fun hR => c (hz.mpr hR.2)
end fips204
