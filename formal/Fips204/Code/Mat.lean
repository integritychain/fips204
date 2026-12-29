module
public import Fips204.Code.Ntt
public import Fips204.Math.Round
/-!
# The matrix product (`mat_vec_mul_into`) and the norm (`infinity_norm`) in `helpers.rs`
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec Finset

/-- adding the Montgomery products of entry (i, j) to the row w -/
theorem mat_entry {K L : Std.Usize} (a : Std.Array (Std.Array Poly L) K) (u : Std.Array Poly L) (w : Poly)
    (i j : Std.Usize) (hi : i.val < K.val) (hj : j.val < L.val) (hA : Bd (q-1) a⟦i.val⟧⟦j.val⟧)
    (hU : Bd (9*(q-1)) u⟦j.val⟧) (hW : Bd (2147483647 - (q-1)) w) :
    helpers.mat_vec_mul_into_loop0_loop0_loop0 (enumAt w 0#usize) (fun e => e) a u i j ⦃ r =>
      ∀ n < 256, (-(q-1) ≤ co (written w (r.2 r.1).iter) n - co w n ∧ co (written w (r.2 r.1).iter) n - co w n ≤ q-1) ∧
        cz (written w (r.2 r.1).iter) n = cz w n + cz a⟦i.val⟧⟦j.val⟧ n * cz u⟦j.val⟧ n * Rinv ⦄ := by
  unfold helpers.mat_vec_mul_into_loop0_loop0_loop0
  apply WP.spec_mono (for_enum w (fun n x y => (-(q-1) ≤ y.val - x.val ∧ y.val - x.val ≤ q-1) ∧
    (y.val : Zq) = x.val + cz a⟦i.val⟧⟦j.val⟧ n * cz u⟦j.val⟧ n * Rinv) (fun r => r.2 r.1) ?_ ?_)
  · intro r hr; exact hr
  · intro n m back hn hm
    pass helpers.mat_vec_mul_into_loop0_loop0_loop0.body
    obtain ⟨a1, a2⟩ := hA _ hn
    obtain ⟨u1, u2⟩ := hU _ hn
    obtain ⟨w1, w2⟩ := hW _ hn
    rw [at_ a i hi, bind_ok, at_ _ j hj, bind_ok, at256 _ n hn, bind_ok]
    step as ⟨x, hx⟩
    have hx : x.val = co a⟦i.val⟧⟦j.val⟧ n.val := hx
    rw [at_ u j hj, bind_ok, at256 _ n hn, bind_ok]
    step as ⟨y, hy⟩
    have hy : y.val = co u⟦j.val⟧ n.val := hy
    have hp := mul_bd (x := x.val) (y := y.val) (by rw [hx]; exact hA _ hn) (by rw [hy]; exact hU _ hn)
    step as ⟨i5, hi5⟩
    step as ⟨t, t1, t2, t3⟩
    have hw : (w.val[n.val]!).val = co w n.val := rfl
    step as ⟨s, hs⟩
    refine ⟨s, rfl, by omega, by omega, ?_⟩
    rw [hs, Int.cast_add, t3, hi5, Int.cast_mul, hx, hy]; rfl
  · intro back; pass helpers.mat_vec_mul_into_loop0_loop0_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- entry n of (Â ∘ û) in row k: the sum over the columns -/
def dot {K L : Std.Usize} (a : Std.Array (Std.Array Poly L) K) (u : Std.Array Poly L) (k m n : ℕ) : Zq :=
  ∑ j ∈ range m, cz a⟦k⟧⟦j⟧ n * cz u⟦j⟧ n

/-- **`mat_vec_mul_into`** adds Â∘û, divided by 2^32, to `w`; `W` bounds what `w` starts with. -/
theorem mat_vec_mul_into_spec {K L : Std.Usize} (a : Std.Array (Std.Array Poly L) K) (u : Std.Array Poly L)
    (w : Std.Array Poly K) (W : ℤ) (hA : ∀ k < K.val, ∀ j < L.val, Bd (q-1) a⟦k⟧⟦j⟧)
    (hU : ∀ j < L.val, Bd (9*(q-1)) u⟦j⟧) (hW : ∀ k < K.val, Bd W w⟦k⟧) (hWL : W + L.val*(q-1) ≤ 2147483647) :
    helpers.mat_vec_mul_into a u w ⦃ r => ∀ k < K.val, Bd (W + L.val*(q-1)) r⟦k⟧ ∧
      ∀ n < 256, cz r⟦k⟧ n = cz w⟦k⟧ n + dot a u k L.val n * Rinv ⦄ := by
  unfold helpers.mat_vec_mul_into helpers.mat_vec_mul_into_loop0
  apply for_range (fun i v => (∀ k < i, Bd (W + L.val*(q-1)) v⟦k⟧ ∧
      ∀ n < 256, cz v⟦k⟧ n = cz w⟦k⟧ n + dot a u k L.val n * Rinv) ∧ ∀ k, i ≤ k → v⟦k⟧ = w⟦k⟧) (Nat.zero_le _)
    ⟨fun k hk => by simp at hk, fun _ _ => rfl⟩
  · rintro i i' v _ hi hi' ⟨h1, h2⟩
    pass helpers.mat_vec_mul_into_loop0.body
    unfold helpers.mat_vec_mul_into_loop0_loop0
    apply WP.spec_bind (for_range (post := fun r => (Bd (W + L.val*(q-1)) r⟦i.val⟧ ∧
        ∀ n < 256, cz r⟦i.val⟧ n = cz w⟦i.val⟧ n + dot a u i.val L.val n * Rinv) ∧ ∀ k, k ≠ i.val → r⟦k⟧ = v⟦k⟧)
      (fun j r => (Bd (W + j*(q-1)) r⟦i.val⟧ ∧ ∀ n < 256, cz r⟦i.val⟧ n = cz w⟦i.val⟧ n + dot a u i.val j n * Rinv) ∧
        ∀ k, k ≠ i.val → r⟦k⟧ = v⟦k⟧) (Nat.zero_le _) ?_ ?_ ?_)
    · rintro r ⟨g1, g2⟩
      refine (WP.spec_ok _).mpr ⟨rfl, fun k hk => ?_, fun k hk => ?_⟩
      · by_cases e : k = i.val
        · subst e; exact g1
        · simp only; rw [g2 k e]; exact h1 k (by omega)
      · simp only; rw [g2 k (by omega)]; exact h2 k (by omega)
    · refine ⟨⟨?_, fun n _ => ?_⟩, fun _ _ => rfl⟩
      · rw [h2 _ (le_refl _)]; simpa using hW _ hi
      · rw [h2 _ (le_refl _)]; simp [dot]
    · rintro j j' r _ hj hj' ⟨⟨b, c⟩, d⟩
      pass helpers.mat_vec_mul_into_loop0_loop0.body
      rw [get_mut_ r i hi, bind_ok]
      tidy
      apply WP.spec_bind (mat_entry a u r⟦i.val⟧ i j hi hj (hA _ hi _ hj) (hU _ hj) (b.mono (by nlinarith)))
      rintro ⟨e, back⟩ g1
      simp only at g1 ⊢
      have s1 : (r.set i (written r⟦i.val⟧ (back e).iter))⟦i.val⟧ = written r⟦i.val⟧ (back e).iter := by
        rw [nth_set _ _ _ hi, ite_eq_left rfl]
      refine (WP.spec_ok _).mpr ⟨rfl, ⟨fun n hn => ?_, fun n hn => ?_⟩, fun k hk => by
        simp only; rw [nth_set _ _ _ hi, ite_eq_right hk]; exact d k hk⟩ <;> simp only [s1]
      · have := (g1 n hn).1; have := b n hn; push_cast; constructor <;> linarith
      · rw [(g1 n hn).2, c n hn]; unfold dot; rw [sum_range_succ]; ring
    · rintro r h
      pass helpers.mat_vec_mul_into_loop0_loop0.body
      exact (WP.spec_ok _).mpr h
  · rintro v ⟨h1, _⟩
    pass helpers.mat_vec_mul_into_loop0.body
    exact (WP.spec_ok _).mpr h1

/-! ## The norm

The largest of some numbers is the m such that m < B says that all of them are below B, for every B; that is also
the loop invariant. -/

theorem norm_row (r : Poly) (m0 : Std.I32) (h0 : 0 ≤ m0.val ∧ m0.val ≤ 4190208) (hB : Bd 2143289343 r) (s : Slice Std.I32)
    (hs : s.val = r.val) :
    helpers.infinity_norm_loop0_loop0 ⟨s, 0⟩ m0 ⦃ m => (0 ≤ m.val ∧ m.val ≤ 4190208) ∧
      ∀ B, m.val < B ↔ m0.val < B ∧ ∀ n < 256, |modpm (co r n) q| < B ⦄ := by
  have hlen : s.val.length = 256 := by rw [hs]; simp
  unfold helpers.infinity_norm_loop0_loop0
  apply for_slice (fun k (m : Std.I32) => (0 ≤ m.val ∧ m.val ≤ 4190208) ∧
    ∀ B, m.val < B ↔ m0.val < B ∧ ∀ n < k, |modpm (co r n) q| < B) ⟨h0, by simp⟩
  · rintro k m hk ⟨hm, hI⟩
    pass helpers.infinity_norm_loop0_loop0.body
    have hx : (s.val[k]!).val = co r k := by rw [hs]; rfl
    have b := hB k (by omega)
    generalize s.val[k]! = x at hx
    step as ⟨c, hc⟩
    rw [hx] at hc
    have hcb := abs_le.mp (modpm_bd (co r k))
    rw [← hc] at hcb
    step as ⟨sg, hsg⟩
    step as ⟨i, hi⟩
    have hi' : i.val = if c.val < 0 then -c.val - 1 else c.val := by rw [hi, hsg, xor_mask]
    have hsv : sg.val = if c.val < 0 then -1 else 0 := by rw [hsg]; split <;> rfl
    step as ⟨a, ha⟩
    have ha' : a.val = |c.val| := by
      rw [ha, wsub _ _ (by rw [hi', hsv]; split <;> omega) (by rw [hi', hsv]; split <;> omega), hi', hsv]
      split
      · rename_i h; rw [abs_of_neg h]; ring
      · rename_i h; rw [abs_of_nonneg (by omega)]; ring
    have hab : 0 ≤ a.val ∧ a.val ≤ 4190208 := by rw [ha']; exact ⟨abs_nonneg _, abs_le.mpr hcb⟩
    step as ⟨i1, hi1⟩
    have hi1' : i1.val = m.val - a.val := by rw [hi1, wsub _ _ (by omega) (by omega)]
    step as ⟨mk, hmk⟩
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨m1, hm1⟩
    have hm1' : m1 = if i1.val < 0 then a else m := by
      rw [← select, show m1 = m ^^^ i3 from IScalar.eq_of_val_eq hm1,
        show i3 = i2 &&& mk from IScalar.eq_of_val_eq hi3,
        show i2 = m ^^^ a from IScalar.eq_of_val_eq hi2, hmk]
    have hmv : m1.val = if m.val < a.val then a.val else m.val := by
      rw [hm1', hi1']; split <;> split <;> first | rfl | omega
    rw [hc] at ha'
    refine ⟨rfl, by simp only; rw [hmv]; split <;> omega, by simp only; rw [hmv]; split <;> omega, fun B => ?_⟩
    have e : m1.val < B ↔ m.val < B ∧ a.val < B := by rw [hmv]; split <;> omega
    simp only
    rw [e, hI B, ha']
    constructor
    · rintro ⟨⟨a1, a2⟩, a3⟩
      exact ⟨a1, fun n hn => by rcases Nat.lt_succ_iff_lt_or_eq.mp hn with h | rfl; exacts [a2 n h, a3]⟩
    · rintro ⟨a1, a2⟩; exact ⟨⟨a1, fun n hn => a2 n (by omega)⟩, a2 k (by omega)⟩
  · rintro m h
    rw [hlen] at h
    pass helpers.infinity_norm_loop0_loop0.body
    exact (WP.spec_ok _).mpr h

/-- **`infinity_norm`** is the largest |w mod± q| over all coefficients. The algorithms only ask whether that is below a bound; f is w mod± q. -/
theorem infinity_norm_spec {N : Std.Usize} (w : Std.Array Poly N) (hB : ∀ k < N.val, Bd 2143289343 w⟦k⟧) {k : ℕ} (hN : N.val = k) {f : ℕ → ℕ → ℤ}
    (hf : ∀ i < k, ∀ n < 256, modpm (co w⟦i⟧ n) q = f i n) :
    helpers.infinity_norm w ⦃ m => ∀ (b : Std.I32) {B : ℤ}, b.val = B → 0 < B → (m < b ↔ ∀ i < k, ∀ n < 256, |f i n| < B) ⦄ := by
  subst hN
  unfold helpers.infinity_norm
  obtain ⟨s, hs, e⟩ := into_iter_eq w
  rw [e, bind_ok]
  unfold helpers.infinity_norm_loop0
  have hlen : s.val.length = N.val := by rw [hs]; simp
  apply for_slice (fun k (m : Std.I32) => (0 ≤ m.val ∧ m.val ≤ 4190208) ∧
    ∀ B > 0, m.val < B ↔ ∀ i < k, ∀ n < 256, |modpm (co w⟦i⟧ n) q| < B) ⟨by simp, fun B hB => by simpa using hB⟩
  · rintro k m hk ⟨hm, hI⟩
    pass helpers.infinity_norm_loop0.body
    obtain ⟨t, ht, e⟩ := into_iter_eq (s.val[k]!)
    rw [e, bind_ok]
    rw [show s.val[k]! = w⟦k⟧ by rw [hs]; rfl] at ht
    apply WP.spec_bind (norm_row w⟦k⟧ m hm (hB k (by omega)) t ht)
    rintro m1 ⟨h1, h2⟩
    refine (WP.spec_ok _).mpr ⟨rfl, h1, fun B hB => ?_⟩
    simp only
    rw [h2 B, hI B hB]
    constructor
    · rintro ⟨a1, a2⟩ i hi; rcases Nat.lt_succ_iff_lt_or_eq.mp hi with h | rfl; exacts [a1 i h, a2]
    · intro a; exact ⟨fun i hi => a i (by omega), a k (by omega)⟩
  · rintro m ⟨_, h⟩
    rw [hlen] at h
    pass helpers.infinity_norm_loop0.body
    refine (WP.spec_ok _).mpr ?_
    rintro b _ rfl hb
    rw [IScalar.lt_equiv, h _ hb]
    exact forall₂_congr fun i hi => forall₂_congr fun n hn => by rw [hf i hi n hn]
end fips204
