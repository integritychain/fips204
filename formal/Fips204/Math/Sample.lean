module
public import Fips204.Math.Run
public import Mathlib.Tactic.Ring
/-!
# What the samplers can return

Whatever the hash output is: the challenge has τ coefficients ±1 and the rest 0 (`ball`), the matrix has coefficients in [0, q)
(`expandA_range`), and the secret vectors have theirs in [−η, η] (`expandS_range`).
-/
@[expose] public section
namespace Spec
open Finset

/-! ## They are monotone in the number of rounds -/

theorem mono_rejNTTPoly (S : ℕ → ℕ) : (RejNTTPoly S).Mono := Run.mono_loop (fun _ => Run.mono_pure _) _
theorem mono_sampleInBall (τ : ℕ) (S : ℕ → ℕ) : (SampleInBall τ S).Mono := Run.mono_loop (fun _ => Run.mono_ite
  (Run.mono_bind (Run.mono_loop (fun _ => Run.mono_pure _) _) fun _ => Run.mono_pure _) (Run.mono_pure _)) _
theorem mono_expandA (p : Params) (G : List ℕ → ℕ → ℕ) (ρ : List ℕ) : (ExpandA p G ρ).Mono :=
  Run.mono_bind (Run.mono_mapM (fun _ => Run.mono_mapM (fun _ => mono_rejNTTPoly _) _) _) fun _ => Run.mono_pure _

/-! ## The challenge -/

/-- exactly τ of the coefficients are 1 or −1, and the rest are 0 -/
def InBall (τ : ℕ) (c : ℕ → ℤ) : Prop := (∀ n < 256, c n = 0 ∨ c n = 1 ∨ c n = -1) ∧ ∑ n ∈ range 256, |c n| = τ

/-- c[i] ← c[j], c[j] ← ±1 adds one nonzero coefficient when c[i] = 0 -/
theorem ball_step {c c' : ℕ → ℤ} {i j : ℕ} {s : ℤ} (hj : j < 256) (hi : i < 256) (hs : |s| = 1) (hz : c i = 0)
    (hc : ∀ n < 256, c' n = if n = j then s else if n = i then c j else c n) :
    ∑ n ∈ Finset.range 256, |c' n| = ∑ n ∈ Finset.range 256, |c n| + 1 := by
  have e : ∀ n ∈ Finset.range 256, |c' n| = |c n| + (if n = j then 1 - |c j| else 0) +
      (if n = i then (if i = j then 0 else |c j|) else 0) := by
    intro n hn
    rw [hc n (Finset.mem_range.mp hn)]
    by_cases a : n = j <;> by_cases b : n = i <;> simp_all
  rw [Finset.sum_congr rfl e, Finset.sum_add_distrib, Finset.sum_add_distrib, Finset.sum_ite_eq', Finset.sum_ite_eq',
    ite_eq_left (Finset.mem_range.mpr hj), ite_eq_left (Finset.mem_range.mpr hi)]
  split
  · rename_i a; subst a; rw [hz]; simp
  · ring

/-- the search in steps 7 to 10 ends at a byte that is at most i -/
theorem search {S : ℕ → ℕ} {i n k m : ℕ}
    (e : Run.loop (fun n => pure (if S n > i then .inl (n + 1) else .inr n)) n k = some m) : S m ≤ i := by
  refine Run.inv_loop (fun _ => True) (fun m => S m ≤ i) (fun s k t _ e => ?_) trivial ⟨k, e⟩
  obtain rfl := Run.pure_some.mp e
  split
  · rename_i h; split at h <;> [trivial; cases h]
  · rename_i h; split at h <;> [cases h; (obtain rfl := Sum.inr_injective h; omega)]

/-- **the challenge**: τ coefficients are ±1 and the rest are 0 -/
theorem ball {τ : ℕ} (hτ : τ ≤ 256) {S : ℕ → ℕ} {c : ℕ → ℤ} (e : (SampleInBall τ S).Returns c) : InBall τ c := by
  refine Run.inv_loop (fun (s : ℕ × ℕ × (ℕ → ℤ)) => s.1 ≤ 256 ∧ (∀ n, s.1 ≤ n → s.2.2 n = 0) ∧
    (∀ n, s.2.2 n = 0 ∨ s.2.2 n = 1 ∨ s.2.2 n = -1) ∧ ∑ n ∈ range 256, |s.2.2 n| + 256 = s.1 + τ)
    (InBall τ) ?_ ⟨by show 256 - τ ≤ 256; omega, fun _ _ => rfl, fun _ => Or.inl rfl, by simp; omega⟩ e
  rintro ⟨i, n, c⟩ k t ⟨h1, h2, h3, h4⟩ e
  simp only at h1 h2 h3 h4 e
  split at e
  · rename_i hi
    obtain ⟨m, e1, e⟩ := Run.bind_some.mp e
    obtain rfl := Run.pure_some.mp e
    have hm := search e1
    refine ⟨by simp only; omega, fun n hn => ?_, fun n => ?_, ?_⟩
    · simp only at hn ⊢; rw [ite_eq_right (by omega), ite_eq_right (by omega)]; exact h2 n (by omega)
    · simp only
      split
      · exact Or.inr (neg_one_pow_eq_or ℤ _)
      · split
        · exact h3 _
        · exact h3 _
    · simp only
      rw [ball_step (c := c) (i := i) (j := S m) (by omega) (by omega) (abs_neg_one_pow _) (h2 i (le_refl _)) fun _ _ => rfl]
      push_cast; omega
  · obtain rfl := Run.pure_some.mp e
    exact ⟨fun n _ => h3 n, by omega⟩

/-! ## The matrix -/

theorem rejNTTPoly_range {S : ℕ → ℕ} {a : ℕ → ℤ} (e : (RejNTTPoly S).Returns a) (n : ℕ) : 0 ≤ a n ∧ a n < q := by
  refine Run.inv_loop (fun (s : ℕ × ℕ × (ℕ → ℤ)) => ∀ n, 0 ≤ s.2.2 n ∧ s.2.2 n < q) (fun a => ∀ n, 0 ≤ a n ∧ a n < q)
    ?_ (fun _ => by norm_num) e n
  rintro ⟨j, i, a⟩ k t h e
  obtain rfl := Run.pure_some.mp e
  simp only at h ⊢
  by_cases hj : j < 256
  · simp only [hj, ite_true]
    unfold CoeffFromThreeBytes
    simp only
    split
    · rename_i x hx
      split at hx
      · obtain rfl := Option.some_inj.mp hx
        intro n
        simp only [Function.update_apply]
        split
        · constructor <;> omega
        · exact h n
      · simp at hx
    · exact h
  · simp only [hj, ite_false]; exact h

/-- row r of ExpandA: one polynomial for each s -/
def matRow (p : Params) (G : List ℕ → ℕ → ℕ) (ρ : List ℕ) (r : ℕ) : Run (List (ℕ → ℤ)) :=
  (List.range p.l).mapM fun s => RejNTTPoly (G (ρ ++ [s, r]))
/-- the matrix with the given rows -/
def matOf (A : List (List (ℕ → ℤ))) (r s : ℕ) : ℕ → ℤ := (A.getD r []).getD s fun _ => 0
theorem expandA_eq (p : Params) (G : List ℕ → ℕ → ℕ) (ρ : List ℕ) :
    ExpandA p G ρ = (List.range p.k).mapM (matRow p G ρ) >>= fun A => pure (matOf A) := rfl

theorem mono_matRow (p : Params) (G : List ℕ → ℕ → ℕ) (ρ : List ℕ) (r : ℕ) : (matRow p G ρ r).Mono :=
  Run.mono_mapM (fun _ => mono_rejNTTPoly _) _

theorem matRow_range {p : Params} {G : List ℕ → ℕ → ℕ} {ρ : List ℕ} {r : ℕ} {l : List (ℕ → ℤ)} (e : (matRow p G ρ r).Returns l)
    (s : ℕ) (hs : s < l.length) (n : ℕ) : 0 ≤ l[s] n ∧ l[s] n < q := by
  obtain ⟨k, e⟩ := e
  exact rejNTTPoly_range ⟨k, (Run.mapM_range e).2 s hs⟩ n

theorem expandA_range {p : Params} {G : List ℕ → ℕ → ℕ} {ρ : List ℕ} {A : ℕ → ℕ → ℕ → ℤ}
    (e : (ExpandA p G ρ).Returns A) (r : ℕ) (hr : r < p.k) (s : ℕ) (hs : s < p.l) (n : ℕ) : 0 ≤ A r s n ∧ A r s n < q := by
  obtain ⟨k, e⟩ := e
  obtain ⟨M, e1, e⟩ := Run.bind_some.mp e
  obtain rfl := Run.pure_some.mp e
  obtain ⟨h1, h2⟩ := Run.mapM_range e1
  have h := h2 r (by omega)
  have h3 := (Run.mapM_range h).1
  have := matRow_range ⟨k, h⟩ s (by omega) n
  simpa [List.getD, show r < M.length by omega, show s < M[r].length by omega] using this

/-! ## The secret vectors -/

theorem mono_rejBoundedPoly (η : ℕ) (S : ℕ → ℕ) : (RejBoundedPoly η S).Mono := Run.mono_loop (fun _ => Run.mono_pure _) _
theorem mono_expandS (p : Params) (H : List ℕ → ℕ → ℕ) (ρ : List ℕ) : (ExpandS p H ρ).Mono :=
  Run.mono_bind (Run.mono_mapM (fun _ => mono_rejBoundedPoly _ _) _) fun _ =>
    Run.mono_bind (Run.mono_mapM (fun _ => mono_rejBoundedPoly _ _) _) fun _ => Run.mono_pure _

theorem halfByte_range {η b : ℕ} {x : ℤ} (h : CoeffFromHalfByte η b = some x) : |x| ≤ η := by
  unfold CoeffFromHalfByte at h
  split at h
  · rename_i h'; obtain rfl := Option.some_inj.mp h; rw [abs_le]; omega
  · split at h
    · rename_i h'; obtain rfl := Option.some_inj.mp h; rw [abs_le]; omega
    · simp at h

theorem rejBoundedPoly_range {η : ℕ} {S : ℕ → ℕ} {a : ℕ → ℤ} (e : (RejBoundedPoly η S).Returns a) (n : ℕ) : |a n| ≤ η := by
  refine Run.inv_loop (fun (s : ℕ × ℕ × (ℕ → ℤ)) => ∀ n, |s.2.2 n| ≤ η) (fun a => ∀ n, |a n| ≤ (η : ℤ)) ?_ (fun _ => by simp) e n
  rintro ⟨j, i, a⟩ k t h e
  obtain rfl := Run.pure_some.mp e
  simp only at h ⊢
  have up : ∀ {a : ℕ → ℤ} {j : ℕ} {x : ℤ}, (∀ n, |a n| ≤ η) → |x| ≤ η → ∀ n, |Function.update a j x n| ≤ η := by
    intro a j x h hx n
    rw [Function.update_apply]; split
    · exact hx
    · exact h n
  by_cases hj : j < 256
  · simp only [hj, ite_true]
    cases h0 : CoeffFromHalfByte η (S i % 16) <;> cases h1 : CoeffFromHalfByte η (S i / 16) <;> simp only
    · exact h
    · rw [ite_eq_left hj]; exact up h (halfByte_range h1)
    · exact up h (halfByte_range h0)
    · split
      · exact up (up h (halfByte_range h0)) (halfByte_range h1)
      · exact up h (halfByte_range h0)
  · simp only [hj, ite_false]; exact h

theorem expandS_range {p : Params} {H : List ℕ → ℕ → ℕ} {ρ : List ℕ} {s : (ℕ → ℕ → ℤ) × (ℕ → ℕ → ℤ)}
    (e : (ExpandS p H ρ).Returns s) : (∀ r < p.l, ∀ n, |s.1 r n| ≤ p.η) ∧ ∀ r < p.k, ∀ n, |s.2 r n| ≤ p.η := by
  obtain ⟨n, e⟩ := e
  obtain ⟨s1, e1, e⟩ := Run.bind_some.mp e
  obtain ⟨s2, e2, e⟩ := Run.bind_some.mp e
  obtain rfl := Run.pure_some.mp e
  obtain ⟨h1, h2⟩ := Run.mapM_range e1
  obtain ⟨h3, h4⟩ := Run.mapM_range e2
  constructor
  · intro r hr m
    simpa [List.getD, show r < s1.length by omega] using rejBoundedPoly_range ⟨n, h2 r (by omega)⟩ m
  · intro r hr m
    simpa [List.getD, show r < s2.length by omega] using rejBoundedPoly_range ⟨n, h4 r (by omega)⟩ m
end Spec
