module
public import Fips204.Spec
public import Mathlib.Tactic.NormNum
public import Mathlib.Tactic.Ring
/-!
# Rounding and hints

`use_make_hint` and `high_stable` are the two facts that make signatures verify.
-/
@[expose] public section
namespace Spec

/-- the two values of γ2 in Table 1: (q−1)/88 and (q−1)/32 -/
def IsG (g : ℤ) : Prop := g = 95232 ∨ g = 261888

/-- closed form: u = number of the interval of width 2γ2 containing r mod q -/
theorem dec_eq {g : ℤ} (hg : IsG g) (r u : ℤ) (h1 : -g < r % q - u * (2*g)) (h2 : r % q - u * (2*g) ≤ g) :
    Decompose g r = if u * (2*g) = q - 1 then (0, r % q - u * (2*g) - 1) else (u, r % q - u * (2*g)) := by
  have hm : modpm (r % q) (2*g) = r % q - u * (2*g) := by
    unfold modpm; generalize r % q = a at *
    rcases hg with rfl | rfl <;> split <;> omega
  unfold Decompose
  simp only [hm]
  rw [show r % q - (r % q - u * (2*g)) = u * (2*g) by ring]
  split
  · rfl
  · congr 1; rcases hg with rfl | rfl <;> omega

/-- the interval number exists -/
theorem dec_ex {g : ℤ} (hg : IsG g) (r : ℤ) : ∃ u, 0 ≤ u ∧ u * (2*g) ≤ q - 1 ∧
    -g < r % q - u * (2*g) ∧ r % q - u * (2*g) ≤ g := by
  have h0 := Int.emod_nonneg r (show (q:ℤ) ≠ 0 by norm_num)
  have h1 := Int.emod_lt_of_pos r (show (0:ℤ) < q by norm_num)
  refine ⟨(r % q + g - 1) / (2*g), ?_⟩
  rcases hg with rfl | rfl <;> refine ⟨?_, ?_, ?_, ?_⟩ <;> omega

theorem high_congr {g a b : ℤ} (h : a % q = b % q) : HighBits g a = HighBits g b := by
  unfold HighBits Decompose; rw [h]
/-- **Hints work**: for |z| ≤ γ2, UseHint(MakeHint(z, r), r) = HighBits(r + z). -/
theorem use_make_hint {g : ℤ} (hg : IsG g) (z r : ℤ) (h1 : -g ≤ z) (h2 : z ≤ g) :
    UseHint g (MakeHint g z r) r = HighBits g (r + z) := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  obtain ⟨v, v1, v2, v3, v4⟩ := dec_ex hg (r + z)
  have hs : (r + z) % q = r % q + z ∨ (r + z) % q = r % q + z + q ∨ (r + z) % q = r % q + z - q := by
    rcases hg with rfl | rfl <;> omega
  unfold UseHint MakeHint HighBits LowBits
  rw [dec_eq hg r u u3 u4, dec_eq hg (r+z) v v3 v4]
  generalize r % 8380417 = a at *
  generalize (r + z) % 8380417 = b at *
  rcases hg with rfl | rfl <;> norm_num at * <;> split_ifs <;> omega

/-- **Small changes keep the high bits**: if |LowBits(r)| < γ2 − β and |s| ≤ β, then
    HighBits(r + s) = HighBits(r). This is why the check in step 23 of signing suffices. -/
theorem high_stable {g : ℤ} (hg : IsG g) (b s r : ℤ) (h1 : -b ≤ s) (h2 : s ≤ b)
    (h3 : -(g - b) < LowBits g r) (h4 : LowBits g r < g - b) :
    HighBits g (r + s) = HighBits g r := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  obtain ⟨v, v1, v2, v3, v4⟩ := dec_ex hg (r + s)
  unfold HighBits LowBits at *
  rw [dec_eq hg r u u3 u4] at h3 h4 ⊢
  rw [dec_eq hg (r+s) v v3 v4]
  have hs : (r + s) % q = r % q + s ∨ (r + s) % q = r % q + s + q ∨ (r + s) % q = r % q + s - q := by
    split at h3 <;> rcases hg with rfl | rfl <;> simp_all <;> omega
  generalize r % 8380417 = a at *
  generalize (r + s) % 8380417 = c at *
  rcases hg with rfl | rfl <;> norm_num at * <;> split_ifs at * <;> omega

theorem useHint_range {g : ℤ} (hg : IsG g) (h r : ℤ) :
    0 ≤ UseHint g h r ∧ UseHint g h r < (q - 1) / (2*g) := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  unfold UseHint HighBits LowBits
  rw [dec_eq hg r u u3 u4]
  generalize r % 8380417 = a at *
  rcases hg with rfl | rfl <;> norm_num at * <;> split_ifs <;> omega

/-! ## Elements of Z_q and the integers that stand for them -/

theorem zval (a : ℤ) : (((a : Zq).val : ℕ) : ℤ) = a % q := by rw [ZMod.val_intCast]; rfl
theorem highBits_val (g a : ℤ) : HighBits g ((a : Zq).val : ℕ) = HighBits g a := high_congr (by rw [zval, Int.emod_emod])
theorem lowBits_val (g a : ℤ) : LowBits g ((a : Zq).val : ℕ) = LowBits g a := by unfold LowBits Decompose; rw [zval, Int.emod_emod]
theorem makeHint_val (g a b : ℤ) : MakeHint g ((a : Zq).val : ℕ) ((b : Zq).val : ℕ) = MakeHint g a b := by
  unfold MakeHint
  rw [highBits_val, high_congr (a := ((b : Zq).val : ℕ) + ((a : Zq).val : ℕ)) (b := b + a) (by rw [zval, zval, ← Int.add_emod])]

theorem modpm_val (a : ℤ) : modpm ((a : Zq).val : ℕ) q = modpm a q := by unfold modpm; rw [zval, Int.emod_emod]
theorem modpm_bd (a : ℤ) : |modpm a q| ≤ 4190208 := by rw [abs_le]; unfold modpm; split <;> omega
theorem modpm_small {a : ℤ} (h : |a| ≤ 4190208) : modpm a q = a := by have := abs_le.mp h; unfold modpm; split <;> omega

/-- signed representative of an element of Z_q -/
def srep (x : Zq) : ℤ := modpm (x.val : ℤ) q

theorem srep_small {a : ℤ} (h : |a| ≤ 4190208) : srep (a : Zq) = a := (modpm_val a).trans (modpm_small h)
theorem srep_emod (x : Zq) : srep x % q = (x.val : ℤ) := by
  have h : x.val < 8380417 := ZMod.val_lt x
  unfold srep modpm; split <;> omega
theorem srep_cast (x : Zq) : ((srep x : ℤ) : Zq) = x := by
  have h := zval (srep x)
  rw [srep_emod] at h
  exact ZMod.val_injective q (by exact_mod_cast h)

theorem val_add_emod (x y : Zq) : ((x + y).val : ℤ) % q = ((x.val : ℤ) + srep y) % q := by
  have h := srep_emod y
  have e : (x + y).val = (x.val + y.val) % 8380417 := ZMod.val_add x y
  rw [e]; push_cast; omega

/-- **The verifier recovers the signer's w1** in one coefficient: `w` is A·y, `cs2` is c·s2, `ct0` is c·t0, and
    the three bounds are the signer's own rejection checks. -/
theorem recover {g : ℤ} (hg : IsG g) (b : ℤ) (w cs2 ct0 : Zq)
    (h1 : |srep cs2| ≤ b) (h2 : |LowBits g ((w - cs2).val : ℤ)| < g - b) (h3 : |srep ct0| ≤ g) :
    UseHint g (MakeHint g (-srep ct0) ((w - cs2 + ct0).val : ℤ)) ((w - cs2 + ct0).val : ℤ)
      = HighBits g (w.val : ℤ) := by
  have b1 := abs_le.mp h1
  have b2 := abs_lt.mp h2
  have b3 := abs_le.mp h3
  rw [use_make_hint hg _ _ (by omega) (by omega)]
  have e1 := val_add_emod (w - cs2) ct0
  have e2 := val_add_emod (w - cs2) cs2
  rw [sub_add_cancel] at e2
  rw [high_congr (b := ((w - cs2).val : ℤ)) (by omega), high_congr (b := ((w - cs2).val : ℤ) + srep cs2) e2]
  exact (high_stable hg b _ _ b1.1 b1.2 (by omega) b2.2).symm
end Spec
