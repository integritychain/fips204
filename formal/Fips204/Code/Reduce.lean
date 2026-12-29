module
public import Fips204.Lib.Arith
public import Fips204.Math.Round
/-!
# Modular reduction (`helpers.rs`)

`mont_reduce` rests on one fact: a − t·q is divisible by 2^32, since QINV·q ≡ 1.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- 2^−32 in Z_q, the factor that `mont_reduce` leaves behind -/
def Rinv : Zq := 8265825
theorem R_Rinv : (2:Zq)^32 * Rinv = 1 := by decide +kernel

theorem zq_eq {a b : ℤ} (h : a % q = b % q) : (a : Zq) = (b : Zq) := (ZMod.intCast_eq_intCast_iff a b q).mpr h

theorem mont_aux (a t : ℤ) (h1 : -17996808479301632 ≤ a) (h2 : a ≤ 17996808470921215)
    (ht : t = Int.bmod (Int.bmod a (2^32) * 58728449) (2^32)) :
    ∃ r, a - t * q = r * 2^32 ∧ -q < r ∧ r < q := by
  have b1 := @Int.le_bmod (Int.bmod a (2^32) * 58728449) (2^32) (by norm_num)
  have b2 := @Int.bmod_lt (Int.bmod a (2^32) * 58728449) (2^32) (by norm_num)
  rw [← ht] at b1 b2
  have hd : ((2:Int)^32) ∣ a - t * q := by
    rw [Int.dvd_iff_emod_eq_zero, ht]
    have e1 : (Int.bmod (Int.bmod a (2^32) * 58728449) (2^32)) % (2^32) = (a * 58728449) % 2^32 := by
      have := @Int.bmod_emod (Int.bmod a (2^32) * 58728449) (2^32)
      have h := @Int.bmod_emod a (2^32)
      push_cast at this h ⊢
      rw [this, Int.mul_emod, h, ← Int.mul_emod]
    omega
  obtain ⟨r, hr⟩ := hd
  refine ⟨r, by linarith, ?_, ?_⟩ <;> norm_num at * <;> omega

/-- **mont_reduce**: a·2^−32, in (−q, q) -/
@[step]
theorem mont_reduce_spec (a : Std.I64) (h1 : -17996808479301632 ≤ a.val) (h2 : a.val ≤ 17996808470921215) :
    helpers.mont_reduce a ⦃ r => -q < r.val ∧ r.val < q ∧ (r.val : Zq) = a.val * Rinv ⦄ := by
  have ht : (core.num.I32.wrapping_mul (IScalar.cast .I32 a) helpers.mont_reduce.QINV).val
      = Int.bmod (Int.bmod a.val (2^32) * 58728449) (2^32) := by
    simp [IScalar.cast_val_eq, helpers.mont_reduce.QINV]
  obtain ⟨r, hr, r1, r2⟩ := mont_aux a.val _ h1 h2 ht
  generalize htt : core.num.I32.wrapping_mul (IScalar.cast .I32 a) helpers.mont_reduce.QINV = t at *
  have hq := q_val64
  have htb1 := t.hBounds
  have ht64 : (IScalar.cast .I64 t : Std.I64).val = t.val := by rw [IScalar.cast_val_eq]; simp
  have hm : (core.num.I64.wrapping_mul (IScalar.cast .I64 t) (IScalar.cast .I64 Q)).val = t.val * q := by
    rw [core.num.I64.wrapping_mul_val_eq, ht64, hq]
    apply Int.bmod_eq_of_le <;> scalar_tac
  have hsh : ∀ x : Int, x = r * 2^32 → x >>> (32:ℕ) = r := by
    intro x hx; rw [Int.shiftRight_eq_div_pow, hx]; norm_num
  unfold helpers.mont_reduce
  step; step; step; step; step
  subst_vars
  have b := a.hBounds
  step as ⟨d, hd⟩
  rw [hm] at hd
  step as ⟨res, hs⟩
  have hres : res.val = r := by rw [hs]; apply hsh; rw [hd]; exact hr
  have hc : (IScalar.cast .I32 res : Std.I32).val = r := by
    rw [IScalar.cast_val_eq, hres]; exact wrap (by omega) (by omega)
  have e : (a.val : Zq) = r * 2^32 := by
    have := zq_eq (a := a.val) (b := r * 2^32) (by rw [← hr]; omega)
    rw [this, Int.cast_mul, Int.cast_pow, Int.cast_ofNat]
  refine ⟨by rw [hc]; exact r1, by rw [hc]; exact r2, by rw [hc, e, mul_assoc, R_Rinv, mul_one]⟩

/-- **partial_reduce32**: the same residue, in (−q, q) -/
@[step]
theorem partial_reduce32_spec (a : Std.I32) (h1 : -2143289344 < a.val) (h2 : a.val < 2143289344) :
    helpers.partial_reduce32 a ⦃ r => -q < r.val ∧ r.val < q ∧ r.val % q = a.val % q ⦄ := by
  unfold helpers.partial_reduce32
  step with shl' as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  step as ⟨x, hx⟩
  step as ⟨i3, hi3⟩
  generalize hr : core.num.I32.wrapping_sub a i3 = r
  have hi1' : i1.val = 4194304 := by rw [hi1]; norm_num
  have hi2' : i2.val = a.val + 4194304 := by rw [hi2, wadd _ _ (by omega) (by omega), hi1']
  have hx' : x.val = (a.val + 4194304) / 8388608 := by rw [hx, hi2', Int.shiftRight_eq_div_pow]; norm_num
  have hq := q_val
  have hi3' : i3.val = x.val * q := by rw [hi3, wmul _ _ (by rw [hq]; omega) (by rw [hq]; omega), hq]
  have hr' : r.val = a.val - x.val * q := by rw [← hr, wsub _ _ (by omega) (by omega), hi3']
  have r1 : -q < r.val := by omega
  have r2 : r.val < q := by omega
  exact ⟨r1, r2, by omega⟩

/-- **full_reduce32**: r mod q, in [0, q) -/
@[step]
theorem full_reduce32_spec (a : Std.I32) (h1 : -2143289344 < a.val) (h2 : a.val < 2143289344) :
    helpers.full_reduce32 a ⦃ r => r.val = a.val % q ⦄ := by
  unfold helpers.full_reduce32
  step as ⟨x, x1, x2, x3⟩
  step as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  have hq := q_val
  have hi2' : i2.val = if x.val < 0 then q else 0 := by rw [hi2, hi1, mask_and, hq]
  generalize hr : core.num.I32.wrapping_add x i2 = r
  have hr' : r.val = x.val + i2.val := by rw [← hr]; apply wadd <;> rw [hi2'] <;> split <;> omega
  have r1 : r.val = a.val % q := by rw [hr', hi2']; split <;> omega
  exact r1

/-- the largest centred value, (q − 1)/2 -/
@[step]
theorem half_q_spec : HALF_Q ⦃ r => r.val = 4190208 ⦄ := by
  unfold HALF_Q
  have hq := q_val
  step as ⟨i, hi⟩
  step as ⟨j, hj⟩
  rw [hj, hi, hq]; decide

/-- **center_mod**: m mod± q -/
@[step]
theorem center_mod_spec (m : Std.I32) (h1 : -2143289344 < m.val) (h2 : m.val < 2143289344) :
    helpers.center_mod m ⦃ r => r.val = modpm m.val q ⦄ := by
  unfold helpers.center_mod
  have hq := q_val
  step as ⟨t, ht⟩
  step as ⟨i1, hi1⟩
  have hi1' : i1.val = 4190208 := hi1
  step as ⟨o2, ho2⟩
  have ho2' : o2.val = 4190208 - t.val := by rw [ho2, wsub _ _ (by omega) (by omega), hi1']
  step as ⟨i2, hi2⟩
  step as ⟨i3, hi3⟩
  have hi3' : i3.val = if o2.val < 0 then q else 0 := by rw [hi3, hi2, mask_and, hq]
  generalize hr : core.num.I32.wrapping_sub t i3 = r
  have hr' : r.val = t.val - i3.val := by rw [← hr]; apply wsub <;> rw [hi3'] <;> split <;> omega
  rw [hr', hi3', ho2']; unfold modpm; split <;> split <;> omega
end fips204
