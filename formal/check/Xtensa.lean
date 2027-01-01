/- Xtensa has its own form of `mont_reduce`. `check.sh all` finds it in the translation for that target: `upper_halves`, and a `mont_reduce` that calls it,
and nothing else that differs. Both stand here as Aeneas writes them, and `check.sh all` compares these copies with that translation. The theorem is
`mont_reduce_spec` of `Code/Reduce.lean`, word for word, for this form. Every proof above `mont_reduce` uses that statement, and never the code. -/
import Fips204.Code.Reduce
open Aeneas Aeneas.Std Result fips204 Spec
namespace Xtensa

/-- [fips204::helpers::upper_halves]:
    Source: 'src/helpers.rs', lines 266:0-268:1 -/
def helpers.upper_halves (a : Std.I64) (t : Std.I32) : Result Std.I64 := do
  let i ← a >>> 32#i32
  let i1 ← lift (IScalar.cast .I32 i)
  let i2 ← lift (IScalar.cast .I64 t)
  let i3 ← lift (IScalar.cast .I64 Q)
  let i4 ← lift (core.num.I64.wrapping_mul i2 i3)
  let i5 ← i4 >>> 32#i32
  let i6 ← lift (IScalar.cast .I32 i5)
  let i7 ← lift (core.num.I32.wrapping_sub i1 i6)
  ok (IScalar.cast .I64 i7)


/-- [fips204::helpers::mont_reduce]:
    Source: 'src/helpers.rs', lines 244:0-260:1 -/
def helpers.mont_reduce (a : Std.I64) : Result Std.I32 := do
  let i ← lift (IScalar.cast .I32 a)
  let t ← lift (core.num.I32.wrapping_mul i helpers.mont_reduce.QINV)
  let res ← helpers.upper_halves a t
  ok (IScalar.cast .I32 res)
/-- **upper_halves**: (a − t·q) / 2^32 from the upper halves alone, where a − t·q is a multiple of 2^32 -/
theorem upper_halves_spec (a : Std.I64) (t : Std.I32) (r : ℤ) (h1 : -17996808479301632 ≤ a.val) (h2 : a.val ≤ 17996808470921215)
    (hr : a.val - t.val * q = r * 2^32) (r1 : -q < r) (r2 : r < q) :
    helpers.upper_halves a t ⦃ res => res.val = r ⦄ := by
  have hq := q_val64
  have tb : -2147483648 ≤ t.val ∧ t.val ≤ 2147483647 := by scalar_tac
  have ht64 : (IScalar.cast .I64 t : Std.I64).val = t.val := by rw [IScalar.cast_val_eq]; simp
  have hm : (core.num.I64.wrapping_mul (IScalar.cast .I64 t) (IScalar.cast .I64 Q)).val = t.val * q := by
    rw [core.num.I64.wrapping_mul_val_eq, ht64, hq]
    apply Int.bmod_eq_of_le <;> scalar_tac
  norm_num at hr
  unfold helpers.upper_halves
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  step as ⟨i3, hi3⟩
  step as ⟨i4, hi4⟩
  step as ⟨i5, hi5⟩
  step as ⟨i6, hi6⟩
  step as ⟨i7, hi7⟩
  have ei : i.val = a.val / 4294967296 := by rw [hi, Int.shiftRight_eq_div_pow]; norm_num
  have e5 : i5.val = t.val * q / 4294967296 := by rw [hi5, hi4, hi2, hi3, hm, Int.shiftRight_eq_div_pow]; norm_num
  have e1 : i1.val = i.val := by rw [hi1, IScalar.cast_val_eq]; exact wrap (by omega) (by omega)
  have e6 : i6.val = i5.val := by rw [hi6, IScalar.cast_val_eq]; exact wrap (by omega) (by omega)
  have e7 : i7.val = r := by rw [hi7, wsub _ _ (by omega) (by omega), e1, e6]; omega
  have e8 : (IScalar.cast .I64 i7 : Std.I64).val = i7.val := by rw [IScalar.cast_val_eq]; simp
  rw [e8, e7]

/-- **mont_reduce**, in the form that Xtensa has: a·2^−32, in (−q, q) -/
theorem mont_reduce_spec (a : Std.I64) (h1 : -17996808479301632 ≤ a.val) (h2 : a.val ≤ 17996808470921215) :
    helpers.mont_reduce a ⦃ r => -q < r.val ∧ r.val < q ∧ (r.val : Zq) = a.val * Rinv ⦄ := by
  have ht : (core.num.I32.wrapping_mul (IScalar.cast .I32 a) helpers.mont_reduce.QINV).val
      = Int.bmod (Int.bmod a.val (2^32) * 58728449) (2^32) := by
    simp [IScalar.cast_val_eq, helpers.mont_reduce.QINV]
  obtain ⟨r, hr, r1, r2⟩ := mont_aux a.val _ h1 h2 ht
  unfold helpers.mont_reduce
  step as ⟨i, hi⟩
  step as ⟨t, ht'⟩
  subst hi ht'
  refine WP.spec_bind (upper_halves_spec a _ r h1 h2 hr r1 r2) fun res hs => ?_
  have hc : (IScalar.cast .I32 res : Std.I32).val = r := by rw [IScalar.cast_val_eq, hs]; exact wrap (by omega) (by omega)
  have e : (a.val : Zq) = r * 2^32 := by
    have := zq_eq (a := a.val) (b := r * 2^32) (by rw [← hr]; omega)
    rw [this, Int.cast_mul, Int.cast_pow, Int.cast_ofNat]
  exact (WP.spec_ok _).mpr ⟨by rw [hc]; exact r1, by rw [hc]; exact r2, by rw [hc, e, mul_assoc, R_Rinv, mul_one]⟩

/-- the statement of `fips204.mont_reduce_spec`, for any function -/
def Stated (f : Std.I64 → Result Std.I32) : Prop := ∀ a : Std.I64, -17996808479301632 ≤ a.val → a.val ≤ 17996808470921215 →
  f a ⦃ r => -q < r.val ∧ r.val < q ∧ (r.val : Zq) = a.val * Rinv ⦄
/-- **Both forms meet it**: the one that the proof is about, and Xtensa's. So the theorem here says no less than the one that the proof uses. -/
theorem same : Stated fips204.helpers.mont_reduce ∧ Stated helpers.mont_reduce := ⟨fips204.mont_reduce_spec, mont_reduce_spec⟩
end Xtensa
