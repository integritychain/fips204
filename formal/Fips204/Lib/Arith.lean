module
public import Fips204.Lib.Data
public import Mathlib.Tactic.NormNum
/-!
# Machine arithmetic

What the wrapping, shifting and masking operations compute, as integers.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

theorem q_val : (Q : Std.I32).val = q := by simp [Q]
theorem q_val64 : (IScalar.cast .I64 Q : Std.I64).val = q := by simp [IScalar.cast_val_eq, Q]
/-- a product of two bounded numbers -/
theorem mul_bd {x y A B : ℤ} (hx : -A ≤ x ∧ x ≤ A) (hy : -B ≤ y ∧ y ≤ B) : -(A*B) ≤ x*y ∧ x*y ≤ A*B :=
  abs_le.mp (by rw [abs_mul]; exact mul_le_mul (abs_le.mpr hx) (abs_le.mpr hy) (abs_nonneg _) ((abs_nonneg _).trans (abs_le.mpr hx)))

theorem D_val : D.val = 13 := by simp [D]
theorem D_usize : (UScalar.cast .Usize D : Std.Usize).val = 13 := by
  rw [UScalar.cast_val_eq, D_val]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

/-- an i32 is unchanged by reduction mod± 2^32 -/
theorem wrap {x : ℤ} {m : ℕ} (h1 : -2147483648 ≤ x) (h2 : x ≤ 2147483647)
    (hm : m = 4294967296 := by first | (norm_num; done) | (simp [I32.size, I32.numBits]; done)) : x.bmod m = x := by
  subst hm; apply Int.bmod_eq_of_le <;> omega

theorem wsub (x y : Std.I32) (h1 : -2147483648 ≤ x.val - y.val) (h2 : x.val - y.val ≤ 2147483647) :
    (core.num.I32.wrapping_sub x y).val = x.val - y.val := by
  rw [core.num.I32.wrapping_sub_val_eq]; exact wrap h1 h2
theorem wadd (x y : Std.I32) (h1 : -2147483648 ≤ x.val + y.val) (h2 : x.val + y.val ≤ 2147483647) :
    (core.num.I32.wrapping_add x y).val = x.val + y.val := by
  rw [core.num.I32.wrapping_add_val_eq]; exact wrap h1 h2
theorem wmul (x y : Std.I32) (h1 : -2147483648 ≤ x.val * y.val) (h2 : x.val * y.val ≤ 2147483647) :
    (core.num.I32.wrapping_mul x y).val = x.val * y.val := by
  rw [core.num.I32.wrapping_mul_val_eq]; exact wrap h1 h2

/-- `x << k`, when nothing is lost -/
theorem shl {ty : UScalarTy} (x : Std.I32) (k : UScalar ty) (hk : k.val < 32) (h0 : 0 ≤ x.val)
    (h1 : x.val * 2^k.val < 2147483648) : (x <<< k) ⦃ (r : Std.I32) => r.val = x.val * 2^k.val ⦄ := by
  step as ⟨r, hr⟩
  have h2 : 0 ≤ x.val * 2^k.val := by positivity
  rw [hr, Int.shiftLeft_eq]; exact wrap (by omega) (by omega)
/-- the same, for a shift count of type i32 -/
theorem shl' (x k : Std.I32) (hk : 0 ≤ k.val ∧ k.val < 32) (h0 : 0 ≤ x.val)
    (h1 : x.val * 2^k.val.toNat < 2147483648) : (x <<< k) ⦃ (r : Std.I32) => r.val = x.val * 2^k.val.toNat ⦄ := by
  step as ⟨r, hr⟩
  have h2 : 0 ≤ x.val * 2^k.val.toNat := by positivity
  rw [hr, Int.shiftLeft_eq]; exact wrap (by omega) (by omega)

theorem one_shl (k : Std.I32) (c : ℕ) (hk : k.val = c) (hc : c ≤ 30) :
    (1#i32 <<< k) ⦃ (r : Std.I32) => r.val = (2^c : ℕ) ⦄ := by
  have h : 2^c ≤ 2^30 := Nat.pow_le_pow_right (by norm_num) hc
  have e : k.val.toNat = c := by omega
  have h1 : (1#i32 : Std.I32).val = 1 := rfl
  apply WP.spec_mono (shl' 1#i32 k (by omega) (by decide) (by rw [e, h1]; exact_mod_cast (by omega)))
  intro r hr; rw [hr, e, h1]; push_cast; ring

/-! ### Conversions -/

@[step] theorem from_i64 (x : Std.I32) : lift (core.convert.num.FromI64I32.from x) ⦃ y => y.val = x.val ⦄ := by
  simp only [lift, WP.spec_ok]; exact core.convert.num.FromI64I32.from_val_eq x

@[step] theorem from_u8 (x : Std.U8) : I32.Insts.CoreConvertFromU8.from x ⦃ y => y.val = (x.val : ℤ) ⦄ := by
  unfold I32.Insts.CoreConvertFromU8.from
  rw [WP.spec_ok, UScalar.hcast_val_eq]
  have : x.val ≤ 255 := by scalar_tac
  exact wrap (by omega) (by omega)

theorem usize_big : 2^32 ≤ 2^System.Platform.numBits :=
  Nat.pow_le_pow_right (by omega) (by rcases System.Platform.numBits_eq with h | h <;> omega)

theorem usize_size : Usize.size = 2^System.Platform.numBits := by
  simp [Usize.size, Usize.numBits]

/-- `usize::try_from(x).expect(..)` for x ≥ 0 -/
theorem to_usize (x : Std.I32) (h : 0 ≤ x.val) : ∃ u : Std.Usize, u.val = x.val.toNat ∧
    Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from x = ok (.Ok u) := by
  refine ⟨IScalar.hcast .Usize x, ?_, by unfold Usize.Insts.CoreConvertTryFromI32TryFromIntError.try_from; rw [ite_eq_left h]⟩
  have := usize_big
  have h2 : x.val < 2147483648 := by scalar_tac
  have e : (x.val % ((2^System.Platform.numBits : ℕ) : ℤ)) = x.val := Int.emod_eq_of_lt h (by omega)
  rw [IScalar.hcast_val_eq]
  exact congrArg Int.toNat (by push_cast at e ⊢; exact e)

/-- `i32::try_from(x).expect(..)` for small x -/
theorem to_i32 (x : Std.Usize) (h : x.val < 2147483648) : ∃ i : Std.I32, i.val = x.val ∧
    I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from x = ok (.Ok i) := by
  refine ⟨UScalar.hcast .I32 x, ?_, by
    unfold I32.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from; rw [ite_eq_left (by omega)]⟩
  rw [UScalar.hcast_val_eq]; exact wrap (by omega) (by omega)

/-- the first byte of `x.to_le_bytes()` -/
theorem low_byte {n : Std.Usize} (a : Std.Array Std.U8 n) {w : ℕ} (b : BitVec (w + 8)) (h : a.val = b.toLEBytes.map (@UScalar.mk .U8)) :
    ∃ y : Std.U8, y.val = b.toNat % 256 ∧ Array.index_usize a 0#usize = ok y := by
  refine ⟨@UScalar.mk .U8 (b.setWidth 8), BitVec.toNat_setWidth _ _, ?_⟩
  have e : a[0#usize]? = some (@UScalar.mk .U8 (b.setWidth 8)) := by
    show a.val[0]? = _; rw [h, BitVec.toLEBytes]; simp
  unfold Array.index_usize; rw [e]
theorem low_byte_u32 (x : Std.U32) :
    ∃ b : Std.U8, b.val = x.val % 256 ∧ Array.index_usize (core.num.U32.to_le_bytes x) 0#usize = ok b :=
  low_byte (w := 24) _ x.bv (by simp [core.num.U32.to_le_bytes])
theorem low_byte_i32 (x : Std.I32) (h : 0 ≤ x.val ∧ x.val < 256) :
    ∃ b : Std.U8, b.val = x.val.toNat ∧ Array.index_usize (core.num.I32.to_le_bytes x) 0#usize = ok b := by
  obtain ⟨b, e, h'⟩ := low_byte (w := 24) (core.num.I32.to_le_bytes x) x.bv (by simp [core.num.I32.to_le_bytes])
  have hx : x.val = x.bv.toInt := rfl
  rw [BitVec.toInt_eq_toNat_cond] at hx
  have hn := x.bv.isLt
  exact ⟨b, by omega, h'⟩
theorem usizeBytes_val : usizeBytes.val = System.Platform.numBits / 8 := by
  have e : usizeBytes.val = (System.Platform.numBits / 8) % 2^System.Platform.numBits := BitVec.toNat_ofNat ..
  rw [e]; rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> norm_num
@[simp, scalar_tac usizeBytes] theorem usizeBytes_pos : 0 < usizeBytes.val := by
  rw [usizeBytes_val]; rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> decide
theorem low_byte_usize (x : Std.Usize) (h : x.val < 256) :
    ∃ b : Std.U8, b.val = x.val ∧ Array.index_usize (core.num.Usize.to_le_bytes x) 0#usize = ok b := by
  refine ⟨⟨BitVec.ofNat _ x.val⟩, (BitVec.toNat_ofNat ..).trans (Nat.mod_eq_of_lt h), ?_⟩
  have e : (core.num.Usize.to_le_bytes x)[0#usize]? = some ⟨BitVec.ofNat _ x.val⟩ := by
    show (core.num.Usize.to_le_bytes x).val[0]? = _
    simp [core.num.Usize.to_le_bytes, Array.make, Array.from_val]
  unfold Array.index_usize; rw [e]

/-! ### Ranges and lengths -/

@[step] theorem bit_length_spec (x : Std.I32) (h : 0 < x.val) :
    helpers.bit_length x ⦃ r => r.val = bitlen x.val.toNat ⦄ := by
  unfold helpers.bit_length core.num.I32.ilog2 bitlen
  rw [ite_eq_right (by omega)]
  have hx : x.val ≤ 2147483647 := by scalar_tac
  have hl : Nat.log2 x.val.toNat < 32 := (Nat.log2_lt (by omega)).mpr (by omega)
  simp only [bind_ok]
  step as ⟨i, hi⟩
  have hi' : i.val = Nat.log2 x.val.toNat := by
    have hp := usize_big
    norm_num at hp
    rw [hi]; simp [UScalar.val]
    rw [Nat.mod_eq_of_lt (a := x.val.toNat.log2) (by omega), Nat.mod_eq_of_lt (by omega)]
  step as ⟨r, hr⟩
  omega

/-! ### Masks

The constant-time code selects with a mask that is all ones when a number is negative, and 0 otherwise. -/

theorem bvext (x y : Std.I32) (h : x.bv = y.bv) : x = y := (IScalar.eq_equiv_bv_eq x y).mpr h
theorem ones_bv : ((-1)#i32 : Std.I32).bv = BitVec.allOnes _ := by decide
theorem zero_bv : (0#i32 : Std.I32).bv = 0#_ := by decide

theorem mask_and (p : Prop) [Decidable p] (c : Std.I32) : ((if p then (-1)#i32 else 0#i32) &&& c).val = if p then c.val else 0 := by
  split <;> rw [← IScalar.bv_toInt_eq, IScalar.bv_and]
  · rw [ones_bv, BitVec.allOnes_and]; rfl
  · rw [zero_bv, BitVec.zero_and]; rfl
theorem and_mask (p : Prop) [Decidable p] (c : Std.I32) : (c &&& (if p then (-1)#i32 else 0#i32)).val = if p then c.val else 0 := by
  rw [← mask_and]; exact congrArg IScalar.val (bvext _ _ (BitVec.and_comm _ _))
/-- `x ^ mask`: x if the mask is 0, −x − 1 if it is −1 -/
theorem xor_mask (p : Prop) [Decidable p] (x : Std.I32) :
    (x ^^^ (if p then (-1)#i32 else 0#i32)).val = if p then -x.val - 1 else x.val := by
  have not_int (b : BitVec 32) : (~~~b).toInt = -b.toInt - 1 := by
    have := b.isLt
    rw [BitVec.toInt_eq_toNat_cond, BitVec.toInt_eq_toNat_cond, BitVec.toNat_not]; omega
  split <;> rw [← IScalar.bv_toInt_eq, IScalar.bv_xor]
  · rw [ones_bv, BitVec.xor_allOnes]; exact not_int x.bv
  · rw [zero_bv, BitVec.xor_zero]; rfl
/-- `max ^ ((max ^ a) & mask)` selects `a` if the mask is −1, else `max` -/
theorem select (m a : Std.I32) (p : Prop) [Decidable p] :
    m ^^^ ((m ^^^ a) &&& (if p then (-1)#i32 else 0#i32)) = if p then a else m := by
  split <;> apply bvext <;> simp only [IScalar.bv_xor, IScalar.bv_and]
  · rw [ones_bv, BitVec.and_allOnes, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]
  · rw [zero_bv, BitVec.and_zero, BitVec.xor_zero]
/-- comparing without a branch -/
theorem or_xor_zero (d a b : Std.I32) : (d ||| (a ^^^ b)).val = 0 ↔ d.val = 0 ∧ a.val = b.val := by
  have z (x y : Std.I32) : x.val = y.val ↔ x.bv = y.bv := (IScalar.eq_equiv x y).symm.trans (IScalar.eq_equiv_bv_eq x y)
  exact (z _ 0#i32).trans (BitVec.or_eq_zero_iff.trans (and_congr (z d 0#i32).symm (BitVec.xor_eq_zero_iff.trans (z a b).symm)))

theorem xor44 : ∀ a < 44, ∀ b < 44, (BitVec.ofNat 32 a ^^^ BitVec.ofNat 32 b).toNat < 64 ∧
    ((BitVec.ofNat 32 a ^^^ BitVec.ofNat 32 b).toNat = 0 ↔ a = b) := by decide +kernel
theorem small_bv (x : Std.I32) (h0 : 0 ≤ x.val) (h1 : x.val < 44) :
    I32.bv x = BitVec.ofNat 32 x.val.toNat := by
  have : ∀ n < 44, (BitVec.ofNat 32 n).toInt = n := by decide +kernel
  apply BitVec.eq_of_toInt_eq
  have h := this x.val.toNat (by omega)
  show x.val = _
  exact Eq.trans (by omega) h.symm
theorem xor_val (x y : Std.I32) (h0 : 0 ≤ x.val) (h1 : x.val < 44) (h2 : 0 ≤ y.val) (h3 : y.val < 44) :
    0 ≤ (x ^^^ y).val ∧ (x ^^^ y).val < 64 ∧ ((x ^^^ y).val = 0 ↔ x.val = y.val) := by
  obtain ⟨a1, a2⟩ := xor44 x.val.toNat (by omega) y.val.toNat (by omega)
  have e : (x ^^^ y).val = ((BitVec.ofNat 32 x.val.toNat ^^^ BitVec.ofNat 32 y.val.toNat).toNat : ℤ) := by
    show (I32.bv x ^^^ I32.bv y).toInt = _
    rw [small_bv x h0 h1, small_bv y h2 h3]
    exact BitVec.toInt_eq_toNat_of_lt (by have := a1; show 2 * (BitVec.ofNat 32 _ ^^^ BitVec.ofNat 32 _).toNat < _; omega)
  rw [e]; omega

@[step]
theorem neg_mask_spec (x : Std.I32) :
    helpers.neg_mask x ⦃ m => m = if x.val < 0 then (-1)#i32 else 0#i32 ⦄ := by
  unfold helpers.neg_mask core.hint.black_box
  step as ⟨i1, hi1⟩
  have hsh : i1.val = x.val / 2147483648 := by rw [hi1, Int.shiftRight_eq_div_pow]; norm_num
  have hx1 : -2147483648 ≤ x.val := by scalar_tac
  have hx2 : x.val ≤ 2147483647 := by scalar_tac
  split <;> (apply IScalar.eq_of_val_eq; rw [hsh]; simp; omega)

@[step]
theorem abs_spec (x : Std.I32) (h : -2147483648 < x.val) : core.num.I32.abs x ⦃ y => y.val = |x.val| ⦄ := by
  unfold core.num.I32.abs
  split
  · rename_i h0
    step as ⟨y, hy⟩
    rw [hy, abs_of_neg h0]
  · rename_i h0
    rw [WP.spec_ok, abs_of_nonneg (by omega)]

/-! ### Bitwise operations on numbers that do not overlap -/

theorem nn_bv (x : Std.I32) (h : 0 ≤ x.val) : (I32.bv x).toNat = x.val.toNat := by
  have : x.val = (I32.bv x).toInt := rfl
  have hn := (I32.bv x).isLt
  rw [BitVec.toInt_eq_toNat_cond] at this
  split at this <;> omega

theorem val_bv (x : Std.I32) (h : (I32.bv x).toNat < 2147483648) : x.val = (I32.bv x).toNat := by
  show (I32.bv x).toInt = _
  rw [BitVec.toInt_eq_toNat_cond, ite_eq_left (by omega)]

/-- `x | y` is x + y when y is a multiple of 2^n and x is below 2^n -/
theorem or_val (x y : Std.I32) (n z : ℕ) (hx : 0 ≤ x.val) (hx' : x.val.toNat < 2^n) (hz : y.val.toNat = 2^n * z)
    (hy : 0 ≤ y.val) (hs : x.val + y.val < 2147483648) : (x ||| y).val = x.val + y.val := by
  have e : (I32.bv (x ||| y)).toNat = x.val.toNat + y.val.toNat := by
    show (I32.bv x ||| I32.bv y).toNat = _
    rw [BitVec.toNat_or, nn_bv x hx, nn_bv y hy, hz, Nat.or_comm, ← Nat.two_pow_add_eq_or_of_lt hx', Nat.add_comm]
  rw [val_bv _ (by omega), e]; omega
theorem or_comm32 (x y : Std.I32) : x ||| y = y ||| x := bvext _ _ (BitVec.or_comm _ _)

/-- `x & (2^c − 1)` -/
theorem and_val (x y : Std.I32) (c : ℕ) (hx : 0 ≤ x.val) (hy : 0 ≤ y.val) (hy' : y.val.toNat = 2^c - 1) :
    (x &&& y).val = (x.val.toNat % 2^c : ℕ) := by
  have e : (I32.bv (x &&& y)).toNat = x.val.toNat % 2^c := by
    show (I32.bv x &&& I32.bv y).toNat = _
    rw [BitVec.toNat_and, nn_bv x hx, nn_bv y hy, hy', Nat.and_two_pow_sub_one_eq_mod]
  have hlt := Nat.mod_le x.val.toNat (2^c)
  rw [val_bv _ (by have : x.val < 2147483648 := by scalar_tac
                   omega), e]
/-- `x | (y << k)` on u32, when x is below 2^k -/
theorem or_shl_u32 (x y : Std.U32) (k : Std.Usize) (hk : k.val ≤ 7) (hx : x.val < 2^k.val) (hy : y.val < 2^21) :
    (do let s ← y <<< k; ok (x ||| s)) ⦃ (r : Std.U32) => r.val = x.val + 2^k.val * y.val ⦄ := by
  have h1 : 2^k.val ≤ 2^7 := Nat.pow_le_pow_right (by norm_num) hk
  have h2 : y.val * 2^k.val ≤ 2^21 * 2^7 := Nat.mul_le_mul (by omega) h1
  step as ⟨s, hs⟩
  have hs' : s.val = 2^k.val * y.val := by
    rw [hs, Nat.shiftLeft_eq, Nat.mul_comm (2^k.val)]
    apply Nat.mod_eq_of_lt
    simp [U32.size, U32.numBits]; omega
  have e : (x ||| s).val = x.val ||| s.val := by simp only [UScalar.val_or]
  rw [e, hs', Nat.or_comm, ← Nat.two_pow_add_eq_or_of_lt hx, Nat.add_comm]

/-- `x as u32` for x ≥ 0 -/
theorem as_u32 (x : Std.I32) (h : 0 ≤ x.val) : (IScalar.hcast .U32 x : Std.U32).val = x.val.toNat := by
  have : (IScalar.hcast .U32 x : Std.U32).val = (I32.bv x).toNat := by
    show ((I32.bv x).signExtend 32).toNat = _
    simp
  rw [this, nn_bv x h]
end fips204
