module
public import Fips204.Spec
public import Mathlib.Algebra.Polynomial.Roots
public import Mathlib.Algebra.Field.ZMod
public import Mathlib.Algebra.Field.GeomSum
public import Mathlib.Tactic.NormNum.Prime
/-!
# The NTT

One statement about a layer of butterflies serves both directions: the forward code goes from `a` to `r` by a
layer, and the inverse code finds an `r` from which a layer leads back to `2·a`.
-/
@[expose] public section
namespace Spec
open Finset

instance : Fact (Nat.Prime q) := ⟨by norm_num⟩

theorem zeta_256 : ζ^256 = -1 := by unfold ζ; decide +kernel
theorem zeta_512 : ζ^512 = 1 := by unfold ζ; decide +kernel
theorem zeta_mod (n : ℕ) : ζ^n = ζ^(n % 512) := by
  conv_lhs => rw [← Nat.div_add_mod n 512, pow_add, pow_mul, zeta_512, one_pow, one_mul]

/-- `brv8` in a form that is fast to evaluate; the finite checks use it -/
def rev8 (n : ℕ) : ℕ := n % 2 * 128 + n / 2 % 2 * 64 + n / 4 % 2 * 32 + n / 8 % 2 * 16 + n / 16 % 2 * 8 + n / 32 % 2 * 4 +
  n / 64 % 2 * 2 + n / 128 % 2
theorem brv8_eq (n : ℕ) : brv8 n = rev8 n := by simp [brv8, rev8, sum_range_succ]
theorem brv_lt : ∀ n < 256, brv8 n < 256 := by simp only [brv8_eq]; decide +kernel
theorem brv_inv : ∀ n < 256, brv8 (brv8 n) = n := by simp only [brv8_eq]; decide +kernel
/-- the sizes in layer k: 2^k blocks of 2·2^(7−k) coefficients -/
theorem sizes : ∀ k < 8, 2^(8-k) = 2 * 2^(7-k) ∧ 2 * 2^(7-k) * 2^k = 256 ∧ 1 ≤ 2^(7-k) ∧ 2^(7-k) ≤ 128 ∧ 1 ≤ 2^k ∧ 2^k ≤ 128 := by decide

/-! ## One layer -/

/-- value at x of the polynomial of degree < n stored in the block of n coefficients that contains index i -/
def blk (a : ℕ → Zq) (n i : ℕ) (x : Zq) : Zq := ∑ j ∈ range n, a (i / n * n + j) * x^j

/-- the twiddle factor of block c in layer k -/
def tw (k c : ℕ) : Zq := ζ^(brv8 (2^k + c))

/-- `r` comes from `a` by layer k: 2^k blocks, each pairing coefficients 2^(7−k) apart -/
def Layer (k : ℕ) (a r : ℕ → Zq) : Prop :=
  ∀ c < 2^k, ∀ j < 2^(7-k), let p := 2^(8-k) * c + j
    r p = a p + tw k c * a (p + 2^(7-k)) ∧ r (p + 2^(7-k)) = a p - tw k c * a (p + 2^(7-k))

/-- exponent bookkeeping, a finite check -/
theorem exps : ∀ k < 8, ∀ i < 256, ((2 * brv8 i + 1) * 2^(7-k)) % 512 =
    (brv8 (2^k + i / 2^(8-k)) + (if i % 2^(8-k) < 2^(7-k) then 0 else 256)) % 512 := by simp only [brv8_eq]; decide +kernel

theorem root_pow (k i : ℕ) (hk : k < 8) (hi : i < 256) :
    root i ^ 2^(7-k) = (if i % 2^(8-k) < 2^(7-k) then 1 else -1) * tw k (i / 2^(8-k)) := by
  unfold root tw
  rw [← pow_mul, zeta_mod, exps k hk i hi, ← zeta_mod, pow_add]
  split <;> simp [zeta_256]

/-- **A layer halves the blocks and keeps every value**: evaluating the block of size 2^(7−k) around i of `r` at
    root i gives what the block of size 2^(8−k) of `a` gives. -/
theorem layer_blk {k : ℕ} {a r : ℕ → Zq} (hk : k < 8) (h : Layer k a r) (i : ℕ) (hi : i < 256) :
    blk r (2^(7-k)) i (root i) = blk a (2^(8-k)) i (root i) := by
  have hx := root_pow k i hk hi
  have h2 : 2^(8-k) = 2 * 2^(7-k) := by rw [← pow_succ']; congr 1; omega
  have hc : i / 2^(8-k) < 2^k := Nat.div_lt_of_lt_mul (by rw [← pow_add, show 8 - k + k = 8 by omega]; exact hi)
  have hL : 0 < 2^(7-k) := by positivity
  have H := h _ hc
  unfold blk
  generalize tw k (i / 2^(8-k)) = z at *
  rw [h2] at *
  generalize 2^(7-k) = L at *
  have e1 := Nat.div_add_mod i (2*L)
  have e2 := Nat.mod_lt i (show 0 < 2*L by omega)
  generalize i / (2*L) = b at *
  have hdiv : i / L * L = 2*L*b + (if i % (2*L) < L then 0 else L) := by
    generalize i % (2*L) = s at *
    subst e1
    split
    · rw [show 2*L*b + s = s + L*(2*b) by ring, Nat.add_mul_div_left _ _ hL, Nat.div_eq_of_lt (by assumption)]; ring
    · rw [show 2*L*b + s = (s - L) + L*(2*b+1) by have : s = s - L + L := by omega
                                                  nlinarith, Nat.add_mul_div_left _ _ hL, Nat.div_eq_of_lt (by omega)]
      ring
  rw [hdiv, show b * (2*L) = 2*L*b by ring]
  conv_rhs => rw [two_mul L, sum_range_add, ← two_mul L, ← sum_add_distrib]
  apply sum_congr rfl
  intro j hj
  obtain ⟨h1, h2⟩ := H j (mem_range.mp hj)
  rw [pow_add, hx]
  split
  · rw [add_zero, h1, show 2*L*b + (L + j) = 2*L*b + j + L by ring]; ring
  · rw [show 2*L*b + L + j = 2*L*b + j + L by ring, h2, show 2*L*b + (L + j) = 2*L*b + j + L by ring]; ring

theorem blk_one (a : ℕ → Zq) (i : ℕ) (x : Zq) : blk a 1 i x = a i := by simp [blk]
theorem blk_all (a : ℕ → Zq) (i : ℕ) (hi : i < 256) : blk a 256 i (root i) = NTT a i := by
  simp [blk, NTT, Nat.div_eq_of_lt hi]
theorem blk_smul (s : Zq) (a : ℕ → Zq) (n i : ℕ) (x : Zq) : blk (fun p => s * a p) n i x = s * blk a n i x := by
  unfold blk; rw [mul_sum]; exact sum_congr rfl fun j _ => by ring

/-- the twiddles used on the way up are the negated inverses of those used on the way down -/
theorem tw_inv : ∀ k < 8, ∀ c < 2^k, tw k c * -ζ^(brv8 (2^(k+1) - 1 - c)) = 1 := by
  have : ∀ k < 8, ∀ c < 2^k, (brv8 (2^k + c) + brv8 (2^(k+1) - 1 - c)) % 512 = 256 := by simp only [brv8_eq]; decide +kernel
  intro k hk c hc
  unfold tw
  rw [mul_neg, ← pow_add, zeta_mod, this k hk c hc, zeta_256, neg_neg]

/-! ## Inversion -/

theorem root_ne (i : ℕ) : root i ≠ 0 := pow_ne_zero _ (by unfold ζ; decide +kernel)
theorem root_256 (i : ℕ) : root i ^ 256 = -1 := by
  unfold root
  rw [← pow_mul, mul_comm, pow_mul, zeta_256, pow_succ, pow_mul]; norm_num

theorem ord : orderOf ζ = 512 := by
  have := orderOf_eq_prime_pow (p := 2) (n := 8) (x := ζ)
    (by rw [show 2^8 = 256 by norm_num, zeta_256]; decide +kernel) (by norm_num [zeta_512])
  rw [this]; norm_num

theorem root_inj {i j : ℕ} (hi : i < 256) (hj : j < 256) (h : root i = root j) : i = j := by
  have bi := brv_lt i hi
  have bj := brv_lt j hj
  have := pow_injOn_Iio_orderOf (x := ζ) (by rw [ord]; simp; omega) (by rw [ord]; simp; omega) h
  rw [← brv_inv i hi, ← brv_inv j hj, show brv8 i = brv8 j by omega]

/-- `NTT` undoes `invNTT` -/
theorem NTT_invNTT (v : ℕ → Zq) (i : ℕ) (hi : i < 256) : NTT (invNTT v) i = v i := by
  have key : ∀ l < 256, ∑ j ∈ range 256, (root l)⁻¹ ^ j * root i ^ j = if l = i then 256 else 0 := by
    intro l hl
    simp_rw [← mul_pow]
    split
    · rename_i h; subst h; simp [inv_mul_cancel₀ (root_ne l)]
    · rename_i h
      have h1 : (root l)⁻¹ * root i ≠ 1 := fun e => h (root_inj hl hi (by
        have := congrArg (root l * ·) e; simpa [mul_inv_cancel_left₀ (root_ne l)] using this.symm))
      rw [geom_sum_eq h1, mul_pow, inv_pow, root_256, root_256]; norm_num
  unfold NTT invNTT
  calc _ = 8347681 * ∑ l ∈ range 256, v l * ∑ j ∈ range 256, (root l)⁻¹ ^ j * root i ^ j := by
        simp_rw [mul_sum, sum_mul]; rw [sum_comm]
        exact sum_congr rfl fun l _ => sum_congr rfl fun j _ => by ring
    _ = 8347681 * (v i * 256) := by
        rw [sum_congr rfl fun l hl => by rw [key l (mem_range.mp hl)]]; simp [hi]
    _ = v i := by rw [mul_comm (v i), ← mul_assoc, show (8347681 * 256 : Zq) = 1 by decide +kernel, one_mul]

/-- the NTT determines the polynomial -/
theorem NTT_inj {f g : ℕ → Zq} (h : ∀ i < 256, NTT f i = NTT g i) : ∀ j < 256, f j = g j := by
  let p : Polynomial Zq := ∑ j ∈ range 256, Polynomial.C (f j - g j) * Polynomial.X ^ j
  have hc : ∀ j < 256, p.coeff j = f j - g j := by
    intro j hj
    simp only [p, Polynomial.finsetSum_coeff, Polynomial.coeff_C_mul, Polynomial.coeff_X_pow]
    simp [hj]
  have hp : p = 0 := by
    apply Polynomial.eq_zero_of_natDegree_lt_card_of_eval_eq_zero p (f := fun i : Fin 256 => root i)
    · intro i j h; exact Fin.ext (root_inj i.isLt j.isLt h)
    · intro i
      have := h i i.isLt
      unfold NTT at this
      simp [p, Polynomial.eval_finsetSum, sub_mul, this]
    · rw [Fintype.card_fin]
      exact lt_of_le_of_lt (Polynomial.natDegree_sum_le_of_forall_le _ _ (n := 255) fun j hj =>
        (Polynomial.natDegree_C_mul_X_pow_le _ _).trans (by have := mem_range.mp hj; omega)) (by norm_num)
  intro j hj
  have := hc j hj
  rw [hp, Polynomial.coeff_zero] at this
  exact sub_eq_zero.mp this.symm

/-- so a polynomial whose NTT is `v` is `invNTT v` -/
theorem eq_invNTT {f v : ℕ → Zq} (h : ∀ i < 256, NTT f i = v i) : ∀ j < 256, f j = invNTT v j :=
  NTT_inj fun i hi => (h i hi).trans (NTT_invNTT v i hi).symm

/-! ## Multiplication in Z_q[X]/(X^256 + 1) -/

/-- coefficient n of f·g -/
def mul (f g : ℕ → Zq) (n : ℕ) : Zq :=
  ∑ i ∈ range 256, if i ≤ n then f i * g (n - i) else -(f i * g (256 + n - i))

/-- the NTT turns that product into a pointwise one -/
theorem NTT_mul (f g : ℕ → Zq) (m : ℕ) : NTT (mul f g) m = NTT f m * NTT g m := by
  have hx := root_256 m
  unfold NTT mul
  generalize root m = x at *
  simp_rw [sum_mul]
  rw [sum_comm]
  apply sum_congr rfl
  intro i hi
  obtain ⟨a, ha⟩ : ∃ a, 256 = i + a := ⟨256 - i, by have := mem_range.mp hi; omega⟩
  have e1 : ∑ n ∈ range 256, (if i ≤ n then f i * g (n - i) else -(f i * g (256 + n - i))) * x^n
      = ∑ n ∈ range i, -(f i * g (a + n)) * x^n + ∑ m ∈ range a, f i * g m * x^(i+m) := by
    rw [ha, sum_range_add]
    refine congrArg₂ _ (sum_congr rfl fun n hn => ?_) (sum_congr rfl fun m _ => ?_)
    · have := mem_range.mp hn; rw [ite_eq_right (by omega), show i + a + n - i = a + n by omega]
    · rw [ite_eq_left (by omega), show i + m - i = m by omega]
  rw [e1, ha, add_comm i a, sum_range_add, mul_add, mul_sum, mul_sum, add_comm]
  refine congrArg₂ _ (sum_congr rfl fun m _ => by rw [pow_add]; ring) (sum_congr rfl fun n _ => ?_)
  have : x^i * x^(a+n) = -x^n := by rw [← pow_add, ← add_assoc, ← ha, pow_add, hx]; ring
  calc _ = f i * g (a+n) * -x^n := by ring
    _ = _ := by rw [← this]; ring

theorem NTT_add (f g : ℕ → Zq) (m : ℕ) : NTT (fun n => f n + g n) m = NTT f m + NTT g m := by
  unfold NTT; rw [← sum_add_distrib]; exact sum_congr rfl fun _ _ => by ring
theorem NTT_sub (f g : ℕ → Zq) (m : ℕ) : NTT (fun n => f n - g n) m = NTT f m - NTT g m := by
  unfold NTT; rw [← sum_sub_distrib]; exact sum_congr rfl fun _ _ => by ring
theorem NTT_sum {l : ℕ} (f : ℕ → ℕ → Zq) (m : ℕ) :
    NTT (fun n => ∑ j ∈ range l, f j n) m = ∑ j ∈ range l, NTT (f j) m := by
  unfold NTT; simp_rw [sum_mul]; exact sum_comm
theorem NTT_congr {f g : ℕ → Zq} (h : ∀ j < 256, f j = g j) (m : ℕ) : NTT f m = NTT g m :=
  sum_congr rfl fun j hj => by rw [h j (mem_range.mp hj)]
theorem invNTT_congr {v v' : ℕ → Zq} (h : ∀ i < 256, v i = v' i) (n : ℕ) : invNTT v n = invNTT v' n :=
  congrArg (8347681 * ·) (sum_congr rfl fun i hi => by rw [h i (mem_range.mp hi)])
end Spec
