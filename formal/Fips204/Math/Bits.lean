module
public import Fips204.Spec
public import Mathlib.Tactic.Ring
public import Mathlib.Tactic.NormNum
public import Mathlib.Tactic.Positivity
/-!
# Byte strings as numbers
-/
@[expose] public section
namespace Spec
open Finset

/-- every entry is a byte -/
def Bytes (b : List ℕ) : Prop := ∀ x ∈ b, x < 256

theorem num_byte : ∀ (b : List ℕ), Bytes b → ∀ k, num b / 2^(8*k) % 256 = b.getD k 0
  | [], _, k => by simp [num]
  | x :: t, h, 0 => by have := h x (by simp); simp [num]; omega
  | x :: t, h, k+1 => by
      have hx := h x (by simp)
      have e : num (x :: t) / 256 = num t := by simp only [num, List.foldr_cons]; omega
      rw [show 2^(8*(k+1)) = 256 * 2^(8*k) by rw [Nat.mul_succ, pow_add]; ring, ← Nat.div_div_eq_div_mul, e,
        num_byte t (fun y hy => h y (by simp [hy])) k]
      simp

/-- **BytesToBits** (Algorithm 13): bit p of the number is bit p mod 8 of byte ⌊p/8⌋ -/
theorem num_testBit (b : List ℕ) (h : Bytes b) (p : ℕ) :
    (num b).testBit p = (b.getD (p/8) 0).testBit (p%8) := by
  rw [← num_byte b h, show 256 = 2^8 by norm_num, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow,
    show p % 8 + 8 * (p/8) = p by omega]
  simp [Nat.mod_lt p (show 0 < 8 by norm_num)]

/-- taking one more byte into account -/
theorem num_succ (b : List ℕ) (h : Bytes b) (k : ℕ) :
    num b % 2^(8*(k+1)) = num b % 2^(8*k) + 2^(8*k) * b.getD k 0 := by
  rw [show 2^(8*(k+1)) = 2^(8*k) * 256 by rw [Nat.mul_succ, pow_add]; norm_num, Nat.mod_mul, num_byte b h]

/-- group i of c bits does not depend on bits at or above m ≥ c(i+1) -/
theorem group_mod {X m c i : ℕ} (h : c*i + c ≤ m) : X % 2^m / 2^(c*i) % 2^c = X / 2^(c*i) % 2^c := by
  apply Nat.eq_of_testBit_eq
  intro b
  simp only [Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow]
  by_cases hb : b < c
  · simp [hb, show b + c*i < m by omega]
  · simp [hb]

/-- n groups of c bits, as a number -/
def groups (c : ℕ) (f : ℕ → ℕ) (n : ℕ) : ℕ := ∑ i ∈ range n, 2^(c*i) * f i

theorem groups_succ (c : ℕ) (f : ℕ → ℕ) (n : ℕ) : groups c f (n+1) = groups c f n + 2^(c*n) * f n :=
  sum_range_succ _ _

theorem groups_lt {c : ℕ} {f : ℕ → ℕ} {n : ℕ} (hf : ∀ i < n, f i < 2^c) : groups c f n < 2^(c*n) := by
  induction n with
  | zero => simp [groups]
  | succ n ih =>
    have h1 := Nat.mul_le_mul_left (2^(c*n)) (hf n (by omega))
    have := ih fun i hi => hf i (by omega)
    rw [groups_succ, Nat.mul_succ c, pow_add]
    rw [Nat.succ_eq_add_one, Nat.mul_add] at h1
    omega

theorem getD_pack (c : ℕ) (f : ℕ → ℕ) (j : ℕ) (hj : j < 32*c) :
    (pack c f).getD j 0 = groups c f 256 / 2^(8*j) % 256 := by
  simp [pack, groups, List.getD, hj]

theorem rows_congr {k : ℕ} {f g : ℕ → List ℕ} (h : ∀ i < k, f i = g i) : (List.range k).flatMap f = (List.range k).flatMap g :=
  List.flatMap_congr fun i hi => h i (List.mem_range.mp hi)
theorem pack_congr {c : ℕ} {f g : ℕ → ℕ} (h : ∀ i < 256, f i = g i) : pack c f = pack c g := by
  unfold pack; rw [sum_congr rfl fun i hi => by rw [h i (mem_range.mp hi)]]

/-- a string is a packing when every byte is -/
theorem eq_pack {c : ℕ} {f : ℕ → ℕ} {b : List ℕ} (hl : b.length = 32*c)
    (h : ∀ j < 32*c, b.getD j 0 = groups c f 256 / 2^(8*j) % 256) : b = pack c f := by
  apply List.ext_getElem (by simp [pack, hl])
  intro j h1 h2
  have := (h j (by omega)).trans (getD_pack c f j (by omega)).symm
  simpa [List.getD, h1, h2] using this

/-- BitUnpack returns integers in (b − 2^c, b] -/
theorem bitUnpack_range (c : ℕ) (b : ℤ) (v : List ℕ) (i : ℕ) : b - 2^c < BitUnpack c b v i ∧ BitUnpack c b v i ≤ b := by
  have := Nat.mod_lt (num v / 2^(c*i)) (show 0 < 2^c by positivity)
  have : ((2^c : ℕ) : ℤ) = 2^c := by push_cast; rfl
  unfold BitUnpack field; constructor <;> omega

/-- **Unpacking undoes packing** -/
theorem field_pack {c : ℕ} {f : ℕ → ℕ} (hf : ∀ i < 256, f i < 2^c) (i : ℕ) (hi : i < 256) :
    field c (pack c f) i = f i := by
  have hb : Bytes (pack c f) := by intro x hx; simp only [pack, List.mem_map] at hx; obtain ⟨_, _, rfl⟩ := hx; omega
  have hN := groups_lt hf
  have e : num (pack c f) = groups c f 256 := by
    apply Nat.eq_of_testBit_eq
    intro p
    rw [num_testBit _ hb]
    by_cases hp : p < c * 256
    · rw [getD_pack c f _ (by omega), show 256 = 2^8 by norm_num, Nat.testBit_mod_two_pow, Nat.testBit_div_two_pow,
        show p % 8 + 8 * (p/8) = p by omega]
      simp [Nat.mod_lt p (show 0 < 8 by norm_num)]
    · rw [show (pack c f).getD (p/8) 0 = 0 by simp [pack, List.getD, show ¬ p/8 < 32*c by omega], Nat.zero_testBit,
        Nat.testBit_lt_two_pow (lt_of_lt_of_le hN (Nat.pow_le_pow_right (by norm_num) (by omega)))]
  have key : ∀ n, i < n → n ≤ 256 → groups c f n / 2^(c*i) % 2^c = f i := by
    intro n hn hn2
    induction n with
    | zero => omega
    | succ n ih =>
      rw [groups_succ]
      by_cases h : i = n
      · subst h
        rw [Nat.add_mul_div_left _ _ (by positivity), Nat.div_eq_of_lt (groups_lt fun k hk => hf k (by omega)),
          Nat.zero_add, Nat.mod_eq_of_lt (hf i hi)]
      · have hm : c*i + c ≤ c*n := by rw [← Nat.mul_succ]; exact Nat.mul_le_mul_left c (by omega)
        rw [← group_mod hm, Nat.add_mul_mod_self_left, group_mod hm]
        exact ih (by omega) (by omega)
  unfold field; rw [e]; exact key 256 hi (le_refl _)
end Spec
