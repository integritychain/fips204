module
public import Fips204.Math.Bits
public import Fips204.Math.Ntt
public import Fips204.Math.Round
public import Mathlib.Tactic.LinearCombination
/-!
# Honest signatures verify

Entirely about the standard: no code. `honest_accepts` says that a signature made as Algorithm 7 makes it, and
that passed the signer's own checks (`Signed`), satisfies `Verify`.
-/
@[expose] public section
namespace Spec
open Finset

theorem w1Encode_congr {p : Params} {f g : ℕ → ℕ → ℤ} (h : ∀ i < p.k, ∀ n < 256, f i n = g i n) :
    w1Encode p f = w1Encode p g := by
  unfold w1Encode
  exact rows_congr fun i hi => pack_congr fun n hn => by rw [h i hi n hn]

theorem w1Encode_length (p : Params) (f : ℕ → ℕ → ℤ) : (w1Encode p f).length = p.k * (32 * wbits p) := by
  simp [w1Encode, pack, List.length_flatMap]

variable {p : Params} {A a : ℕ → ℕ → ℕ → Zq} {c : ℕ → ℤ}

/-- **w'_Approx = A·z − c·t1·2^d** in Z_q[X]/(X^256 + 1), where `a` is the matrix whose NTT is `A` -/
theorem wApprox_ring (hA : ∀ i < p.k, ∀ j < p.l, ∀ m < 256, A i j m = NTT (a i j) m) (t1 z : ℕ → ℕ → ℤ)
    (i : ℕ) (hi : i < p.k) (n : ℕ) (hn : n < 256) :
    wApprox p A c t1 z i n = ((∑ j ∈ range p.l, mul (a i j) (fun n => z j n) n
      - mul (fun n => c n) (fun n => t1 i n * 2^13) n).val : ℤ) := by
  unfold wApprox
  refine congrArg (fun x : Zq => (x.val : ℤ)) (eq_invNTT (f := fun n => ∑ j ∈ range p.l, mul (a i j) (fun n => z j n) n
    - mul (fun n => c n) (fun n => t1 i n * 2^13) n) (fun m hm => ?_) n hn).symm
  refine (NTT_sub _ _ m).trans (congrArg₂ (· - ·) ((NTT_sum _ m).trans (sum_congr rfl fun j hj => ?_)) (NTT_mul _ _ m))
  rw [NTT_mul, hA i hi j (mem_range.mp hj) m hm]

/-- **The key identity.** If z = y + c·s1 and A·s1 + s2 = T + t0, then A·z − c·T = A·y − c·s2 + c·t0. -/
theorem approx_identity {l : ℕ} {P y s1 z : ℕ → ℕ → Zq} {c s2 T t0 : ℕ → Zq}
    (hz : ∀ j < l, ∀ n < 256, z j n = y j n + mul c (s1 j) n)
    (hk : ∀ n < 256, ∑ j ∈ range l, mul (P j) (s1 j) n + s2 n = T n + t0 n) (n : ℕ) (hn : n < 256) :
    ∑ j ∈ range l, mul (P j) (z j) n - mul c T n = ∑ j ∈ range l, mul (P j) (y j) n - mul c s2 n + mul c t0 n := by
  refine NTT_inj (f := fun n => ∑ j ∈ range l, mul (P j) (z j) n - mul c T n)
    (g := fun n => ∑ j ∈ range l, mul (P j) (y j) n - mul c s2 n + mul c t0 n) (fun m _ => ?_) n hn
  rw [NTT_sub, NTT_sum, NTT_mul, NTT_add (fun n => ∑ j ∈ range l, mul (P j) (y j) n - mul c s2 n), NTT_sub,
    NTT_sum, NTT_mul, NTT_mul]
  have e1 : ∀ j ∈ range l, NTT (mul (P j) (z j)) m =
      NTT (mul (P j) (y j)) m + NTT c m * (NTT (P j) m * NTT (s1 j) m) := fun j hj => by
    rw [NTT_mul, NTT_mul, NTT_congr (hz j (mem_range.mp hj)), NTT_add, NTT_mul]; ring
  have e2 := NTT_congr hk m
  rw [NTT_add, NTT_add, NTT_sum] at e2
  simp only [NTT_mul] at e2
  rw [sum_congr rfl e1, sum_add_distrib, ← mul_sum]
  linear_combination NTT c m * e2

/-- The signature was made as Algorithm 7 makes it and passed the signer's own checks. `a` is the matrix whose NTT
    is Â; `y`, `s1`, `s2`, `t0` are the signer's mask and secret key; w = a·y. -/
structure Signed (p : Params) (H : List ℕ → List ℕ) (A a : ℕ → ℕ → ℕ → Zq) (c : ℕ → ℤ) (pk μ sig : List ℕ)
    (y s1 s2 t0 w : ℕ → ℕ → Zq) : Prop where
  matrix : ∀ i < p.k, ∀ j < p.l, ∀ m < 256, A i j m = NTT (a i j) m
  /-- the key: a·s1 + s2 = t1·2^d + t0 -/
  key : ∀ i < p.k, ∀ n < 256, ∑ j ∈ range p.l, mul (a i j) (s1 j) n + s2 i n = pkT1 pk i n * 2^13 + t0 i n
  commit : ∀ i n, w i n = ∑ j ∈ range p.l, mul (a i j) (y j) n
  /-- c̃ = H(µ ‖ w1Encode(HighBits(w))) -/
  hash : sigC p sig = H (μ ++ w1Encode p fun i n => HighBits p.γ2 (w i n).val)
  /-- z = y + c·s1 -/
  z : ∀ j < p.l, ∀ n < 256, (sigZ p sig j n : Zq) = y j n + mul (fun n => c n) (s1 j) n
  /-- h = MakeHint(−c·t0, w − c·s2 + c·t0), well encoded -/
  hintOk : HintOk p.k p.ω (sigY p sig)
  hint : ∀ i < p.k, ∀ n < 256, hint p.ω (sigY p sig) i n = MakeHint p.γ2 (-srep (mul (fun n => c n) (t0 i) n))
    (w i n - mul (fun n => c n) (s2 i) n + mul (fun n => c n) (t0 i) n).val
  /-- the rejection checks, and the bound β = τ·η on c·s2 -/
  small : ∀ i < p.k, ∀ n < 256, |srep (mul (fun n => c n) (s2 i) n)| ≤ p.β
  zNorm : ∀ j < p.l, ∀ n < 256, |sigZ p sig j n| < p.γ1 - p.β
  r0Norm : ∀ i < p.k, ∀ n < 256, |LowBits p.γ2 (w i n - mul (fun n => c n) (s2 i) n).val| < p.γ2 - p.β
  t0Norm : ∀ i < p.k, ∀ n < 256, |srep (mul (fun n => c n) (t0 i) n)| ≤ p.γ2

/-- **Honest signatures verify.** -/
theorem honest_accepts (hp : p.Approved) {H : List ℕ → List ℕ} {pk μ sig : List ℕ} {y s1 s2 t0 w : ℕ → ℕ → Zq}
    (h : Signed p H A a c pk μ sig y s1 s2 t0 w) : Verify p H A c pk μ sig := by
  have hG : IsG p.γ2 := by rcases hp with rfl | rfl | rfl <;> simp [IsG, mldsa44, mldsa65, mldsa87]
  refine ⟨h.hintOk, h.zNorm, h.hash.trans (congrArg H (congrArg (μ ++ ·) (w1Encode_congr fun i hi n hn => ?_)))⟩
  unfold w1'
  rw [wApprox_ring h.matrix _ _ i hi n hn, h.hint i hi n hn, approx_identity h.z (h.key i hi) n hn, ← h.commit]
  exact (recover hG _ _ _ _ (h.small i hi n hn) (h.r0Norm i hi n hn) (h.t0Norm i hi n hn)).symm
end Spec
