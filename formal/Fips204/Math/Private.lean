module
public import Fips204.Math.Key
public import Fips204.Math.Ntt
public import Fips204.Math.Sample
/-!
# What belongs to a private key

Generated keys pass the crate's check of a private key (`PrivateKeyOk`), and the public key that belongs to one (`PublicOf`) is the generated one.
-/
@[expose] public section
namespace Spec
open Finset
variable {H G : List ℕ → ℕ → ℕ}

theorem power2round_range {t : ℤ} (h : 0 ≤ t ∧ t < q) : (0 ≤ (Power2Round t).1 ∧ (Power2Round t).1 ≤ 1023) ∧
    -2^12 < (Power2Round t).2 ∧ (Power2Round t).2 ≤ 2^12 := by
  unfold Power2Round modpm
  simp only
  rw [Int.emod_eq_of_lt h.1 h.2]
  norm_num
  split <;> omega

theorem keyT_range {p : Params} {A : ℕ → ℕ → ℕ → ℤ} {s1 s2 : ℕ → ℕ → ℤ} (k n : ℕ) :
    0 ≤ keyT p A s1 s2 k n ∧ keyT p A s1 s2 k n < q := by
  unfold keyT
  have := ZMod.val_lt (invNTT (fun m => ∑ j ∈ range p.l, (A k j m : Zq) * NTT (fun n => s1 j n) m) n + s2 k n : Zq)
  constructor <;> omega

theorem keyT_congr {p : Params} {A : ℕ → ℕ → ℕ → ℤ} {s1 s1' s2 s2' : ℕ → ℕ → ℤ} (h1 : ∀ j < p.l, ∀ n < 256, s1 j n = s1' j n) {k n : ℕ}
    (h2 : s2 k n = s2' k n) : keyT p A s1 s2 k n = keyT p A s1' s2' k n := by
  unfold keyT
  rw [h2]
  refine congrArg (fun y : Zq => (y.val : ℤ)) (congrArg (· + _) (invNTT_congr (fun m _ => ?_) n))
  exact sum_congr rfl fun j hj => by rw [NTT_congr (fun n hn => by rw [h1 j (mem_range.mp hj) n hn]) m]

/-- entry k of t depends on row k of the matrix only -/
theorem keyT_row {p : Params} {A A' : ℕ → ℕ → ℕ → ℤ} {s1 s2 : ℕ → ℕ → ℤ} {k : ℕ} (h : ∀ j < p.l, A k j = A' k j) :
    keyT p A s1 s2 k = keyT p A' s1 s2 k := by
  funext n; unfold keyT
  refine congrArg (fun y : Zq => (y.val : ℤ)) (congrArg (· + _) (invNTT_congr (fun m _ => ?_) n))
  exact sum_congr rfl fun j hj => by rw [h j (mem_range.mp hj)]

theorem t1_range {p : Params} {A : ℕ → ℕ → ℕ → ℤ} {s1 s2 : ℕ → ℕ → ℤ} (k n : ℕ) : 0 ≤ keyT1 p A s1 s2 k n ∧ keyT1 p A s1 s2 k n ≤ 1023 :=
  (power2round_range (keyT_range k n)).1
theorem t0_range {p : Params} {A : ℕ → ℕ → ℕ → ℤ} {s1 s2 : ℕ → ℕ → ℤ} (k n : ℕ) : -2^12 < keyT0 p A s1 s2 k n ∧ keyT0 p A s1 s2 k n ≤ 2^12 :=
  (power2round_range (keyT_range k n)).2

/-- The parts of a generated private key agree, and the public key that belongs to it is the generated one. -/
theorem generated_agree {p : Params} (hp : p.Approved) {ξ pk sk : List ℕ} (h : (KeyGen_internal p H G ξ).Returns (pk, sk)) :
    ∃ A, (ExpandA p G (skRho sk)).Returns A ∧ skPublic p A sk = pk ∧ InRange p sk ∧ Agree p H A sk := by
  obtain ⟨n, e⟩ := h
  unfold KeyGen_internal at e
  have hsl : (first 128 (H (ξ ++ [p.k, p.l]))).length = 128 := by simp [first]
  generalize first 128 (H (ξ ++ [p.k, p.l])) = hs at hsl e
  obtain ⟨A, e1, e⟩ := Run.bind_some.mp e
  obtain ⟨⟨s1, s2⟩, e2, e⟩ := Run.bind_some.mp e
  have e := Prod.mk.inj (Run.pure_some.mp e)
  have epk : pkEncode p (hs.take 32) (keyT1 p A s1 s2) = pk := e.1
  have esk : skEncode p (hs.take 32) (hs.drop 96) (first 64 (H (pkEncode p (hs.take 32) (keyT1 p A s1 s2)))) s1 s2 (keyT0 p A s1 s2) = sk := e.2
  clear e
  obtain ⟨b1, b2⟩ := expandS_range ⟨n, e2⟩
  simp only at b1 b2
  have lr : (hs.take 32).length = 32 := by rw [List.length_take]; omega
  have lc : (hs.drop 96).length = 32 := by rw [List.length_drop]; omega
  have hR : SkRange p s1 s2 (keyT0 p A s1 s2) := ⟨fun i hi n _ => b1 i hi n, fun i hi n _ => b2 i hi n,
    fun i _ n _ => t0_range i n⟩
  have c := sk_decode_encode lr lc (tr := first 64 (H (pkEncode p (hs.take 32) (keyT1 p A s1 s2))))
    (by simp [first]) s1 s2 (keyT0 p A s1 s2) hp hR
  rw [esk, epk] at c
  obtain ⟨c1, c2, c3, c4, c5, c6⟩ := c
  have ek (i : ℕ) (hi : i < p.k) (n : ℕ) (hn : n < 256) := keyT_congr (A := A) (k := i) (n := n) c4 (c5 i hi n hn)
  have e3 : skPublic p A sk = pk := by
    unfold skPublic
    rw [c1, ← epk]
    exact pkEncode_congr fun i hi n hn => by unfold skT1 keyT1; rw [ek i hi n hn]
  refine ⟨A, by rw [c1]; exact ⟨n, e1⟩, e3, ⟨fun i hi n hn => ?_, fun i hi n hn => ?_⟩, fun i hi n hn => ?_, by rw [c3, e3]⟩
  · rw [c4 i hi n hn]; exact b1 i hi n
  · rw [c5 i hi n hn]; exact b2 i hi n
  · rw [c6 i hi n hn]
    unfold skT0 keyT0; rw [ek i hi n hn]

/-- so a generated private key is accepted when it is loaded -/
theorem generated_ok {p : Params} (hp : p.Approved) {ξ pk sk : List ℕ} (h : (KeyGen_internal p H G ξ).Returns (pk, sk)) :
    (PrivateKeyOk p H G sk).Returns true := by
  obtain ⟨A, ⟨n, e⟩, -, h1, h2⟩ := generated_agree hp h
  refine ⟨n, ?_⟩
  unfold PrivateKeyOk
  rw [ite_eq_right (not_not.mpr h1)]
  exact Run.bind_some.mpr ⟨A, e, Run.pure_some.mpr (decide_eq_true h2)⟩
end Spec
