module
public import Fips204.Lib.Data
/-!
# Using the assumptions about SHAKE

`IsShake` and `IsShakeWiped`, from `Claim.lean`, for reading into an array.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec (first)

theorem join_one (m : Slice Std.U8) : join (Array.to_slice (Array.make 1#usize [m])) = bytes m.val := by simp [join, Array.to_slice]

/-- reading into an array -/
theorem Reads.array {X : Type} {read : X → Slice Std.U8 → Result (X × Slice Std.U8)} {S : List ℕ → ℕ → ℕ}
    {At : X → List ℕ → ℕ → Prop} (h : Reads read S At) {x : X} {m : List ℕ} {n : ℕ} (hx : At x m n) {N : Std.Usize}
    (a : Std.Array Std.U8 N) : read x (Array.to_slice a) ⦃ r => At r.1 m (n + N.val) ∧
      bytes (Array.from_slice a r.2).val = (List.range N.val).map fun i => S m (n + i) ⦄ := by
  have hl : (Array.to_slice a).val.length = N.val := by simp [Array.to_slice]
  apply WP.spec_mono (h x m n (Array.to_slice a) hx)
  rintro r ⟨h1, h2⟩
  rw [hl] at h1 h2
  have := congrArg List.length h2
  rw [bytes_length, List.length_map, List.length_range] at this
  rw [Array.from_slice_val _ _ this]
  exact ⟨h1, h2⟩

/-- entry i of an array whose bytes are known -/
theorem byte_of {N : Std.Usize} {a : Std.Array Std.U8 N} {f : ℕ → ℕ} (h : bytes a.val = (List.range N.val).map f) (i : ℕ)
    (hi : i < N.val) : (a⟦i⟧).val = f i := by
  have := congrArg (·[i]?) h
  simp only [bytes, List.getElem?_map] at this
  unfold nth
  rw [getElem!_pos _ _ (by simpa using hi)]
  simpa [hi] using this

/-! ## Hashing into an array -/

/-- `h256_xof(parts).read(&mut a)` -/
theorem IsShake.read_first {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) (parts : Slice (Slice Std.U8)) {N : Std.Usize} (a : Std.Array Std.U8 N) :
    (do let x ← hashing.h256_xof parts; (read_in% ml_dsa.mu) x (Array.to_slice a)) ⦃ r =>
      bytes (Array.from_slice a r.2).val = first N.val (H (join parts)) ⦄ := by
  obtain ⟨At, h1, -, h2⟩ := hS.shake256
  apply WP.spec_bind (h1 parts)
  intro x hx
  exact WP.spec_mono (h2.array hx a) fun r h => by rw [h.2]; simp [first]

/-- `shake256_wiped(parts, &mut a)` -/
theorem IsShakeWiped.first {H : List ℕ → ℕ → ℕ} (hW : IsShakeWiped H) (parts : Slice (Slice Std.U8)) {N : Std.Usize} (a : Std.Array Std.U8 N) :
    hashing.shake256_wiped parts (Array.to_slice a) ⦃ r => bytes (Array.from_slice a r).val = Spec.first N.val (H (join parts)) ⦄ := by
  have hl : (Array.to_slice a).val.length = N.val := by simp
  obtain ⟨_, _, B⟩ := hW
  apply WP.spec_mono (B.wiped parts _)
  intro r hr
  rw [hl] at hr
  rw [Array.from_slice_val _ _ (by have := congrArg List.length hr; simpa [bytes] using this), hr]; rfl
end fips204
