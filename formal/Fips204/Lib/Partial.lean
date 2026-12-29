module
public import Fips204.Lib.Data
/-!
# Facts about code that may not return

The samplers loop until a hash stream has produced enough acceptable values, and nothing is assumed about hash
output, so they cannot be shown to end. `rets m p` says: if `m` returns a value, the value satisfies `p`.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
open Aeneas.Data.Coinductive
namespace fips204
unseal Result

/-- effects are all acceptable: only values that are actually returned matter -/
@[reducible] def anyWP : EffectWP RustEffect where
  State := Unit
  wp _ _ _ := True
instance : EffectWP.Monotonic anyWP where
  wp_monotonic _ := id
instance : EffectWP.Conjunctive anyWP where
  wp_conj := by intros; trivial

/-- if `m` returns a value, the value satisfies `p`; this says nothing when `m` fails or never ends -/
def rets {α : Type} (m : Result α) (p : α → Prop) : Prop := DWLP anyWP m (fun v _ => p v) ()

theorem rets_ok {α : Type} {p : α → Prop} (x : α) : rets (ok x) p ↔ p x := DWLP.ret_iff
theorem rets_mono {α : Type} {p p' : α → Prop} {m : Result α} (h : rets m p) (hp : ∀ x, p x → p' x) : rets m p' :=
  DWLP.mono h (fun v _ => hp v)
theorem rets_bind {α β : Type} {m : Result α} {k : α → Result β} {p : α → Prop} {p' : β → Prop}
    (h : rets m p) (hk : ∀ x, p x → rets (k x) p') : rets (Std.bind m k) p' :=
  DWLP.bind h (fun v _ hv => hk v hv)
theorem rets_true {α : Type} (m : Result α) : rets m (fun _ => True) := by
  refine DWLP.greatest (θ := anyWP) (Q := fun _ _ => True) (X := fun _ _ => True) ?_ m () trivial
  intro m s _
  refine ITree.cases (motive := fun m => FunctionalWP True anyWP (fun _ _ => True) (fun _ _ => True) m s) ?_ ?_ ?_ m
  · intro r
    change FunctionalWP True anyWP (fun _ _ => True) (fun _ _ => True) (ITree.ret r) s
    rw [FunctionalWP.ret]; trivial
  all_goals first
    | (rw [FunctionalWP.div]; trivial)
    | (intro e k; rw [FunctionalWP.vis]; trivial)
theorem rets_of {α : Type} {m : Result α} {p : α → Prop} {v : α} (h : rets m p) (e : m = ok v) : p v := by
  rw [e] at h; exact (rets_ok v).mp h
theorem rets_adm {α : Type} (p : α → Prop) : Lean.Order.admissible (fun m : Result α => rets m p) :=
  DWLP.admissible anyWP _ ()

/-- loop rule: if every iteration that returns keeps `inv` or ends in `post`, then a loop that returns
    ends in `post` -/
theorem loop_rets {α β : Type} (body : α → Result (ControlFlow α β)) (inv : α → Prop) (post : β → Prop)
    (h : ∀ x, inv x → rets (body x) (fun r => match r with | .done y => post y | .cont x' => inv x')) :
    ∀ x, inv x → rets (loop body x) post := by
  have H : ∀ x, rets (loop body x) (fun y => inv x → post y) := by
    apply loop.fixpoint_induct (body := body) (motive := fun lp => ∀ x, rets (lp x) (fun y => inv x → post y))
    · apply Lean.Order.admissible_pi
      intro x
      exact Lean.Order.admissible_apply (fun _ m => rets m (fun y => inv x → post y)) x (rets_adm _)
    · intro lp ih x
      by_cases hx : inv x
      · apply rets_bind (h x hx)
        intro r hr
        cases r with
        | cont x' => exact rets_mono (ih x') (fun y hy _ => hy hr)
        | done y => exact (rets_ok y).mpr (fun _ => hr)
      · apply rets_bind (rets_true _)
        intro r _
        cases r with
        | cont x' => exact rets_mono (ih x') (fun y _ hy => absurd hy hx)
        | done y => exact (rets_ok y).mpr (fun hy => absurd hy hx)
  intro x hx
  exact rets_mono (H x) (fun y hy => hy hx)

/-- a total specification is also a partial one -/
theorem rets_of_spec {α : Type} {m : Result α} {p : α → Prop} (h : m ⦃ v => p v ⦄) : rets m p := by
  revert h
  refine Result.cases (motive := fun m => (m ⦃ v => p v ⦄) → rets m p) m ?_ ?_ ?_
  · intro v h; exact (rets_ok v).mpr ((WP.spec_ok v).mp h)
  · intro e k h; exact absurd h (by simp)
  · intro h; exact absurd h (by simp)
end fips204
