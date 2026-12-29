module
public import Fips204.Lib.Data
/-!
# Facts about code that may not return

The samplers loop until a hash stream has produced enough acceptable values, and nothing is assumed about hash
output, so they cannot be shown to end. `dspec m p` of Aeneas says: `m` does not fail, and if it returns a value, the value satisfies `p`.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow WP
namespace fips204

theorem dspec_of {α : Type} {m : Result α} {p : α → Prop} {v : α} (h : dspec m p) (e : m = ok v) : p v := by
  rw [e] at h; exact (dspec_ok v).mp h

/-- loop rule: if no iteration fails, and each one that returns keeps `inv` or ends in `post`, then the loop does not fail,
    and if it returns, it ends in `post` -/
theorem loop_dspec {α β : Type} (body : α → Result (ControlFlow α β)) (inv : α → Prop) (post : β → Prop)
    (h : ∀ x, inv x → dspec (body x) (fun r => match r with | .done y => post y | .cont x' => inv x')) :
    ∀ x, inv x → dspec (loop body x) post := by
  apply loop.fixpoint_induct (body := body) (motive := fun lp => ∀ x, inv x → dspec (lp x) post)
  · exact Lean.Order.admissible_pi _ fun x => Lean.Order.admissible_pi _ fun _ => dspec_func_admissible x post
  · intro lp ih x hx
    refine dspec_bind (h x hx) fun r hr => ?_
    cases r with
    | cont x' => exact ih x' hr
    | done y => exact (dspec_ok y).mpr hr
end fips204
