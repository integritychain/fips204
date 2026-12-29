module
public import Fips204.Spec
/-!
# Algorithms that may not end

More rounds never change a result (`Mono`), and an invariant of a loop's rounds holds of its result (`inv_loop`).
-/
@[expose] public section
namespace Spec
namespace Run
variable {α β σ γ : Type}

/-- a result stays when more rounds are allowed -/
def Mono (m : Run α) : Prop := ∀ ⦃n k a⦄, n ≤ k → m n = some a → m k = some a

theorem bind_some {m : Run α} {f : α → Run β} {n : ℕ} {b : β} : (m >>= f) n = some b ↔ ∃ a, m n = some a ∧ f a n = some b :=
  Option.bind_eq_some_iff
theorem pure_some {a b : α} {n : ℕ} : (pure a : Run α) n = some b ↔ a = b := by
  show some a = some b ↔ _; simp

theorem mono_pure (a : α) : Mono (pure a : Run α) := fun _ _ _ _ h => h
theorem mono_bind {m : Run α} {f : α → Run β} (h : Mono m) (hf : ∀ a, Mono (f a)) : Mono (m >>= f) := fun _ _ _ hk e => by
  obtain ⟨a, e1, e2⟩ := bind_some.mp e
  exact bind_some.mpr ⟨a, h hk e1, hf a hk e2⟩
theorem mono_ite {c : Prop} {_ : Decidable c} {m m' : Run α} (h : Mono m) (h' : Mono m') : Mono (if c then m else m') := by
  split <;> assumption

theorem mono_rounds {step : σ → Run (σ ⊕ γ)} (h : ∀ s, Mono (step s)) {n k : ℕ} (hk : n ≤ k) {a : γ} :
    ∀ {m m' s}, m ≤ m' → rounds (fun s => step s n) m s = some a → rounds (fun s => step s k) m' s = some a := by
  intro m
  induction m with
  | zero => intro m' s _ e; simp [rounds] at e
  | succ m ih =>
    intro m' s hm e
    obtain ⟨m', rfl⟩ : ∃ x, m' = x + 1 := ⟨m' - 1, by omega⟩
    unfold rounds at e ⊢
    cases e' : step s n with
    | none => simp [e'] at e
    | some t =>
      rw [e'] at e; rw [h s hk e']
      cases t with
      | inl s' => exact ih (by omega) e
      | inr r => exact e
theorem mono_loop {step : σ → Run (σ ⊕ γ)} (h : ∀ s, Mono (step s)) (s : σ) : Mono (loop step s) :=
  fun _ _ _ hk e => mono_rounds h hk hk e

theorem mono_mapM {f : α → Run β} (h : ∀ a, Mono (f a)) : ∀ l : List α, Mono (l.mapM f)
  | [] => by rw [List.mapM_nil]; exact mono_pure _
  | a :: l => by
    rw [List.mapM_cons]
    exact mono_bind (h a) fun _ => mono_bind (mono_mapM h l) fun _ => mono_pure _

/-- what `mapM` returns, entry by entry -/
theorem mapM_range {f : ℕ → Run β} {n : ℕ} : ∀ {k : ℕ} {l : List β}, (List.range k).mapM f n = some l →
    l.length = k ∧ ∀ i (h : i < l.length), f i n = some l[i] := by
  intro k
  induction k with
  | zero => intro l e; rw [List.range_zero, List.mapM_nil] at e; obtain rfl := pure_some.mp e; simp
  | succ k ih =>
    intro l e
    rw [List.range_succ, List.mapM_append] at e
    obtain ⟨l1, e1, e⟩ := bind_some.mp e
    obtain ⟨l2, e2, e⟩ := bind_some.mp e
    rw [List.mapM_cons, List.mapM_nil] at e2
    obtain ⟨x, e3, e2⟩ := bind_some.mp e2
    obtain ⟨_, e4, e2⟩ := bind_some.mp e2
    obtain rfl := pure_some.mp e4; obtain rfl := pure_some.mp e2; obtain rfl := pure_some.mp e
    obtain ⟨h1, h2⟩ := ih e1
    refine ⟨by simp [h1], fun i hi => ?_⟩
    by_cases h : i < l1.length
    · rw [List.getElem_append_left h]; exact h2 i h
    · obtain rfl : i = l1.length := by simp at hi; omega
      simp [h1, e3]

/-- one more entry -/
theorem mapM_snoc {f : ℕ → Run β} (h : ∀ i, Mono (f i)) {k : ℕ} {l : List β} {b : β} (hl : ((List.range k).mapM f).Returns l)
    (hb : (f k).Returns b) : ((List.range (k+1)).mapM f).Returns (l ++ [b]) := by
  obtain ⟨n1, e1⟩ := hl; obtain ⟨n2, e2⟩ := hb
  refine ⟨max n1 n2, ?_⟩
  rw [List.range_succ, List.mapM_append]
  refine bind_some.mpr ⟨_, mono_mapM h _ (le_max_left _ _) e1, bind_some.mpr ⟨[b], ?_, rfl⟩⟩
  rw [List.mapM_cons, List.mapM_nil]
  exact bind_some.mpr ⟨_, h k (le_max_right _ _) e2, bind_some.mpr ⟨[], rfl, rfl⟩⟩

/-- two steps that do not depend on each other can be swapped -/
theorem comm {m : Run α} {m' : Run β} {f : α → β → Run γ} :
    (do let a ← m; let b ← m'; f a b) = (do let b ← m'; let a ← m; f a b) := by
  funext n
  show (m n).bind (fun a => (m' n).bind fun b => f a b n) = (m' n).bind fun b => (m n).bind fun a => f a b n
  cases m n <;> cases m' n <;> rfl

/-- two results of one algorithm are equal -/
theorem unique {m : Run α} (h : Mono m) {a b : α} (ha : m.Returns a) (hb : m.Returns b) : a = b := by
  obtain ⟨n, ha⟩ := ha; obtain ⟨k, hb⟩ := hb
  exact Option.some_inj.mp ((h (le_max_left n k) ha).symm.trans (h (le_max_right n k) hb))

/-- an invariant of the rounds holds of the result -/
theorem inv_loop {step : σ → Run (σ ⊕ γ)} (I : σ → Prop) (P : γ → Prop)
    (h : ∀ s n t, I s → step s n = some t → match t with | .inl s' => I s' | .inr r => P r)
    {s : σ} (h0 : I s) {r : γ} (e : (loop step s).Returns r) : P r := by
  obtain ⟨n, e⟩ := e
  have H : ∀ m s, I s → rounds (fun s => step s n) m s = some r → P r := by
    intro m
    induction m with
    | zero => intro s _ e; simp [rounds] at e
    | succ m ih =>
      intro s hs e
      unfold rounds at e
      cases e' : step s n with
      | none => simp [e'] at e
      | some t =>
        rw [e'] at e
        have := h s n t hs e'
        cases t with
        | inl s' => exact ih s' this e
        | inr x => obtain rfl := Option.some_inj.mp e; exact this
  exact H n s h0 e
end Run
end Spec
