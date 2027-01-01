module
public import Fips204.Lib.Partial
public import Fips204.Math.Run
/-!
# Code and algorithm compute the same thing

`Sim Q m g`: the code `m` and the algorithm `g`, either of which may never end, agree. If the algorithm returns, so does
the code; if the code returns, so does the algorithm; `Q` relates the two results; and the code never panics.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

structure Sim {α γ : Type} (Q : α → γ → Prop) (m : Result α) (g : Run γ) : Prop where
  total : ∀ {n c}, g n = some c → m ⦃ r => Q r c ⦄
  part : WP.dspec m fun r => ∃ c, g.Returns c ∧ Q r c

namespace Sim
variable {α β γ δ σ τ : Type} {Q : α → γ → Prop}

/-- both return -/
theorem ret {r : α} {c : γ} (h : Q r c) : Sim Q (ok r) (pure c) where
  total e := by obtain rfl := Run.pure_some.mp e; exact (WP.spec_ok _).mpr h
  part := (WP.dspec_ok _).mpr ⟨c, ⟨0, rfl⟩, h⟩

/-- the code does not panic -/
theorem safe {m : Result α} {g : Run γ} (h : Sim Q m g) (e : Error) : m ≠ fail e := by
  rintro rfl; exact (WP.dspec_fail e).mp h.part
/-- where the algorithm does not end, the code does not end -/
theorem endless {m : Result α} {g : Run γ} (h : Sim Q m g) (n : ∀ c, ¬ g.Returns c) : m = div := by
  rcases outcomes m with ⟨v, e⟩ | ⟨x, e⟩ | e
  · obtain ⟨c, hc, -⟩ := dspec_of h.part e; exact (n c hc).elim
  · exact (h.safe x e).elim
  · exact e
/-- with equal results, the code does what the algorithm does -/
theorem does {m : Result α} {g : Run α} (h : Sim (· = ·) m g) : Does m g :=
  ⟨fun b ⟨n, e⟩ => by obtain ⟨_, e', rfl⟩ := ex_ok (h.total e); exact e', h.endless⟩

/-- code that always returns, against a value -/
theorem det {m : Result α} {c : γ} (h : m ⦃ r => Q r c ⦄) : Sim Q m (pure c) where
  total e := by obtain rfl := Run.pure_some.mp e; exact h
  part := WP.dspec_mono (WP.spec_dspec _ _ _ h) fun _ h => ⟨c, ⟨0, rfl⟩, h⟩
/-- keep the fact that the algorithm returned the value -/
theorem keep {m : Result α} {g : Run γ} (h : Sim Q m g) : Sim (fun r c => Q r c ∧ g.Returns c) m g where
  total e := WP.spec_mono (h.total e) fun _ h' => ⟨h', _, e⟩
  part := WP.dspec_mono h.part fun _ ⟨c, h1, h2⟩ => ⟨c, h1, h2, h1⟩
/-- a weaker relation -/
theorem weaken {m : Result α} {g : Run γ} {Q' : α → γ → Prop} (h : Sim Q m g) (hQ : ∀ r c, Q r c → Q' r c) : Sim Q' m g where
  total e := WP.spec_mono (h.total e) fun _ h' => hQ _ _ h'
  part := WP.dspec_mono h.part fun _ ⟨c, h1, h2⟩ => ⟨c, h1, hQ _ _ h2⟩

/-- a step of the code that the algorithm does not have -/
theorem step {m : Result β} {k : β → Result α} {g : Run γ} {p : β → Prop} (h : m ⦃ r => p r ⦄)
    (hk : ∀ r, p r → Sim Q (k r) g) : Sim Q (Std.bind m k) g where
  total e := WP.spec_bind h fun r hr => (hk r hr).total e
  part := WP.dspec_bind (WP.spec_dspec _ _ _ h) fun r hr => (hk r hr).part

/-- one step of each -/
theorem bind {m : Result α} {k : α → Result β} {g : Run γ} {g' : γ → Run δ} {Q' : β → δ → Prop} (hg : g.Mono)
    (hg' : ∀ c, (g' c).Mono) (h : Sim Q m g) (hk : ∀ r c, Q r c → Sim Q' (k r) (g' c)) :
    Sim Q' (Std.bind m k) (g >>= g') where
  total e := by
    obtain ⟨c, e1, e2⟩ := Run.bind_some.mp e
    exact WP.spec_bind (h.total e1) fun r hr => (hk r c hr).total e2
  part := by
    refine WP.dspec_bind h.part ?_
    rintro r ⟨c, ⟨n1, e1⟩, hr⟩
    refine WP.dspec_mono (hk r c hr).part ?_
    rintro b ⟨d, ⟨n2, e2⟩, hb⟩
    exact ⟨d, ⟨max n1 n2, Run.bind_some.mpr ⟨c, hg (le_max_left _ _) e1, hg' c (le_max_right _ _) e2⟩⟩, hb⟩

/-- code that follows, with no counterpart in the algorithm -/
theorem after {m : Result α} {k : α → Result β} {g : Run γ} {Q' : β → γ → Prop} (h : Sim Q m g)
    (hk : ∀ r c, Q r c → k r ⦃ r' => Q' r' c ⦄) : Sim Q' (Std.bind m k) g where
  total e := WP.spec_bind (h.total e) fun r hr => hk r _ hr
  part := WP.dspec_bind h.part fun r ⟨c, hc, hr⟩ => WP.dspec_mono (WP.spec_dspec _ _ _ (hk r c hr)) fun _ h' => ⟨c, hc, h'⟩

/-- the algorithm's result put in another form -/
theorem map {m : Result α} {g : Run γ} {Q' : α → δ → Prop} (f : γ → δ) (h : Sim Q m g) (hf : ∀ r c, Q r c → Q' r (f c)) :
    Sim Q' m (g >>= fun c => pure (f c)) where
  total e := by
    obtain ⟨c, e1, e2⟩ := Run.bind_some.mp e
    obtain rfl := Run.pure_some.mp e2
    exact WP.spec_mono (h.total e1) fun r hr => hf r c hr
  part := WP.dspec_mono h.part fun r ⟨c, ⟨n, e⟩, hr⟩ => ⟨f c, ⟨n, Run.bind_some.mpr ⟨c, e, rfl⟩⟩, hf r c hr⟩

/-- both go on, in related states, or both end, with related results -/
def Round (R : α → σ → Prop) (Q : β → γ → Prop) : ControlFlow α β → σ ⊕ γ → Prop
  | .cont x, .inl s => R x s
  | .done y, .inr r => Q y r
  | _, _ => False

/-- one loop of each, round by round -/
theorem loop {body : α → Result (ControlFlow α β)} {step : σ → Run (σ ⊕ γ)} (R : α → σ → Prop) {Q : β → γ → Prop}
    (hm : ∀ s, (step s).Mono) (h : ∀ x s, R x s → Sim (Round R Q) (body x) (step s)) {x : α} {s : σ} (h0 : R x s) :
    Sim Q (Std.loop body x) (Run.loop step s) where
  total {n c} e := by
    have H : ∀ m x s, R x s → rounds (fun s => step s n) m s = some c → Std.loop body x ⦃ y => Q y c ⦄ := by
      intro m
      induction m with
      | zero => intro x s _ e; simp [rounds] at e
      | succ m ih =>
        intro x s hx e
        unfold rounds at e
        cases e' : step s n with
        | none => simp [e'] at e
        | some t =>
          rw [e'] at e
          rw [Std.loop]
          refine WP.spec_bind ((h x s hx).total e') fun r hr => ?_
          cases r <;> cases t <;> simp only [Round] at hr
          · exact ih _ _ hr e
          · obtain rfl := Option.some_inj.mp e; exact (WP.spec_ok _).mpr hr
    exact H n x s h0 e
  part := by
    refine loop_dspec body (fun x => ∃ s', R x s' ∧ ∀ c, (Run.loop step s').Returns c → (Run.loop step s).Returns c) _ ?_
      x ⟨s, h0, fun _ e => e⟩
    rintro x ⟨s', hx, hs⟩
    refine WP.dspec_mono (h x s' hx).part ?_
    rintro r ⟨t, ⟨n1, e1⟩, hr⟩
    cases r <;> cases t <;> simp only [Round] at hr
    · refine ⟨_, hr, fun c ⟨n2, e2⟩ => hs c ⟨max n1 n2 + 1, ?_⟩⟩
      show rounds _ (max n1 n2 + 1) s' = some c
      unfold rounds
      rw [hm s' (by omega : n1 ≤ max n1 n2 + 1) e1]
      exact Run.mono_rounds hm (by omega) (by omega) e2
    · refine ⟨_, hs _ ⟨n1 + 1, ?_⟩, hr⟩
      show rounds _ (n1 + 1) s' = _
      unfold rounds
      rw [hm s' (by omega : n1 ≤ n1 + 1) e1]

theorem via {m : Result α} {v : α} {k : α → Result β} {g : Run γ} {Q : β → γ → Prop} (e : m = ok v) (h : Sim Q (k v) g) :
    Sim Q (Std.bind m k) g := by rw [e, bind_ok]; exact h

/-- the same for `Sim` -/
macro_rules | `(tactic| runs $h with $x $hx) => `(tactic|
  (have h := $h
   repeat ((with_reducible replace h := spec_bind_inv h); obtain ⟨_, e, h⟩ := h; refine Sim.via e ?_; clear e)
   refine Sim.step h ?_; clear h; rintro $x $hx))

/-- A `for` loop where pass i makes entry i of a list. `at_ i` is the iterator before pass i. `I v l`: the state once the entries `l` are made. -/
theorem passes {ι β : Type} {Q : α → List γ → Prop} {N : Std.Usize} (at_ : Std.Usize → ι) {v0 : β} {g : ℕ → Run γ}
    {body : ι × β → Result (ControlFlow (ι × β) α)} (hg : ∀ i, (g i).Mono) (I : β → List γ → Prop) {k : ℕ} (hk : N.val = k) (h0 : I v0 [])
    (hs : ∀ (i j : Std.Usize) v l, i.val < N.val → j.val = i.val + 1 → l.length = i.val → I v l →
      Sim (fun r c => ∃ v', r = .cont (at_ j, v') ∧ I v' (l ++ [c])) (body (at_ i, v)) (g i.val))
    (he : ∀ v l, l.length = N.val → I v l → body (at_ N, v) ⦃ r => ∃ y, r = .done y ∧ Q y l ⦄) :
    Sim Q (Std.loop body (at_ 0#usize, v0)) ((List.range k).mapM g) := by
  subst hk
  have next (i : Std.Usize) (hi : i.val < N.val) : ∃ j : Std.Usize, j.val = i.val + 1 :=
    ⟨UScalar.ofNatCore (i.val + 1) (by have := N.hBounds; omega), by simp⟩
  constructor
  · intro n l e
    obtain ⟨hl, e⟩ := Run.mapM_range e
    apply iterate (fun m p => ∃ i : Std.Usize, i.val = m ∧ p.1 = at_ i ∧ I p.2 (l.take m)) (Nat.zero_le N.val) ⟨0#usize, rfl, rfl, by simpa using h0⟩
    · rintro _ ⟨_, v⟩ _ hi ⟨i, rfl, rfl, h⟩
      obtain ⟨j, hj⟩ := next i hi
      apply WP.spec_mono ((hs i j v _ hi hj (by simp; omega) h).total (e i.val (by omega)))
      rintro _ ⟨v', rfl, h'⟩
      exact ⟨j, hj, rfl, by rwa [List.take_append_getElem (by omega)] at h'⟩
    · rintro ⟨_, v⟩ ⟨i, hi, rfl, h⟩
      obtain rfl : i = N := UScalar.eq_of_val_eq hi
      rw [List.take_of_length_le (by omega)] at h
      apply WP.spec_mono (he v l hl h)
      rintro _ ⟨y, rfl, h'⟩; exact h'
  · refine loop_dspec body (fun p => ∃ (i : Std.Usize) (l : List γ), p.1 = at_ i ∧ i.val ≤ N.val ∧ l.length = i.val ∧
      ((List.range i.val).mapM g).Returns l ∧ I p.2 l) _ ?_ _ ⟨0#usize, [], rfl, Nat.zero_le _, rfl, ⟨0, rfl⟩, h0⟩
    rintro ⟨_, v⟩ ⟨i, l, rfl, hi, hl, e, h⟩
    rcases Nat.lt_or_eq_of_le hi with hi | hi
    · obtain ⟨j, hj⟩ := next i hi
      refine WP.dspec_mono (hs i j v l hi hj hl h).part ?_
      rintro _ ⟨c, e', v', rfl, h'⟩
      exact ⟨j, _, rfl, by omega, by simp; omega, by rw [hj]; exact Run.mapM_snoc hg e e', h'⟩
    · obtain rfl : i = N := UScalar.eq_of_val_eq hi
      refine WP.dspec_mono (WP.spec_dspec _ _ _ (he v l hl h)) ?_
      rintro _ ⟨y, rfl, h'⟩; exact ⟨l, e, h'⟩

/-- what holds of every entry of a list, after one more -/
theorem entries_snoc {l : List γ} {c : γ} {P : ℕ → γ → Prop} :
    (∀ i d, (l ++ [c])[i]? = some d → P i d) ↔ (∀ i d, l[i]? = some d → P i d) ∧ P l.length c := by
  constructor
  · refine fun h => ⟨fun i d hd => h i d ?_, h _ c (by simp)⟩
    rwa [List.getElem?_append_left (List.getElem?_eq_some_iff.mp hd).1]
  · rintro ⟨h1, h2⟩ i d hd
    rcases Nat.lt_trichotomy i l.length with h | rfl | h
    · exact h1 i d (by rwa [List.getElem?_append_left h] at hd)
    · obtain rfl : c = d := by simpa using hd
      exact h2
    · simp [show ¬ i < l.length by omega, show i - l.length ≠ 0 by omega, List.getElem?_append] at hd

/-- `v[i] = y`, where the entries before i hold what the list `l` says -/
theorem set_snoc {T : Type} [Inhabited T] {N : Std.Usize} {v : Std.Array T N} {l : List γ} {c : γ} 
    {P : ℕ → T → γ → Prop} {i : Std.Usize} (hi : i.val < N.val)
    (hl : l.length = i.val) {y : T} (h : ∀ m d, l[m]? = some d → P m v⟦m⟧ d) (hy : P i.val y c) :
    ∀ m d, (l ++ [c])[m]? = some d → P m (v.set i y)⟦m⟧ d := by
  refine entries_snoc.mpr ⟨fun m d hd => ?_, by rw [hl, nth_set v i y hi, ite_eq_left rfl]; exact hy⟩
  rw [nth_set v i y hi, ite_eq_right (by have := (List.getElem?_eq_some_iff.mp hd).1; omega)]
  exact h m d hd

/-- `for i in 0..N { v[i] = … }`, against a list; as `for_each` -/
theorem fills {T : Type} [Inhabited T] {N : Std.Usize} {v0 : Std.Array T N} {g : ℕ → Run γ} {body : core.ops.range.Range Std.Usize × Std.Array T N →
      Result (ControlFlow (core.ops.range.Range Std.Usize × Std.Array T N) (Std.Array T N))} (hg : ∀ i, (g i).Mono) (P : ℕ → T → γ → Prop)
    {k : ℕ} (hk : N.val = k)
    (hs : ∀ (i j : Std.Usize) v, i.val < N.val → j.val = i.val + 1 →
      Sim (fun r c => ∃ y, r = .cont (rangeAt N j, v.set i y) ∧ P i.val y c) (body (rangeAt N i, v)) (g i.val))
    (he : ∀ v, body (rangeAt N N, v) = ok (.done v)) :
    Sim (fun r l => l.length = k ∧ ∀ i (hi : i < l.length), P i r⟦i⟧ l[i]) (Std.loop body (rangeAt N 0#usize, v0)) ((List.range k).mapM g) := by
  subst hk
  refine passes (rangeAt N) hg (fun v l => ∀ i c, l[i]? = some c → P i v⟦i⟧ c) rfl (fun _ _ h => by simp at h)
    (fun i j v l hi hj hl h => (hs i j v hi hj).weaken ?_) fun v l hl h => ?_
  · rintro _ c ⟨y, rfl, hy⟩; exact ⟨_, rfl, set_snoc hi hl h hy⟩
  · rw [he v]
    exact (WP.spec_ok _).mpr ⟨v, rfl, hl, fun i hi => h i _ (List.getElem?_eq_getElem hi)⟩

/-- `for (i, x) in a.iter_mut().enumerate()`, where pass i writes entry i, against a list; as `for_enum` -/
theorem writes {T : Type} [Inhabited T] {N : Std.Usize} (a : Std.Array T N) {g : ℕ → Run γ}
    {body : Enum T × (Enum T → Enum T) → Result (ControlFlow (Enum T × (Enum T → Enum T)) α)} (out : α → Enum T) (hg : ∀ i, (g i).Mono)
    (P : T → γ → Prop) {k : ℕ} (hk : N.val = k)
    (hs : ∀ (i j : Std.Usize) back, i.val < N.val → j.val = i.val + 1 → Sim (fun r c => ∃ y,
      r = .cont (enumAt a j, fun e => back { e with iter := write i.val y e.iter }) ∧ P y c) (body (enumAt a i, back)) (g i.val))
    (he : ∀ back, body (enumAt a N, back) ⦃ r => ∃ y, r = .done y ∧ out y = back (enumAt a N) ⦄) :
    Sim (fun r l => l.length = k ∧ ∀ i (hi : i < l.length), P (written a (out r).iter)⟦i⟧ l[i])
      (Std.loop body (enumAt a 0#usize, fun e => e)) ((List.range k).mapM g) := by
  subst hk
  refine passes (enumAt a) hg (fun back l => Wrote N.val (·.iter) l.length (fun i y => ∃ c, l[i]? = some c ∧ P y c) back) rfl
    (fun e he => ⟨he, fun j hj => by simp at hj, fun _ _ => rfl⟩) (fun i j back l hi hj hl h => (hs i j back hi hj).weaken ?_) fun back l hl h => ?_
  · rintro _ c ⟨y, rfl, hy⟩
    refine ⟨_, rfl, ?_⟩
    rw [List.length_append, List.length_singleton]
    exact h.snoc (by omega) y (fun e => by rw [hl]) (fun m hm x ⟨c, h1, h2⟩ => ⟨c, by rwa [List.getElem?_append_left hm], h2⟩) ⟨c, by simp, hy⟩
  · apply WP.spec_mono (he back)
    rintro _ ⟨y, rfl, e⟩
    rw [hl] at h
    refine ⟨y, rfl, hl, fun i hi => ?_⟩
    obtain ⟨c, h1, h2⟩ := h.written (i := enumAt a N) rfl i (by omega)
    obtain ⟨_, rfl⟩ := List.getElem?_eq_some_iff.mp h1
    rw [e]; exact h2
end Sim
end fips204
