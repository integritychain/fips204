module
public import Fips204.Code.Keys
public import Fips204.Code.SignParts
/-!
# Signing

`sign_internal_sim`: for the three approved parameter sets, `sign_internal` is Algorithm 7 with a limit of 821 rounds.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
attribute [local irreducible] ml_dsa.challenge_times ntt.ntt_into ntt.inv_ntt_into  -- a call is compared by its arguments: a wrong one is an error at once
open Spec Finset
variable {H G : List ℕ → ℕ → ℕ}

/-! ## The number of 1s in the hint -/

/-- `row.iter().sum()`, for 256 items that are 0 or 1 -/
theorem row_sum (h : Poly) (f : ℕ → ℤ) (hf : ∀ n < 256, co h n = f n) (h01 : ∀ n, 0 ≤ f n ∧ f n ≤ 1) :
    I32.Insts.CoreIterTraitsAccumSumSharedAI32.sum (core.iter.traits.iterator.IteratorSliceIter Std.I32) ⟨Array.to_slice h, 0⟩
      ⦃ r => r.val = ∑ n ∈ range 256, f n ⦄ := by
  have hl : (Array.to_slice h).val.length = 256 := by simp
  unfold I32.Insts.CoreIterTraitsAccumSumSharedAI32.sum
  apply WP.spec_bind (consume (fun k => (⟨Array.to_slice h, k⟩ : core.slice.iter.Iter Std.I32)) _ (slice_next _) (slice_end _)
    (fun k (s : Std.I32) => s.val = ∑ n ∈ range k, f n ∧ 0 ≤ s.val ∧ s.val ≤ k) (post := fun s : Std.I32 => s.val = ∑ n ∈ range 256, f n)
    (by simp) ?_ fun s hs => by rw [hl] at hs; exact hs.1)
  · rintro ⟨r, _⟩ h; exact (WP.spec_ok _).mpr h
  · rintro k s hk ⟨h1, h2, h3⟩
    rw [hl] at hk
    have e : ((Array.to_slice h).val[k]!).val = f k := by rw [Array.val_to_slice]; exact hf k hk
    have := h01 k
    step as ⟨s', hs⟩
    exact ⟨by rw [hs, e, h1, sum_range_succ], by omega, by push_cast; omega⟩

/-- `h.iter().fold(0, |n, h_i| n + h_i.0.iter().sum())`: the number of 1s in the hint -/
theorem weight {K L LD SIG W1 : Std.Usize} (hK : K.val ≤ 8) (h : Std.Array Poly K) (f : ℕ → ℕ → ℤ)
    (hf : ∀ i < K.val, ∀ n < 256, co h⟦i⟧ n = f i n) (h01 : ∀ i n, 0 ≤ f i n ∧ f i n ≤ 1) :
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIteratorSharedAT.fold
      (ml_dsa.sign_internal.closure_2.Insts.CoreOpsFunctionFnMutPairI32Shared3RI32 false K L LD SIG W1) ⟨Array.to_slice h, 0⟩ 0#i32 ()
      ⦃ r => r.val = ∑ i ∈ range K.val, ∑ n ∈ range 256, f i n ⦄ := by
  have hl : (Array.to_slice h).val.length = K.val := by simp
  apply WP.spec_mono (fold_slice (T := Poly) (Array.to_slice h) (fun k (s : Std.I32) => s.val = ∑ i ∈ range k, ∑ n ∈ range 256, f i n ∧ 0 ≤ s.val ∧ s.val ≤ 256 * k)
    (by simp) ?_) fun r hr => by rw [hl] at hr; exact hr.1
  rintro k s hk ⟨h1, h2, h3⟩
  rw [hl] at hk
  have b0 : 0 ≤ ∑ n ∈ range 256, f k n := sum_nonneg fun n _ => (h01 k n).1
  have b1 : ∑ n ∈ range 256, f k n ≤ 256 := (sum_le_sum fun n _ => (h01 k n).2).trans (by simp)
  unfold ml_dsa.sign_internal.closure_2.Insts.CoreOpsFunctionFnMutPairI32Shared3RI32
    ml_dsa.sign_internal.closure_2.Insts.CoreOpsFunctionFnMutPairI32Shared3RI32.call_mut
  simp only [uncurry_apply_pair, lift, bind_ok, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.sum.default]
  rw [show (Array.to_slice h).val[k]! = h⟦k⟧ by rw [Array.val_to_slice]; rfl]
  apply WP.spec_bind (row_sum h⟦k⟧ (f k) (hf k hk) (h01 k))
  intro r hr
  step as ⟨s', hs⟩
  exact ⟨by rw [hs, hr, h1, sum_range_succ _ k], by omega, by push_cast; omega⟩

/-! ## The arithmetic of one round -/

section
variable {K L LD SIG W1 : Std.Usize}

/-- step 13: w1 = HighBits(w) -/
theorem w1_closure (γ2 : Std.I32) (hG : fips204.G γ2) (w : Std.Array Poly K) (hw : ∀ k < K.val, Canon w⟦k⟧) :
    core.array.from_fn K (ml_dsa.sign_internal.closure.Insts.CoreOpsFunctionFnMutTupleUsizeR false K L LD SIG W1) (γ2, w)
      ⦃ r => ∀ k < K.val, ∀ n < 256, co r⟦k⟧ n = HighBits γ2.val (co w⟦k⟧ n) ∧ 0 ≤ co r⟦k⟧ n ∧ co r⟦k⟧ n < (q-1)/(2*γ2.val) ⦄ :=
  build2 (inst := ml_dsa.sign_internal.closure.Insts.CoreOpsFunctionFnMutTupleUsizeR false K L LD SIG W1)
    (inst' := ml_dsa.sign_internal.closure.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32 false K L LD SIG W1)
    (fun k => (γ2, w, k)) (fun k n x => x = HighBits γ2.val (co w⟦k⟧ n) ∧ 0 ≤ x ∧ x < (q-1)/(2*γ2.val)) (fun _ => rfl)
    fun k hk n hn => by
    simp only [ml_dsa.sign_internal.closure.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
    have bw := hw _ hk _ hn
    have ew : (w⟦k.val⟧⟦n.val⟧).val = co w⟦k.val⟧ n.val := rfl
    rw [at_ w k hk, bind_ok, at256 _ n hn, bind_ok]
    apply WP.spec_bind (high_bits_spec γ2 _ hG (by omega) (by omega))
    intro x hx
    rw [ew] at hx
    exact (WP.spec_ok _).mpr ⟨hx, rfl⟩

/-- step 20: z = y + c·s1, in place of c·s1 -/
theorem z_loop (y cs1 : Std.Array Poly L) (hy : ∀ l < L.val, Bd 524288 y⟦l⟧) (hc : ∀ l < L.val, Canon cs1⟦l⟧) :
    ml_dsa.sign_internal_loop0_loop0 { start := 0#usize, «end» := L } y cs1 ⦃ r => ∀ l < L.val, ∀ n < 256,
      (-q < co r⟦l⟧ n ∧ co r⟦l⟧ n < q) ∧ cz r⟦l⟧ n = cz y⟦l⟧ n + cz cs1⟦l⟧ n ⦄ := by
  unfold ml_dsa.sign_internal_loop0_loop0
  refine for_each (fun l x z => ∀ n < 256, (-q < co z n ∧ co z n < q) ∧ cz z n = cz y⟦l⟧ n + cz x n)
    (fun l l' v hl hl' hv => ?_) (fun v => by pass ml_dsa.sign_internal_loop0_loop0.body)
  pass ml_dsa.sign_internal_loop0_loop0.body
  rw [get_mut_ v l hl, bind_ok, hv]
  tidy
  unfold ml_dsa.sign_internal_loop0_loop0_loop0
  apply WP.spec_bind (for_enum cs1⟦l.val⟧ (fun n x z => (-q < z.val ∧ z.val < q) ∧ (z.val : Zq) = cz y⟦l.val⟧ n + (x.val : Zq))
    (fun r => r.2 r.1) ?_ ?_)
  · rintro ⟨e, b⟩ h
    exact (WP.spec_ok _).mpr ⟨_, rfl, h⟩
  · intro n m back hn hm
    pass ml_dsa.sign_internal_loop0_loop0_loop0.body
    have b1 := hy _ hl _ hn
    have b2 := hc _ hl _ hn
    have e1 : (y⟦l.val⟧⟦n.val⟧).val = co y⟦l.val⟧ n.val := rfl
    change 0 ≤ (cs1⟦l.val⟧.val[n.val]!).val ∧ (cs1⟦l.val⟧.val[n.val]!).val < q at b2
    generalize cs1⟦l.val⟧.val[n.val]! = x at b2 ⊢
    rw [at_ y l hl, bind_ok, at256 _ n hn, bind_ok]
    simp only [lift, bind_ok]
    have e3 := wadd y⟦l.val⟧⟦n.val⟧ x (by omega) (by omega)
    apply WP.spec_bind (partial_reduce32_spec _ (by omega) (by omega))
    rintro z ⟨h1, h2, h3⟩
    refine (WP.spec_ok _).mpr ⟨z, rfl, ⟨h1, h2⟩, ?_⟩
    rw [zq_eq h3, e3, Int.cast_add]; rfl
  · intro back; pass ml_dsa.sign_internal_loop0_loop0_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- what step 21 leaves: x = w − c·s2, and r0, its low bits -/
def LowOf (γ2 : Std.I32) (w cs2 x r0 : Poly) (n : ℕ) : Prop :=
  ((-q < co x n ∧ co x n < q) ∧ cz x n = cz w n - cz cs2 n) ∧
  co r0 n = LowBits γ2.val ((cz w n - cz cs2 n).val : ℕ) ∧ -4190209 < co r0 n ∧ co r0 n ≤ 4190208

/-- step 21, for one row of w and of c·s2 -/
theorem r0_row (γ2 : Std.I32) (hG : fips204.G γ2) (w : Std.Array Poly K) (k : Std.Usize) (hk : k.val < K.val) (hw : Canon w⟦k.val⟧)
    (c : Poly) (hc : Canon c) :
    ml_dsa.sign_internal_loop0_loop1_loop0 (enumAt c 0#usize) (fun e => e) γ2 w k ⦃ r => (∀ j, j ≠ k.val → r.1⟦j⟧ = w⟦j⟧) ∧
      ∀ n < 256, LowOf γ2 w⟦k.val⟧ c r.1⟦k.val⟧ (written c (r.2.2 r.2.1).iter) n ⦄ := by
  unfold ml_dsa.sign_internal_loop0_loop1_loop0
  apply WP.spec_mono (for_enum_state c (fun s p => (p.1, p.2, s)) (fun m (v : Std.Array Poly K) => (∀ j, j ≠ k.val → v⟦j⟧ = w⟦j⟧) ∧
      (∀ n < m, (-q < co v⟦k.val⟧ n ∧ co v⟦k.val⟧ n < q) ∧ cz v⟦k.val⟧ n = cz w⟦k.val⟧ n - cz c n) ∧ ∀ n, m ≤ n → co v⟦k.val⟧ n = co w⟦k.val⟧ n)
    (fun n x z => z.val = LowBits γ2.val ((cz w⟦k.val⟧ n - (x.val : Zq)).val : ℕ) ∧ -4190209 < z.val ∧ z.val ≤ 4190208)
    (fun r => (∀ j, j ≠ k.val → r.1⟦j⟧ = w⟦j⟧) ∧ ∀ n < 256, (-q < co r.1⟦k.val⟧ n ∧ co r.1⟦k.val⟧ n < q) ∧
      cz r.1⟦k.val⟧ n = cz w⟦k.val⟧ n - cz c n) (fun r => r.2.2 r.2.1) ⟨fun _ _ => rfl, fun n hn => by omega, fun _ _ => rfl⟩ ?_ ?_)
  · rintro r ⟨⟨h1, h2⟩, h3⟩
    exact ⟨h1, fun n hn => ⟨h2 n hn, h3 n hn⟩⟩
  · rintro n m v back hn hm ⟨g1, g2, g3⟩
    pass ml_dsa.sign_internal_loop0_loop1_loop0.body
    have b1 := hw _ hn
    have b2 := hc _ hn
    have e1 : (v⟦k.val⟧⟦n.val⟧).val = co w⟦k.val⟧ n.val := g3 _ (le_refl _)
    have e2 : (c.val[n.val]!).val = co c n.val := rfl
    rw [at_ v k hk, bind_ok, at256 _ n hn, bind_ok]
    simp only [lift, bind_ok]
    have e3 := wsub v⟦k.val⟧⟦n.val⟧ c.val[n.val]! (by omega) (by omega)
    apply WP.spec_bind (partial_reduce32_spec _ (by omega) (by omega))
    rintro x ⟨h1, h2, h3⟩
    have hx : ((x.val : ℤ) : Zq) = cz w⟦k.val⟧ n.val - cz c n.val := by
      rw [zq_eq h3, e3, e1, e2, Int.cast_sub]; rfl
    rw [get_mut_ v k hk, bind_ok]
    simp only [uncurry_apply_pair]
    rw [put256 _ n x hn, bind_ok]
    have nk (j : ℕ) := nth_set v k (v⟦k.val⟧.set n x) hk j
    generalize v.set k (v⟦k.val⟧.set n x) = v' at nk ⊢
    have ek : v'⟦k.val⟧ = v⟦k.val⟧.set n x := by rw [nk, ite_eq_left rfl]
    have en (j : ℕ) := co_set v⟦k.val⟧ n x hn j
    rw [← ek] at en
    rw [at_ v' k hk, bind_ok, at256 _ n hn, bind_ok, show v'⟦k.val⟧⟦n.val⟧ = x by rw [ek, nth_set _ n x hn, ite_eq_left rfl]]
    apply WP.spec_bind (low_bits_spec γ2 x hG (by omega) (by omega))
    rintro z ⟨h4, h5⟩
    refine (WP.spec_ok _).mpr ⟨z, v', rfl, ⟨fun j hj => by rw [nk, ite_eq_right hj, g1 j hj], fun j hj => ?_, fun j hj => ?_⟩, ?_, h5⟩
    · by_cases e : j = n.val
      · subst e; unfold cz; rw [en, ite_eq_left rfl]; exact ⟨⟨h1, h2⟩, hx⟩
      · unfold cz; rw [en, ite_eq_right e]; exact g2 j (by omega)
    · rw [en, ite_eq_right (by omega)]; exact g3 j (by omega)
    · rw [h4, show cz w⟦k.val⟧ n.val - ((c.val[n.val]!).val : Zq) = ((x.val : ℤ) : Zq) from hx.symm, lowBits_val]
  · rintro v back ⟨g1, g2, -⟩
    pass ml_dsa.sign_internal_loop0_loop1_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl, g1, g2⟩

/-- step 21: w becomes w − c·s2, and its low bits r0 take the place of c·s2 -/
theorem r0_loop (γ2 : Std.I32) (hG : fips204.G γ2) (w cs2 : Std.Array Poly K) (hw : ∀ k < K.val, Canon w⟦k⟧) (hc : ∀ k < K.val, Canon cs2⟦k⟧) :
    ml_dsa.sign_internal_loop0_loop1 { start := 0#usize, «end» := K } γ2 w cs2 ⦃ r => ∀ k < K.val, ∀ n < 256,
      LowOf γ2 w⟦k⟧ cs2⟦k⟧ r.1⟦k⟧ r.2⟦k⟧ n ⦄ := by
  unfold ml_dsa.sign_internal_loop0_loop1
  apply for_range (fun k (s : Std.Array Poly K × Std.Array Poly K) => (∀ j < k, ∀ n < 256, LowOf γ2 w⟦j⟧ cs2⟦j⟧ s.1⟦j⟧ s.2⟦j⟧ n) ∧
    ∀ j, k ≤ j → s.1⟦j⟧ = w⟦j⟧ ∧ s.2⟦j⟧ = cs2⟦j⟧) (Nat.zero_le _) ⟨fun j hj => by simp at hj, fun _ _ => ⟨rfl, rfl⟩⟩
  · rintro k k' ⟨v, r⟩ _ hk hk' ⟨g1, g2⟩
    obtain ⟨ev, er⟩ := g2 k.val (le_refl _)
    simp only at ev er g1 g2
    pass ml_dsa.sign_internal_loop0_loop1.body
    rw [get_mut_ r k hk, bind_ok, er]
    tidy
    apply WP.spec_bind (r0_row γ2 hG v k hk (by rw [ev]; exact hw _ hk) _ (hc _ hk))
    rintro ⟨v', e, b⟩ ⟨h1, h2⟩
    simp only [uncurry_apply_pair] at h1 h2 ⊢
    generalize written _ (b e).iter = y at h2 ⊢
    rw [ev] at h2
    have nk (j : ℕ) := nth_set r k y hk j
    refine (WP.spec_ok _).mpr ⟨rfl, fun j hj n hn => ?_, fun j hj => ?_⟩
    · simp only
      rw [nk]
      by_cases e : j = k.val
      · subst e; rw [ite_eq_left rfl]; exact h2 n hn
      · rw [ite_eq_right e, h1 j e]; exact g1 j (by omega) n hn
    · simp only
      rw [nk, ite_eq_right (by omega), h1 j (by omega)]; exact g2 j (by omega)
  · rintro ⟨v, r⟩ ⟨g1, -⟩
    pass ml_dsa.sign_internal_loop0_loop1.body; exact (WP.spec_ok _).mpr g1

/-- step 26: h = MakeHint(−c·t0, w − c·s2 + c·t0), where x holds w − c·s2 -/
theorem h_closure (γ2 : Std.I32) (hG : fips204.G γ2) (ct0 x : Std.Array Poly K) (ht : ∀ k < K.val, Canon ct0⟦k⟧)
    (hx : ∀ k < K.val, ∀ n < 256, -q < co x⟦k⟧ n ∧ co x⟦k⟧ n < q) :
    core.array.from_fn K (ml_dsa.sign_internal.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeR false K L LD SIG W1) (γ2, ct0, x)
      ⦃ r => ∀ k < K.val, ∀ n < 256, co r⟦k⟧ n = MakeHint γ2.val ((-cz ct0⟦k⟧ n).val : ℕ) ((cz x⟦k⟧ n + cz ct0⟦k⟧ n).val : ℕ) ⦄ :=
  build2 (inst := ml_dsa.sign_internal.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeR false K L LD SIG W1)
    (inst' := ml_dsa.sign_internal.closure_1.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32 false K L LD SIG W1)
    (fun k => (γ2, ct0, k, x)) (fun k n y => y = MakeHint γ2.val ((-cz ct0⟦k⟧ n).val : ℕ) ((cz x⟦k⟧ n + cz ct0⟦k⟧ n).val : ℕ))
    (fun _ => rfl) fun k hk n hn => by
    simp only [ml_dsa.sign_internal.closure_1.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
    have b1 := hx _ hk _ hn
    have b3 := ht _ hk _ hn
    have e1 : (x⟦k.val⟧⟦n.val⟧).val = co x⟦k.val⟧ n.val := rfl
    have e3 : (ct0⟦k.val⟧⟦n.val⟧).val = co ct0⟦k.val⟧ n.val := rfl
    have hq := q_val
    rw [at_ ct0 k hk, bind_ok, at256 _ n hn, bind_ok, at_ x k hk]
    simp only [lift, bind_ok]
    rw [at256 _ n hn, bind_ok]
    have e4 := wsub Q ct0⟦k.val⟧⟦n.val⟧ (by rw [hq]; omega) (by rw [hq]; omega)
    rw [hq] at e4
    generalize core.num.I32.wrapping_sub Q ct0⟦k.val⟧⟦n.val⟧ = z at e4 ⊢
    have e6 := wadd x⟦k.val⟧⟦n.val⟧ ct0⟦k.val⟧⟦n.val⟧ (by omega) (by omega)
    generalize core.num.I32.wrapping_add x⟦k.val⟧⟦n.val⟧ ct0⟦k.val⟧⟦n.val⟧ = u at e6 ⊢
    apply WP.spec_bind (partial_reduce32_spec u (by omega) (by omega))
    rintro y ⟨h1, h2, h3⟩
    apply WP.spec_bind (make_hint_spec γ2 z y hG (by omega) (by omega) (by omega) (by omega))
    intro h hh
    refine (WP.spec_ok _).mpr ⟨?_, rfl⟩
    have f1 : -cz ct0⟦k.val⟧ n.val = ((z.val : ℤ) : Zq) := by
      rw [e4, Int.cast_sub, show ((8380417 : ℤ) : Zq) = 0 by decide +kernel, zero_sub]; rfl
    have f2 : cz x⟦k.val⟧ n.val + cz ct0⟦k.val⟧ n.val = ((y.val : ℤ) : Zq) := by
      rw [zq_eq h3, e6, Int.cast_add]; rfl
    rw [hh, f1, f2, makeHint_val]
end
/-! ## One round -/

theorem max_val : ml_dsa.MAX_SIGN_ATTEMPTS.val = 821 := by unfold ml_dsa.MAX_SIGN_ATTEMPTS; rfl

/-- the iterator `(0..).step_by(L).take(821)` over κ -/
abbrev Kappas := core.iter.adapters.take.Take (core.iter.adapters.step_by.StepBy (core.ops.range.RangeFrom Std.U16))
abbrev from16 := core.ops.range.RangeFrom.Insts.CoreIterTraitsIteratorIterator core.iter.range.StepU16
/-- where it stands before pass a -/
def KappaAt (L : Std.Usize) (a : ℕ) (it : Kappas) : Prop := it.iter.iter.start.val = a * L.val ∧ it.iter.step_by = L ∧ it.n.val + a = 821

theorem from16_next (s : Std.U16) (h : s.val + 1 ≤ 65535) : from16.next { start := s } ⦃ r => r.1 = some s ∧ r.2.start.val = s.val + 1 ⦄ := by
  show core.ops.range.RangeFrom.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepU16 { start := s } ⦃ r => _ ⦄
  unfold core.ops.range.RangeFrom.Insts.CoreIterTraitsIteratorIterator.next
  simp only [core.iter.range.StepU16, core.iter.range.UScalarStep, core.iter.range.UScalarStep.forward_checked]
  rw [dite_eq_left (by scalar_tac), bind_ok]
  exact (WP.spec_ok _).mpr ⟨rfl, by simp⟩

theorem from16_skip (m : ℕ) : ∀ s : Std.U16, s.val + m ≤ 65535 →
    core.iter.adapters.step_by.skipN from16 { start := s } m ⦃ r => r.start.val = s.val + m ⦄ := by
  induction m with
  | zero => intro s _; unfold core.iter.adapters.step_by.skipN; exact (WP.spec_ok _).mpr rfl
  | succ m ih =>
    intro s h
    unfold core.iter.adapters.step_by.skipN
    apply WP.spec_bind (from16_next s (by omega))
    rintro ⟨o, r⟩ ⟨rfl, hr⟩
    simp only at hr ⊢
    apply WP.spec_mono (ih r.start (by omega))
    intro r' h'; omega

/-- pass a has κ = a·L -/
theorem kappa_next {L : Std.Usize} (h0 : 0 < L.val) (hL : L.val ≤ 7) {a : ℕ} (ha : a < 821) {it : Kappas} (h : KappaAt L a it) :
    core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorStepBy from16) it ⦃ r =>
      ∃ κ : Std.U16, r.1 = some κ ∧ κ.val = a * L.val ∧ KappaAt L (a+1) r.2 ⦄ := by
  obtain ⟨⟨⟨s⟩, st⟩, n⟩ := it
  obtain ⟨h1, rfl, h3⟩ := h
  simp only at h1 h0 hL h3
  have b : a * st.val ≤ 820 * 7 := Nat.mul_le_mul (by omega) hL
  unfold core.iter.adapters.take.IteratorTake.next
  simp only
  rw [ite_eq_right (by omega)]
  step as ⟨n', hn'⟩
  simp only [core.iter.adapters.step_by.IteratorStepBy.next]
  rw [Std.bind_assoc]
  apply WP.spec_bind (from16_next s (by omega))
  rintro ⟨o, r⟩ ⟨rfl, hr⟩
  simp only [uncurry_apply_pair] at hr ⊢
  rw [Std.bind_assoc]
  apply WP.spec_bind (from16_skip (st.val - 1) r.start (by omega))
  intro r' hr'
  simp only [bind_ok, uncurry_apply_pair]
  exact (WP.spec_ok _).mpr ⟨s, rfl, h1, by simp only [add_mul]; omega, rfl, by simp only; omega⟩

/-- after 821 passes there is no more -/
theorem kappa_end {L : Std.Usize} {it : Kappas} (h : KappaAt L 821 it) :
    core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorStepBy from16) it = ok (none, it) := by
  unfold core.iter.adapters.take.IteratorTake.next
  rw [ite_eq_left (by have := h.2.2; omega)]

/-- what a pass through the loop leaves, against the result of a round; `it` is the iterator for the next pass -/
def Outcome (it : Kappas) {S : Std.Usize} : ControlFlow Kappas (core.result.Result (Std.Array Std.U8 S) Str) → Option (List ℕ) → Prop
  | .cont s, none => s = it
  | .done (.Ok σ), some σ' => bytes σ.val = σ'
  | _, _ => False

theorem attempt_sim (hS : IsShake H G) (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize}
    {β γ1 γ2 ω τ : Std.I32} (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) (mu : Std.Array Std.U8 64#usize)
    (rho : zeroize.Zeroizing (Std.Array Std.U8 64#usize)) {s1h : Std.Array Poly L} {s2h t0h : Std.Array Poly K} {s1 s2 t0 : ℕ → ℕ → ℤ}
    (h1 : ∀ i < L.val, Hat (s1 i) s1h⟦i⟧) (h2 : ∀ i < K.val, Hat (s2 i) s2h⟦i⟧) (h3 : ∀ i < K.val, Hat (t0 i) t0h⟦i⟧) (Ah : Std.Array (Std.Array Poly L) K) {A : ℕ → ℕ → ℕ → ℤ}
    (hA : ∀ k < p.k, ∀ j < p.l, co Ah⟦k⟧⟦j⟧ = A k j) (hr : ∀ k < p.k, ∀ j < p.l, ∀ n, 0 ≤ A k j n ∧ A k j n < q)
    {it it' : Kappas} {κ : Std.U16} (hit : core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorStepBy from16) it = ok (some κ, it'))
    (hκ : κ.val + p.l ≤ 65535) :
    Sim (Outcome it') (ml_dsa.sign_internal_loop0.body false LD SIG W1 β γ1 γ2 ω τ mu s1h s2h t0h Ah rho it)
      (Attempt p H A s1 s2 t0 (bytes mu.val) (bytes rho.val) κ.val) := by
  have ⟨nk, nl, _, _, nτ, nβ, _, nγ, nγ2⟩ := hp.bounds
  have hK := U.K
  have hL := U.L
  have hγ := U.γ1
  have hγ2 := U.γ2
  have hG := U.G hp
  rw [attempt_eq]
  unfold ml_dsa.sign_internal_loop0.body
  rw [hit, bind_ok]
  tidy
  simp only [Bool.false_eq_true, ite_false]
  -- steps 11 and 12
  refine Sim.step (expand_mask_spec hW hp hL hγ rho κ hκ _) fun y hy => ?_
  have yr (l n : ℕ) : -p.γ1 < ExpandMask p H (bytes rho.val) κ.val l n ∧ ExpandMask p H (bytes rho.val) κ.val l n ≤ p.γ1 := hp.z_range _ n
  generalize ExpandMask p H (bytes rho.val) κ.val = ys at hy yr ⊢
  have by1 : ∀ l < L.val, Bd 524288 y⟦l⟧ := fun l hl n hn => by rw [hy l hl n hn]; have := yr l n; omega
  refine Sim.step (ntt_into_spec y _ hy fun l _ n _ => abs_le.mpr (by have := yr l n; omega)) fun yh hyh => ?_
  refine Sim.step (mat_vec_mul_into_spec Ah yh _ 0 (fun k hk j hj n hn => by
    rw [hA k (by omega) j (by omega)]; have := hr k (by omega) j (by omega) n; omega) (fun j hj => (hyh j hj).2)
    (fun k hk n hn => by rw [zeros T0_zero k hk n hn]; norm_num) (by omega)) fun ay hay => ?_
  refine Sim.step (inv_ntt_into_spec ay _ fun k hk => (hay k hk).1.mono (by omega)) fun w hw => ?_
  have hwc : ∀ k < K.val, Canon w⟦k⟧ := fun k hk => (hw k hk).1
  have hw : ∀ k < K.val, ∀ n < 256, cz w⟦k⟧ n = commit p A ys k n := fun k hk n hn => by
    rw [(hw k hk).2 n hn]
    refine invNTT_congr (fun m hm => ?_) n
    rw [(hay k hk).2 m hm, show cz (Std.Array.repeat K types.T0)⟦k⟧ m = 0 by unfold cz; rw [zeros T0_zero k hk m hm]; rfl, zero_add,
      mul_assoc, mul_comm Rinv, R_Rinv, mul_one]
    unfold dot
    rw [hL]
    refine sum_congr rfl fun j hj => ?_
    have hj := mem_range.mp hj
    rw [(hyh j (by omega)).1 m hm, show cz Ah⟦k⟧⟦j⟧ m = (A k j m : Zq) by unfold cz; rw [hA k (by omega) j hj]]
  -- steps 13 and 15
  refine Sim.step (w1_closure γ2 hG w hwc) fun w1 hw1 => ?_
  runs commit_hash hp U hS mu w1 (f := fun i n => HighBits p.γ2 (commit p A ys i n).val) (fun i hi n hn => by
    obtain ⟨h1, h2, h3⟩ := hw1 i (by omega) n hn
    have e : co w1⟦i⟧ n = HighBits p.γ2 (commit p A ys i n).val := by rw [h1, hγ2, ← hw i (by omega) n hn, canon_val (hwc i (by omega)) n hn]
    rw [← e, ← hγ2]; exact ⟨rfl, h2, h3⟩) (Std.Array.repeat W1 0#u8) (Std.Array.repeat LD 0#u8) with ⟨x, d⟩ hd
  simp only [uncurry_apply_pair] at hd ⊢
  generalize Array.from_slice _ d = ct at hd ⊢
  rw [← hd]
  -- step 16
  have hb := sample_in_ball_sim hS τ (Array.to_slice ct) U.τ nτ.1 (by omega)
  rw [show (Array.to_slice ct).val = ct.val by simp [Array.to_slice]] at hb
  refine Sim.bind (mono_sampleInBall _ _) (fun _ => Run.mono_pure _) hb.keep fun c cs ⟨hc, hret⟩ => ?_
  subst hc
  have hball := ball (by omega) hret
  refine Sim.det ?_
  -- steps 17 to 19
  apply WP.spec_bind (ntt_spec (Std.Array.make 1#usize [c]) (f := fun _ => co c) (fun k hk n _ => by rw [make_one _ hk])
    fun _ _ n hn => abs_le.mpr (by have := hball.1 n hn; omega))
  intro ca hca
  have hca : Hat (co c) ca⟦(0#usize : Std.Usize).val⟧ := hca 0 (by simp)
  rw [at_ ca 0#usize (by simp), bind_ok]
  generalize ca⟦(0#usize : Std.Usize).val⟧ = ch at hca ⊢
  apply WP.spec_bind (challenge_times_spec ch s1h _ hca h1)
  intro c1 hc1
  apply WP.spec_bind (challenge_times_spec ch s2h _ hca h2)
  intro c2 hc2
  -- step 20
  apply WP.spec_bind (z_loop y c1 by1 fun l hl => (hc1 l hl).1)
  intro z hz
  have hz' : ∀ i < p.l, ∀ n < 256, cz z⟦i⟧ n = (ys i n : Zq) + times (co c) s1 i n := fun i hi n hn => by
    rw [(hz i (by omega) n hn).2, (hc1 i (by omega)).2 n hn]; unfold cz; rw [hy i (by omega) n hn]
  -- step 21
  apply WP.spec_bind (r0_loop γ2 hG w c2 hwc fun k hk => (hc2 k hk).1)
  rintro ⟨x, r0⟩ hx
  simp only [uncurry_apply_pair] at hx ⊢
  have hx' : ∀ i < p.k, ∀ n < 256, cz x⟦i⟧ n = commit p A ys i n - times (co c) s2 i n := fun i hi n hn => by
    rw [(hx i (by omega) n hn).1.2, hw i (by omega) n hn, (hc2 i (by omega)).2 n hn]
  have hr0' : ∀ i < p.k, ∀ n < 256, co r0⟦i⟧ n = LowBits p.γ2 ((commit p A ys i n - times (co c) s2 i n).val : ℕ) := fun i hi n hn => by
    rw [(hx i (by omega) n hn).2.1, hw i (by omega) n hn, (hc2 i (by omega)).2 n hn, hγ2]
  -- a check that fails ends the round
  have check {P Q : Prop} [Decidable P] [Decidable Q] {m : Result (ControlFlow Kappas (core.result.Result (Std.Array Std.U8 SIG) Str))} {o : Option (List ℕ)}
      (h : ¬ P ↔ Q) (hm : Q → m ⦃ r => Outcome it' r o ⦄) : (if P then ok (cont it') else m) ⦃ r => Outcome it' r (if ¬ Q then none else o) ⦄ := by
    by_cases hP : P
    · rw [ite_eq_left hP, ite_eq_left fun hQ => h.mpr hQ hP]; exact (WP.spec_ok _).mpr rfl
    · rw [ite_eq_right hP, ite_eq_right (not_not.mpr (h.mp hP))]; exact hm (h.mp hP)
  unfold reply
  simp only
  -- step 23
  have hzn : ∀ i < p.l, ∀ n < 256, modpm (co z⟦i⟧ n) q = modpm (((ys i n : Zq) + times (co c) s1 i n).val : ℕ) q := fun i hi n hn => by
    rw [← hz' i hi n hn]; exact (modpm_val _).symm
  apply WP.spec_bind (infinity_norm_spec z (fun k hk n hn => by have := (hz k hk n hn).1; omega) hL hzn)
  intro nz hnz
  apply WP.spec_bind (sub_i32 γ1 β (by omega) (by rw [U.β]; exact nβ.1))
  intro b1 hb1
  refine check (not_le.trans (hnz b1 (by rw [hb1, hγ, U.β]) (by omega))) fun g1 => ?_
  apply WP.spec_bind (infinity_norm_spec r0 (fun k hk n hn => by have := (hx k hk n hn).2.2; omega) hK fun i hi n hn => by rw [hr0' i hi n hn])
  intro nr hnr
  apply WP.spec_bind (sub_i32 γ2 β (by omega) (by rw [U.β]; exact nβ.1))
  intro b2 hb2
  refine check (not_le.trans (hnr b2 (by rw [hb2, hγ2, U.β]) (by omega))) fun _ => ?_
  -- steps 25 and 26
  apply WP.spec_bind (challenge_times_spec ch t0h _ hca h3)
  intro c3 hc3
  apply WP.spec_bind (h_closure γ2 hG c3 x (fun k hk => (hc3 k hk).1) fun k hk n hn => (hx k hk n hn).1.1)
  intro hv hhv
  have hhv : ∀ i < p.k, ∀ n < 256, co hv⟦i⟧ n = signHint p (commit p A ys) s2 t0 (co c) i n := fun i hi n hn => by
    rw [hhv i (by omega) n hn, (hc3 i (by omega)).2 n hn, hx' i hi n hn, hγ2]; rfl
  have f01 := signHint_01 p (commit p A ys) s2 t0 (co c)
  generalize signHint p (commit p A ys) s2 t0 (co c) = f at hhv f01 ⊢
  -- step 28
  apply WP.spec_bind (infinity_norm_spec c3 (fun k hk n hn => by have := (hc3 k hk).1 n hn; omega) hK (f := fun i n => modpm (times (co c) t0 i n).val q)
    fun i hi n hn => by rw [← (hc3 i (by omega)).2 n hn]; exact (modpm_val _).symm)
  intro nt hnt
  refine check (not_le.trans (hnt γ2 hγ2 (by omega))) fun _ => ?_
  simp only [core.slice.Slice.iter, bind_ok]
  apply WP.spec_bind (weight (by omega) hv f (by rwa [hK]) fun i n => by have := f01 i n; omega)
  intro cnt hcnt
  rw [hK] at hcnt
  refine check (by rw [← hcnt, not_lt, IScalar.le_equiv, U.ω]) fun g4 => ?_
  -- step 33
  apply WP.spec_bind (center_spec z fun l hl n hn => by have := (hz l hl n hn).1; omega)
  intro s hzc
  generalize Array.from_slice z s = zc at hzc ⊢
  have hzc : ∀ i < p.l, ∀ n < 256, co zc⟦i⟧ n = modpm (((ys i n : Zq) + times (co c) s1 i n).val : ℕ) q := fun i hi n hn =>
    (hzc i (by omega) n hn).trans (hzn i hi n hn)
  have hzr : ∀ k < p.l, ∀ n < 256, -(p.γ1 - 1) ≤ co zc⟦k⟧ n ∧ co zc⟦k⟧ n ≤ p.γ1 := fun i hi n hn => by
    have h : |modpm (((ys i n : Zq) + times (co c) s1 i n).val : ℕ) q| < p.γ1 - p.β := g1 i hi n hn
    rw [hzc i hi n hn]
    generalize modpm _ _ = m at h ⊢
    have := abs_lt.mp h
    omega
  have hfw : (upTo f p.k).length ≤ p.ω := by exact_mod_cast (upTo_length p.k f01).trans_le g4
  apply WP.spec_bind (sig_encode_spec hp U ct zc hv hzr f hhv hfw)
  intro sig hsig
  rw [sigEncode_congr hzc] at hsig
  refine (WP.spec_ok _).mpr ?_
  simp only [Outcome]
  exact hsig

/-! ## The loop -/

attribute [local irreducible] ml_dsa.sign_internal_loop0.body  -- as above

/-- the code's result, against the algorithm's: a signature, or the error of the limit for ⊥ -/
def Reply {S : Std.Usize} : core.result.Result (Std.Array Std.U8 S) Str → Option (List ℕ) → Prop
  | .Ok σ, some σ' => bytes σ.val = σ'
  | .Err m, none => m = toStr "ML-DSA.Sign: too many attempts"
  | _, _ => False

/-- **`sign_internal`** is Algorithm 7, stopped after 821 rounds. The caller has computed µ from tr and the message. -/
theorem sign_internal_sim (hS : IsShake H G) (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize}
    {β γ1 γ2 ω τ : Std.I32} (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) {sk : List ℕ} {key : types.PrivateKey K L}
    (hg : GoodPrivate p sk key) (M : List ℕ) (mu : Std.Array Std.U8 64#usize) (hmu : bytes mu.val = first 64 (H (skTr sk ++ M)))
    (rnd : Std.Array Std.U8 32#usize) :
    Sim Reply (ml_dsa.sign_internal false LD SIG W1 β γ1 γ2 ω τ key mu rnd) (Sign_internal p H G 821 sk M (bytes rnd.val)) := by
  have ⟨nk, nl, _, _, _, _, _, _, _⟩ := hp.bounds
  have n0 : 1 ≤ p.l := by rcases hp with rfl | rfl | rfl <;> decide
  have hK := U.K
  have hL := U.L
  unfold ml_dsa.sign_internal
  rw [sign_internal_eq]
  simp only [← hmu]
  rw [← hg.key.rho]
  have mono_step (A : ℕ → ℕ → ℕ → ℤ) (ρ : List ℕ) (x : ℕ × ℕ) : (if x.1 = 821 then pure (.inr none) else
      Attempt p H A (skDecodeS1 p sk) (skDecodeS2 p sk) (skDecodeT0 p sk) (bytes mu.val) ρ x.2 >>= fun o => pure (after x.1 x.2 p.l o)).Mono :=
    Run.mono_ite (Run.mono_pure _) (Run.mono_bind (mono_attempt _ _ _ _ _ _ _ _ _) fun _ => Run.mono_pure _)
  refine Sim.bind (mono_expandA _ _ _) (fun A => Run.mono_loop (mono_step A _) _)
    (expand_a_sim hS hK hL (by omega) (by omega) key.rho _).keep ?_
  rintro Ah A ⟨hA, hret⟩
  -- ρ″
  tidy
  refine Sim.step (shake256_wiped_spec hW _ _) fun r hr => ?_
  generalize Array.from_slice _ r = rho at hr ⊢
  have hr : bytes rho.val = first 64 (H (skK sk ++ bytes rnd.val ++ bytes mu.val)) := by
    refine hr.trans (congrArg (fun m => first 64 (H m)) ?_)
    simp [join, Array.to_slice, hg.key.cap_k]
  rw [← hr]
  -- the loop
  simp only [core.iter.traits.iterator.Iterator.step_by.trait_default, core.iter.traits.iterator.Iterator.step_by.default,
    core.iter.traits.iterator.Iterator.take.trait_default, core.iter.traits.iterator.Iterator.take.default]
  rw [ite_eq_right (by omega), bind_ok, bind_ok]
  unfold ml_dsa.sign_internal_loop0
  refine Sim.loop (fun (it : Kappas) (s : ℕ × ℕ) => KappaAt L s.1 it ∧ s.2 = s.1 * p.l ∧ s.1 ≤ 821) (mono_step A _) ?_
    ⟨⟨by simp, rfl, by simp [max_val]⟩, by simp, by simp⟩
  rintro it ⟨a, κ'⟩ ⟨h1, h0, h2⟩
  simp only at h0 h1 h2 ⊢
  subst h0
  by_cases ha : a = 821
  · subst ha
    rw [ite_eq_left rfl]
    unfold ml_dsa.sign_internal_loop0.body
    rw [kappa_end h1, bind_ok]
    exact Sim.ret rfl
  · rw [ite_eq_right ha]
    have b : a * p.l ≤ 820 * 7 := Nat.mul_le_mul (by omega) nl.2
    obtain ⟨⟨o, it'⟩, e, κ, rfl, hκ, h3⟩ := ex_ok (kappa_next (by omega) (by omega) (by omega) h1)
    rw [hL] at hκ
    rw [← hκ]
    refine (attempt_sim hS hW hp U mu rho hg.key.s1 hg.key.s2 hg.key.t0 Ah hA (fun k hk j hj n => expandA_range hret k hk j hj n)
      e (by omega)).map _ ?_
    rintro (s | (σ | e)) (_ | σ') h <;> simp only [Outcome] at h
    · subst h; exact ⟨h3, by simp only; rw [hκ, add_mul, one_mul], by simp only; omega⟩
    · exact h
end fips204
