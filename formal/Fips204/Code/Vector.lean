module
public import Fips204.Code.Mat
/-!
# Vectors of polynomials

Closures that build one from another coefficient by coefficient, and vectors that hold the NTT of given polynomials.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec Finset

/-! ## Closures over a vector of polynomials -/

/-- a closure over an array of polynomials that builds each polynomial from its coefficients -/
abbrev Rows (K : Std.Usize) := core.ops.function.FnMut (Std.Array Poly K) Std.Usize Poly
abbrev Entries (K : Std.Usize) := core.ops.function.FnMut (Std.Array Poly K × Std.Usize) Std.Usize Std.I32

/-- `|k| R(from_fn(|n| g(v[k].0[n])))` -/
def Maps {K : Std.Usize} (g : Std.I32 → Result Std.I32) (r : Rows K) (e : Entries K) : Prop :=
  (∀ v i, r.call_mut v i = (do let a ← core.array.from_fn 256#usize e (v, i); ok (a, v))) ∧
  ∀ v i n, e.call_mut (v, i) n = (do
    let t ← Array.index_usize v i
    let x ← Array.index_usize t n
    let y ← g x
    ok (y, (v, i)))

theorem maps_spec {K : Std.Usize} {g : Std.I32 → Result Std.I32} {r : Rows K} {e : Entries K} (h : Maps g r e) (v : Std.Array Poly K)
    (Q : ℤ → ℤ → Prop) (hg : ∀ k < K.val, ∀ n < 256, ∀ x : Std.I32, x.val = co v⟦k⟧ n → g x ⦃ y => Q x.val y.val ⦄) :
    core.array.from_fn K r v ⦃ a => ∀ k < K.val, ∀ n < 256, Q (co v⟦k⟧ n) (co a⟦k⟧ n) ⦄ :=
  build2 (inst := r) (inst' := e) (fun i => (v, i)) (fun k n y => Q (co v⟦k⟧ n) y) (h.1 v) fun k hk n hn => by
    rw [h.2, at_ v k hk, bind_ok, at256 _ n hn, bind_ok]
    apply WP.spec_bind (hg k.val hk n.val hn _ rfl)
    intro y hy
    exact (WP.spec_ok _).mpr ⟨hy, rfl⟩

/-! ## Back from the NTT domain -/

theorem undo_row (a : Poly) : ntt.undo_ntt_loop0_loop0 (mutAt a 0) (fun e => e) ⦃ r =>
    Canon (written a (r.2 r.1)) ∧ ∀ n < 256, cz (written a (r.2 r.1)) n = cz a n * Rinv ⦄ := by
  unfold ntt.undo_ntt_loop0_loop0
  apply WP.spec_mono (for_mut a (fun _ x y => (0 ≤ y.val ∧ y.val < q) ∧ (y.val : Zq) = x.val * Rinv) (fun r => r.2 r.1) ?_ ?_)
  · intro r hr; exact ⟨fun n hn => (hr n hn).1, fun n hn => (hr n hn).2⟩
  · intro n hn back
    pass ntt.undo_ntt_loop0_loop0.body
    generalize a.val[n]! = x
    have hx : -2147483648 ≤ x.val ∧ x.val ≤ 2147483647 := by scalar_tac
    step as ⟨i, hi⟩
    step as ⟨i1, t1, t2, t3⟩
    step as ⟨e, he⟩
    refine ⟨e, rfl, by omega, by omega, ?_⟩
    rw [zq_eq (a := e.val) (b := i1.val) (by omega), t3, hi]
  · intro back; pass ntt.undo_ntt_loop0_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- **`undo_ntt`**: the polynomials whose NTT `v` holds, with coefficients in [0, q) -/
theorem undo_ntt_spec {K : Std.Usize} (v o : Std.Array Poly K) {f : ℕ → ℕ → ℤ} (hh : ∀ k < K.val, Hat (f k) v⟦k⟧) :
    ntt.undo_ntt v o ⦃ r => ∀ k < K.val, Canon r⟦k⟧ ∧ ∀ n < 256, cz r⟦k⟧ n = f k n ⦄ := by
  unfold ntt.undo_ntt ntt.undo_ntt_loop0
  apply WP.spec_bind (inv_ntt_into_spec v o fun k hk => (hh k hk).2.mono (by omega))
  intro w hw
  tidy
  apply WP.spec_bind (for_mut w (fun k _ y => Canon y ∧ ∀ n < 256, cz y n = f k n) (fun r : Mut Poly => r) ?_ ?_)
  · intro r hr; exact (WP.spec_ok _).mpr hr
  · intro k hk back
    pass ntt.undo_ntt_loop0.body
    tidy
    apply WP.spec_bind (undo_row _)
    rintro r ⟨h1, h2⟩
    refine (WP.spec_ok _).mpr ⟨_, rfl, h1, fun n hn => ?_⟩
    rw [h2 n hn, show cz w.val[k]! n = invNTT (fun i => cz v⟦k⟧ i * 2^32) n from (hw k hk).2 n hn,
      ← eq_invNTT (f := fun n => 2^32 * (f k n : Zq)) (fun i hi => by
        rw [(hh k hk).1 i hi, mul_comm]; unfold NTT; rw [mul_sum]; exact sum_congr rfl fun _ _ => mul_assoc _ _ _) n hn,
      mul_right_comm, R_Rinv, one_mul]
  · intro back; pass ntt.undo_ntt_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-! ## Centring -/

theorem center_row (a : Poly) (ha : Bd 2143289343 a) :
    helpers.center_loop0_loop0 (mutAt a 0) (fun e => e) ⦃ r => ∀ n < 256, co (written a (r.2 r.1)) n = modpm (co a n) q ⦄ := by
  unfold helpers.center_loop0_loop0
  apply WP.spec_mono (for_mut a (fun _ x y => y.val = modpm x.val q) (fun r => r.2 r.1) ?_ ?_)
  · intro r hr n hn; exact hr n hn
  · intro n hn back
    pass helpers.center_loop0_loop0.body
    have hx : (a.val[n]!).val = co a n := rfl
    have := ha n hn
    exact WP.spec_bind (center_mod_spec _ (by omega) (by omega)) fun y hy => (WP.spec_ok _).mpr ⟨y, rfl, hy⟩
  · intro back; pass helpers.center_loop0_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- **`center`**, on an array: every coefficient mod± q -/
theorem center_spec {K : Std.Usize} (w : Std.Array Poly K) (hw : ∀ k < K.val, Bd 2143289343 w⟦k⟧) :
    helpers.center (Array.to_slice w) ⦃ s => ∀ k < K.val, ∀ n < 256, co (Array.from_slice w s)⟦k⟧ n = modpm (co w⟦k⟧ n) q ⦄ := by
  unfold helpers.center helpers.center_loop0
  simp only [MutASlice.Insts.CoreIterTraitsCollectIntoIteratorMutATIterMut.into_iter, core.slice.Slice.iter_mut, bind_ok, uncurry_apply_pair]
  apply WP.spec_bind (for_mut w (fun _ x y => ∀ n < 256, co y n = modpm (co x n) q) (fun r : Mut Poly => r) ?_ ?_)
  · intro r hr; exact (WP.spec_ok _).mpr hr
  · intro k hk back
    pass helpers.center_loop0.body
    tidy
    exact WP.spec_bind (center_row _ (hw k hk)) fun r hr => (WP.spec_ok _).mpr ⟨_, rfl, hr⟩
  · intro back; pass helpers.center_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- a polynomial in [0, q) with small residues, centred -/
theorem center_small {p : Poly} (h : Canon p) {f : ℕ → ℤ} (hf : ∀ n < 256, |f n| ≤ 4190208) (e : ∀ n < 256, cz p n = f n) (n : ℕ)
    (hn : n < 256) : modpm (co p n) q = f n := by
  have h1 := h n hn
  have h2 := abs_le.mp (hf n hn)
  have h3 : co p n % q = f n % q := (ZMod.intCast_eq_intCast_iff' _ _ _).mp (e n hn)
  unfold modpm; split <;> omega
end fips204
