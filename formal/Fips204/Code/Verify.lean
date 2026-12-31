module
public import Fips204.Code.Row
public import Fips204.Code.Vector
public import Fips204.Code.Round
public import Fips204.Code.Decode
public import Fips204.Math.Honest
/-!
# Verification

`verify_internal_sim`: for the three approved parameter sets, `verify_internal` returns b exactly when Algorithm 8
does. So it does not panic when the algorithm ends. `IsKey` is what it needs of the expanded key; `expand_public_spec`
gives it.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec Finset

/-- comparing byte arrays -/
theorem allM_eq : ∀ (a b : List Std.U8), a.length = b.length →
    List.allM (fun p : Std.U8 × Std.U8 => (ok (decide (p.1.val = p.2.val)) : Result Bool)) (List.zip a b) =
      ok (decide (a = b))
  | [], [], _ => by simp [pure]
  | x :: s, y :: t, h => by
      have ih := allM_eq s t (by simpa using h)
      simp only [List.zip_cons_cons, List.allM_cons]
      by_cases e : x = y
      · subst e; simp [ih]
      · have e' : ¬ x.val = y.val := fun h => e (UScalar.eq_of_val_eq h)
        have : ¬ (x :: s = y :: t) := by simp [e]
        simp only [e', decide_false]
        rw [decide_eq_false this]
        simp [pure]
theorem arr_eq {N : Std.Usize} (a b : Std.Array Std.U8 N) :
    core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b = ok (decide (a.val = b.val)) := by
  unfold core.array.equality.PartialEqArray.eq
  rw [ite_eq_left (by simp), ← allM_eq a.val b.val (by simp)]
  congr 1; funext ⟨x, y⟩; simp

/-! ## The public key -/

/-- **`ntt_t1_d2`** is NTT(t1·2^d) -/
theorem ntt_t1_d2_spec {K : Std.Usize} (t1 : Std.Array Poly K) {f : ℕ → ℕ → ℤ} (hf : ∀ k < K.val, ∀ n < 256, co t1⟦k⟧ n = f k n)
    (h : ∀ k n, 0 ≤ f k n ∧ f k n ≤ 1023) : ml_dsa.ntt_t1_d2 t1 ⦃ r => ∀ k < K.val, Hat (fun n => f k n * 2^13) r⟦k⟧ ⦄ := by
  unfold ml_dsa.ntt_t1_d2
  apply WP.spec_bind (build2 (inst := ml_dsa.ntt_t1_d2.closure.Insts.CoreOpsFunctionFnMutTupleUsizeR K)
    (inst' := ml_dsa.ntt_t1_d2.closure.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32 K) (fun k => (t1, k))
    (fun k n x => x = f k n * 2^13) (fun _ => rfl) fun k hk n hn => by
      simp only [ml_dsa.ntt_t1_d2.closure.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
      have b := h k n
      have e : (t1⟦k.val⟧⟦n.val⟧).val = f k n := hf _ hk _ hn
      rw [at_ t1 k hk, bind_ok, at256 _ n hn, bind_ok]
      apply WP.spec_bind (shl _ D (by rw [D_val]; norm_num) (by omega) (by rw [D_val]; omega))
      intro x hx
      exact (WP.spec_ok _).mpr ⟨by rw [hx, D_val, e], rfl⟩)
  exact fun a ha => ntt_spec a ha fun k _ n _ => by have := h k n; rw [abs_le]; omega

/-- what is stored for a public key: ρ, tr = H(pk, 64) and NTT(t1·2^d) -/
structure IsKey (p : Params) (H : List ℕ → ℕ → ℕ) (pk : List ℕ) {K L : Std.Usize} (e : types.PublicKey K L) : Prop where
  rho : bytes e.rho.val = pkRho pk
  tr : bytes e.tr.val = first 64 (H pk)
  t1 : ∀ k < K.val, Hat (fun n => pkT1 pk k n * 2^13) e.t1_d2_hat⟦k⟧

theorem expand_public_spec {p : Params} (hp : p.Approved) {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) {K L PK : Std.Usize}
    (hK : K.val = p.k) (hN : PK.val = 32 + p.k * 320) (pk : Std.Array Std.U8 PK) :
    ml_dsa.expand_public K L pk ⦃ e => IsKey p H (bytes pk.val) e ⦄ := by
  unfold ml_dsa.expand_public
  apply WP.spec_bind (pk_decode_spec hp hK hN pk)
  rintro ⟨rho, t1⟩ ⟨k1, k2⟩
  tidy
  runs hS.read_first (Array.to_slice (Array.make 1#usize [Array.to_slice pk])) (Std.Array.repeat 64#usize 0#u8) with ⟨x, d⟩ hd
  apply WP.spec_bind (ntt_t1_d2_spec t1 k2 (pkT1_range _))
  intro th hth
  exact (WP.spec_ok _).mpr ⟨k1, hd.trans (by rw [join_one, Array.val_to_slice]; rfl), hth⟩

/-! ## One row of steps 9 and 10 -/

/-- Â∘ẑ − ĉ∘t̂1 in row k, up to the Montgomery factor -/
theorem sub_closure {K L SIG LD W1 : Std.Usize} (az : Std.Array Poly 1#usize) (th : Std.Array Poly K) (chat : Poly) (k : Std.Usize) (hk : k.val < K.val)
    (ha : Bd (7*(q-1)) az⟦0⟧) (hc : Bd (9*(q-1)) chat) (ht : Bd (9*(q-1)) th⟦k.val⟧) :
    core.array.from_fn 256#usize (ml_dsa.verify_internal.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32 K L LD SIG W1) (az, chat, th, k)
      ⦃ d => ∀ n < 256, (-(8*(q-1)) ≤ co d n ∧ co d n ≤ 8*(q-1)) ∧ cz d n = cz az⟦0⟧ n - cz chat n * cz th⟦k.val⟧ n * Rinv ⦄ :=
  build (inst := ml_dsa.verify_internal.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32 K L LD SIG W1)
    (fun n (x : Std.I32) => (-(8*(q-1)) ≤ x.val ∧ x.val ≤ 8*(q-1)) ∧
      (x.val : Zq) = cz az⟦0⟧ n - cz chat n * cz th⟦k.val⟧ n * Rinv) fun n hn => by
    simp only [ml_dsa.verify_internal.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
    have hn : n.val < 256 := hn
    have ba := ha _ hn
    have bc := hc _ hn
    have bt := ht _ hn
    have ea : (az⟦0⟧⟦n.val⟧).val = co az⟦0⟧ n.val := rfl
    rw [at_ az 0#usize (by simp), bind_ok, at256 _ n hn, bind_ok, at256 _ n hn, bind_ok]
    step as ⟨x, hx⟩
    have hx : x.val = co chat n.val := hx
    rw [at_ th k hk, bind_ok, at256 _ n hn, bind_ok]
    step as ⟨y, hy⟩
    have hy : y.val = co th⟦k.val⟧ n.val := hy
    have hp := mul_bd (x := x.val) (y := y.val) (by rw [hx]; exact bc) (by rw [hy]; exact bt)
    step as ⟨z, hz⟩
    step as ⟨t, t1, t2, t3⟩
    step as ⟨d, hd⟩
    refine ⟨by omega, by omega, ?_⟩
    rw [hd, Int.cast_sub, t3, hz, Int.cast_mul, hx, hy]; rfl

/-- UseHint on every coefficient -/
theorem hint_closure {K L SIG LD W1 : Std.Usize} (γ2 : Std.I32) (hG : G γ2) (h : Std.Array Poly K) (wa : Std.Array Poly 1#usize) (k : Std.Usize)
    (hk : k.val < K.val) (hh : ∀ n < 256, co h⟦k.val⟧ n = 0 ∨ co h⟦k.val⟧ n = 1) (hw : Canon wa⟦0⟧) :
    core.array.from_fn 256#usize (ml_dsa.verify_internal.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeI32 K L LD SIG W1) (γ2, h, k, wa)
      ⦃ r => ∀ n < 256, co r n = UseHint γ2.val (co h⟦k.val⟧ n) (co wa⟦0⟧ n) ⦄ :=
  build (inst := ml_dsa.verify_internal.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeI32 K L LD SIG W1)
    (fun n (x : Std.I32) => x.val = UseHint γ2.val (co h⟦k.val⟧ n) (co wa⟦0⟧ n)) fun n hn => by
    simp only [ml_dsa.verify_internal.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
    have hn : n.val < 256 := hn
    have bw := hw _ hn
    have eh : (h⟦k.val⟧⟦n.val⟧).val = co h⟦k.val⟧ n.val := rfl
    have ew : (wa⟦(0#usize : Std.Usize).val⟧⟦n.val⟧).val = co wa⟦0⟧ n.val := rfl
    rw [at_ h k hk, bind_ok, at256 _ n hn, bind_ok, at_ wa 0#usize (by simp), bind_ok, at256 _ n hn, bind_ok]
    apply WP.spec_bind (use_hint_spec γ2 _ _ hG (by rw [eh]; exact hh _ hn) (by omega) (by omega))
    intro x hx
    exact (WP.spec_ok _).mpr ⟨by rw [hx, eh, ew], rfl⟩

/-- The loop over the rows, each of which samples its row of Â: w1 = UseHint(h, w'_Approx) -/
theorem verify_loop {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) {p : Params} {K L LD SIG W1 : Std.Usize}
    (hK : K.val = p.k) (hL : L.val = p.l) (hk' : p.k ≤ 256) (hl : p.l ≤ 7)
    {γ2 : Std.I32} (hG : fips204.G γ2) (hγ2 : γ2.val = p.γ2) {pk sig : List ℕ} (rho : Std.Array Std.U8 32#usize) (hrho : bytes rho.val = pkRho pk)
    {c : ℕ → ℤ} (th h w0 : Std.Array Poly K) (zh : Std.Array Poly L) (ch : Poly)
    (ht : ∀ k < K.val, Hat (fun n => pkT1 pk k n * 2^13) th⟦k⟧)
    (hh : ∀ k < K.val, ∀ n < 256, co h⟦k⟧ n = hint p.ω (sigY p sig) k n) (hz : ∀ j < L.val, Hat (sigZ p sig j) zh⟦j⟧) (hc : Hat c ch) :
    Sim (fun w A => ∀ k < p.k, ∀ n < 256, co w⟦k⟧ n = w1' p (fun i j m => A i j m) c pk sig k n)
      (ml_dsa.verify_internal_loop LD SIG W1 { start := 0#usize, «end» := K } γ2 rho th h zh ch w0) (ExpandA p G (pkRho pk)) := by
  unfold ml_dsa.verify_internal_loop
  rw [← hrho, expandA_eq]
  refine Sim.map matOf (Sim.fills (mono_matRow p G _) (fun k y l => ∀ n < 256, co y n =
    w1' p (fun _ j m => (l.getD j (fun _ => 0) m : Zq)) c pk sig k n) hK ?_ ?_) ?_
  · intro k k' w hk hk'
    pass ml_dsa.verify_internal_loop.body
    refine (expand_a_mul_sim hS hL (by omega) rho k (by omega) zh fun j hj => (hz j hj).2).after ?_
    rintro az l ⟨a1, a2⟩
    apply WP.spec_bind (sub_closure (L := L) (SIG := SIG) (LD := LD) (W1 := W1) az th ch k hk (a1.mono (by omega)) hc.2 (ht _ hk).2)
    intro d hd
    apply WP.spec_bind (inv_ntt_spec (Std.Array.make 1#usize [d]) fun i hi n hn => by
      rw [make_one _ hi]; have := (hd n hn).1; omega)
    intro wa hwa
    have hwa := hwa 0 (by simp)
    rw [nth_one] at hwa
    apply WP.spec_bind (hint_closure (L := L) (SIG := SIG) (LD := LD) (W1 := W1) γ2 hG h wa k hk (fun n hn => by
      rw [hh _ hk n hn]; unfold hint; split <;> simp) hwa.1)
    intro y hy
    rw [assign_ w k y hk]
    refine (WP.spec_ok _).mpr ⟨y, rfl, fun n hn => ?_⟩
    rw [hy n hn, hh _ hk n hn, ← canon_val hwa.1 n hn, hwa.2 n hn, hγ2]
    unfold w1' wApprox
    refine congrArg (fun x : Zq => UseHint _ _ (x.val : ℤ)) (congrArg (8347681 * ·) (sum_congr rfl fun m hm => congrArg (· * _) ?_))
    have hm := mem_range.mp hm
    simp only
    rw [(hd m hm).2, a2 m hm, hc.1 m hm, (ht _ hk).1 m hm, sum_congr rfl fun j hj => by
      rw [(hz j (by rw [hL]; exact mem_range.mp hj)).1 m hm]]
    simp only [Int.cast_mul, Int.cast_pow, Int.cast_ofNat]
    have := R_Rinv
    linear_combination (∑ j ∈ range p.l, (l.getD j (fun _ => 0) m : Zq) * NTT (fun n => sigZ p sig j n) m
      - NTT (fun n => c n) m * NTT (fun n => pkT1 pk k n * 2^13) m) * this
  · intro w
    pass ml_dsa.verify_internal_loop.body
  · intro w A ⟨h1, h2⟩ k hk n hn
    refine (h2 k (by omega) n hn).trans ?_
    unfold w1' wApprox
    simp only [matOf_row (show k < A.length by omega)]

/-! ## The whole function -/

theorem sub_i32 (x y : Std.I32) (hx : 0 ≤ x.val) (hy : 0 ≤ y.val) : (x - y) ⦃ (r : Std.I32) => r.val = x.val - y.val ⦄ := by
  have : x.val ≤ 2147483647 ∧ y.val ≤ 2147483647 := by constructor <;> scalar_tac
  step as ⟨r, hr⟩; exact hr

theorem Args.G {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32}
    (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) : fips204.G γ2 := by
  have hγ2 := U.γ2
  rcases hp.bounds.γ2 with ⟨a, _⟩ | ⟨a, _⟩
  · exact Or.inl (IScalar.eq_of_val_eq (by rw [hγ2, a]; rfl))
  · exact Or.inr (IScalar.eq_of_val_eq (by rw [hγ2, a]; rfl))

/-- **c̃ = H(µ ‖ w1Encode(w1), λ/4)**: signing and verifying both compute it -/
theorem commit_hash {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32}
    (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) (μ : Std.Array Std.U8 64#usize)
    (w : Std.Array Poly K) {f : ℕ → ℕ → ℤ} (hw : ∀ k < p.k, ∀ n < 256, co w⟦k⟧ n = f k n ∧ 0 ≤ f k n ∧ f k n < (q - 1) / (2 * p.γ2))
    (tmp : Std.Array Std.U8 W1) (c0 : Std.Array Std.U8 LD) :
    (do
      let e ← encodings.w1_encode γ2 w (Array.to_slice tmp)
      let x ← hashing.h256_xof (Array.to_slice (Array.make 2#usize [Array.to_slice μ, Array.to_slice (Array.from_slice tmp e)]))
      (call_in% ml_dsa.mu DigestXofReader.read 2) x (Array.to_slice c0)) ⦃ r =>
      bytes (Array.from_slice c0 r.2).val = first p.lam4 (H (bytes μ.val ++ w1Encode p f)) ⦄ := by
  have hK := U.K
  apply WP.spec_bind (w1_encode_spec hp hK U.γ2 w (Array.to_slice tmp) (by simp [U.W1]) fun k hk n hn => by
    obtain ⟨h1, h2⟩ := hw k (by omega) n hn; rwa [h1])
  intro e he
  rw [w1Encode_congr fun i hi n hn => (hw i hi n hn).1] at he
  have hl : e.val.length = W1.val := by
    have := congrArg List.length he
    rw [bytes_length, w1Encode_length] at this; rw [this, U.W1]
  apply WP.spec_mono (hS.read_first _ c0)
  intro r hr
  rw [hr, U.LD, ← he]
  simp [join, Array.to_slice, Array.from_slice_val _ _ hl]

/-- **`verify_internal` is Algorithm 8.** For each approved parameter set, every key, message and signature byte string of
    the right length: the code returns b exactly when the algorithm does. The caller has computed µ from the message. -/
theorem verify_internal_sim {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32}
    (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) {H G : List ℕ → ℕ → ℕ} (hS : IsShake H G) {pk : List ℕ}
    {epk : types.PublicKey K L} (hkey : IsKey p H pk epk) (sig : Std.Array Std.U8 SIG) {M' : List ℕ}
    {μ : Std.Array Std.U8 64#usize} (hμ : bytes μ.val = first 64 (H (first 64 (H pk) ++ M'))) :
    Sim (· = ·) (ml_dsa.verify_internal LD W1 β γ1 γ2 ω τ epk μ sig) (Verify_internal p H G pk M' (bytes sig.val)) := by
  have ⟨nk, nl, _, _, nτ, nβ, _, nγ, nγ2⟩ := hp.bounds
  have hK := U.K
  have hL := U.L
  have hγ := U.γ1
  have hγ2 := U.γ2
  have hG := U.G hp
  unfold ml_dsa.verify_internal Verify_internal
  refine Sim.step (sig_decode_spec hp U sig) ?_
  rintro (⟨ct, z, h⟩ | _) hr
  swap
  · rw [ite_eq_left (show ¬ HintOk p.k p.ω _ from hr)]; exact Sim.ret rfl
  obtain ⟨hok, hct, hz, hh⟩ := hr
  rw [ite_eq_right (not_not.mpr hok)]
  simp only at hct hz hh ⊢
  tidy
  -- the samplers; the code calls them in the other order
  rw [Run.comm]
  have hb := sample_in_ball_sim hS τ (Array.to_slice ct) U.τ nτ.1 (by omega)
  rw [Array.val_to_slice, hct] at hb
  refine Sim.bind (mono_sampleInBall _ _) (fun _ => Run.mono_bind (mono_expandA _ _ _) fun _ => Run.mono_pure _) hb.keep ?_
  rintro c _ ⟨rfl, hc⟩
  have hc := ball (by omega) hc
  -- step 9: NTT(z) and NTT(c), then one row after the other, with step 10
  have bz (j n : ℕ) : |sigZ p (bytes sig.val) j n| ≤ p.γ1 := abs_le.mpr ⟨(hp.z_range _ n).1.le, (hp.z_range _ n).2⟩
  refine Sim.step (ntt_spec z hz fun j _ n _ => (bz j n).trans (by omega)) fun zh hzh => ?_
  refine Sim.step (ntt_spec (Std.Array.make 1#usize [c]) (f := fun _ => co c) (fun k hk n _ => by rw [make_one _ hk])
    fun _ _ n hn => abs_le.mpr (by have := hc.1 n hn; omega)) fun ca hca => ?_
  rw [at_ ca 0#usize (by simp), bind_ok]
  refine Sim.bind (mono_expandA _ _ _) (fun _ => Run.mono_pure _)
    (verify_loop hS hK hL (by omega) (by omega) hG hγ2 epk.rho hkey.rho epk.t1_d2_hat h _ zh _ hkey.t1 hh hzh (hca 0 (by simp))) fun w1 A hw1 => ?_
  refine Sim.det ?_
  -- steps 12 and 13
  runs commit_hash hp U hS μ w1 (fun k hk n hn => ⟨hw1 k hk n hn, useHint_range (hγ2 ▸ G_is hG) _ _⟩) (Std.Array.repeat W1 0#u8)
    (Std.Array.repeat LD 0#u8) with ⟨_, x⟩ hx
  simp only [uncurry_apply_pair] at hx ⊢
  generalize Array.from_slice (Std.Array.repeat LD 0#u8) x = cp at hx ⊢
  apply WP.spec_bind (infinity_norm_spec z (fun j hj n hn => by rw [hz j hj n hn]; have := abs_le.mp (bz j n); omega) hL
    (f := fun j n => sigZ p (bytes sig.val) j n) fun j hj n hn => by rw [hz j (by omega) n hn]; exact modpm_small ((bz j n).trans (by omega)))
  intro nz hnz
  apply WP.spec_bind (sub_i32 γ1 β (by omega) (by rw [U.β]; exact nβ.1))
  intro i1 hi1
  rw [arr_eq, bind_ok]
  have hC : ct.val = cp.val ↔ sigC p (bytes sig.val) = first p.lam4 (H (bytes μ.val ++ w1Encode p (w1' p
      (fun i j m => A i j m) (co c) pk (bytes sig.val)))) := by
    rw [← hct, ← hx]; exact ⟨congrArg _, bytes_inj⟩
  have hN := hnz i1 (by rw [hi1, hγ, U.β]) (by omega)
  rw [← hμ]
  split <;> rename_i h
  · exact (WP.spec_ok _).mpr (decide_eq_decide.mpr ⟨fun h' => ⟨hok, hN.mp h, hC.mp h'⟩, fun h' => hC.mpr h'.2.2⟩)
  · exact (WP.spec_ok _).mpr (decide_eq_false fun h' => h (hN.mpr h'.2.1)).symm
end fips204
