module
public import Fips204.Code.KeyGen
/-!
# Writing and loading keys

What is stored for a key gives back the bytes of the key (`writePublic_spec`, `writePrivate_spec`), a private key gives its
public key (`private_to_public_key_spec`), and loading a private key accepts exactly the keys whose parts agree
(`expand_private_sim`).
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec Finset
variable {H G : List ℕ → ℕ → ℕ}

/-- small coefficients come back when they are centred -/
theorem centred {K : Std.Usize} {v : Std.Array Poly K} {f : ℕ → ℕ → ℤ} (h : ∀ k < K.val, Canon v⟦k⟧ ∧ ∀ n < 256, cz v⟦k⟧ n = f k n)
    (hf : ∀ k < K.val, ∀ n < 256, |f k n| ≤ 4190208) :
    helpers.center (Array.to_slice v) ⦃ s => ∀ k < K.val, ∀ n < 256, co (Array.from_slice v s)⟦k⟧ n = f k n ⦄ := by
  apply WP.spec_mono (center_spec v fun k hk n hn => by have := (h k hk).1 n hn; omega)
  intro s hs k hk n hn
  rw [hs k hk n hn]
  exact center_small (h k hk).1 (hf k hk) (h k hk).2 n hn

/-- the body of `to_bytes` for a public key; `r` is the closure that shifts by d -/
noncomputable def writePublic {K L : Std.Usize} (PK : Std.Usize) (r : Rows K) (key : types.PublicKey K L) : Result (Std.Array Std.U8 PK) := do
  let t ← ntt.undo_ntt key.t1_d2_hat (Std.Array.repeat K types.R0)
  let t1 ← core.array.from_fn K r t
  encodings.pk_encode PK key.rho t1

/-- **Writing a public key** gives the bytes it was made from. -/
theorem writePublic_spec {p : Params} (hp : p.Approved) {K L PK : Std.Usize} (hK : K.val = p.k) (hN : PK.val = 32 + p.k * 320)
    {r : Rows K} {e : Entries K} (h : Maps (fun x => x >>> D) r e) {pk : List ℕ} {key : types.PublicKey K L} (hg : GoodPublic p H pk key) :
    writePublic PK r key ⦃ b => bytes b.val = pk ⦄ := by
  unfold writePublic
  apply WP.spec_bind (undo_ntt_spec _ _ hg.key.t1)
  intro t ht
  have ht : ∀ k < K.val, ∀ n < 256, co t⟦k⟧ n = pkT1 pk k n * 2^13 := fun k hk n hn => by
    have b := pkT1_range pk k n
    rw [← canon_val (ht k hk).1 n hn, (ht k hk).2 n hn, ZMod.val_intCast]
    norm_num at b ⊢
    omega
  apply WP.spec_bind (maps_spec h t (fun x y => y = x / 2^13) fun k hk n hn x hx => by
    have hD := D_val
    step as ⟨y, hy⟩
    rw [hy, hD, Int.shiftRight_eq_div_pow]; norm_num)
  intro t1 h1
  have h1 : ∀ k < p.k, ∀ n < 256, co t1⟦k⟧ n = pkT1 pk k n := fun k hk n hn => by
    rw [h1 k (by omega) n hn, ht k (by omega) n hn, Int.mul_ediv_cancel _ (by norm_num)]
  apply WP.spec_mono (pk_encode_spec hp hK hN key.rho t1 fun k hk n hn => by rw [h1 k hk n hn]; exact pkT1_range _ _ _)
  intro b hb
  rw [hb, hg.key.rho, pkEncode_congr h1]
  exact pkEncode_decode hg.bytes hg.length

theorem decodeT0_range (p : Params) (sk : List ℕ) (i n : ℕ) : -2^12 < skDecodeT0 p sk i n ∧ skDecodeT0 p sk i n ≤ 2^12 := by
  have := bitUnpack_range 13 (2^12) (part (offT0 p) (32*13) i sk) n
  norm_num at this ⊢; exact this

/-- the body of `to_bytes` for a private key -/
noncomputable def writePrivate {K L : Std.Usize} (SK : Std.Usize) (η : Std.I32) (key : types.PrivateKey K L) : Result (Std.Array Std.U8 SK) := do
  let s1 ← ntt.undo_ntt key.s_1_hat (Std.Array.repeat L types.R0)
  let s2 ← ntt.undo_ntt key.s_2_hat (Std.Array.repeat K types.R0)
  let t0 ← ntt.undo_ntt key.t_0_hat (Std.Array.repeat K types.R0)
  let c1 ← helpers.center (Array.to_slice s1)
  let c2 ← helpers.center (Array.to_slice s2)
  let c3 ← helpers.center (Array.to_slice t0)
  encodings.sk_encode η key.rho key.cap_k key.tr (Array.from_slice s1 c1) (Array.from_slice s2 c2) (Array.from_slice t0 c3) (Std.Array.repeat SK 0#u8)

/-- **Writing a private key** gives the bytes it was made from. -/
theorem writePrivate_spec {p : Params} (hp : p.Approved) {K L PK SK : Std.Usize} {η : Std.I32} (U : KeyArgs p K L PK SK η)
    {sk : List ℕ} {key : types.PrivateKey K L} (hg : GoodPrivate p sk key) : writePrivate SK η key ⦃ b => bytes b.val = sk ⦄ := by
  have hK := U.K
  have hL := U.L
  have hη : p.η ≤ 4 := by have := hp.bounds.η; omega
  have small {x : ℤ} (h : |x| ≤ p.η) : |x| ≤ 4190208 := h.trans (by norm_num; omega)
  have t0r := decodeT0_range p sk
  unfold writePrivate
  -- each vector comes back
  apply WP.spec_bind (undo_ntt_spec _ _ hg.key.s1)
  intro s1 g1
  apply WP.spec_bind (undo_ntt_spec _ _ hg.key.s2)
  intro s2 g2
  apply WP.spec_bind (undo_ntt_spec _ _ hg.key.t0)
  intro t0 g3
  apply WP.spec_bind (centred g1 fun k hk n hn => small (hg.range.1 k (by omega) n hn))
  intro c1 g1
  apply WP.spec_bind (centred g2 fun k hk n hn => small (hg.range.2 k (by omega) n hn))
  intro c2 g2
  apply WP.spec_bind (centred g3 fun k _ n _ => by have := t0r k n; rw [abs_le]; norm_num at this ⊢; omega)
  intro c3 g3
  apply WP.spec_mono (sk_encode_spec hp U key.rho key.cap_k key.tr _ _ _ _ ⟨fun i hi n hn => by
    rw [g1 i (by omega) n hn]; exact hg.range.1 i hi n hn, fun i hi n hn => by
    rw [g2 i (by omega) n hn]; exact hg.range.2 i hi n hn, fun i hi n hn => by
    rw [g3 i (by omega) n hn]; exact t0r i n⟩)
  intro b hb
  rw [hb, hg.key.rho, hg.key.cap_k, hg.key.tr]
  refine Eq.trans ?_ (skEncode_decode hg.bytes hg.length)
  exact skEncode_congr (fun i hi n hn => g1 i (by omega) n hn) (fun i hi n hn => g2 i (by omega) n hn) fun i hi n hn => g3 i (by omega) n hn

/-! ## The public key of a private key -/

/-- t1, row by row -/
theorem public_loop (hS : IsShake H G) {p : Params} {K L : Std.Usize} (hK : K.val = p.k) (hL : L.val = p.l) (hk : p.k ≤ 256) (hl : p.l ≤ 255)
    (rho : Std.Array Std.U8 32#usize) (s1h : Std.Array Poly L) (s_2 t10 : Std.Array Poly K) {s1 s2 : ℕ → ℕ → ℤ} (h1 : ∀ j < L.val, Hat (s1 j) s1h⟦j⟧)
    (h2 : ∀ k < K.val, ∀ n < 256, (-q ≤ co s_2⟦k⟧ n ∧ co s_2⟦k⟧ n ≤ q) ∧ cz s_2⟦k⟧ n = s2 k n) :
    Sim (fun r A => ∀ k < p.k, ∀ n < 256, co r⟦k⟧ n = keyT1 p A s1 s2 k n)
      (ml_dsa.private_to_public_key_loop { start := 0#usize, «end» := K } rho s1h s_2 t10) (ExpandA p G (bytes rho.val)) := by
  unfold ml_dsa.private_to_public_key_loop
  refine Sim.map matOf (Sim.fills (mono_matRow p G _) (fun k y l => ∀ n < 256, co y n = keyT1 p (allRows l) s1 s2 k n) hK ?_ ?_) ?_
  · intro i j v hi hj
    pass ml_dsa.private_to_public_key_loop.body
    rw [at_ s_2 i hi, bind_ok]
    refine (t_row_sim hS hL hl rho i (by omega) s1h s_2⟦i.val⟧ h1 (h2 i.val hi)).after ?_
    rintro ⟨y, _⟩ l h
    simp only [uncurry_apply_pair] at h ⊢
    rw [assign_ v i y hi]
    exact (WP.spec_ok _).mpr ⟨y, rfl, fun n hn => (h n hn).1⟩
  · intro v
    pass ml_dsa.private_to_public_key_loop.body
  · intro r A ⟨hA, g⟩ k hk n hn
    exact (g k (by omega) n hn).trans (keyT_matOf (by omega) s1 s2 n).1

/-- `get_public_key` calls this: it returns the public key that belongs to the private key. -/
theorem private_to_public_key_spec (hS : IsShake H G) {p : Params} (hp : p.Approved) {K L PK SK : Std.Usize} {η : Std.I32}
    (U : KeyArgs p K L PK SK η) {sk : List ℕ} {key : types.PrivateKey K L} (hg : GoodPrivate p sk key) {A : ℕ → ℕ → ℕ → ℤ}
    (hA : (ExpandA p G (skRho sk)).Returns A) (ht : skTr sk = first 64 (H (skPublic p A sk))) :
    ml_dsa.private_to_public_key key ⦃ r => GoodPublic p H (skPublic p A sk) r ⦄ := by
  have hK := U.K
  have hL := U.L
  have ⟨nk, nl, _, _, _, _, nη, _, _⟩ := hp.bounds
  unfold ml_dsa.private_to_public_key
  tidy
  -- s2 comes back in [0, q)
  apply WP.spec_bind (undo_ntt_spec _ _ hg.key.s2)
  intro s2 g2
  obtain ⟨n, e⟩ := id hA
  rw [← hg.key.rho] at e
  apply WP.spec_bind ((public_loop hS hK hL (by omega) (by omega) key.rho key.s_1_hat s2 _ hg.key.s1
    fun k hk n hn => by have := (g2 k hk).1 n hn; exact ⟨by omega, (g2 k hk).2 n hn⟩).total e)
  intro t1 (g1 : ∀ k < p.k, ∀ n < 256, co t1⟦k⟧ n = skT1 p A sk k n)
  apply WP.spec_bind (ntt_t1_d2_spec t1 (fun k hk n hn => g1 k (by omega) n hn) t1_range)
  intro th hth
  exact (WP.spec_ok _).mpr (goodPublic hK hg.key.rho t1_range (hg.key.tr.trans ht) hth)

/-! ## Loading a private key -/

/-- comparing t0 with the computed one, for one row -/
theorem diff_row {K : Std.Usize} (t0 : Std.Array Poly K) (d0 : Std.I32) (i : Std.Usize) (hi : i.val < K.val) (u : Poly) :
    ml_dsa.expand_private_loop0_loop0 { start := 0#usize, «end» := 256#usize } t0 d0 i u ⦃ d =>
      d.val = 0 ↔ d0.val = 0 ∧ ∀ n < 256, co u n = co t0⟦i.val⟧ n ⦄ := by
  unfold ml_dsa.expand_private_loop0_loop0
  apply for_range (fun k (s : Std.I32 × Poly) => s.2 = u ∧ (s.1.val = 0 ↔ d0.val = 0 ∧ ∀ n < k, co u n = co t0⟦i.val⟧ n)) (by simp) (by simp)
  · rintro n m ⟨d, _⟩ _ hn hm ⟨rfl, hd⟩
    pass ml_dsa.expand_private_loop0_loop0.body
    have hn : n.val < 256 := hn
    rw [at256 _ n hn, bind_ok, at_ t0 i hi, bind_ok, at256 _ n hn, bind_ok]
    simp only [lift, bind_ok]
    refine (WP.spec_ok _).mpr ⟨rfl, rfl, ?_⟩
    rw [or_xor_zero, hd, Nat.forall_lt_succ_right, and_assoc]; rfl
  · rintro ⟨d, _⟩ ⟨_, hd⟩
    pass ml_dsa.expand_private_loop0_loop0.body
    exact (WP.spec_ok _).mpr hd

/-- the loop over the rows: it samples the matrix row by row, computes t1, and compares t0 -/
theorem expand_loop (hS : IsShake H G) {p : Params} (hp : p.Approved) {K L : Std.Usize} (hK : K.val = p.k) (hL : L.val = p.l)
    {sk : List ℕ} (hR : InRange p sk) (rho : Std.Array Std.U8 32#usize) (hrho : bytes rho.val = skRho sk) (s2 t0 t10 : Std.Array Poly K)
    (s1h : Std.Array Poly L) (h1 : ∀ j < L.val, Hat (skDecodeS1 p sk j) s1h⟦j⟧) (h2 : ∀ i < K.val, ∀ n < 256, co s2⟦i⟧ n = skDecodeS2 p sk i n)
    (h3 : ∀ i < K.val, ∀ n < 256, co t0⟦i⟧ n = skDecodeT0 p sk i n) :
    Sim (fun r A => (∀ i < p.k, ∀ n < 256, co r.1⟦i⟧ n = skT1 p A sk i n) ∧
      (r.2.val = 0 ↔ ∀ i < p.k, ∀ n < 256, skDecodeT0 p sk i n = skT0 p A sk i n))
      (ml_dsa.expand_private_loop0 { start := 0#usize, «end» := K } s2 t0 rho s1h t10 0#i32) (ExpandA p G (skRho sk)) := by
  have ⟨nk, nl, _, _, _, _, nη, _, _⟩ := hp.bounds
  unfold ml_dsa.expand_private_loop0
  rw [expandA_eq, ← hrho]
  let E1 (k : ℕ) (y : Poly) (l : List (ℕ → ℤ)) := ∀ n < 256, co y n = skT1 p (allRows l) sk k n
  let E0 (k : ℕ) (l : List (ℕ → ℤ)) := ∀ n < 256, skDecodeT0 p sk k n = skT0 p (allRows l) sk k n
  refine Sim.map matOf (Sim.passes (Q := fun r A => A.length = K.val ∧ (∀ k l, A[k]? = some l → E1 k r.1⟦k⟧ l) ∧
      (r.2.val = 0 ↔ ∀ k l, A[k]? = some l → E0 k l)) (rangeAt K) (mono_matRow p G _) (fun v A => (∀ k l, A[k]? = some l → E1 k v.1⟦k⟧ l) ∧
      (v.2.val = 0 ↔ ∀ k l, A[k]? = some l → E0 k l)) hK ⟨fun _ _ h => by simp at h, by simp⟩ ?_ ?_) ?_
  · rintro i j ⟨t1, d⟩ A hi hj hA ⟨g1, g2⟩
    pass ml_dsa.expand_private_loop0.body
    rw [at_ s2 i hi, bind_ok]
    refine (t_row_sim hS hL (by omega) rho i (by omega) s1h s2⟦i.val⟧ h1 fun n hn => by
      unfold cz; rw [h2 i.val hi n hn]; have := abs_le.mp (hR.2 i.val (by omega) n hn); exact ⟨by omega, rfl⟩).after ?_
    rintro ⟨y1, y0⟩ l h
    simp only [uncurry_apply_pair] at h g1 g2 ⊢
    apply WP.spec_bind (diff_row t0 d i hi y0)
    intro d' hd'
    rw [assign_ t1 i y1 hi]
    refine (WP.spec_ok _).mpr ⟨_, rfl, Sim.set_snoc hi hA g1 fun n hn => (h n hn).1, ?_⟩
    rw [hd', g2, Sim.entries_snoc, hA]
    exact and_congr_right fun _ => forall₂_congr fun n hn => by rw [(h n hn).2, h3 i.val hi n hn]; exact eq_comm
  · rintro ⟨t1, d⟩ A hA h
    pass ml_dsa.expand_private_loop0.body
    exact (WP.spec_ok _).mpr ⟨_, rfl, hA, h⟩
  · rintro r A ⟨hA, g1, g2⟩
    have e (i : ℕ) (hi : i < p.k) := keyT_matOf (p := p) (show i < A.length by omega) (skDecodeS1 p sk) (skDecodeS2 p sk)
    refine ⟨fun i hi n hn => (g1 i _ (List.getElem?_eq_getElem (by omega)) n hn).trans (e i hi n).1,
      g2.trans ⟨fun h i hi n hn => ?_, fun h i l hl n hn => ?_⟩⟩
    · exact (h i _ (List.getElem?_eq_getElem (by omega)) n hn).trans (e i hi n).2
    · obtain ⟨hi, rfl⟩ := List.getElem?_eq_some_iff.mp hl
      exact (h i (by omega) n hn).trans (e i (by omega) n).2.symm

/-- a key that is loaded with success, and one that is not -/
def Loaded (p : Params) (G : List ℕ → ℕ → ℕ) (sk : List ℕ) {K L : Std.Usize} (r : core.result.Result (types.PrivateKey K L) Str) (b : Bool) :
    Prop :=
  match r with
  | .Ok key => b = true ∧ GoodPrivate p sk key
  | .Err m => b = false ∧ LoadError p G sk m

/-- **Loading a private key** accepts exactly the keys that pass `PrivateKeyOk`, and names the first check that fails. -/
theorem expand_private_sim (hS : IsShake H G) {p : Params} (hp : p.Approved) {K L PK SK : Std.Usize} {η : Std.I32}
    (U : KeyArgs p K L PK SK η) (sk : Std.Array Std.U8 SK) :
    Sim (Loaded p G (bytes sk.val)) (ml_dsa.expand_private K L PK η sk) (PrivateKeyOk p H G (bytes sk.val)) := by
  have hK := U.K
  have hL := U.L
  have ⟨nk, nl, _, _, _, _, nη, _, _⟩ := hp.bounds
  have hη : p.η ≤ 4 := by omega
  unfold ml_dsa.expand_private PrivateKeyOk
  simp only
  refine Sim.step (sk_decode_spec hp U sk _ _ _) ?_
  rintro ⟨r, s1, s2, t0⟩ h
  cases r with
  | Err e =>
    rw [ite_eq_left h.1]
    simp only [uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch, bind_ok, residual_err]
    exact Sim.ret ⟨rfl, fun _ => h.2, fun hR => absurd hR h.1⟩
  | Ok t =>
  obtain ⟨rho, cap_k, tr⟩ := t
  obtain ⟨hR, h1, h2, h3, h4, h5, h6⟩ := h
  rw [ite_eq_right (not_not.mpr hR)]
  simp only at h4 h5 h6
  simp only [uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
  refine Sim.step (ntt_into_spec s1 _ h4 fun k hk n hn => (hR.1 k (by omega) n hn).trans (by norm_num; omega)) fun s1h hh1 => ?_
  refine Sim.bind (mono_expandA _ _ _) (fun _ => Run.mono_pure _) (expand_loop hS hp hK hL hR rho h1 s2 t0 _ s1h hh1 h5 h6).keep ?_
  rintro ⟨t1, d⟩ A ⟨⟨g1, g2⟩, hA⟩
  refine Sim.det ?_
  simp only [uncurry_apply_pair] at g1 g2 ⊢
  -- the text of an error: A is the only matrix of this key
  have text (m : Str) (no : (∃ i < p.k, ∃ n < 256, skDecodeT0 p (bytes sk.val) i n ≠ skT0 p A (bytes sk.val) i n) →
      m = toStr "Alg 25: t0 does not match s1 and s2") (yes : (∀ i < p.k, ∀ n < 256, skDecodeT0 p (bytes sk.val) i n = skT0 p A (bytes sk.val) i n) →
      m = toStr "Alg 25: tr does not match the public key") : LoadError p G (bytes sk.val) m :=
    ⟨fun n => absurd hR n, fun _ A' hA' => by rw [Run.unique (mono_expandA _ _ _) hA' hA]; exact ⟨no, yes⟩⟩
  by_cases c : d.val = 0
  swap
  · rw [ite_eq_right (fun h => c (by rw [h]; rfl))]
    exact (WP.spec_ok _).mpr ⟨decide_eq_false fun h => c (g2.mpr h.1), text _ (fun _ => rfl) fun h => absurd (g2.mpr h) c⟩
  rw [ite_eq_left (IScalar.eq_of_val_eq c)]
  apply WP.spec_bind (pk_encode_spec hp hK U.PK rho t1 fun k hk n hn => by rw [g1 k hk n hn]; exact t1_range k n)
  intro a ha
  have ha : bytes a.val = skPublic p A (bytes sk.val) := by rw [ha, h1]; exact pkEncode_congr g1
  tidy
  runs hS.read_first (Array.to_slice (Array.make 1#usize [Array.to_slice a])) (Std.Array.repeat 64#usize 0#u8) with ⟨x, s12⟩ htr
  rw [join_one, Array.val_to_slice, ha] at htr
  simp only [uncurry_apply_pair] at htr ⊢
  generalize Array.from_slice (Std.Array.repeat 64#usize 0#u8) s12 = tr' at htr ⊢
  have htr : bytes tr'.val = first 64 (H (skPublic p A (bytes sk.val))) := htr
  rw [arr_eq, bind_ok]
  by_cases c' : tr'.val = tr.val
  swap
  · rw [decide_eq_false c', ite_eq_right (by simp)]
    exact (WP.spec_ok _).mpr ⟨decide_eq_false fun h => c' (bytes_inj (by rw [htr, h3]; exact h.2.symm)),
      text _ (fun ⟨i, hi, n, hn, ne⟩ => absurd (g2.mp c i hi n hn) ne) fun _ => rfl⟩
  rw [decide_eq_true c', ite_eq_left rfl]
  apply WP.spec_bind (ntt_into_spec s2 _ h5 fun k hk n hn => (hR.2 k (by omega) n hn).trans (by norm_num; omega))
  intro s2h hh2
  apply WP.spec_bind (ntt_into_spec t0 _ h6 fun k _ n _ => by
    have := decodeT0_range p (bytes sk.val) k n
    rw [abs_le]; norm_num at this ⊢; omega)
  intro t0h hh3
  refine (WP.spec_ok _).mpr ⟨decide_eq_true ⟨g2.mp c, by rw [← h3, ← c', htr]⟩, bytes_ok _, ?_, hR, ⟨h1, h2, h3, hh1, hh2, hh3⟩⟩
  rw [bytes_length, ← U.SK]; simp
end fips204
