module
public import Fips204.Code.Vector
public import Fips204.Math.Private
public import Fips204.Code.KeyBytes
public import Fips204.Code.Secret
public import Fips204.Code.Verify
/-!
# Key generation

`key_gen_internal_sim`: for the three approved parameter sets, `key_gen_internal` is Algorithm 6. `IsPrivate` says what is
stored for a private key, as `IsKey` does for a public key.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec Finset
variable {H G : List ℕ → ℕ → ℕ}

/-! ## t = A·s1 + s2 -/

/-- **`t_row`**: row i of t = A·s1 + s2, and its two halves. It samples row i of A and needs no other. -/
theorem t_row_sim (hS : IsShake H G) {p : Params} {L : Std.Usize} (hL : L.val = p.l) (hl : p.l ≤ 255) (rho : Std.Array Std.U8 32#usize) (i : Std.Usize)
    (hi : i.val < 256) (s1h : Std.Array Poly L) (s_2 : Poly) {s1 s2 : ℕ → ℕ → ℤ} (h1 : ∀ j < L.val, Hat (s1 j) s1h⟦j⟧)
    (h2 : ∀ n < 256, (-q ≤ co s_2 n ∧ co s_2 n ≤ q) ∧ cz s_2 n = s2 i.val n) :
    Sim (fun r l => ∀ n < 256, co r.1 n = keyT1 p (allRows l) s1 s2 i.val n ∧
      co r.2 n = keyT0 p (allRows l) s1 s2 i.val n) (ml_dsa.t_row false rho i s1h s_2) (matRow p G (bytes rho.val) i.val) := by
  unfold ml_dsa.t_row
  refine (expand_a_mul_sim hS hL hl rho i hi s1h fun j hj => (h1 j hj).2).after ?_
  rintro v l ⟨v1, v2⟩
  apply WP.spec_bind (inv_ntt_into_spec v _ fun k hk => by obtain rfl : k = 0 := (by simpa using hk); exact v1.mono (by omega))
  intro a ha
  have ha := ha 0 (by simp)
  have hat : ∀ n < 256, (co a⟦0⟧ n + co s_2 n) % q = keyT p (allRows l) s1 s2 i.val n := fun n hn => by
    unfold keyT
    rw [show (co a⟦0⟧ n + co s_2 n) % q = ((cz a⟦0⟧ n + cz s_2 n).val : ℤ) by unfold cz; rw [← Int.cast_add, ZMod.val_intCast]; rfl,
      ha.2 n hn, (h2 n hn).2]
    refine congrArg (fun y : Zq => (y.val : ℤ)) (congrArg (· + _) (invNTT_congr (fun m hm => ?_) n))
    rw [v2 m hm, mul_assoc, mul_comm Rinv, R_Rinv, mul_one]
    exact sum_congr rfl fun j hj => by rw [(h1 j (by rw [hL]; exact mem_range.mp hj)).1 m hm]
  -- t and its halves
  apply WP.spec_bind (build (inst := ml_dsa.t_row.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32 false L) (f := (a, s_2))
    (fun n (x : Std.I32) => x.val = (co a⟦0⟧ n + co s_2 n) % q) fun n hn => by
      simp only [ml_dsa.t_row.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
      have hn : n.val < 256 := hn
      have b1 := ha.1 n.val hn
      have b2 := (h2 n.val hn).1
      have e1 : (a⟦0⟧⟦n.val⟧).val = co a⟦0⟧ n.val := rfl
      have e2 : (s_2⟦n.val⟧).val = co s_2 n.val := rfl
      rw [at_ a 0#usize (by simp), bind_ok, at256 _ n hn, bind_ok, at256 _ n hn, bind_ok]
      step as ⟨x, hx⟩
      apply WP.spec_bind (full_reduce32_spec _ (by omega) (by omega))
      intro y hy
      exact (WP.spec_ok _).mpr ⟨by rw [hy, hx, e1, e2], rfl⟩)
  intro t ht
  have ht : ∀ n < 256, co t n = keyT p (allRows l) s1 s2 i.val n := fun n hn => (ht n hn).trans (hat n hn)
  apply WP.spec_mono (power2round_spec t fun n hn => by rw [ht n hn]; exact keyT_range _ n)
  exact fun r hr n hn => ⟨(hr n hn).1.trans (by rw [ht n hn]; rfl), (hr n hn).2.trans (by rw [ht n hn]; rfl)⟩

/-- the same for the matrix with the given rows -/
theorem keyT_matOf {p : Params} {A : List (List (ℕ → ℤ))} {k : ℕ} (h : k < A.length) (s1 s2 : ℕ → ℕ → ℤ) (n : ℕ) :
    keyT1 p (allRows A[k]) s1 s2 k n = keyT1 p (matOf A) s1 s2 k n ∧
    keyT0 p (allRows A[k]) s1 s2 k n = keyT0 p (matOf A) s1 s2 k n := by
  unfold keyT1 keyT0
  rw [keyT_row (A' := matOf A) fun j _ => (matOf_row h j).symm]; exact ⟨rfl, rfl⟩

/-! ## Public and private keys -/

/-- what is stored for a private key: ρ, K, tr and the NTTs of s1, s2 and t0 -/
structure IsPrivate (p : Params) (sk : List ℕ) {K L : Std.Usize} (e : types.PrivateKey K L) : Prop where
  rho : bytes e.rho.val = skRho sk
  cap_k : bytes e.cap_k.val = skK sk
  tr : bytes e.tr.val = skTr sk
  s1 : ∀ i < L.val, Hat (skDecodeS1 p sk i) e.s_1_hat⟦i⟧
  s2 : ∀ i < K.val, Hat (skDecodeS2 p sk i) e.s_2_hat⟦i⟧
  t0 : ∀ i < K.val, Hat (skDecodeT0 p sk i) e.t_0_hat⟦i⟧

/-- a public key and what is stored for it -/
structure GoodPublic (p : Params) (H : List ℕ → ℕ → ℕ) (pk : List ℕ) {K L : Std.Usize} (e : types.PublicKey K L) : Prop where
  bytes : Bytes pk
  length : pk.length = 32 + p.k * 320
  key : IsKey p H pk e

/-- the public key with the parts ρ and t1 -/
theorem goodPublic {p : Params} {K L : Std.Usize} (hK : K.val = p.k) {e : types.PublicKey K L} {ρ : List ℕ} {t1 : ℕ → ℕ → ℤ} (hρ : bytes e.rho.val = ρ)
    (h1 : ∀ i n, 0 ≤ t1 i n ∧ t1 i n ≤ 1023) (htr : bytes e.tr.val = first 64 (H (pkEncode p ρ t1)))
    (ht : ∀ k < K.val, Hat (fun n => t1 k n * 2^13) e.t1_d2_hat⟦k⟧) : GoodPublic p H (pkEncode p ρ t1) e := by
  have lr : ρ.length = 32 := by rw [← hρ, bytes_length]; simp
  obtain ⟨d1, d2⟩ := pk_decode_encode (p := p) lr (t1 := t1) fun i _ n _ => by have := h1 i n; omega
  refine ⟨fun x hx => ?_, length_pkEncode lr _, hρ.trans d1.symm, htr, fun k hk => (ht k hk).congr fun n hn => by rw [d2 k (by omega) n hn]⟩
  rcases List.mem_append.mp hx with h | h
  · rw [← hρ] at h; exact bytes_ok _ x h
  · obtain ⟨_, _, h⟩ := List.mem_flatMap.mp h; exact bytes_pack _ _ x h

/-- a private key and what is stored for it -/
structure GoodPrivate (p : Params) (sk : List ℕ) {K L : Std.Usize} (e : types.PrivateKey K L) : Prop where
  bytes : Bytes sk
  length : sk.length = skLen p
  range : InRange p sk
  key : IsPrivate p sk e

/-- the loop over the rows -/
theorem key_loop (hS : IsShake H G) {p : Params} {K L : Std.Usize} (hK : K.val = p.k) (hL : L.val = p.l) (hk : p.k ≤ 256) (hl : p.l ≤ 255)
    (rho : Std.Array Std.U8 32#usize) (s1h : Std.Array Poly L) (s_2 t10 t00 : Std.Array Poly K) {s1 s2 : ℕ → ℕ → ℤ} (h1 : ∀ j < L.val, Hat (s1 j) s1h⟦j⟧)
    (h2 : ∀ k < K.val, ∀ n < 256, (-q ≤ co s_2⟦k⟧ n ∧ co s_2⟦k⟧ n ≤ q) ∧ cz s_2⟦k⟧ n = s2 k n) :
    Sim (fun r A => ∀ k < p.k, ∀ n < 256, co r.1⟦k⟧ n = keyT1 p A s1 s2 k n ∧ co r.2⟦k⟧ n = keyT0 p A s1 s2 k n)
      (ml_dsa.key_gen_internal_loop false { start := 0#usize, «end» := K } rho s_2 s1h t10 t00) (ExpandA p G (bytes rho.val)) := by
  unfold ml_dsa.key_gen_internal_loop
  let E1 (k : ℕ) (y : Poly) (l : List (ℕ → ℤ)) := ∀ n < 256, co y n = keyT1 p (allRows l) s1 s2 k n
  let E0 (k : ℕ) (y : Poly) (l : List (ℕ → ℤ)) := ∀ n < 256, co y n = keyT0 p (allRows l) s1 s2 k n
  refine Sim.map matOf (Sim.passes (Q := fun r A => A.length = K.val ∧
    (∀ k l, A[k]? = some l → E1 k r.1⟦k⟧ l) ∧ ∀ k l, A[k]? = some l → E0 k r.2⟦k⟧ l)
    (rangeAt K) (mono_matRow p G _) (fun v A => (∀ k l, A[k]? = some l → E1 k v.1⟦k⟧ l) ∧ ∀ k l, A[k]? = some l → E0 k v.2⟦k⟧ l) hK
    ⟨fun _ _ h => by simp at h, fun _ _ h => by simp at h⟩ ?_ ?_) ?_
  · rintro i j ⟨t1, t0⟩ A hi hj hA ⟨g1, g0⟩
    pass ml_dsa.key_gen_internal_loop.body
    rw [at_ s_2 i hi, bind_ok]
    refine (t_row_sim hS hL hl rho i (by omega) s1h s_2⟦i.val⟧ h1 (h2 i.val hi)).after ?_
    rintro ⟨y1, y0⟩ l h
    simp only [uncurry_apply_pair] at h ⊢
    rw [assign_ t1 i y1 hi, assign_ t0 i y0 hi]
    exact (WP.spec_ok _).mpr ⟨_, rfl, Sim.set_snoc hi hA g1 fun n hn => (h n hn).1, Sim.set_snoc hi hA g0 fun n hn => (h n hn).2⟩
  · rintro ⟨t1, t0⟩ A hA h
    pass ml_dsa.key_gen_internal_loop.body
    exact (WP.spec_ok _).mpr ⟨_, rfl, hA, h⟩
  · rintro r A ⟨hA, g1, g0⟩ k hk n hn
    have h : k < A.length := by omega
    obtain ⟨e1, e0⟩ := keyT_matOf h s1 s2 n
    exact ⟨(g1 k _ (List.getElem?_eq_getElem h) n hn).trans e1, (g0 k _ (List.getElem?_eq_getElem h) n hn).trans e0⟩

/-- **`key_gen_internal` is Algorithm 6.** -/
theorem key_gen_internal_sim (hS : IsShake H G) (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {K L PK SK : Std.Usize}
    {η : Std.I32} (U : KeyArgs p K L PK SK η) (xi : Std.Array Std.U8 32#usize) :
    Sim (fun r c => GoodPublic p H c.1 r.1 ∧ GoodPrivate p c.2 r.2) (ml_dsa.key_gen_internal false K L PK η xi)
      (KeyGen_internal p H G (bytes xi.val)) := by
  have hK := U.K
  have hL := U.L
  have hη := U.η
  have ⟨nk, nl, _, _, _, _, nη, _, _⟩ := hp.bounds
  unfold ml_dsa.key_gen_internal
  tidy
  obtain ⟨kb, hkb, e1⟩ := low_byte_usize K (by omega)
  obtain ⟨lb, hlb, e2⟩ := low_byte_usize L (by omega)
  rw [e1, bind_ok, e2, bind_ok]
  -- the 128 bytes
  refine Sim.step (shake256_wiped_spec hW _ _) fun h hh => ?_
  rw [show join (Array.to_slice (Array.make 3#usize [Array.to_slice xi, Array.to_slice (Array.make 1#usize [kb]),
    Array.to_slice (Array.make 1#usize [lb])])) = bytes xi.val ++ [p.k, p.l] by
      simp [join, Array.to_slice, bytes, hkb, hlb, hK, hL]] at hh
  generalize Array.from_slice _ h = h at hh ⊢
  have hh : bytes h.val = first 128 (H (bytes xi.val ++ [p.k, p.l])) := hh
  obtain ⟨x, rho, a1, -, a2, hrho⟩ := array_part (M := 32#usize) h 0#usize 32#usize (by simp) (by simp)
  rw [a1, bind_ok, a2, bind_ok, expect_ok, bind_ok]
  obtain ⟨x, rho', a1, a2, -, hrho'⟩ := array_part (M := 64#usize) h 32#usize 96#usize (by simp) (by simp)
  rw [a1, bind_ok, a2, bind_ok, expect_ok, bind_ok]
  obtain ⟨x, cap_k, a1, a2, -, hcap⟩ := array_part (M := 32#usize) h 96#usize 128#usize (by simp) (by simp)
  rw [a1, bind_ok, a2, bind_ok, expect_ok, bind_ok]
  rw [hh] at hrho hrho' hcap
  have hsl : (first 128 (H (bytes xi.val ++ [p.k, p.l]))).length = 128 := by simp [first]
  unfold KeyGen_internal
  generalize first 128 (H (bytes xi.val ++ [p.k, p.l])) = hs at hsl hrho hrho' hcap ⊢
  have hrho : hs.take 32 = bytes rho.val := by simpa using hrho.symm
  have hrho' : (hs.drop 32).take 64 = bytes rho'.val := hrho'.symm
  have hcap : hs.drop 96 = bytes cap_k.val := by
    rw [hcap]; exact (List.take_of_length_le (by rw [List.length_drop, hsl]; decide)).symm
  simp only
  rw [hrho, hrho', hcap, Run.comm]
  -- s1 and s2
  refine Sim.bind (mono_expandS _ _ _) (fun _ => Run.mono_bind (mono_expandA _ _ _) fun _ => Run.mono_pure _)
    (expand_s_sim hW (nη.imp And.left And.left) hK hL (by omega) η hη rho' _ _).keep ?_
  rintro ⟨s_1, s_2⟩ ⟨s1, s2⟩ ⟨⟨h1, h2⟩, hret⟩
  obtain ⟨b1, b2⟩ := expandS_range hret
  simp only [uncurry_apply_pair] at h1 h2 b1 b2 ⊢
  refine Sim.step (ntt_into_spec s_1 _ (f := s1) (fun k hk n hn => by rw [h1 k (by omega)]) fun k hk n hn =>
    (b1 k (by omega) n).trans (by norm_num; omega)) fun s1h hs1 => ?_
  -- Â, row by row, and t
  refine Sim.bind (mono_expandA _ _ _) (fun _ => Run.mono_pure _) (key_loop hS hK hL (by omega) (by omega) rho s1h s_2 _ _ hs1 fun k hk n hn => by
    unfold cz; rw [h2 k (by omega)]; have := abs_le.mp (b2 k (by omega) n); exact ⟨by omega, rfl⟩) ?_
  rintro ⟨t1, t0⟩ A g
  let pk := pkEncode p (bytes rho.val) (keyT1 p A s1 s2)
  refine Sim.det (c := (pk, skEncode p (bytes rho.val) (bytes cap_k.val) (first 64 (H pk)) s1 s2 (keyT0 p A s1 s2))) ?_
  have g1 := fun k hk n hn => (g k hk n hn).1
  have g0 := fun k hk n hn => (g k hk n hn).2
  simp only [uncurry_apply_pair] at g1 g0 ⊢
  -- pk and tr
  apply WP.spec_bind (pk_encode_spec hp hK U.PK rho t1 fun k hk n hn => by rw [g1 k hk n hn]; exact t1_range k n)
  intro a7 h7
  have h7 : bytes a7.val = pk := h7.trans (pkEncode_congr g1)
  runs hS.read_first (Array.to_slice (Array.make 1#usize [Array.to_slice a7])) (Std.Array.repeat 64#usize 0#u8) with ⟨x, s12⟩ htr
  rw [join_one, Array.val_to_slice, h7] at htr
  simp only [uncurry_apply_pair] at htr ⊢
  generalize Array.from_slice (Std.Array.repeat 64#usize 0#u8) s12 = tr at htr ⊢
  have htr : bytes tr.val = first 64 (H pk) := htr
  -- the stored vectors
  apply WP.spec_bind (ntt_t1_d2_spec t1 (fun k hk n hn => g1 k (by omega) n hn) t1_range)
  intro th hth
  apply WP.spec_bind (ntt_into_spec s_2 _ (f := s2) (fun k hk n hn => by rw [h2 k (by omega)]) fun k hk n hn =>
    (b2 k (by omega) n).trans (by norm_num; omega))
  intro s2h hs2
  apply WP.spec_bind (ntt_into_spec t0 _ (f := keyT0 p A s1 s2) (fun k hk n hn => g0 k (by omega) n hn) fun k hk n hn => by
    have := t0_range (p := p) (A := A) (s1 := s1) (s2 := s2) k n; rw [abs_le]; norm_num at this ⊢; omega)
  intro t0h ht0
  have lr : (bytes rho.val).length = 32 := by rw [bytes_length]; simp
  have lc : (bytes cap_k.val).length = 32 := by rw [bytes_length]; simp
  have lt : (first 64 (H pk)).length = 64 := by simp [first]
  have R : SkRange p s1 s2 (keyT0 p A s1 s2) := ⟨fun i hi n _ => b1 i hi n, fun i hi n _ => b2 i hi n, fun i _ n _ => t0_range i n⟩
  obtain ⟨c1, c2, c3, c4, c5, c6⟩ := sk_decode_encode lr lc lt s1 s2 (keyT0 p A s1 s2) hp R
  exact (WP.spec_ok _).mpr ⟨goodPublic hK rfl t1_range htr hth,
    ⟨bytes_skEncode _ _ _ (bytes_ok _) (bytes_ok _) (by rw [← htr]; exact bytes_ok _), length_skEncode lr lc lt _ _ _,
      ⟨fun i hi n hn => by rw [c4 i hi n hn]; exact b1 i hi n, fun i hi n hn => by rw [c5 i hi n hn]; exact b2 i hi n⟩,
      ⟨c1.symm, c2.symm, by rw [c3]; exact htr, fun k hk => (hs1 k hk).congr fun n hn => (c4 k (by omega) n hn).symm,
        fun k hk => (hs2 k hk).congr fun n hn => (c5 k (by omega) n hn).symm, fun k hk => (ht0 k hk).congr fun n hn => (c6 k (by omega) n hn).symm⟩⟩⟩
end fips204
