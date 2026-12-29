module
public import Fips204.Code.Pack
public import Fips204.Code.Hint
/-!
# Keys and signatures as bytes (`encodings.rs`)

`pk_decode`, `sig_decode` and `w1_encode` are Algorithms 23, 27 and 28, for the parameters the crate passes (`Args`).
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- the const generics and arguments that the crate passes for parameter set p -/
structure Args (p : Params) (K L LD W1 SIG : Std.Usize) (β γ1 γ2 ω τ : Std.I32) : Prop where
  K : K.val = p.k
  L : L.val = p.l
  LD : LD.val = p.lam4
  W1 : W1.val = p.k * (32 * wbits p)
  SIG : SIG.val = p.lam4 + p.l * (32 * zbits p) + (p.ω + p.k)
  β : β.val = p.β
  γ1 : γ1.val = p.γ1
  γ2 : γ2.val = p.γ2
  ω : ω.val = p.ω
  τ : τ.val = p.τ

/-! ## `sig_decode` -/

theorem width_γ1 {p : Params} (hp : p.Approved) {a γ1 : Std.I32} (hγ : γ1.val = p.γ1) (ha : a.val = γ1.val - 1) :
    Width a γ1 (zbits p) := by
  have nγ := hp.bounds.γ1
  refine ⟨by omega, by omega, by omega, by omega, ?_⟩
  rcases nγ with ⟨a', b⟩ | ⟨a', b⟩ <;>
    rw [b, show (a.val + γ1.val).toNat = _ from congrArg Int.toNat (by rw [ha, hγ, a'])] <;> decide +kernel

/-- 1 + bitlen (γ1 − 1) is the length of a packed coefficient of y and z -/
theorem zbits_code {p : Params} (hp : p.Approved) {a γ1 : Std.I32} (hγ : γ1.val = p.γ1) (ha : a.val = γ1.val - 1) :
    helpers.bit_length a ⦃ r => 1 + r.val = zbits p ∧ zbits p ≤ 20 ⦄ := by
  have nγ := hp.bounds.γ1
  exact WP.spec_mono (bit_length_spec a (by omega)) fun r h => ⟨by rw [h, ha, hγ]; rfl, by omega⟩

/-- the loop over the coefficients of z -/
theorem sig_loop {p : Params} {L SIG : Std.Usize} {a γ1 : Std.I32} (W : Width a γ1 (zbits p)) (ha : a.val = γ1.val - 1)
    (hγ : γ1.val = p.γ1) (hb : 131072 ≤ γ1.val) (sig : Std.Array Std.U8 SIG) (z0 : Std.Array Poly L) (start n : Std.Usize)
    (hn : n.val = 32 * zbits p) (h0 : start.val = p.lam4) (hS : start.val + L.val * n.val ≤ SIG.val) :
    encodings.sig_decode_loop { start := 0#usize, «end» := L } γ1 sig z0 start n ⦃ z =>
      ∀ j < L.val, ∀ n < 256, co z⟦j⟧ n = sigZ p (bytes sig.val) j n ⦄ := by
  unfold encodings.sig_decode_loop sigZ
  rw [← hγ, ← h0]
  refine for_each (fun j _ y => ∀ m < 256, co y m = BitUnpack (zbits p) γ1.val (part start.val (32 * zbits p) j (bytes sig.val)) m) (fun j j' v hj hj' _ => ?_) (fun v => by pass encodings.sig_decode_loop.body)
  pass encodings.sig_decode_loop.body
  refine bounds hj hS fun x y hx hy _ hN => ?_
  obtain ⟨z, e, h⟩ := unpack_block W (by omega) hj hn hx hy hN v sig
  rw [e, bind_ok]
  step as ⟨a', ha'⟩
  obtain rfl : a' = a := IScalar.eq_of_val_eq (by omega)
  exact h j'

/-- **`sig_decode`** is Algorithm 27. On any bytes it does not panic; it accepts exactly the signatures whose hint
    part is well formed. -/
theorem sig_decode_spec {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32}
    (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) (sig : Std.Array Std.U8 SIG) :
    encodings.sig_decode K L LD γ1 ω sig ⦃ r =>
      Answer (HintOk p.k p.ω (sigY p (bytes sig.val))) (fun r => bytes r.1.val = sigC p (bytes sig.val) ∧
        (∀ j < L.val, ∀ n < 256, co r.2.1⟦j⟧ n = sigZ p (bytes sig.val) j n) ∧
        ∀ k < K.val, ∀ n < 256, co r.2.2⟦k⟧ n = hint p.ω (sigY p (bytes sig.val)) k n) r ⦄ := by
  have ⟨nk, nl, nlam, nω, _, _, _, nγ, _⟩ := hp.bounds
  have hL := U.L
  have hK := U.K
  have hLD := U.LD
  have hγ := U.γ1
  have hω := U.ω
  have hS := U.SIG
  have hm : p.l * (32 * zbits p) ≤ 7 * (32*20) := Nat.mul_le_mul nl.2 (by omega)
  have hγb : 131072 ≤ γ1.val ∧ γ1.val ≤ 524288 := by omega
  unfold encodings.sig_decode
  simp only
  -- c̃
  obtain ⟨s, e1, hs, hsl⟩ := slice_ sig 0#usize LD (by simp) (by omega)
  obtain ⟨x, back, e2, e3, hc⟩ := copy_to (Std.Array.repeat LD 0#u8) s 0#usize LD (by rw [hsl]; simp) (le_refl _)
  rw [e2, bind_ok, uncurry_apply_pair, e1, bind_ok, e3, bind_ok]
  have hc : bytes (back s).val = sigC p (bytes sig.val) := by
    rw [List.take_of_length_le (by simp)] at hc
    rw [hc, hs, List.slice, bytes_take, bytes_drop, hLD]; simp [sigC]
  generalize back s = ct at hc ⊢
  -- z
  step as ⟨a, ha⟩
  apply WP.spec_bind (zbits_code hp hγ ha)
  rintro i1 ⟨hi1, _⟩
  step as ⟨i2, hi2⟩
  step as ⟨n, hn⟩
  have hst : L.val * n.val = p.l * (32 * zbits p) := by rw [hL, show n.val = 32 * zbits p by omega]
  apply WP.spec_bind (sig_loop (width_γ1 hp hγ ha) ha hγ hγb.1 sig _ LD n (by omega) hLD (by omega))
  intro z1 hz1
  -- h
  step as ⟨i3, hi3⟩
  step as ⟨i4, hi4⟩
  obtain ⟨y, e4, hy, hyl⟩ := slice_from sig i4 (by omega)
  refine via e4 ?_
  have hy : bytes y.val = sigY p (bytes sig.val) := by rw [hy, bytes_drop, hi4, hi3, hst, hLD]; rfl
  apply WP.spec_bind (hint_bit_unpack_spec K ω y hω (by omega) (by omega))
  intro r hr
  rw [hy, hK] at hr
  cases r with
  | Err e =>
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok, residual_err]
    exact (WP.spec_ok _).mpr hr
  | Ok h =>
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok]
    exact (WP.spec_ok _).mpr ⟨hr.1, hc, hz1, by rw [hK]; exact hr.2⟩

/-! ## `pk_decode` -/

theorem blqd_spec : encodings.pk_decode.BLQD ⦃ r => r.val = 10 ⦄ := by
  unfold encodings.pk_decode.BLQD
  have hQ := q_val
  step as ⟨i, hi⟩
  apply WP.spec_bind (bit_length_spec i (by omega))
  intro i1 hi1
  rw [hi, hQ] at hi1
  have hi1' : i1.val = 23 := by rw [hi1]; decide +kernel
  have hD := D_usize
  simp only [lift, bind_ok]
  generalize (UScalar.cast .Usize D : Std.Usize) = d at hD ⊢
  step as ⟨r, hr⟩
  omega

/-- 2^10 − 1, as the code computes it -/
theorem mask10 {i : Std.Usize} (h : i.val = 10) :
    (do let a ← 1#i32 <<< i; a - 1#i32) ⦃ (r : Std.I32) => r.val = 1023 ⦄ := by
  apply WP.spec_bind (shl 1#i32 i (by omega) (by simp) (by rw [h]; decide))
  intro a ha
  rw [h, show (1#i32 : Std.I32).val = 1 from rfl] at ha
  step as ⟨r, hr⟩
  rw [hr, ha]; norm_num

theorem pk_loop {p : Params} (hp : p.Approved) {K PK : Std.Usize} (hK : K.val = p.k) (hN : PK.val = 32 + p.k * 320)
    (pk : Std.Array Std.U8 PK) (t0 : Std.Array Poly K) :
    encodings.pk_decode_loop { start := 0#usize, «end» := K } pk t0 ⦃ t =>
      ∀ k < K.val, ∀ n < 256, co t⟦k⟧ n = pkT1 (bytes pk.val) k n ⦄ := by
  have nk := hp.bounds.k
  unfold encodings.pk_decode_loop
  refine for_each (fun k _ y => ∀ n < 256, co y n = pkT1 (bytes pk.val) k n) (fun k k' v hk hk' _ => ?_)
    (fun v => by pass encodings.pk_decode_loop.body)
  pass encodings.pk_decode_loop.body
  obtain ⟨i, eb, hi⟩ := ex_ok blqd_spec
  step as ⟨j2, hj2⟩
  rw [eb, bind_ok]
  step as ⟨j3, hj3⟩
  step as ⟨j4, hj4⟩
  step as ⟨j5, hj5⟩
  step as ⟨j6, hj6⟩
  step as ⟨j7, hj7⟩
  step as ⟨j8, hj8⟩
  rw [hi] at hj3 hj7
  obtain ⟨z, e, hz, hzl⟩ := slice_ pk j4 j8 (by omega) (by omega)
  refine via e ?_
  obtain ⟨m, e, hm⟩ := ex_ok (mask10 hi)
  obtain ⟨m', e', e⟩ := bind_inv e
  rw [e', bind_ok, e, bind_ok, get_mut_ v k hk, bind_ok, uncurry_apply_pair]
  apply WP.spec_bind (simple_bit_unpack_spec z m v⟦k.val⟧ (c := 10) ⟨by simp, by simp, by omega, by omega, by
    rw [hm]; decide +kernel⟩ (by omega))
  intro r hr
  refine (WP.spec_ok _).mpr ⟨r, rfl, fun n hn => ?_⟩
  rw [hr n hn, hz, bytes_slice _ (off := 32) (n := 320) (i := k.val) (by omega) (by omega)]; rfl

theorem pkT1_range (pk : List ℕ) (k n : ℕ) : 0 ≤ pkT1 pk k n ∧ pkT1 pk k n ≤ 1023 := by
  unfold pkT1 SimpleBitUnpack field
  have := Nat.mod_lt (num (part 32 320 k pk) / 2^(10*n)) (show 0 < 2^10 by norm_num)
  constructor <;> omega

/-- **`pk_decode`** is Algorithm 23; every byte string of the right length decodes, without panic -/
theorem pk_decode_spec {p : Params} (hp : p.Approved) {K PK : Std.Usize} (hK : K.val = p.k) (hN : PK.val = 32 + p.k * 320)
    (pk : Std.Array Std.U8 PK) :
    encodings.pk_decode K pk ⦃ r => bytes r.1.val = pkRho (bytes pk.val) ∧
      ∀ k < K.val, ∀ n < 256, co r.2⟦k⟧ n = pkT1 (bytes pk.val) k n ⦄ := by
  have nk := hp.bounds.k
  unfold encodings.pk_decode
  obtain ⟨x, rho, e1, e2, -, hrho⟩ := array_part (M := 32#usize) pk 0#usize 32#usize (by simp) (by show 32 ≤ PK.val; omega)
  rw [e1, bind_ok, e2, bind_ok, expect_ok, bind_ok]
  apply WP.spec_bind (pk_loop hp hK hN pk _)
  intro t1 ht1
  exact (WP.spec_ok _).mpr ⟨by simpa [pkRho] using hrho, ht1⟩

/-! ## `w1_encode` -/

/-- one packed polynomial after another -/
theorem w1_rows {K : Std.Usize} (b : Std.I32) (w1 : Std.Array Poly K) (o : Slice Std.U8) {c : ℕ} (W : Width 0#i32 b c)
    (hc : c ≤ 6) (hK : K.val ≤ 8) (hlen : o.val.length = K.val * (32*c))
    (hw : ∀ k < K.val, ∀ n < 256, 0 ≤ co w1⟦k⟧ n ∧ co w1⟦k⟧ n ≤ b.val) (stp : Std.Usize) (hs : stp.val = 32*c) :
    encodings.w1_encode_loop { start := 0#usize, «end» := K } w1 o b stp ⦃ r =>
      bytes r.val = (List.range K.val).flatMap fun i => pack c fun n => (co w1⟦i⟧ n).toNat ⦄ := by
  have hb := W.b0
  have hcb := W.c
  rw [show (0#i32 : Std.I32).val = 0 from rfl, zero_add] at hcb
  have hm : K.val * (32*c) ≤ 8 * (32*6) := Nat.mul_le_mul hK (by omega)
  rw [← hs] at hlen hm
  unfold encodings.w1_encode_loop
  apply for_range (fun k (o : Slice Std.U8) => o.val.length = K.val * stp.val ∧
    bytes (o.val.take (k * stp.val)) = (List.range k).flatMap fun i => pack c fun n => (co w1⟦i⟧ n).toNat) (Nat.zero_le _)
    ⟨hlen, by simp [bytes]⟩
  · rintro k k' o _ hk hk' ⟨h1, h2⟩
    pass encodings.w1_encode_loop.body
    have b1 : (k.val + 1) * stp.val ≤ K.val * stp.val := Nat.mul_le_mul_right _ (by omega)
    have b2 : (k.val + 1) * stp.val = k.val * stp.val + stp.val := by ring
    rw [at_ w1 k hk, bind_ok]
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    rw [← hi2] at b1 b2
    step as ⟨i3, hi3⟩
    have ho : o.length = o.val.length := rfl
    step with core.slice.index.SliceIndexRangeUsizeSlice.index_mut.step_spec as ⟨s, back, hs1, hs1l, hback⟩
    have hsl : s.val.length = stp.val := by have : s.length = s.val.length := rfl
                                            omega
    apply WP.spec_bind (simple_bit_pack_spec w1⟦k.val⟧ b s W (by omega) (hw _ hk))
    intro s1 hr
    have hl1 : s1.val.length = stp.val := by
      have := congrArg List.length hr
      rw [bytes_length] at this; rw [this, hs]; simp [pack]
    have hv : (back s1).val = o.val.setSlice! i1.val s1.val := by rw [hback]; simp
    refine (WP.spec_ok _).mpr ⟨rfl, ?_, ?_⟩ <;> simp only [hv]
    · rw [List.length_setSlice!]; exact h1
    · rw [show (k.val + 1) * stp.val = i1.val + s1.val.length by rw [hi1, hl1]; ring, take_setSlice _ _ _ (by omega),
        bytes_append, hi1, h2, hr, List.range_succ, List.flatMap_append]
      simp
  · rintro o ⟨h1, h2⟩
    pass encodings.w1_encode_loop.body
    rw [← h1, List.take_length] at h2
    exact (WP.spec_ok _).mpr h2

/-- **`w1_encode`** is Algorithm 28 -/
theorem w1_encode_spec {p : Params} (hp : p.Approved) {K : Std.Usize} {γ2 : Std.I32} (hK : K.val = p.k) (hγ : γ2.val = p.γ2)
    (w1 : Std.Array Poly K) (o : Slice Std.U8) (hlen : o.val.length = p.k * (32 * wbits p))
    (hw : ∀ k < K.val, ∀ n < 256, 0 ≤ co w1⟦k⟧ n ∧ co w1⟦k⟧ n < (q - 1) / (2 * p.γ2)) :
    encodings.w1_encode γ2 w1 o ⦃ r => bytes r.val = w1Encode p fun i n => co w1⟦i⟧ n ⦄ := by
  have ⟨nk, _, _, _, _, _, _, _, nγ⟩ := hp.bounds
  have hQ := q_val
  have hm : p.k * (32 * wbits p) ≤ 8 * (32*6) := Nat.mul_le_mul nk.2 (by omega)
  have hγb : 95232 ≤ γ2.val ∧ γ2.val ≤ 261888 := by omega
  unfold encodings.w1_encode
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  have hi2 : i2.val = (q - 1) / (2 * p.γ2) := by
    rw [hi2, hi, hi1, hQ, ← hγ]; exact Int.tdiv_eq_ediv_of_nonneg (by norm_num)
  have hv : (i2.val = 44 ∧ wbits p = 6) ∨ (i2.val = 16 ∧ wbits p = 4) := by
    rcases nγ with ⟨a, b⟩ | ⟨a, b⟩ <;> rw [hi2, a, b] <;> norm_num
  have hi2b : 16 ≤ i2.val ∧ i2.val ≤ 44 := by omega
  step as ⟨b, hb⟩
  have W : Width 0#i32 b (wbits p) := ⟨by simp, by simp, by omega, by omega, by
    unfold wbits; rw [← hi2, ← hb]; simp⟩
  obtain ⟨i3, e, hi3⟩ := ex_ok (bit_length_spec b (by omega))
  rw [show bitlen b.val.toNat = wbits p by have := W.c; simpa using this.symm] at hi3
  rw [e, bind_ok]
  have : i3.val ≤ 6 := by omega
  step as ⟨stp, hstp⟩
  have hw' : ∀ k < K.val, ∀ n < 256, 0 ≤ co w1⟦k⟧ n ∧ co w1⟦k⟧ n ≤ b.val := by
    intro k hk n hn; have := hw k hk n hn; rw [← hi2] at this; omega
  apply WP.spec_mono (w1_rows b w1 o W (by omega) (by omega) (by rw [hK]; exact hlen) hw' stp (by omega))
  intro r hr
  rw [hr, hK]; rfl
end fips204
