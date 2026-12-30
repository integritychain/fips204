module
public import Fips204.Code.Vector
public import Fips204.Math.Sign
public import Fips204.Code.KeyBytes
public import Fips204.Code.Secret
/-!
# The parts of signing

The products with the challenge (`challenge_times`), `expand_mask` (Algorithm 34), and `sig_encode` with `hint_bit_pack`
(Algorithms 26 and 20).
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
attribute [local irreducible] ntt.inv_ntt_into  -- a call is compared by its arguments: a wrong one is an error at once
open Spec Finset

/-! ## The challenge times a vector -/

/-- the inner loop multiplies the challenge by entry k, coefficient by coefficient -/
theorem product_row {N : Std.Usize} (c : Poly) (s : Std.Array Poly N) (k : Std.Usize) (hk : k.val < N.val) (hc : Bd (9*(q-1)) c)
    (hs : Bd (9*(q-1)) s⟦k.val⟧) (o : Poly) :
    ml_dsa.challenge_times_loop0_loop0 (enumAt o 0#usize) (fun e => e) c s k ⦃ r => r.1 = c ∧
      Bd (q-1) (written o (r.2.2 r.2.1).iter) ∧ ∀ n < 256, cz (written o (r.2.2 r.2.1).iter) n = cz c n * cz s⟦k.val⟧ n * Rinv ⦄ := by
  unfold ml_dsa.challenge_times_loop0_loop0
  apply WP.spec_mono (for_enum_with o (fun p => (p.1, p.2, c)) (fun n _ y => (-(q-1) ≤ y.val ∧ y.val ≤ q-1) ∧
    (y.val : Zq) = cz c n * cz s⟦k.val⟧ n * Rinv) (fun r => r.1 = c) (fun r => r.2.2 r.2.1) ?_ ?_)
  · intro r ⟨h1, h2⟩; exact ⟨h1, fun n hn => (h2 n hn).1, fun n hn => (h2 n hn).2⟩
  · intro n m back hn hm
    pass ml_dsa.challenge_times_loop0_loop0.body
    have b1 := hc n.val hn
    have b2 := hs n.val hn
    rw [at256 _ n hn, bind_ok]
    have hx : (c⟦n.val⟧).val = co c n.val := rfl
    step as ⟨i1, h1⟩
    rw [at_ s k hk, bind_ok, at256 _ n hn, bind_ok]
    have hy : (s⟦k.val⟧⟦n.val⟧).val = co s⟦k.val⟧ n.val := rfl
    step as ⟨i3, h3⟩
    have hp := mul_bd (x := i1.val) (y := i3.val) (by rw [h1, hx]; exact b1) (by rw [h3, hy]; exact b2)
    step as ⟨i4, h4⟩
    step as ⟨e, t1, t2, t3⟩
    refine ⟨e, rfl, by omega, by omega, ?_⟩
    rw [t3, h4, h1, h3, Int.cast_mul]; rfl
  · intro back; pass ml_dsa.challenge_times_loop0_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl, rfl⟩

/-- **`challenge_times`**: `out` gets c·s, when `ch` holds the NTT of c and `sh` that of s -/
theorem challenge_times_spec {N : Std.Usize} (ch : Poly) (sh o : Std.Array Poly N) {c : ℕ → ℤ} {s : ℕ → ℕ → ℤ}
    (hc : Hat c ch) (hs : ∀ k < N.val, Hat (s k) sh⟦k⟧) :
    ml_dsa.challenge_times ch sh o ⦃ r => ∀ k < N.val, Canon r⟦k⟧ ∧ ∀ n < 256, cz r⟦k⟧ n = times c s k n ⦄ := by
  unfold ml_dsa.challenge_times ml_dsa.challenge_times_loop0
  tidy
  apply WP.spec_bind (for_enum_with o (fun p => (p.1, p.2, ch)) (fun k _ y => Canon y ∧ ∀ n < 256, cz y n = times c s k n)
    (fun _ => True) (fun r => r) ?_ ?_)
  · intro r ⟨_, h⟩; exact (WP.spec_ok _).mpr h
  · intro k m back hk hm
    obtain ⟨g1, g2⟩ := hs k.val hk
    pass ml_dsa.challenge_times_loop0.body
    rw [get_mut_ _ 0#usize (by simp), bind_ok]
    tidy
    apply WP.spec_bind (product_row ch sh k hk hc.2 g2 _)
    rintro ⟨c', e, b⟩ ⟨h1, h2, h3⟩
    obtain rfl : c' = ch := h1
    simp only [uncurry_apply_pair] at h2 h3 ⊢
    generalize written _ (b e).iter = v at h2 h3 ⊢
    have hv : ((Std.Array.make 1#usize [types.T0]).set 0#usize v)⟦0⟧ = v := by rw [nth_set _ _ _ (by simp), ite_eq_left (by simp)]
    rw [show core.array.from_mut o.val[k.val]! = ok (Std.Array.make 1#usize [o.val[k.val]!], fun a => a.val.getD 0 o.val[k.val]!) from rfl, bind_ok]
    simp only [uncurry_apply_pair]
    apply WP.spec_bind (inv_ntt_into_spec _ _ fun j hj => by
      obtain rfl : j = 0 := (by simpa using hj)
      rw [hv]; exact h2.mono (by omega))
    intro r hr
    have hr := hr 0 (by simp)
    rw [hv] at hr
    refine (WP.spec_ok _).mpr ⟨_, rfl, ?_⟩
    rw [show r.val.getD 0 o.val[k.val]! = r⟦0⟧ by simp [nth, List.getD]]
    refine ⟨hr.1, fun n hn => ?_⟩
    rw [hr.2 n hn]
    refine invNTT_congr (fun m hm => ?_) n
    rw [h3 m hm, mul_assoc, mul_comm Rinv, R_Rinv, mul_one, hc.1 m hm, g1 m hm]
  · intro back; pass ml_dsa.challenge_times_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl, trivial⟩

/-! ## `expand_mask` -/

/-- `x.to_le_bytes()` is IntegerToBytes(x, 2) -/
theorem le_bytes16 (x : Std.U16) : bytes (core.num.U16.to_le_bytes x).val = twoBytes x.val := by
  have hx : x.bv.toNat < 65536 := x.bv.isLt
  have e : (core.num.U16.to_le_bytes x).val = [(⟨x.bv.setWidth 8⟩ : Std.U8), ⟨((x.bv >>> 8).setWidth 8).setWidth 8⟩] := by
    simp only [core.num.U16.to_le_bytes, Array.from_val]
    rw [BitVec.toLEBytes, ite_eq_left (by decide), BitVec.toLEBytes, ite_eq_left (by decide), BitVec.toLEBytes, ite_eq_right (by decide)]
    rfl
  have e1 : (x.bv.setWidth 8).toNat = x.val % 256 := by rw [BitVec.toNat_setWidth]; rfl
  have e2 : (((x.bv >>> 8).setWidth 8).setWidth 8).toNat = x.val / 256 % 256 := by
    rw [BitVec.toNat_setWidth, BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    show x.bv.toNat / 2^8 % 2^8 % 2^8 = x.bv.toNat / 256 % 256
    omega
  rw [e]
  exact congrArg₂ (fun a b => [a, b]) e1 e2

/-- **`expand_mask`** is Algorithm 34 -/
theorem expand_mask_spec {H : List ℕ → ℕ → ℕ} (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {L : Std.Usize}
    (hL : L.val = p.l) {γ1 : Std.I32} (hγ : γ1.val = p.γ1) (rho : Std.Array Std.U8 64#usize) (mu : Std.U16)
    (hm : mu.val + p.l ≤ 65535) (y : Std.Array Poly L) :
    hashing.expand_mask γ1 rho mu y ⦃ r => ∀ k < L.val, ∀ n < 256, co r⟦k⟧ n = ExpandMask p H (bytes rho.val) mu.val k n ⦄ := by
  have ⟨nk, nl, _, _, _, _, _, nγ, _⟩ := hp.bounds
  have hb : 131072 ≤ γ1.val ∧ γ1.val ≤ 524288 := by omega
  unfold hashing.expand_mask
  simp only [zeroize.Zeroizing.new, bind_ok]
  step as ⟨a, ha⟩
  apply WP.spec_bind (zbits_code hp hγ ha)
  rintro i1 ⟨h1, hc20⟩
  step as ⟨c, hc⟩
  have hc : c.val = zbits p := by omega
  unfold U16.Insts.CoreConvertTryFromUsizeTryFromIntError.try_from
  rw [ite_eq_left (by omega), bind_ok, expect_ok, bind_ok]
  have hL16 : (UScalar.cast .U16 L : Std.U16).val = L.val := by
    rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt (by show L.val < 2^16; omega)
  generalize (UScalar.cast .U16 L : Std.U16) = l at hL16 ⊢
  generalize Std.Array.repeat 640#usize 0#u8 = v0
  unfold hashing.expand_mask_loop
  apply for_range (fun k (s : Std.Array Poly L × zeroize.Zeroizing (Std.Array Std.U8 640#usize)) =>
    ∀ j < k, ∀ n < 256, co s.1⟦j⟧ n = ExpandMask p H (bytes rho.val) mu.val j n) (Nat.zero_le _) (by simp)
  · rintro r r' ⟨y, v⟩ _ hk hr' h
    pass hashing.expand_mask_loop.body
    step as ⟨n, hn⟩
    tidy
    apply WP.spec_bind (shake256_wiped_spec hW _ v)
    intro s4 hs
    rw [show join (Array.to_slice (Array.make 3#usize [Array.to_slice rho, Array.to_slice (core.num.U16.to_le_bytes n),
        Array.to_slice (Std.Array.empty Std.U8)])) = bytes rho.val ++ twoBytes n.val by
      rw [← le_bytes16]; simp [join, Array.to_slice, bytes, Std.Array.empty]] at hs
    generalize Array.from_slice v s4 = v' at hs ⊢
    step as ⟨e2, hi⟩
    obtain ⟨x, e, hx, hxl⟩ := slice_ v' 0#usize e2 (by simp) (by show e2.val ≤ 640; omega)
    refine via e ?_
    step as ⟨a, ha⟩
    have hr0 : (UScalar.cast .Usize r : Std.Usize).val = r.val := by
      rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt (by have := L.hBounds; scalar_tac)
    generalize (UScalar.cast .Usize r : Std.Usize) = r0 at hr0 ⊢
    rw [get_mut_ y r0 (by omega), bind_ok, uncurry_apply_pair]
    apply WP.spec_bind (bit_unpack_spec x a γ1 y⟦r0.val⟧ (width_γ1 hp hγ ha) (by rw [hxl, hi, ← hc]; rfl))
    intro r2 h2
    refine (WP.spec_ok _).mpr ⟨rfl, fun j hj n' hn' => ?_⟩
    simp only
    rw [nth_set _ _ _ (by omega)]
    split
    · rename_i e; subst e
      have e : bytes (v'.val.slice (0#usize : Std.Usize).val e2.val) =
          first (32 * zbits p) (H (bytes rho.val ++ twoBytes (mu.val + r0.val))) := by
        rw [hr0, ← hn, show e2.val = 32 * zbits p by rw [hi, ← hc]]
        simp only [List.slice, UScalar.ofNatCore_val_eq, List.drop_zero, Nat.sub_zero]
        rw [bytes_take, hs]; unfold first
        rw [← List.map_take, List.take_range, Nat.min_eq_left (by show _ ≤ 640; omega)]
      rw [h2 n' hn', hx, e]
      unfold outv ExpandMask BitUnpack
      rw [ite_eq_right (by omega), hγ]
    · exact h j (by omega) n' hn'
  · rintro ⟨y, v⟩ h
    pass hashing.expand_mask_loop.body
    exact (WP.spec_ok _).mpr (hL16 ▸ h)

/-! ## `hint_bit_pack` -/

/-- writing after the first |a| entries -/
theorem set_after (a b : List ℕ) (x y : ℕ) (y0 : Slice Std.U8) (i : Std.Usize) (v : Std.U8) (hy : bytes y0.val = a ++ x :: b)
    (hi : i.val = a.length) (hv : v.val = y) : ∃ y1, Slice.update y0 i v = ok y1 ∧ bytes y1.val = a ++ y :: b := by
  have hl : y0.val.length = a.length + (b.length + 1) := by have := congrArg List.length hy; simpa using this
  obtain ⟨r, e, hr⟩ := ex_ok (Slice.update_spec y0 i v (by show i.val < y0.val.length; omega))
  refine ⟨r, e, ?_⟩
  rw [hr, show (y0.set i v).val = y0.val.set i.val v by simp]
  show List.map _ _ = _
  rw [List.map_set, show List.map (fun x : Std.U8 => x.val) y0.val = a ++ x :: b from hy, hi, hv]
  simp

/-- one row: the positions of its nonzero coefficients are written from `index` on -/
theorem hint_row (h : ℕ → ℕ → ℤ) (r : Poly) (i : ℕ) (hr : ∀ n < 256, co r n = h i n) (s : Slice Std.I32)
    (hs : s.val = r.val) (y : Slice Std.U8) (index : Std.Usize) (P : List ℕ) (z : ℕ) (C : List ℕ) (hP : index.val = P.length)
    (hy : bytes y.val = P ++ List.replicate z 0 ++ C) (hz : (ones h i 256).length ≤ z) (hb : P.length + z ≤ 255) :
    conversion.hint_bit_pack_loop0_loop0 false ⟨⟨s, 0⟩, 0#usize⟩ y index ⦃ r => r.2.val = P.length + (ones h i 256).length ∧
      bytes r.1.val = P ++ ones h i 256 ++ List.replicate (z - (ones h i 256).length) 0 ++ C ⦄ := by
  have hlen : s.val.length = 256 := by rw [hs]; simp
  unfold conversion.hint_bit_pack_loop0_loop0
  apply for_at (sliceAt s) (a := 0#usize) (b := 256#usize) (fun k (p : Slice Std.U8 × Std.Usize) => p.2.val = P.length + (ones h i k).length ∧
    bytes p.1.val = P ++ ones h i k ++ List.replicate (z - (ones h i k).length) 0 ++ C) (by simp) ⟨by simpa [ones] using hP, by simpa [ones] using hy⟩
  · rintro k k' ⟨y, ix⟩ _ (hk : k.val < 256) hk' ⟨h1, h2⟩
    simp only at h1 h2
    have hks : k.val < s.val.length := by omega
    pass conversion.hint_bit_pack_loop0_loop0.body
    simp only [Bool.false_eq_true, ite_false]
    have hx : (s.val[k.val]!).val = h i k.val := by rw [hs]; exact hr k hk
    have hle := ones_le h i (show k.val+1 ≤ 256 by omega)
    rw [ones_succ] at hle ⊢
    by_cases c0 : h i k.val = 0
    · have h0 : s.val[k.val]! = 0#i32 := IScalar.eq_of_val_eq (by rw [hx, c0]; rfl)
      rw [h0, ite_eq_right (by simp)]
      rw [ite_eq_right (by simpa using c0), List.append_nil]
      exact (WP.spec_ok _).mpr ⟨rfl, h1, h2⟩
    · have h0 : s.val[k.val]! ≠ 0#i32 := fun e => c0 (by rw [← hx, e]; rfl)
      rw [ite_eq_left (by simpa using h0)]
      rw [ite_eq_left c0] at hle ⊢
      rw [List.length_append, List.length_singleton] at hle ⊢
      obtain ⟨b, hb', e1⟩ := low_byte_usize k (by omega)
      simp only [lift, bind_ok]
      rw [e1, bind_ok]
      obtain ⟨m, hm⟩ : ∃ m, z - (ones h i k.val).length = m + 1 := ⟨z - (ones h i k.val).length - 1, by omega⟩
      obtain ⟨y1, e2, h3⟩ := set_after (P ++ ones h i k.val) (List.replicate m 0 ++ C) 0 k.val y ix b
        (by rw [h2, hm, List.replicate_succ]; simp) (by rw [h1, List.length_append]) hb'
      rw [e2, bind_ok]
      step as ⟨ix', h4⟩
      refine ⟨rfl, by simp only; rw [h4, h1]; omega, ?_⟩
      simp only
      rw [h3, show z - ((ones h i k.val).length + 1) = m by omega]; simp
  · rintro ⟨y, ix⟩ h
    have hks : (256#usize : Std.Usize).val = s.val.length := by rw [hlen]; rfl
    pass conversion.hint_bit_pack_loop0_loop0.body
    exact (WP.spec_ok _).mpr h

/-- **`hint_bit_pack`** is Algorithm 20, for at most ω nonzero coefficients -/
theorem hint_bit_pack_spec {K : Std.Usize} (omega : Std.I32) {ω : ℕ} (ho : omega.val = ω) (hω : ω + K.val ≤ 255) (h : Std.Array Poly K)
    (f : ℕ → ℕ → ℤ) (hf : ∀ i < K.val, ∀ n < 256, co h⟦i⟧ n = f i n) (hc : (upTo f K.val).length ≤ ω) (y : Slice Std.U8)
    (hy : y.val.length = ω + K.val) :
    conversion.hint_bit_pack false omega h y ⦃ r => bytes r.val = HintBitPack K.val ω f ⦄ := by
  unfold conversion.hint_bit_pack
  obtain ⟨w, hω', e⟩ := to_usize omega (by omega)
  have hω' : w.val = ω := by omega
  rw [e, bind_ok, expect_ok, bind_ok]
  apply WP.spec_bind (core.slice.Slice.fill.spec core.clone.CloneU8 y 0#u8 ((WP.spec_ok _).mpr rfl))
  rintro y0 ⟨_, h0⟩
  have h0 : bytes y0.val = List.replicate (ω + K.val) 0 := by rw [h0]; simp [bytes, Slice.length, hy]
  unfold conversion.hint_bit_pack_loop0
  apply for_range (fun k (p : Slice Std.U8 × Std.Usize) => p.2.val = (upTo f k).length ∧
    bytes p.1.val = upTo f k ++ List.replicate (ω - (upTo f k).length) 0 ++
      (((List.range k).map fun i => (upTo f (i + 1)).length) ++ List.replicate (K.val - k) 0)) (Nat.zero_le _)
    ⟨rfl, by rw [h0]; simp [upTo, List.replicate_append_replicate]⟩
  · rintro i j ⟨y, ix⟩ _ hk hj ⟨h1, h2⟩
    simp only at h1 h2
    pass conversion.hint_bit_pack_loop0.body
    rw [at_ h i hk, bind_ok]
    have hle := upTo_le f (show i.val + 1 ≤ K.val by omega)
    rw [upTo_succ, List.length_append] at hle
    simp only [lift, bind_ok, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
      core.iter.traits.iterator.Iterator.enumerate.default]
    apply WP.spec_bind (hint_row f h⟦i.val⟧ i.val (hf _ hk) (Array.to_slice h⟦i.val⟧) (by simp [Array.to_slice]) y ix _ _ _ h1 h2
      (by omega) (by omega))
    rintro ⟨y1, ix1⟩ ⟨h3, h4⟩
    simp only [uncurry_apply_pair] at h3 h4 ⊢
    obtain ⟨b, hb, e⟩ := low_byte_usize ix1 (by omega)
    rw [e, bind_ok]
    step as ⟨i3, h5⟩
    obtain ⟨m, hm⟩ : ∃ m, K.val - i.val = m + 1 := ⟨K.val - i.val - 1, by omega⟩
    obtain ⟨y2, e2, h6⟩ := set_after (upTo f i.val ++ ones f i.val 256 ++
        List.replicate (ω - (upTo f i.val).length - (ones f i.val 256).length) 0 ++
        (List.range i.val).map fun i => (upTo f (i + 1)).length) (List.replicate m 0) 0 (upTo f (i.val + 1)).length y1 i3 b
      (by rw [h4, hm, List.replicate_succ]; simp) (by simp; omega) (by rw [hb, h3, upTo_succ, List.length_append])
    rw [e2, bind_ok]
    refine (WP.spec_ok _).mpr ⟨rfl, by rw [upTo_succ, List.length_append]; exact h3, ?_⟩
    simp only
    rw [h6, List.range_succ, show K.val - (i.val + 1) = m by omega]
    simp only [List.map_append, List.map_cons, List.map_nil]
    rw [upTo_succ f i.val, List.length_append, Nat.sub_add_eq]
    simp only [List.append_assoc, List.cons_append, List.nil_append]
  · rintro ⟨y, ix⟩ ⟨h1, h2⟩
    pass conversion.hint_bit_pack_loop0.body
    refine (WP.spec_ok _).mpr ?_
    show bytes y.val = _
    rw [h2, hintBitPack_eq]; simp

/-! ## `sig_encode` -/

/-- the loop that packs z -/
theorem sig_rows {L N : Std.Usize} (z : Std.Array Poly L) {a γ1 : Std.I32} {c : ℕ} (W : Width a γ1 c) (ha : a.val = γ1.val - 1)
    (hb : 131072 ≤ γ1.val) (sig0 : Std.Array Std.U8 N)
    (start stp : Std.Usize) (hs : stp.val = 32*c) (hN : start.val + L.val * stp.val ≤ N.val)
    (hw : ∀ k < L.val, ∀ n < 256, -a.val ≤ co z⟦k⟧ n ∧ co z⟦k⟧ n ≤ γ1.val) :
    encodings.sig_encode_loop { start := 0#usize, «end» := L } γ1 z sig0 start stp ⦃ r =>
      (bytes r.val).take (start.val + L.val * stp.val) = (bytes sig0.val).take start.val ++
        (List.range L.val).flatMap fun i => BitPack c γ1.val (co z⟦i⟧) ⦄ := by
  unfold encodings.sig_encode_loop
  refine rows_loop sig0 start.val stp.val _ (fun i j sig hi hj => ?_) (fun sig => by pass encodings.sig_encode_loop.body)
  pass encodings.sig_encode_loop.body
  rw [at_ z i hi, bind_ok]
  step as ⟨a', ha'⟩
  obtain rfl : a' = a := IScalar.eq_of_val_eq (by omega)
  refine bounds hi hN fun x y hx hy _ hN => ?_
  exact pack_block W (by omega) hs hx hy hN z (hw i.val hi) sig j

/-- **`sig_encode`** is Algorithm 26 -/
theorem sig_encode_spec {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize} {β γ1 γ2 ω τ : Std.I32}
    (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) (c : Std.Array Std.U8 LD) (z : Std.Array Poly L) (h : Std.Array Poly K)
    (hz : ∀ k < p.l, ∀ n < 256, -(p.γ1 - 1) ≤ co z⟦k⟧ n ∧ co z⟦k⟧ n ≤ p.γ1) (f : ℕ → ℕ → ℤ)
    (hf : ∀ i < p.k, ∀ n < 256, co h⟦i⟧ n = f i n) (hc : (upTo f p.k).length ≤ p.ω) :
    encodings.sig_encode false SIG γ1 ω c z h ⦃ r => bytes r.val = sigEncode p (bytes c.val) (fun i => co z⟦i⟧) f ⦄ := by
  have ⟨nk, nl, nlam, nω, _, _, _, nγ, _⟩ := hp.bounds
  have hL := U.L
  have hK := U.K
  have hLD := U.LD
  have hγ := U.γ1
  have hω := U.ω
  have hS := U.SIG
  have hm : p.l * (32 * zbits p) ≤ 7 * (32*20) := Nat.mul_le_mul nl.2 (by omega)
  have hγb : 131072 ≤ γ1.val ∧ γ1.val ≤ 524288 := by omega
  unfold encodings.sig_encode
  simp only
  -- c̃
  step as ⟨x, back, hx, hxl, hback⟩
  simp only [lift, bind_ok]
  have hlc : (Array.to_slice c).val = c.val ∧ c.val.length = LD.val := by simp [Array.to_slice]
  apply WP.spec_bind (core.slice.Slice.copy_from_slice.step_spec _ x (Array.to_slice c) (by rw [hxl]; simp))
  rintro _ rfl
  have g1 : (bytes (back (Array.to_slice c)).val).take LD.val = bytes c.val := by
    have := take_setSlice (Std.Array.repeat SIG 0#u8).val c.val 0 (by rw [hlc.2]; simp; omega)
    rw [hback, hlc.1, ← bytes_take]
    rw [Nat.zero_add, hlc.2] at this
    rw [this]; simp
  generalize back (Array.to_slice c) = sig1 at g1 ⊢
  step as ⟨i, hi⟩
  apply WP.spec_bind (zbits_code hp hγ hi)
  rintro i1 ⟨h1, _⟩
  step as ⟨i2, h2⟩
  step as ⟨stp, h3⟩
  have h3 : stp.val = 32 * zbits p := by omega
  -- z
  have hst : L.val * stp.val = p.l * (32 * zbits p) := by rw [hL, h3]
  apply WP.spec_bind (sig_rows z (width_γ1 hp hγ hi) hi (by omega) sig1 LD stp h3 (by omega) fun k hk n hn => by
    have := hz k (by omega) n hn; omega)
  intro sig2 g2
  -- h
  step as ⟨i3, h4⟩
  step as ⟨i4, h5⟩
  obtain ⟨y, back, e, hy, hb⟩ := put_tail sig2 i4 (by omega)
  rw [e, bind_ok]
  simp only [uncurry_apply_pair]
  apply WP.spec_bind (hint_bit_pack_spec ω hω (by omega) h f (by rwa [hK]) (by rwa [hK]) y (by omega))
  intro y1 h6
  have hl : y1.val.length = SIG.val - i4.val := by
    have := congrArg List.length h6
    rw [bytes_length, hintBitPack_eq, hK] at this
    simp only [List.length_append, List.length_replicate, List.length_map, List.length_range] at this
    omega
  refine (WP.spec_ok _).mpr ?_
  rw [hb y1 hl, h6, show i4.val = LD.val + L.val * stp.val by omega, g2, g1, hL, hK, hγ]
  rfl
end fips204
