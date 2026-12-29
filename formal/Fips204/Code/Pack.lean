module
public import Fips204.Lib.Arith
public import Fips204.Lib.Parts
public import Fips204.Math.Key
/-!
# Bit packing (Algorithms 16 to 19)

Both directions keep a small buffer of bits. An inner loop moves whole items out of the buffer; it preserves the
same invariant as the outer loop (`Reading`, `Writing`), which relates the buffer to the byte string as one number.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- a coefficient range [−a, b] that both directions support, and its width in bits -/
structure Width (a b : Std.I32) (c : ℕ) : Prop where
  a0 : 0 ≤ a.val
  a1 : a.val < 1048576
  b0 : 1 ≤ b.val
  b1 : b.val < 1048576
  c : c = bitlen (a.val + b.val).toNat

section
variable {a b : Std.I32} {c : ℕ} (W : Width a b c)
include W
theorem Width.pos : 1 ≤ c := by have := W.c; unfold bitlen at this; omega
theorem Width.le : c ≤ 21 := by
  have h := W.c; have := W.a0; have := W.a1; have := W.b0; have := W.b1
  have : Nat.log2 (a.val + b.val).toNat < 21 := (Nat.log2_lt (by omega)).mpr (by omega)
  unfold bitlen at h; omega
theorem Width.lt : (a.val + b.val).toNat < 2^c := by rw [W.c]; exact Nat.lt_log2_self
theorem Width.pow : 1 ≤ 2^c ∧ 2^c ≤ 2^21 := ⟨Nat.one_le_two_pow, Nat.pow_le_pow_right (by norm_num) W.le⟩
end

/-! ## Unpacking -/

/-- After k bytes of X, i = `r` coefficients are out and `t` holds the `n` bits not used yet. -/
structure Reading (X c : ℕ) (out : ℕ → ℤ) (k : ℕ) (w : Poly) (t : Std.I32) (r : Std.Usize) (n : Std.I32) : Prop where
  used : c * r.val + n.val.toNat = 8 * k
  nonneg : 0 ≤ n.val
  buf : t.val = (X % 2^(8*k) / 2^(c * r.val) : ℕ)
  done : ∀ i < r.val, co w i = out (X / 2^(c*i) % 2^c)

/-- what a group of bits stands for: b minus it, or itself when a = 0 -/
def outv (a b : ℤ) (t : ℕ) : ℤ := if a = 0 then t else b - t

/-- inner loop: move out c-bit groups while there are enough bits -/
theorem unpack_groups {a b n0 : Std.I32} {c : ℕ} (W : Width a b c) {ci : Std.I32} (hc : ci.val = c)
    {X k : ℕ} (hk : k ≤ 32*c) {w : Poly} {t : Std.I32} {r : Std.Usize} (h : Reading X c (outv a.val b.val) k w t r n0) :
    conversion.bit_unpack_loop0_loop0 a b w ci t r n0 ⦃ p =>
      Reading X c (outv a.val b.val) k p.1 p.2.1 p.2.2.1 p.2.2.2 ∧ p.2.2.2.val < c ⦄ := by
  have hc1 := W.pos
  have hc2 := W.le
  obtain ⟨p0, p1⟩ := W.pow
  have hb0 := W.b0
  have hb1 := W.b1
  unfold conversion.bit_unpack_loop0_loop0
  apply iterate (fun m (p : Poly × Std.I32 × Std.Usize × Std.I32) => p.2.2.1.val = m ∧
    Reading X c (outv a.val b.val) k p.1 p.2.1 p.2.2.1 p.2.2.2) (m := r.val) (n := 8*k/c)
    ((Nat.le_div_iff_mul_le (by omega)).mpr (by have := h.used; rw [Nat.mul_comm]; omega)) ⟨rfl, h⟩
  · rintro m ⟨w, t, r, n⟩ _ hm ⟨rfl, h⟩
    unfold conversion.bit_unpack_loop0_loop0.body
    obtain ⟨u, nn, bf, dn⟩ := h
    simp only at hm u nn bf dn ⊢
    have hr : c * r.val + c ≤ 8*k := by
      have := (Nat.le_div_iff_mul_le (by omega : 0 < c)).mp hm
      rw [Nat.succ_mul, Nat.mul_comm] at this; exact this
    have hr' : r.val < 256 := by
      by_contra hh; have := Nat.mul_le_mul_left c (Nat.not_lt.mp hh); omega
    rw [ite_eq_left (by show ci ≤ n; rw [IScalar.le_equiv]; omega)]
    have ect : ci.val.toNat = c := by omega
    apply WP.spec_bind (one_shl ci c hc (by omega))
    intro i hi
    step as ⟨i1, hi1⟩
    simp only [lift, bind_ok]
    have hm := and_val t i1 c (by rw [bf]; exact Int.natCast_nonneg _) (by omega) (by omega)
    have g : X % 2^(8*k) / 2^(c*r.val) % 2^c = X / 2^(c*r.val) % 2^c := group_mod hr
    rw [bf, Int.toNat_natCast, g] at hm
    have hlt : X / 2^(c*r.val) % 2^c < 2^c := Nat.mod_lt _ (by omega)
    generalize t &&& i1 = m at hm ⊢
    have T : (if a = 0#i32 then ok m else b - m) ⦃ y => y.val = outv a.val b.val (X / 2^(c*r.val) % 2^c) ⦄ := by
      unfold outv
      by_cases h0 : a = 0#i32
      · rw [ite_eq_left h0, ite_eq_left (by rw [h0]; rfl), WP.spec_ok]; exact hm
      · rw [ite_eq_right h0, ite_eq_right (fun h => h0 (IScalar.eq_of_val_eq (by rw [h]; rfl)))]
        step as ⟨y, hy⟩; rw [hy, hm]
    apply WP.spec_bind T
    intro y hy
    rw [put_ w r y hr', bind_ok]
    step as ⟨n2, hn2⟩
    step as ⟨t2, ht2⟩
    step as ⟨r2, hr2⟩
    have e : c * r2.val = c * r.val + c := by rw [hr2, Nat.mul_succ]
    refine ⟨hr2, (⟨by omega, by omega, ?_, fun i hi => ?_⟩ : Reading X c _ k (w.set r y) t2 r2 n2)⟩
    · rw [ht2, bf, ect, Int.shiftRight_eq_div_pow, e, pow_add, ← Nat.div_div_eq_div_mul]; push_cast; rfl
    · rw [co_set _ _ _ hr']
      split
      · rename_i e; rw [e]; exact hy
      · exact dn i (by omega)
  · rintro ⟨w, t, r, n⟩ ⟨hm, h⟩
    unfold conversion.bit_unpack_loop0_loop0.body
    simp only at hm h ⊢
    have hlt : n.val < ci.val := by
      have := Nat.div_add_mod (8*k) c
      have := Nat.mod_lt (8*k) (show 0 < c by omega)
      have u := h.used; have := h.nonneg
      rw [hm] at u; omega
    rw [ite_eq_right (by show ¬ ci ≤ n; rw [IScalar.le_equiv]; omega), WP.spec_ok]
    exact ⟨h, by simp only; omega⟩

/-- **`bit_unpack`** is Algorithm 19, or 18 when a = 0; no input bytes make it panic -/
theorem bit_unpack_spec (v : Slice Std.U8) (a b : Std.I32) (w0 : Poly) {c : ℕ} (W : Width a b c)
    (hlen : v.val.length = 32 * c) :
    conversion.bit_unpack v a b w0 ⦃ r => ∀ i < 256, co r i = outv a.val b.val (field c (bytes v.val) i) ⦄ := by
  have hc1 := W.pos
  have hc2 := W.le
  obtain ⟨p0, p1⟩ := W.pow
  have ha0 := W.a0
  have ha1 := W.a1
  have hb0 := W.b0
  have hb1 := W.b1
  unfold conversion.bit_unpack
  step as ⟨i2, hi2⟩
  obtain ⟨bl, e, hbl⟩ := ex_ok (bit_length_spec i2 (by omega))
  rw [hi2, ← W.c] at hbl
  rw [e, bind_ok]
  obtain ⟨ci, hci, e⟩ := to_i32 bl (by omega)
  rw [e]
  simp only [bind_ok, core.result.Result.expect]
  rw [hbl] at hci
  rw [show SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter v = ok ⟨v, 0⟩ from rfl, bind_ok]
  -- the outer loop
  apply WP.spec_bind (Pₘ := fun r => ∀ i < 256, co r i = outv a.val b.val (field c (bytes v.val) i))
  · unfold conversion.bit_unpack_loop0
    apply for_slice (fun k (p : Poly × Std.I32 × Std.Usize × Std.I32) =>
      Reading (num (bytes v.val)) c (outv a.val b.val) k p.1 p.2.1 p.2.2.1 p.2.2.2 ∧ p.2.2.2.val < c)
      ⟨⟨by simp, by simp, by simp [Nat.mod_one], fun i hi => by simp at hi⟩, by simp; omega⟩
    · rintro k ⟨w, t, r, n⟩ hk ⟨⟨u, nn, bf, dn⟩, hn⟩
      simp only at u nn bf dn hn
      pass conversion.bit_unpack_loop0.body
      rw [hlen] at hk
      have hx := bytes_getD v.val k (by omega)
      have hx255 : (v.val[k]!).val ≤ 255 := by scalar_tac
      generalize v.val[k]! = x at hx hx255 ⊢
      have hp : 2^n.val.toNat ≤ 2^20 := Nat.pow_le_pow_right (by norm_num) (by omega)
      have hm := Nat.mul_le_mul hx255 hp
      apply WP.spec_bind (from_u8 _)
      intro i5 hi5
      apply WP.spec_bind (shl' i5 n (by omega) (by omega)
        (by rw [hi5]; exact_mod_cast (by omega : x.val * 2^n.val.toNat < 2147483648)))
      intro i6 hi6
      have hi6 : i6.val = (x.val * 2^n.val.toNat : ℕ) := by rw [hi6, hi5]; push_cast; ring
      have htlt : num (bytes v.val) % 2^(8*k) / 2^(c * r.val) < 2^n.val.toNat := by
        rw [Nat.div_lt_iff_lt_mul (by positivity), ← pow_add, show n.val.toNat + c * r.val = 8*k by omega]
        exact Nat.mod_lt _ (by positivity)
      have ho := or_val t i6 n.val.toNat x.val (by rw [bf]; exact Int.natCast_nonneg _) (by rw [bf]; exact_mod_cast htlt)
        (by rw [hi6, Int.toNat_natCast, Nat.mul_comm]) (by rw [hi6]; exact Int.natCast_nonneg _)
        (by rw [bf, hi6]; exact_mod_cast (by omega))
      simp only [lift, bind_ok]
      step as ⟨n3, hn3⟩
      have R : Reading (num (bytes v.val)) c (outv a.val b.val) (k+1) w (t ||| i6) r n3 := by
        refine ⟨by omega, by omega, ?_, dn⟩
        rw [ho, bf, hi6, num_succ _ (bytes_ok _), hx, show 2^(8*k) = 2^(c * r.val) * 2^n.val.toNat by rw [← pow_add, u],
          Nat.mul_assoc, Nat.add_mul_div_left _ _ (by positivity)]
        push_cast; ring
      apply WP.spec_bind (unpack_groups W hci (by omega) R)
      rintro ⟨w2, t2, r2, n2⟩ h
      exact (WP.spec_ok _).mpr ⟨rfl, h⟩
    · rintro ⟨w, t, r, n⟩ ⟨⟨u, nn, bf, dn⟩, hn⟩
      pass conversion.bit_unpack_loop0.body
      refine (WP.spec_ok _).mpr fun i hi => dn i ?_
      simp only at u hn nn ⊢
      rw [hlen] at u
      by_contra h
      have := Nat.mul_le_mul_left c (show r.val + 1 ≤ 256 by omega)
      rw [Nat.mul_succ] at this; omega
  intro w1 hw1
  -- the bound for the debug assertion is computed in release code too
  apply WP.spec_bind (one_shl ci c hci (by omega))
  intro i5 hi5
  step as ⟨i6, hi6⟩
  step as ⟨i7, hi7⟩
  step
  exact hw1

/-- **`simple_bit_unpack`** is Algorithm 18 -/
theorem simple_bit_unpack_spec (v : Slice Std.U8) (b : Std.I32) (w0 : Poly) {c : ℕ} (W : Width 0#i32 b c)
    (hlen : v.val.length = 32 * c) :
    conversion.simple_bit_unpack v b w0 ⦃ r => ∀ i < 256, co r i = SimpleBitUnpack c (bytes v.val) i ⦄ := by
  unfold conversion.simple_bit_unpack
  apply WP.spec_mono (bit_unpack_spec v 0#i32 b w0 W hlen)
  intro r hr i hi
  rw [hr i hi]; rfl

/-! ## Packing -/

/-- After n coefficients (as numbers `f i`), `t` holds the `k` bits not written yet; V is all n as one number. -/
structure Writing (c : ℕ) (f : ℕ → ℕ) (n : ℕ) (o : Slice Std.U8) (t : Std.U32) (j k : Std.Usize) : Prop where
  len : o.val.length = 32*c
  used : 8 * j.val + k.val = c * n
  buf : t.val = groups c f n / 2^(8*j.val)
  done : ∀ i < j.val, (bytes o.val).getD i 0 = groups c f n / 2^(8*i) % 256

/-- inner loop: move out bytes while there are enough bits -/
theorem pack_bytes {c : ℕ} {f : ℕ → ℕ} {n : ℕ} (hn : n ≤ 256) {o : Slice Std.U8} {t : Std.U32} {j k : Std.Usize}
    (h : Writing c f n o t j k) :
    conversion.bit_pack_loop0_loop0 o t j k ⦃ r => Writing c f n r.1 r.2.1 r.2.2.1 r.2.2.2 ∧ r.2.2.2.val < 8 ⦄ := by
  have hm := Nat.mul_le_mul_left c hn
  unfold conversion.bit_pack_loop0_loop0
  apply iterate (fun m (p : Slice Std.U8 × Std.U32 × Std.Usize × Std.Usize) => p.2.2.1.val = m ∧
    Writing c f n p.1 p.2.1 p.2.2.1 p.2.2.2) (m := j.val) (n := c*n/8) (by have := h.used; omega) ⟨rfl, h⟩
  · rintro _ ⟨o, t, j, k⟩ _ hj ⟨rfl, hl, u, bf, dn⟩
    unfold conversion.bit_pack_loop0_loop0.body
    simp only at hj hl u bf dn ⊢
    rw [ite_eq_left (by show 7#usize < k; rw [UScalar.lt_equiv]; show 7 < k.val; omega)]
    obtain ⟨b, hb, e⟩ := low_byte_u32 t
    obtain ⟨e', l', g'⟩ := put_byte o j b (by omega)
    simp only [lift, bind_ok, e, e']
    step as ⟨t2, ht2⟩
    step as ⟨j2, hj2⟩
    step as ⟨k2, hk2⟩
    refine ⟨hj2, (⟨by omega, by omega, ?_, fun i hi => ?_⟩ : Writing c f n (o.set j b) t2 j2 k2)⟩
    · rw [ht2, Nat.shiftRight_eq_div_pow, bf, Nat.div_div_eq_div_mul, ← pow_add, hj2]; rfl
    · rw [g' i]
      split
      · rename_i e; rw [e, hb, bf]
      · exact dn i (by omega)
  · rintro ⟨o, t, j, k⟩ ⟨hj, h⟩
    unfold conversion.bit_pack_loop0_loop0.body
    have u := h.used
    simp only at hj h u ⊢
    rw [ite_eq_right (by show ¬ 7#usize < k; rw [UScalar.lt_equiv]; show ¬ 7 < k.val; omega), WP.spec_ok]
    exact ⟨h, by simp only; omega⟩

/-- the number written for a coefficient x -/
def inv (a b x : ℤ) : ℕ := (if a = 0 then x else b - x).toNat

/-- **`bit_pack`** is Algorithm 17, or 16 when a = 0 -/
theorem bit_pack_spec (w : Poly) (a b : Std.I32) (o : Slice Std.U8) {c : ℕ} (W : Width a b c)
    (hlen : o.val.length = 32 * c) (hw : ∀ i < 256, -a.val ≤ co w i ∧ co w i ≤ b.val) :
    conversion.bit_pack w a b o ⦃ r => bytes r.val = pack c fun i => inv a.val b.val (co w i) ⦄ := by
  have hc1 := W.pos
  have hc2 := W.le
  have hab := W.lt
  obtain ⟨p0, p1⟩ := W.pow
  have ha0 := W.a0
  have ha1 := W.a1
  have hb0 := W.b0
  have hb1 := W.b1
  unfold conversion.bit_pack
  step as ⟨i3, hi3⟩
  obtain ⟨bl, e, hbl⟩ := ex_ok (bit_length_spec i3 (by omega))
  rw [hi3, ← W.c] at hbl
  rw [e, bind_ok]
  obtain ⟨s, hs, e⟩ := into_iter_eq w
  have hl256 : s.val.length = 256 := by rw [hs]; simp
  rw [e, bind_ok]
  set f : ℕ → ℕ := fun i => inv a.val b.val (co w i) with hf
  have hfb : ∀ n < 256, f n < 2^c := by
    intro n hn; obtain ⟨h1, h2⟩ := hw n hn
    simp only [hf]; unfold inv; split <;> omega
  unfold conversion.bit_pack_loop0
  apply for_slice (fun n (p : Slice Std.U8 × Std.U32 × Std.Usize × Std.Usize) =>
    Writing c f n p.1 p.2.1 p.2.2.1 p.2.2.2 ∧ p.2.2.2.val < 8)
    ⟨⟨hlen, by simp, by simp [groups], fun i hi => by simp at hi⟩, by simp⟩
  · rintro n ⟨o, t, j, k⟩ hn ⟨⟨hl, u, bf, dn⟩, hk⟩
    simp only at hl u bf dn hk
    pass conversion.bit_pack_loop0.body
    have hn : n < 256 := by omega
    have hx : (s.val[n]!).val = co w n := by rw [hs]; rfl
    generalize s.val[n]! = x at hx ⊢
    obtain ⟨w1, w2⟩ := hw n hn
    have hfl := hfb n hn
    have hV := groups_lt (n := n) fun i hi => hfb i (by omega)
    have hE : 2^(c * n) = 2^(8*j.val) * 2^k.val := by rw [← pow_add, u]
    have htl : t.val < 2^k.val := by
      rw [bf, Nat.div_lt_iff_lt_mul (by positivity), Nat.mul_comm, ← hE]; exact hV
    -- the coefficient enters the buffer above the k bits already there
    have T : (if a > 0#i32 then do
          let i ← lift (core.num.I32.wrapping_sub b x)
          let i1 ← lift (IScalar.hcast .U32 i)
          let i2 ← i1 <<< k
          ok (t ||| i2)
        else do
          let i ← lift (IScalar.hcast .U32 x)
          let i1 ← i <<< k
          ok (t ||| i1)) ⦃ (t1 : Std.U32) => t1.val = t.val + 2^k.val * f n ⦄ := by
      have hs := wsub b x (by omega) (by omega)
      have hff : f n = inv a.val b.val (co w n) := rfl
      unfold inv at hff
      simp only [lift, bind_ok]
      split
      · rename_i hz
        have hz : 0 < a.val := by scalar_tac
        rw [ite_eq_right (by omega)] at hff
        have e := as_u32 (core.num.I32.wrapping_sub b x) (by omega)
        rw [hs, hx, ← hff] at e
        rw [← e]; exact or_shl_u32 _ _ _ (by omega) htl (by omega)
      · rename_i hz
        have hz : ¬ 0 < a.val := by scalar_tac
        rw [ite_eq_left (by omega)] at hff
        have e := as_u32 x (by omega)
        rw [hx, ← hff] at e
        rw [← e]; exact or_shl_u32 _ _ _ (by omega) htl (by omega)
    apply WP.spec_bind T
    intro t1 ht1
    step as ⟨k1, hk1⟩
    have hs : groups c f (n + 1) = groups c f n + 2^(8*j.val) * (2^k.val * f n) := by
      rw [groups_succ, hE, Nat.mul_assoc]
    have R : Writing c f (n + 1) o t1 j k1 := by
      refine ⟨hl, by rw [Nat.mul_succ]; omega, ?_, fun i hi => ?_⟩
      · rw [hs, Nat.add_mul_div_left _ _ (by positivity), ← bf, ht1]
      · rw [dn i hi, show 256 = 2^8 by norm_num, ← group_mod (m := 8*j.val) (c := 8) (by omega),
          ← group_mod (X := groups c f (n+1)) (m := 8*j.val) (c := 8) (by omega), hs, Nat.add_mul_mod_self_left]
    apply WP.spec_bind (pack_bytes (by omega) R)
    rintro ⟨o2, t2, j2, k2⟩ h
    exact (WP.spec_ok _).mpr ⟨rfl, h⟩
  · rintro ⟨o, t, j, k⟩ ⟨⟨hl, u, bf, dn⟩, hk⟩
    pass conversion.bit_pack_loop0.body
    simp only [hl256] at hl u bf dn hk
    exact (WP.spec_ok _).mpr (eq_pack (by rw [bytes_length, hl]) fun i hi => dn i (by omega))

/-- **`simple_bit_pack`** is Algorithm 16 -/
theorem simple_bit_pack_spec (w : Poly) (b : Std.I32) (o : Slice Std.U8) {c : ℕ} (W : Width 0#i32 b c)
    (hlen : o.val.length = 32 * c) (hw : ∀ i < 256, 0 ≤ co w i ∧ co w i ≤ b.val) :
    conversion.simple_bit_pack w b o ⦃ r => bytes r.val = pack c fun i => (co w i).toNat ⦄ := by
  unfold conversion.simple_bit_pack
  exact bit_pack_spec w 0#i32 b o W hlen fun i hi => by
    rw [show (0#i32 : Std.I32).val = 0 from rfl, neg_zero]; exact hw i hi

/-! ## One polynomial of a vector, stored as one block of bytes

These are the bodies of the loops in `encodings.rs`: block i is bytes x to y. -/

section
variable {K N : Std.Usize} {a b : Std.I32} {c : ℕ} (W : Width a b c) (ha : a.val ≠ 0) {i start n x y : Std.Usize} (hi : i.val < K.val)
  (hn : n.val = 32*c) (hx : x.val = start.val + i.val * n.val) (hy : y.val = start.val + (i.val+1) * n.val) (hN : y.val ≤ N.val)
include W ha hi hn hx hy hN

theorem unpack_block (v : Std.Array Poly K) (s : Std.Array Std.U8 N) : ∃ z,
    core.array.Array.index (core.ops.index.IndexSlice (core.slice.index.SliceIndexRangeUsizeSlice Std.U8)) s
      { start := x, «end» := y } = ok z ∧ ∀ j : Std.Usize, (do
      let (r, back) ← Array.index_mut_usize v i
      let r1 ← conversion.bit_unpack z a b r
      let v1 := back r1
      ok (cont (({ start := j, «end» := K } : core.ops.range.Range Std.Usize), v1)) :
        Result (ControlFlow (core.ops.range.Range Std.Usize × Std.Array Poly K) (Std.Array Poly K))) ⦃ r =>
      ∃ w, r = .cont ({ start := j, «end» := K }, v.set i w) ∧
        ∀ m < 256, co w m = BitUnpack c b.val (part start.val (32*c) i.val (bytes s.val)) m ⦄ := by
  have e : y.val = x.val + 32 * c := by rw [hy, hx, ← hn]; ring
  obtain ⟨z, e1, hz, hl⟩ := slice_ s x y (by omega) hN
  refine ⟨z, e1, fun j => ?_⟩
  rw [get_mut_ v i hi, bind_ok, uncurry_apply_pair]
  apply WP.spec_bind (bit_unpack_spec z a b v⟦i.val⟧ W (by omega))
  intro r hr
  refine (WP.spec_ok _).mpr ⟨r, rfl, fun m hm => ?_⟩
  rw [hr m hm, hz, bytes_slice _ hx hy, hn]
  unfold outv BitUnpack; rw [ite_eq_right ha]

omit hi in
theorem pack_block (w : Std.Array Poly K) (hw : ∀ n < 256, -a.val ≤ co w⟦i.val⟧ n ∧ co w⟦i.val⟧ n ≤ b.val) (s : Std.Array Std.U8 N)
    (j : Std.Usize) : (do
      let (z, back) ← core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeUsizeSlice Std.U8))
        s { start := x, «end» := y }
      let z1 ← conversion.bit_pack w⟦i.val⟧ a b z
      let s1 := back z1
      ok (cont (({ start := j, «end» := K } : core.ops.range.Range Std.Usize), s1)) :
        Result (ControlFlow (core.ops.range.Range Std.Usize × Std.Array Std.U8 N) (Std.Array Std.U8 N))) ⦃ r =>
      ∃ s', r = .cont ({ start := j, «end» := K }, s') ∧ (bytes s'.val).take (start.val + (i.val+1) * n.val) =
        (bytes s.val).take (start.val + i.val * n.val) ++ BitPack c b.val (co w⟦i.val⟧) ⦄ := by
  have e : y.val = x.val + 32 * c := by rw [hy, hx, ← hn]; ring
  obtain ⟨z, back, e1, hz, hb⟩ := put_slice s x y (by omega) hN
  rw [e1, bind_ok]
  apply WP.spec_bind (bit_pack_spec w⟦i.val⟧ a b z W (by omega) hw)
  intro z1 hz1
  have hl : z1.val.length = 32*c := by have := congrArg List.length hz1; rwa [bytes_length, length_pack] at this
  refine (WP.spec_ok _).mpr ⟨_, rfl, ?_⟩
  rw [← hy, ← hx, hb z1 (by omega), hz1]
  unfold inv BitPack; simp only [ha, ite_false]
end
end fips204
