module
public import Fips204.Code.Decode
public import Fips204.Math.Private
/-!
# Encoding and decoding keys

`pk_encode` is Algorithm 22, `sk_encode` is Algorithm 24 and `sk_decode` is Algorithm 25.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-! ## `sk_encode` -/

/-- the loops for s1 and s2: polynomials with coefficients in [−η, η] -/
theorem pack_s {K N : Std.Usize} (w : Std.Array Poly K) {η : Std.I32} {c : ℕ} (W : Width η η c) (sk0 : Std.Array Std.U8 N)
    (start n : Std.Usize) (hn : n.val = 32*c) (hN : start.val + K.val * n.val ≤ N.val)
    (hw : ∀ k < K.val, ∀ n < 256, |co w⟦k⟧ n| ≤ η.val) :
    encodings.sk_encode_loop1 { start := 0#usize, «end» := K } η w sk0 n start ⦃ r =>
      (bytes r.val).take (start.val + K.val * n.val) = (bytes sk0.val).take start.val ++
        (List.range K.val).flatMap fun i => BitPack c η.val (co w⟦i⟧) ⦄ := by
  unfold encodings.sk_encode_loop1
  refine rows_loop sk0 start.val n.val _ (fun i j sk hi hj => ?_) (fun sk => by pass encodings.sk_encode_loop1.body)
  pass encodings.sk_encode_loop1.body
  rw [at_ w i hi, bind_ok]
  refine bounds hi hN fun x y hx hy _ hN => ?_
  exact pack_block W (by have := W.b0; omega) hn hx hy hN w (fun n hn => abs_le.mp (hw i.val hi n hn)) sk j

/-- 2^12 − 1 and 2^12 bound the coefficients of t0 -/
theorem width_t0 {a top : Std.I32} (ht : top.val = 2^12) (ha : a.val = top.val - 1) : Width a top 13 := by
  norm_num at ht
  exact ⟨by omega, by omega, by omega, by omega, by rw [show (a.val + top.val).toNat = 8191 by omega]; decide +kernel⟩

/-- the loop for t0, with coefficients in (−2^12, 2^12] -/
theorem pack_t {K N : Std.Usize} (w : Std.Array Poly K) (top : Std.I32) (ht : top.val = 2^12) (sk0 : Std.Array Std.U8 N)
    (start n : Std.Usize) (hn : n.val = 32*13) (hN : start.val + K.val * n.val ≤ N.val)
    (hw : ∀ k < K.val, ∀ n < 256, -2^12 < co w⟦k⟧ n ∧ co w⟦k⟧ n ≤ 2^12) :
    encodings.sk_encode_loop2 { start := 0#usize, «end» := K } w sk0 top start n ⦃ r =>
      (bytes r.val).take (start.val + K.val * n.val) = (bytes sk0.val).take start.val ++
        (List.range K.val).flatMap fun i => BitPack 13 (2^12) (co w⟦i⟧) ⦄ := by
  unfold encodings.sk_encode_loop2
  rw [← ht] at hw ⊢
  refine rows_loop sk0 start.val n.val _ (fun i j sk hi hj => ?_) (fun sk => by pass encodings.sk_encode_loop2.body)
  pass encodings.sk_encode_loop2.body
  rw [at_ w i hi, bind_ok]
  norm_num at ht
  step as ⟨a, ha⟩
  refine bounds hi hN fun x y hx hy _ hN => ?_
  exact pack_block (width_t0 (by rw [ht]; norm_num) ha) (by omega) hn hx hy hN w
    (fun n hn => by have := hw i.val hi n hn; omega) sk j

/-- the arguments for key generation and for the key encodings -/
structure KeyArgs (p : Params) (K L PK SK : Std.Usize) (η : Std.I32) : Prop where
  K : K.val = p.k
  L : L.val = p.l
  PK : PK.val = 32 + p.k * 320
  SK : SK.val = skLen p
  η : η.val = p.η

theorem width_eta {p : Params} (hp : p.Approved) {η : Std.I32} (h : η.val = p.η) : Width η η (sbits p) := by
  rcases hp.bounds.η with ⟨a, _⟩ | ⟨a, _⟩ <;> rw [a] at h <;>
    exact ⟨by rw [h]; decide, by rw [h]; decide, by rw [h]; decide, by rw [h]; decide, by unfold sbits; rw [h, a]; rfl⟩

/-- the length of a packed polynomial of s1 or s2 -/
theorem sbits_code {p : Params} (hp : p.Approved) {η : Std.I32} (h : η.val = p.η) :
    (do let i ← 2#i32 * η; let i1 ← helpers.bit_length i; 32#usize * i1) ⦃ r => r.val = 32 * sbits p ⦄ := by
  have small : 0 < η.val ∧ η.val ≤ 4 ∧ sbits p ≤ 4 := by have := hp.bounds.η; omega
  step as ⟨i, hi⟩
  apply WP.spec_bind (bit_length_spec i (by omega))
  intro i1 h1
  have h1 : i1.val = sbits p := by rw [h1, hi, h]; unfold sbits; congr 1
  step as ⟨r, hr⟩
  rw [hr, h1]

/-- the three offsets are small numbers -/
theorem sk_offsets {p : Params} (hp : p.Approved) : p.l * (32 * sbits p) ≤ 896 ∧ p.k * (32 * sbits p) ≤ 1024 ∧
    p.k * (32 * 13) ≤ 3328 := by
  rcases hp with rfl | rfl | rfl <;> decide +kernel

/-- **`sk_encode`** is Algorithm 24 -/
theorem sk_encode_spec {p : Params} (hp : p.Approved) {K L PK SK : Std.Usize} {η : Std.I32} (U : KeyArgs p K L PK SK η)
    (rho k : Std.Array Std.U8 32#usize) (tr : Std.Array Std.U8 64#usize) (s1 : Std.Array Poly L) (s2 t0 : Std.Array Poly K)
    (sk : Std.Array Std.U8 SK) (hr : SkRange p (fun i => co s1⟦i⟧) (fun i => co s2⟦i⟧) fun i => co t0⟦i⟧) :
    encodings.sk_encode η rho k tr s1 s2 t0 sk ⦃ r => bytes r.val = skEncode p (bytes rho.val) (bytes k.val) (bytes tr.val)
      (fun i => co s1⟦i⟧) (fun i => co s2⟦i⟧) fun i => co t0⟦i⟧ ⦄ := by
  have hK := U.K
  have hL := U.L
  have hη := U.η
  have hS := U.SK
  have W := width_eta hp hη
  obtain ⟨m1, m2, m3⟩ := sk_offsets hp
  have hS' : SK.val = 128 + p.l * (32 * sbits p) + p.k * (32 * sbits p) + p.k * (32*13) := hS
  unfold encodings.sk_encode
  have hD := D_val
  step as ⟨i, hi⟩
  apply WP.spec_bind (shl 1#i32 i (by omega) (by simp) (by rw [hi, hD]; decide))
  intro top ht
  rw [hi, hD, show (1#i32 : Std.I32).val = 1 from rfl] at ht
  -- ρ, K and tr
  obtain ⟨x, back, e1, e2, g1⟩ := copy_to sk (Array.to_slice rho) 0#usize 32#usize (by simp) (by show 32 ≤ SK.val; omega)
  simp only [e1, e2, lift, bind_ok, uncurry_apply_pair]
  generalize back (Array.to_slice rho) = sk1 at g1 ⊢
  obtain ⟨x, back, e1, e2, g2⟩ := copy_to sk1 (Array.to_slice k) 32#usize 64#usize (by simp) (by show 64 ≤ SK.val; omega)
  simp only [e1, e2, bind_ok, uncurry_apply_pair]
  generalize back (Array.to_slice k) = sk2 at g2 ⊢
  obtain ⟨x, back, e1, e2, g3⟩ := copy_to sk2 (Array.to_slice tr) 64#usize 128#usize (by simp) (by show 128 ≤ SK.val; omega)
  simp only [e1, e2, bind_ok, uncurry_apply_pair]
  generalize back (Array.to_slice tr) = sk3 at g3 ⊢
  have h128 : (bytes sk3.val).take 128 = bytes rho.val ++ bytes k.val ++ bytes tr.val := by
    simp only [Array.val_to_slice] at g1 g2 g3
    refine g3.trans (congrArg (· ++ _) (g2.trans (congrArg (· ++ _) ?_)))
    simpa using g1
  clear g1 g2 g3
  -- s1
  runs sbits_code hp hη with stp h3
  have hLs : L.val * stp.val = p.l * (32 * sbits p) := by rw [hL, h3]
  have hKs : K.val * stp.val = p.k * (32 * sbits p) := by rw [hK, h3]
  apply WP.spec_bind (show encodings.sk_encode_loop0 { start := 0#usize, «end» := L } η s1 sk3 stp ⦃ _ ⦄ from
    pack_s s1 W sk3 128#usize stp h3 (by show 128 + _ ≤ _; omega) fun i hi n hn => by rw [hη]; exact hr.s1 i (by omega) n hn)
  intro sk4 g4
  -- s2
  step as ⟨i3, h4⟩
  step as ⟨start, h5⟩
  apply WP.spec_bind (pack_s s2 W sk4 start stp h3 (by omega) fun i hi n hn => by rw [hη]; exact hr.s2 i (by omega) n hn)
  intro sk5 g5
  -- t0
  step as ⟨i4, h6⟩
  step as ⟨start1, h7⟩
  have hD := D_usize
  generalize (UScalar.cast .Usize D : Std.Usize) = d at hD ⊢
  step as ⟨stp1, h8⟩
  have h8 : stp1.val = 32 * 13 := by omega
  have hKt : K.val * stp1.val = p.k * (32 * 13) := by rw [hK, h8]
  apply WP.spec_mono (pack_t t0 top (by rw [ht]; norm_num) sk5 start1 stp1 h8 (by omega) fun i hi n hn => hr.t0 i (by omega) n hn)
  intro r g6
  rw [show start1.val + K.val * stp1.val = SK.val by omega, List.take_of_length_le (by rw [bytes_length]; simp),
    show start1.val = start.val + K.val * stp.val by omega, g5, show start.val = (128#usize : Std.Usize).val + L.val * stp.val by
      show _ = 128 + _; omega, g4] at g6
  rw [g6, show (128#usize : Std.Usize).val = 128 from rfl, h128, hL, hK, hη]
  unfold skEncode
  simp only [List.append_assoc]

/-! ## `pk_encode` -/

/-- the iterator `s.chunks_mut(n).enumerate().take(K)` before pass k -/
def chunkAt (s : Slice Std.U8) (n pos k left : Std.Usize) : Chunks Std.U8 := ⟨⟨⟨s, n, pos⟩, k⟩, left⟩

theorem chunk_next (s : Slice Std.U8) {n pos k left pos' k' left' : Std.Usize} (hn : 0 < n.val) (h : pos.val + n.val ≤ s.val.length)
    (h1 : pos'.val = pos.val + n.val) (h2 : k'.val = k.val + 1) (h3 : left.val = left'.val + 1) :
    ∃ (c : Slice Std.U8) (back : Chunks Std.U8 → Option (Std.Usize × Slice Std.U8) → Chunks Std.U8),
      core.slice.iter.ChunksMut.take_next (chunkAt s n pos k left) = ok (some (k, c), chunkAt s n pos' k' left', back) ∧
      c.val.length = n.val ∧ ∀ t p, (back t (some p)).iter.iter.slice.val = t.iter.iter.slice.val.setSlice! pos.val p.2.val := by
  have hs : s.length = s.val.length := rfl
  unfold core.slice.iter.ChunksMut.take_next chunkAt core.slice.iter.ChunksMut.Insts.CoreIterTraitsIteratorIteratorMutASlice.next
  simp only
  rw [ite_eq_right (by omega), ite_eq_right (by omega)]
  obtain ⟨a, ea, ha⟩ := ex_ok (m := left - 1#usize) (p := fun r => r.val = left'.val) (by step as ⟨r, hr⟩; omega)
  obtain rfl : a = left' := UScalar.eq_of_val_eq ha
  obtain ⟨b, eb, hb⟩ := ex_ok (m := s.len - pos) (p := fun r => r.val = s.val.length - pos.val) (by
    step as ⟨r, hr⟩; rw [hr, Slice.len_val])
  have hlt : ¬ b < n := by rw [UScalar.lt_equiv, hb]; omega
  obtain ⟨c, ec, hc⟩ := ex_ok (m := pos + n) (p := fun r => r.val = pos'.val) (by step as ⟨r, hr⟩; omega)
  obtain rfl : c = pos' := UScalar.eq_of_val_eq hc
  obtain ⟨d, ed, hd⟩ := ex_ok (m := k + 1#usize) (p := fun r => r.val = k'.val) (by step as ⟨r, hr⟩; omega)
  obtain rfl : d = k' := UScalar.eq_of_val_eq hd
  obtain ⟨⟨x, back⟩, e1, _, h4, _⟩ := ex_ok (core.slice.index.SliceIndexRangeUsizeSlice.index_mut.step_spec
    { start := pos, «end» := c } s (by show pos.val ≤ c.val; omega) (by show c.val ≤ _; omega))
  rw [ea, bind_ok, eb, bind_ok, ite_eq_right hlt, ec, bind_ok, e1, bind_ok]
  simp only [uncurry_apply_pair, bind_ok]
  rw [ed, bind_ok]
  exact ⟨x, _, rfl, by have : x.length = c.val - pos.val := h4; have : x.length = x.val.length := rfl; omega,
    fun t p => by simp [Slice.setSlice!_val]⟩

theorem blqd_encode : encodings.pk_encode.BLQD ⦃ r => r.val = 10 ⦄ := by
  have : encodings.pk_encode.BLQD = encodings.pk_decode.BLQD := by
    unfold encodings.pk_encode.BLQD encodings.pk_decode.BLQD; rfl
  rw [this]; exact blqd_spec

/-- writes into the blocks before pass k keep what comes after them -/
theorem pk_rows {K : Std.Usize} (t1 : Std.Array Poly K) (s : Slice Std.U8) (n i : Std.Usize) (hi : i.val = 10) (hn : n.val = 320)
    (hK : K.val ≤ 8) (hl : s.val.length = K.val * 320) (hw : ∀ k < K.val, ∀ n < 256, 0 ≤ co t1⟦k⟧ n ∧ co t1⟦k⟧ n ≤ 1023) :
    encodings.pk_encode_loop i (chunkAt s n 0#usize 0#usize K) (fun t => t) t1 ⦃ r =>
      bytes r.iter.iter.slice.val = (List.range K.val).flatMap fun i => pack 10 fun n => (co t1⟦i⟧ n).toNat ⦄ := by
  unfold encodings.pk_encode_loop
  apply iterate (fun k (p : Chunks Std.U8 × (Chunks Std.U8 → Chunks Std.U8)) => (∃ pos kk left : Std.Usize,
      p.1 = chunkAt s n pos kk left ∧ pos.val = k * 320 ∧ kk.val = k ∧ left.val = K.val - k) ∧
      ∀ t, t.iter.iter.slice.val.length = K.val * 320 → bytes (p.2 t).iter.iter.slice.val =
        ((List.range k).flatMap fun i => pack 10 fun n => (co t1⟦i⟧ n).toNat) ++ (bytes t.iter.iter.slice.val).drop (k * 320))
    (Nat.zero_le K.val) ⟨⟨_, _, _, rfl, by simp, by simp, by simp⟩, fun t _ => by simp⟩
  · rintro k ⟨it, back⟩ _ hk ⟨⟨pos, kk, left, h1, h2, h3, h4⟩, h5⟩
    simp only at h1 h5
    subst h1
    simp only
    unfold encodings.pk_encode_loop.body
    have hb : (k + 1) * 320 ≤ K.val * 320 := Nat.mul_le_mul_right _ hk
    obtain ⟨pos', _, g1⟩ := ex_ok (m := pos + n) (p := fun r => r.val = pos.val + n.val) (by step as ⟨r, hr⟩; omega)
    obtain ⟨kk', _, g2⟩ := ex_ok (m := kk + 1#usize) (p := fun r => r.val = kk.val + 1) (by step as ⟨r, hr⟩; omega)
    obtain ⟨left', _, g3⟩ := ex_ok (m := left - 1#usize) (p := fun r => r.val = left.val - 1) (by step as ⟨r, hr⟩; omega)
    obtain ⟨c, put, e, hc, hput⟩ := chunk_next s (n := n) (pos := pos) (k := kk) (left := left) (left' := left') (by omega) (by omega) g1 g2 (by omega)
    rw [e, bind_ok]
    simp only [uncurry_apply_pair]
    rw [at_ t1 kk (by omega), bind_ok]
    obtain ⟨m, e, hm⟩ := ex_ok (mask10 hi)
    obtain ⟨m', e', e⟩ := bind_inv e
    rw [e', bind_ok, e, bind_ok]
    have W : Width 0#i32 m 10 := ⟨by simp, by simp, by omega, by omega, by rw [hm]; decide +kernel⟩
    apply WP.spec_bind (simple_bit_pack_spec t1⟦kk.val⟧ m c W (by omega) fun n hn => by rw [hm]; exact hw _ (by omega) n hn)
    intro c1 hc1
    have hl1 : c1.val.length = 320 := by have := congrArg List.length hc1; rwa [bytes_length, length_pack] at this
    refine (WP.spec_ok _).mpr ⟨⟨pos', kk', left', rfl, by omega, by omega, by omega⟩, fun t ht => ?_⟩
    simp only
    rw [h5 _ (by rw [hput]; simp [ht]), hput, List.range_succ, List.flatMap_append, h2]
    simp only [List.flatMap_cons, List.flatMap_nil, List.append_nil, List.append_assoc]
    congr 1
    rw [h3] at hc1
    rw [← hc1, ← bytes_drop, drop_setSlice _ _ _ (by omega), bytes_append, bytes_drop, hl1, Nat.succ_mul]
  · rintro ⟨it, back⟩ ⟨⟨pos, kk, left, h1, h2, h3, h4⟩, h5⟩
    simp only at h1 h5
    subst h1
    simp only
    unfold encodings.pk_encode_loop.body core.slice.iter.ChunksMut.take_next
    rw [ite_eq_left (by show left.val = 0; omega), bind_ok]
    refine (WP.spec_ok _).mpr ?_
    have := h5 (chunkAt s n pos kk left) hl
    rw [List.drop_eq_nil_of_le (by rw [bytes_length]; exact le_of_eq hl), List.append_nil] at this
    exact this

/-- **`pk_encode`** is Algorithm 22 -/
theorem pk_encode_spec {p : Params} (hp : p.Approved) {K PK : Std.Usize} (hK : K.val = p.k) (hN : PK.val = 32 + p.k * 320)
    (rho : Std.Array Std.U8 32#usize) (t1 : Std.Array Poly K) (hw : ∀ k < p.k, ∀ n < 256, 0 ≤ co t1⟦k⟧ n ∧ co t1⟦k⟧ n ≤ 1023) :
    encodings.pk_encode PK rho t1 ⦃ r => bytes r.val = pkEncode p (bytes rho.val) fun i => co t1⟦i⟧ ⦄ := by
  have hk := hp.bounds.k
  unfold encodings.pk_encode
  simp only
  obtain ⟨x, back, e1, e2, g⟩ := copy_to (Std.Array.repeat PK 0#u8) (Array.to_slice rho) 0#usize 32#usize (by simp)
    (by show 32 ≤ PK.val; omega)
  simp only [e1, e2, lift, bind_ok, uncurry_apply_pair]
  generalize back (Array.to_slice rho) = pk1 at g ⊢
  obtain ⟨x, back, e, hx, hb⟩ := put_tail pk1 32#usize (by show 32 ≤ PK.val; omega)
  rw [e, bind_ok]
  simp only [uncurry_apply_pair]
  apply WP.spec_bind blqd_encode
  intro i hi
  step as ⟨n, hn⟩
  have hn : n.val = 320 := by omega
  have hx : x.val.length = K.val * 320 := by rw [hx, hK]; show PK.val - 32 = _; omega
  have e1 : core.slice.Slice.chunks_mut x n = ok (⟨x, n, 0#usize⟩, fun it => it.slice) := by
    unfold core.slice.Slice.chunks_mut; rw [ite_eq_right (by omega)]
  rw [e1, bind_ok]
  simp only [uncurry_apply_pair, core.slice.iter.ChunksMut.enumerate, core.slice.iter.ChunksMut.take, bind_ok]
  apply WP.spec_bind (pk_rows t1 x n i hi hn (by omega) hx fun k hk => hw k (by omega))
  intro r hr
  have hl : r.iter.iter.slice.val.length = K.val * 320 := by
    have := congrArg List.length hr
    rwa [bytes_length, length_rows (n := 320) fun _ => length_pack _ _] at this
  refine (WP.spec_ok _).mpr ?_
  rw [hb _ (by rw [hl, hK]; show _ = PK.val - 32; omega), hr, show (bytes pk1.val).take (32#usize : Std.Usize).val = bytes rho.val by simpa using g, hK]
  rfl

/-! ## `sk_decode` -/

/-- the loops for s1 and s2 -/
theorem unpack_s {K N : Std.Usize} {η : Std.I32} {c : ℕ} (W : Width η η c) (sk : Std.Array Std.U8 N)
    (v0 : Std.Array Poly K) (start n : Std.Usize) (hn : n.val = 32*c) (hN : start.val + K.val * n.val ≤ N.val) :
    encodings.sk_decode_loop1 { start := 0#usize, «end» := K } η sk v0 n start ⦃ r =>
      ∀ i < K.val, ∀ m < 256, co r⟦i⟧ m = BitUnpack c η.val (part start.val (32*c) i (bytes sk.val)) m ⦄ := by
  unfold encodings.sk_decode_loop1
  refine for_each (fun i _ y => ∀ m < 256, co y m = BitUnpack c η.val (part start.val (32*c) i (bytes sk.val)) m)
    (fun i j v hi hj _ => ?_) (fun v => by pass encodings.sk_decode_loop1.body)
  pass encodings.sk_decode_loop1.body
  refine bounds hi hN fun x y hx hy _ hN => ?_
  obtain ⟨z, e, h⟩ := unpack_block W (by have := W.b0; omega) hi hn hx hy hN v sk
  rw [e, bind_ok]
  exact h j

/-- the loop for t0 -/
theorem unpack_t {K N : Std.Usize} (sk : Std.Array Std.U8 N) (v0 : Std.Array Poly K) (start n : Std.Usize)
    (hn : n.val = 32*13) (hN : start.val + K.val * n.val ≤ N.val) :
    encodings.sk_decode_loop3 { start := 0#usize, «end» := K } sk v0 start n ⦃ r =>
      ∀ i < K.val, ∀ m < 256, co r⟦i⟧ m = BitUnpack 13 (2^12) (part start.val (32*13) i (bytes sk.val)) m ⦄ := by
  have hD := D_val
  obtain ⟨top, et, ht⟩ : ∃ t, encodings.sk_decode.TOP = ok t ∧ t.val = 2^12 := ex_ok (by
    unfold encodings.sk_decode.TOP
    step as ⟨i, hi⟩
    apply WP.spec_mono (shl 1#i32 i (by omega) (by simp) (by rw [hi, hD]; decide))
    intro t ht
    rw [ht, hi, hD]; norm_num)
  have ht' : top.val = 4096 := by rw [ht]; norm_num
  unfold encodings.sk_decode_loop3
  rw [← ht]
  refine for_each (fun i _ y => ∀ m < 256, co y m = BitUnpack 13 top.val (part start.val (32*13) i (bytes sk.val)) m)
    (fun i j v hi hj _ => ?_) (fun v => by pass encodings.sk_decode_loop3.body)
  pass encodings.sk_decode_loop3.body
  refine bounds hi hN fun x y hx hy _ hN => ?_
  obtain ⟨a, ea, ha⟩ := ex_ok (m := top - 1#i32) (p := fun a => a.val = top.val - 1) (by step as ⟨a, ha⟩; exact ha)
  obtain ⟨z, e, h⟩ := unpack_block (width_t0 ht ha) (by omega) hi hn hx hy hN v sk
  rw [e, bind_ok, et, bind_ok, ea, bind_ok]
  exact h j

/-- `x | y` is negative exactly when one of them is -/
theorem or_sign (x y : Std.I32) : 0 ≤ (x ||| y).val ↔ 0 ≤ x.val ∧ 0 ≤ y.val := by
  have h (z : Std.I32) : 0 ≤ z.val ↔ (I32.bv z).msb = false := by
    rw [show z.val = (I32.bv z).toInt from rfl, BitVec.msb_eq_toInt]; simp
  rw [h, h, h, show I32.bv (x ||| y) = I32.bv x ||| I32.bv y from rfl, BitVec.msb_or]
  simp

/-- the range check on one polynomial: the sign of `bad` tells if a coefficient was out of range -/
theorem range_poly (eta : Std.I32) (h : 0 < eta.val ∧ eta.val ≤ 4) (w : Poly) (hw : ∀ n < 256, -16 ≤ co w n ∧ co w n ≤ 16)
    (bad : Std.I32) :
    encodings.sk_decode_loop2_loop0 ⟨Array.to_slice w, 0⟩ eta bad ⦃ r => 0 ≤ r.val ↔ 0 ≤ bad.val ∧ ∀ n < 256, |co w n| ≤ eta.val ⦄ := by
  have hl : (Array.to_slice w).val.length = 256 := by simp
  unfold encodings.sk_decode_loop2_loop0
  apply for_slice (fun k (b : Std.I32) => 0 ≤ b.val ↔ 0 ≤ bad.val ∧ ∀ n < k, |co w n| ≤ eta.val) (by simp)
  · intro k b hk hb
    pass encodings.sk_decode_loop2_loop0.body
    have e : ((Array.to_slice w).val[k]!).val = co w k := by rw [Array.val_to_slice]; rfl
    have := hw k (by omega)
    generalize (Array.to_slice w).val[k]! = x at e ⊢
    step as ⟨u, hu⟩
    step as ⟨v, hv⟩
    simp only [lift, bind_ok]
    refine (WP.spec_ok _).mpr ⟨rfl, ?_⟩
    simp only
    rw [or_sign, or_sign, hb, hu, hv, e, Nat.forall_lt_succ_right, abs_le]
    constructor
    · rintro ⟨⟨h1, h2⟩, h3, h4⟩; exact ⟨h1, h2, by omega, by omega⟩
    · rintro ⟨h1, h2, h3, h4⟩; exact ⟨⟨h1, h2⟩, by omega, by omega⟩
  · intro b hb
    pass encodings.sk_decode_loop2_loop0.body
    rw [hl] at hb
    exact (WP.spec_ok _).mpr hb

/-- the range check on s1 and s2 -/
theorem range_check {K L : Std.Usize} (eta : Std.I32) (h : 0 < eta.val ∧ eta.val ≤ 4) (hK : 0 < K.val) (s1 : Std.Array Poly L)
    (s2 : Std.Array Poly K) (h1 : ∀ i < L.val, ∀ n < 256, -16 ≤ co s1⟦i⟧ n ∧ co s1⟦i⟧ n ≤ 16)
    (h2 : ∀ i < K.val, ∀ n < 256, -16 ≤ co s2⟦i⟧ n ∧ co s2⟦i⟧ n ≤ 16) :
    encodings.sk_decode_loop2 ⟨some ⟨Array.to_slice s1, 0⟩, some ⟨Array.to_slice s2, 0⟩⟩ eta 0#i32 ⦃ r =>
      0 ≤ r.val ↔ (∀ i < L.val, ∀ n < 256, |co s1⟦i⟧ n| ≤ eta.val) ∧ ∀ i < K.val, ∀ n < 256, |co s2⟦i⟧ n| ≤ eta.val ⦄ := by
  have all {N : Std.Usize} (v : Std.Array Poly N) (P : Poly → Prop) : (∀ i < N.val, P v⟦i⟧) ↔ ∀ w ∈ v.val, P w := by
    rw [List.forall_mem_iff_getElem]
    exact ⟨fun h i hi => by have := h i (by simpa using hi); rwa [nth, getElem!_pos v.val i hi] at this,
      fun h i hi => by rw [nth, getElem!_pos v.val i (by simpa using hi)]; exact h i _⟩
  have hw := List.forall_mem_append.mpr ⟨(all s1 fun w => ∀ n < 256, -16 ≤ co w n ∧ co w n ≤ 16).mp h1, (all s2 _).mp h2⟩
  rw [all s1 fun w => ∀ n < 256, |co w n| ≤ eta.val, all s2 fun w => ∀ n < 256, |co w n| ≤ eta.val, ← List.forall_mem_append]
  unfold encodings.sk_decode_loop2
  apply for_chain (Array.to_slice s1) (Array.to_slice s2) (by simpa using hK)
    (fun l (bad : Std.I32) => 0 ≤ bad.val ↔ ∀ w ∈ l, ∀ n < 256, |co w n| ≤ eta.val) (by simp)
  · intro it it' bad l w e hm hb
    simp only [Array.val_to_slice] at hm ⊢
    pass encodings.sk_decode_loop2.body
    rw [e, bind_ok]
    simp only [uncurry_apply_pair]
    rw [show SharedArray.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter w = ok ⟨Array.to_slice w, 0⟩ from rfl, bind_ok]
    apply WP.spec_bind (range_poly eta h w (hw w hm) bad)
    intro b' hb'
    refine (WP.spec_ok _).mpr ⟨rfl, ?_⟩
    simp only
    rw [hb', hb, List.forall_mem_append, List.forall_mem_singleton]
  · intro it it' bad e hb
    pass encodings.sk_decode_loop2.body
    rw [e, bind_ok]
    exact (WP.spec_ok _).mpr (by simpa using hb)

/-- **`sk_decode`** is Algorithm 25, with a check that s1 and s2 are in range -/
theorem sk_decode_spec {p : Params} (hp : p.Approved) {K L PK SK : Std.Usize} {η : Std.I32} (U : KeyArgs p K L PK SK η)
    (sk : Std.Array Std.U8 SK) (z1 : Std.Array Poly L) (z2 z3 : Std.Array Poly K) :
    encodings.sk_decode η sk z1 z2 z3 ⦃ r => match r.1 with
      | .Ok (rho, k, tr) => InRange p (bytes sk.val) ∧ bytes rho.val = skRho (bytes sk.val) ∧ bytes k.val = skK (bytes sk.val) ∧
        bytes tr.val = skTr (bytes sk.val) ∧ (∀ i < L.val, ∀ n < 256, co r.2.1⟦i⟧ n = skDecodeS1 p (bytes sk.val) i n) ∧
        (∀ i < K.val, ∀ n < 256, co r.2.2.1⟦i⟧ n = skDecodeS2 p (bytes sk.val) i n) ∧
        ∀ i < K.val, ∀ n < 256, co r.2.2.2⟦i⟧ n = skDecodeT0 p (bytes sk.val) i n
      | .Err _ => ¬ InRange p (bytes sk.val) ⦄ := by
  have hK := U.K
  have hL := U.L
  have hη := U.η
  have hk := hp.bounds.k
  have W := width_eta hp hη
  obtain ⟨m1, m2, m3⟩ := sk_offsets hp
  have hS : SK.val = 128 + p.l * (32 * sbits p) + p.k * (32 * sbits p) + p.k * (32*13) := U.SK
  have small : 0 < η.val ∧ η.val ≤ 4 := by have := hp.bounds.η; omega
  unfold encodings.sk_decode
  obtain ⟨x, rho, e1, e2, -, hrho⟩ := array_part (M := 32#usize) sk 0#usize 32#usize (by simp) (by show 32 ≤ SK.val; omega)
  rw [e1, bind_ok, e2, bind_ok, expect_ok, bind_ok]
  obtain ⟨x, kk, e1, e2, -, hkk⟩ := array_part (M := 32#usize) sk 32#usize 64#usize (by simp) (by show 64 ≤ SK.val; omega)
  rw [e1, bind_ok, e2, bind_ok, expect_ok, bind_ok]
  obtain ⟨x, tr, e1, e2, -, htr⟩ := array_part (M := 64#usize) sk 64#usize 128#usize (by simp) (by show 128 ≤ SK.val; omega)
  rw [e1, bind_ok, e2, bind_ok, expect_ok, bind_ok]
  -- s1 and s2
  runs sbits_code hp hη with stp h3
  have hLs : L.val * stp.val = p.l * (32 * sbits p) := by rw [hL, h3]
  have hKs : K.val * stp.val = p.k * (32 * sbits p) := by rw [hK, h3]
  apply WP.spec_bind (show encodings.sk_decode_loop0 { start := 0#usize, «end» := L } η sk z1 stp ⦃ _ ⦄ from
    unpack_s W sk z1 128#usize stp h3 (by show 128 + _ ≤ _; omega))
  intro s1 g1
  step as ⟨i3, h4⟩
  step as ⟨start, h5⟩
  apply WP.spec_bind (unpack_s W sk z2 start stp h3 (by omega))
  intro s2 g2
  have hstart : start.val = offS2 p := by show _ = 128 + _; omega
  have g1 : ∀ i < L.val, ∀ n < 256, co s1⟦i⟧ n = skDecodeS1 p (bytes sk.val) i n := fun i hi n hn => by
    rw [g1 i hi n hn, hη]; rfl
  have g2 : ∀ i < K.val, ∀ n < 256, co s2⟦i⟧ n = skDecodeS2 p (bytes sk.val) i n := fun i hi n hn => by
    rw [g2 i hi n hn, hη, hstart]; rfl
  -- the range check
  have small' : ∀ v n, -16 ≤ BitUnpack (sbits p) p.η v n ∧ BitUnpack (sbits p) p.η v n ≤ 16 := by
    intro v n
    have := bitUnpack_range (sbits p) p.η v n
    rcases hp.bounds.η with ⟨a, b⟩ | ⟨a, b⟩ <;> rw [a, b] at this ⊢ <;> norm_num at this ⊢ <;> omega
  simp only [lift, bind_ok, core.slice.Slice.iter]
  rw [chain_start, bind_ok]
  apply WP.spec_bind (range_check η small (by omega) s1 s2 (fun i hi n hn => by rw [g1 i hi n hn]; exact small' _ _)
    fun i hi n hn => by rw [g2 i hi n hn]; exact small' _ _)
  intro bad hbad
  have hbad : 0 ≤ bad.val ↔ InRange p (bytes sk.val) := by
    rw [hbad, hη]
    unfold InRange
    constructor
    · rintro ⟨a, b⟩
      exact ⟨fun i hi n hn => by rw [← g1 i (by omega) n hn]; exact a i (by omega) n hn,
        fun i hi n hn => by rw [← g2 i (by omega) n hn]; exact b i (by omega) n hn⟩
    · rintro ⟨a, b⟩
      exact ⟨fun i hi n hn => by rw [g1 i hi n hn]; exact a i (by omega) n hn,
        fun i hi n hn => by rw [g2 i hi n hn]; exact b i (by omega) n hn⟩
  by_cases c : 0 ≤ bad.val
  swap
  · rw [ite_eq_right (by show ¬ _ ≤ _; rw [IScalar.le_equiv]; exact c)]
    exact (WP.spec_ok _).mpr fun h => c (hbad.mpr h)
  rw [ite_eq_left (by show _ ≤ _; rw [IScalar.le_equiv]; exact c)]
  -- t0
  step as ⟨i5, h6⟩
  step as ⟨start1, h7⟩
  have hD := D_usize
  generalize (UScalar.cast .Usize D : Std.Usize) = d at hD ⊢
  step as ⟨stp1, h8⟩
  have h8 : stp1.val = 32 * 13 := by omega
  have hKt : K.val * stp1.val = p.k * (32 * 13) := by rw [hK, h8]
  apply WP.spec_bind (unpack_t sk z3 start1 stp1 h8 (by omega))
  intro t0 g3
  refine (WP.spec_ok _).mpr ⟨hbad.mp c, by simpa [skRho] using hrho, hkk, htr, g1, g2, fun i hi n hn => ?_⟩
  rw [g3 i hi n hn, show start1.val = offT0 p by show _ = offS2 p + _; omega]; rfl
end fips204
