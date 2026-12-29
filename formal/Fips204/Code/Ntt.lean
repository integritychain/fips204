module
public import Fips204.Code.Reduce
public import Mathlib.Tactic.LinearCombination
/-!
# The NTT and its inverse (`ntt.rs`)

Both directions are three nested loops: layers, blocks, pairs. `pairs` and `blocks` handle the two inner loops for
any operation on a pair of coefficients; each direction then only supplies its own butterfly (`Fwd`, `Inv`), and
`Spec.layer_blk` turns a finished layer into mathematics. A forward layer adds at most q − 1 to a coefficient; an inverse layer doubles the bound.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-! ## The table of twiddle factors -/

/-- entry m: ζ^BitRev8(m)·2^32 mod q -/
def Zt (m : ℕ) : ℤ := (1753^(brv8 m) * 2^32) % q

theorem brv_bv : ∀ n < 256, (BitVec.ofNat 8 n).reverse.toNat = brv8 n := by simp only [brv8_eq]; decide +kernel

theorem emod_mul_emod (a b n : ℤ) : (a % n * b) % n = (a * b) % n := by
  rw [Int.mul_emod, Int.emod_emod_of_dvd _ (dvd_refl n), ← Int.mul_emod]

theorem rev_spec (i : Std.U32) (h : i.val < 256) :
    core.num.U8.reverse_bits (UScalar.cast .U8 i) ⦃ r => r.val = brv8 i.val ⦄ := by
  simp only [core.num.U8.reverse_bits, WP.spec_ok]
  rw [← brv_bv i.val h, ← show (UScalar.cast .U8 i : Std.U8).bv = BitVec.ofNat 8 i.val by
    apply BitVec.eq_of_toNat_eq; simp [UScalar.cast]]
  rfl

theorem table_spec : helpers.ZETA_TABLE_MONT ⦃ t => ∀ m < 256, co t m = Zt m ⦄ := by
  unfold helpers.ZETA_TABLE_MONT helpers.gen_zeta_table_mont helpers.gen_zeta_table_mont_loop
  apply iterate (fun k (p : Poly × Std.I64 × Std.U32) =>
    p.2.2.val = k ∧ p.2.1.val = 1753^k % q ∧ ∀ j < k, co p.1 (brv8 j) = Zt (brv8 j)) (Nat.zero_le 256)
    ⟨by simp, by simp, by intro j hj; omega⟩
  · rintro k ⟨t, x, i⟩ _ hk ⟨rfl, h2, h3⟩
    simp only at hk h2 h3
    pass helpers.gen_zeta_table_mont_loop.body
    have hx : 0 ≤ x.val ∧ x.val < q := by rw [h2]; omega
    have hz : (IScalar.cast .I64 ZETA : Std.I64).val = 1753 := by simp [IScalar.cast_val_eq, ZETA]
    rw [ite_eq_left (show i < 256#u32 by scalar_tac)]
    step as ⟨i1, hi1⟩
    have hi1' : i1.val = x.val * 2^32 := by
      rw [hi1, Int.shiftLeft_eq]
      apply Int.bmod_eq_of_le <;> first | (simp [I64.size, I64.numBits]; done) | (simp [I64.size, I64.numBits]; omega)
    step as ⟨i2, hi2⟩
    have hi2' : i2.val = q := by rw [hi2, q_val64]
    step as ⟨i3, hi3⟩
    have hi3' : i3.val = (x.val * 2^32) % q := by
      rw [hi3, hi1', hi2', Int.tmod_eq_emod_of_nonneg (by omega)]
    step as ⟨i4, hi4⟩
    rw [hi4]
    step with rev_spec as ⟨i5, hi5⟩
    have hb := brv_lt i.val hk
    step as ⟨i6, hi6⟩
    have hi6' : i6.val = brv8 i.val := by rw [hi6]; simpa using hi5
    step as ⟨i7, hi7⟩
    have hi7' : i7.val = (x.val * 2^32) % q := by rw [hi7, IScalar.cast_val_eq, hi3']; exact wrap (by omega) (by omega)
    rw [put256 t i6 i7 (by omega), bind_ok]
    step as ⟨i8, hi8⟩
    step as ⟨i9, hi9⟩
    rw [hi8, hz] at hi9
    step as ⟨i10, hi10⟩
    have hi10' : i10.val = q := by rw [hi10, q_val64]
    step as ⟨x1, hx1⟩
    step as ⟨i11, hi11⟩
    refine ⟨hi11, ?_, fun j hj => ?_⟩
    · rw [hx1, hi9, hi10', Int.tmod_eq_emod_of_nonneg (by omega), h2, pow_succ, emod_mul_emod]
    · simp only
      rw [co_set t i6 i7 (by omega), hi6']
      split
      · rename_i he; rw [he, hi7', h2]; unfold Zt; rw [brv_inv i.val hk, emod_mul_emod]
      · rename_i he; exact h3 j (by by_contra h; exact he (by rw [show j = i.val by omega]))
  · rintro ⟨t, x, i⟩ ⟨hi, _, h3⟩
    simp only at hi h3
    pass helpers.gen_zeta_table_mont_loop.body
    rw [ite_eq_right (show ¬ i < 256#u32 by scalar_tac), WP.spec_ok]
    intro m hm
    have := h3 (brv8 m) (brv_lt m hm)
    rwa [brv_inv m hm] at this

theorem Zt_bd (m : ℕ) : 0 ≤ Zt m ∧ Zt m < q := by unfold Zt; omega
/-- multiplying by a table entry and reducing multiplies by the power of ζ -/
theorem Zt_cast (m : ℕ) : (Zt m : Zq) * Rinv = ζ^(brv8 m) := by
  have : (Zt m : Zq) = ζ^(brv8 m) * 2^32 := by
    unfold ζ
    rw [zq_eq (a := Zt m) (b := 1753^(brv8 m) * 2^32) (by unfold Zt; omega)]
    push_cast; rfl
  rw [this, mul_assoc, R_Rinv, mul_one]

/-! ## The two inner loops, for any operation on pairs -/

/-- For each j < len, combine coefficients start + j and start + j + len; `R` relates old and new values. -/
theorem pairs {body : core.ops.range.Range Std.Usize × Poly →
      Result (ControlFlow (core.ops.range.Range Std.Usize × Poly) Poly)}
    (R : ℤ → ℤ → ℤ → ℤ → Prop) (a : Poly) {start fin len : Std.Usize} (hfin : fin.val = start.val + len.val)
    (hs : ∀ (i j : Std.Usize) (w : Poly), start.val ≤ i.val → i.val < fin.val → j.val = i.val + 1 →
      co w i.val = co a i.val → co w (i.val + len.val) = co a (i.val + len.val) →
      body ({ start := i, «end» := fin }, w) ⦃ r => ∃ w' : Poly, r = .cont ({ start := j, «end» := fin }, w') ∧
        R (co a i.val) (co a (i.val + len.val)) (co w' i.val) (co w' (i.val + len.val)) ∧
        ∀ n, n ≠ i.val → n ≠ i.val + len.val → co w' n = co w n ⦄)
    (he : ∀ w, body ({ start := fin, «end» := fin }, w) = ok (.done w)) :
    loop body ({ start := start, «end» := fin }, a) ⦃ r =>
      (∀ n, start.val ≤ n → n < start.val + len.val → R (co a n) (co a (n + len.val)) (co r n) (co r (n + len.val))) ∧
      ∀ n, n < start.val ∨ start.val + 2 * len.val ≤ n → co r n = co a n ⦄ := by
  apply for_range (fun i w => (∀ n, start.val ≤ n → n < i → R (co a n) (co a (n + len.val)) (co w n) (co w (n + len.val))) ∧
      ∀ n, n < start.val ∨ (i ≤ n ∧ n < fin.val) ∨ i + len.val ≤ n → co w n = co a n) (by omega)
    ⟨fun n h1 h2 => by omega, fun _ _ => rfl⟩
  · rintro i j w h1 h2 hj ⟨a1, a2⟩
    apply WP.spec_mono (hs i j w h1 h2 hj (a2 _ (by omega)) (a2 _ (by omega)))
    rintro _ ⟨w', rfl, b1, b2⟩
    refine ⟨rfl, fun n n1 n2 => ?_, fun n hn => ?_⟩
    · by_cases e : n = i.val
      · subst e; exact b1
      · simp only; rw [b2 n e (by omega), b2 (n + len.val) (by omega) (by omega)]; exact a1 n n1 (by omega)
    · simp only; rw [b2 n (by omega) (by omega)]; exact a2 n (by omega)
  · rintro w ⟨a1, a2⟩
    rw [he w]
    exact (WP.spec_ok _).mpr ⟨fun n n1 n2 => a1 n n1 (by omega), fun n hn => a2 n (by omega)⟩

/-- One layer: nb blocks of 2·len coefficients; `M b` is the table index before block b. -/
theorem blocks {body : Poly × Std.Usize × Std.Usize →
      Result (ControlFlow (Poly × Std.Usize × Std.Usize) (Poly × Std.Usize))}
    (R : ℕ → ℤ → ℤ → ℤ → ℤ → Prop) (M : ℕ → ℕ) (a : Poly) {m0 len : Std.Usize} {nb : ℕ} (hlen : 0 < len.val)
    (hnb : 2 * len.val * nb = 256) (hm : m0.val = M 0)
    (hs : ∀ b < nb, ∀ (w : Poly) (m st : Std.Usize), m.val = M b → st.val = 2 * len.val * b → st.val + 2 * len.val ≤ 256 →
      (∀ n, st.val ≤ n → co w n = co a n) →
      body (w, m, st) ⦃ r => ∃ (w' : Poly) (m' st' : Std.Usize), r = .cont (w', m', st') ∧ m'.val = M (b+1) ∧
        st'.val = st.val + 2 * len.val ∧
        (∀ n, st.val ≤ n → n < st.val + len.val → R b (co w n) (co w (n + len.val)) (co w' n) (co w' (n + len.val))) ∧
        ∀ n, n < st.val ∨ st.val + 2 * len.val ≤ n → co w' n = co w n ⦄)
    (he : ∀ (w : Poly) (m st : Std.Usize), st.val = 256 → body (w, m, st) = ok (.done (w, m))) :
    loop body (a, m0, 0#usize) ⦃ r => r.2.val = M nb ∧ ∀ c < nb, ∀ j < len.val, let n := 2 * len.val * c + j
      R c (co a n) (co a (n + len.val)) (co r.1 n) (co r.1 (n + len.val)) ⦄ := by
  have hle : ∀ {b c}, b < c → 2 * len.val * b + 2 * len.val ≤ 2 * len.val * c := fun h => by
    rw [← Nat.mul_succ]; exact Nat.mul_le_mul_left _ h
  apply iterate (fun b (p : Poly × Std.Usize × Std.Usize) => p.2.1.val = M b ∧ p.2.2.val = 2 * len.val * b ∧
      (∀ c < b, ∀ j < len.val, let n := 2 * len.val * c + j
        R c (co a n) (co a (n + len.val)) (co p.1 n) (co p.1 (n + len.val))) ∧
      ∀ n, 2 * len.val * b ≤ n → co p.1 n = co a n) (Nat.zero_le nb)
    ⟨hm, by simp, fun c hc => by omega, fun _ _ => rfl⟩
  · rintro b ⟨w, m, st⟩ _ hb ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4
    have hroom := hle hb
    apply WP.spec_mono (hs b hb w m st h1 h2 (by omega) (by rwa [h2]))
    rintro _ ⟨w', m', st', rfl, g1, g2, g3, g4⟩
    refine ⟨g1, by rw [Nat.mul_succ]; simp only; omega, fun c hc j hj => ?_, fun n hn => ?_⟩
    · simp only
      by_cases e : c = b
      · subst e
        have := g3 (2 * len.val * c + j) (by omega) (by omega)
        rwa [h4 _ (by omega), h4 _ (by omega)] at this
      · have := hle (show c < b by omega)
        rw [g4 _ (by omega), g4 _ (by omega)]; exact h3 c (by omega) j hj
    · rw [Nat.mul_succ] at hn; simp only; rw [g4 n (by omega)]; exact h4 n (by omega)
  · rintro ⟨w, m, st⟩ ⟨h1, h2, h3, _⟩
    rw [he w m st (by simp only at h2; omega)]
    exact (WP.spec_ok _).mpr ⟨h1, h3⟩

/-- a property of every coefficient follows from a property of every pair -/
theorem cover {len nb : ℕ} (hnb : 2 * len * nb = 256) {P : ℕ → Prop}
    (h : ∀ c < nb, ∀ j < len, P (2 * len * c + j) ∧ P (2 * len * c + j + len)) (n : ℕ) (hn : n < 256) : P n := by
  have hl : 0 < 2 * len := by rcases Nat.eq_zero_or_pos (2 * len) with e | e; · rw [e] at hnb; omega
                              · exact e
  have h1 := Nat.div_add_mod n (2 * len)
  have h2 := Nat.mod_lt n hl
  have h3 : n / (2 * len) < nb := Nat.div_lt_of_lt_mul (by omega)
  by_cases e : n % (2 * len) < len
  · have := (h _ h3 _ e).1; rwa [h1] at this
  · have := (h _ h3 (n % (2 * len) - len) (by omega)).2
    rwa [show 2 * len * (n / (2 * len)) + (n % (2 * len) - len) + len = n by omega] at this

/-! ## Forward -/

/-- forward butterfly with twiddle z: (x, y) ↦ (x + z·y, x − z·y), each moving by less than q -/
def Fwd (z : Zq) (x y x' y' : ℤ) : Prop :=
  (x' : Zq) = x + z * y ∧ (y' : Zq) = x - z * y ∧ -(q-1) ≤ x' - x ∧ x' - x ≤ q-1 ∧ -(q-1) ≤ y' - x ∧ y' - x ≤ q-1

theorem fwd_pairs (len start fin : Std.Usize) (zeta : Std.I64) (a : Poly) (m : ℕ) (hz : zeta.val = Zt m)
    (hlen : 0 < len.val) (hfin : fin.val = start.val + len.val) (hr : start.val + 2 * len.val ≤ 256)
    (hB : ∀ n, start.val ≤ n → n < 256 → -67043336 ≤ co a n ∧ co a n ≤ 67043336) :
    ntt.ntt_into_loop1_loop0_loop0_loop0 { start := start, «end» := fin } a len zeta ⦃ r =>
      (∀ n, start.val ≤ n → n < start.val + len.val →
        Fwd (ζ^(brv8 m)) (co a n) (co a (n + len.val)) (co r n) (co r (n + len.val))) ∧
      ∀ n, n < start.val ∨ start.val + 2 * len.val ≤ n → co r n = co a n ⦄ := by
  unfold ntt.ntt_into_loop1_loop0_loop0_loop0
  apply pairs (Fwd (ζ^(brv8 m))) a hfin
  · intro i j w h1 h2 hj e1 e2
    pass ntt.ntt_into_loop1_loop0_loop0_loop0.body
    have b1 := hB i.val h1 (by omega)
    have b2 := hB (i.val + len.val) (by omega) (by omega)
    obtain ⟨z1, z2⟩ := Zt_bd m
    step as ⟨k, hk⟩
    rw [at256 w k (by omega), bind_ok]
    step as ⟨i2, hi2⟩
    have hi2' : i2.val = co a (i.val + len.val) := by rw [hi2, ← e2, ← hk]; rfl
    have hp := mul_bd (A := q) (x := zeta.val) (y := i2.val) (by omega) (by rw [hi2']; exact b2)
    step as ⟨i3, hi3⟩
    step as ⟨t, t1, t2, t3⟩
    have ht : (t.val : Zq) = ζ^(brv8 m) * co a (i.val + len.val) := by
      rw [t3, hi3, hz, hi2', Int.cast_mul, mul_right_comm, Zt_cast]
    rw [at256 w i (by omega), bind_ok]
    have e1' : (w⟦i.val⟧).val = co a i.val := e1
    step as ⟨i5, hi5⟩
    rw [put256 w k i5 (by omega), bind_ok, at256 _ i (by omega), bind_ok]
    have e3 : ((w.set k i5)⟦i.val⟧).val = co a i.val := by
      show co _ _ = _; rw [co_set _ _ _ (by omega), ite_eq_right (by omega), e1]
    step as ⟨i7, hi7⟩
    rw [put256 _ i i7 (by omega), bind_ok]
    refine (WP.spec_ok _).mpr ⟨_, rfl, ?_, fun n n1 n2 => ?_⟩
    · rw [co_set _ _ _ (by omega), ite_eq_left rfl, co_set _ _ _ (by omega), ite_eq_right (by omega), co_set _ _ _ (by omega),
        ite_eq_left hk.symm, hi7, hi5, e3, e1']
      exact ⟨by rw [Int.cast_add, ht], by rw [Int.cast_sub, ht], by omega, by omega, by omega, by omega⟩
    · rw [co_set _ _ _ (by omega), ite_eq_right n1, co_set _ _ _ (by omega), ite_eq_right (by omega)]
  · intro w; pass ntt.ntt_into_loop1_loop0_loop0_loop0.body

theorem fwd_blocks (a : Poly) (m0 len : Std.Usize) (nb : ℕ) (hlen : 0 < len.val) (hnb : 2 * len.val * nb = 256)
    (hm : m0.val + 1 = nb) (hB : Bd 67043336 a) :
    ntt.ntt_into_loop1_loop0_loop0 a m0 len 0#usize ⦃ r => r.2.val = nb - 1 + nb ∧
      ∀ c < nb, ∀ j < len.val, let n := 2 * len.val * c + j
        Fwd (ζ^(brv8 (nb + c))) (co a n) (co a (n + len.val)) (co r.1 n) (co r.1 (n + len.val)) ⦄ := by
  unfold ntt.ntt_into_loop1_loop0_loop0
  apply blocks (fun c => Fwd (ζ^(brv8 (nb + c)))) (fun b => nb - 1 + b) a hlen hnb (by omega)
  · intro b hb w m st h1 h2 h3 h4
    have hnb' : nb ≤ 128 := by have := Nat.mul_le_mul_right nb (show 2 ≤ 2 * len.val by omega); omega
    have h1 : m.val = nb - 1 + b := h1
    have : m.val < 256 := by omega
    pass ntt.ntt_into_loop1_loop0_loop0.body
    rw [ite_eq_left (show st < 256#usize by scalar_tac)]
    step as ⟨m1, hm1⟩
    step with table_spec as ⟨tab, htab⟩
    rw [at256 tab m1 (by omega), bind_ok]
    step as ⟨zeta, hzeta⟩
    have hz : zeta.val = Zt (nb + b) := by
      rw [hzeta, show (tab⟦m1.val⟧).val = Zt m1.val from htab _ (by omega)]; congr 1; omega
    step as ⟨fin, hfin⟩
    apply WP.spec_bind (fwd_pairs len st fin zeta w (nb + b) hz hlen hfin h3 fun n h5 h6 => by rw [h4 n h5]; exact hB n h6)
    rintro w1 ⟨g1, g2⟩
    step as ⟨i2, hi2⟩
    step as ⟨st1, hst1⟩
    exact ⟨w1, m1, st1, rfl, by omega, by omega, g1, g2⟩
  · intro w m st h
    pass ntt.ntt_into_loop1_loop0_loop0.body
    rw [ite_eq_right (show ¬ st < 256#usize by scalar_tac)]

/-- `r` holds the NTT of the polynomial f; its coefficients are at most as large as `ntt` leaves them -/
def Hat (f : ℕ → ℤ) (r : Poly) : Prop := (∀ m < 256, cz r m = NTT (fun n => f n) m) ∧ Bd (9*(q-1)) r

theorem Hat.congr {f g : ℕ → ℤ} {r : Poly} (h : Hat f r) (e : ∀ n < 256, f n = g n) : Hat g r :=
  ⟨fun m hm => (h.1 m hm).trans (NTT_congr (fun n hn => by rw [e n hn]) m), h.2⟩

/-- the eight layers -/
theorem fwd_layers (a : Poly) (hB : Bd (q-1) a) :
    ntt.ntt_into_loop1_loop0 a 0#usize 128#usize ⦃ r => Hat (co a) r ⦄ := by
  unfold ntt.ntt_into_loop1_loop0
  apply iterate (fun k (p : Poly × Std.Usize × Std.Usize) => p.2.2.val = 2^(8-k)/2 ∧ p.2.1.val + 1 = 2^k ∧
      Bd ((k+1)*(q-1)) p.1 ∧ ∀ i < 256, blk (cz p.1) (2^(8-k)) i (root i) = NTT (cz a) i) (Nat.zero_le 8)
    ⟨by norm_num, by norm_num, by simpa using hB, fun i hi => by rw [show 2^(8-0) = 256 by norm_num]; exact blk_all _ i hi⟩
  · rintro k ⟨w, m, len⟩ _ hk ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4
    pass ntt.ntt_into_loop1_loop0.body
    obtain ⟨h2L, hnb, hlen, -, -, -⟩ := sizes k hk
    have hL : len.val = 2^(7-k) := by rw [h1, h2L]; omega
    rw [← hL] at h2L hnb hlen
    rw [ite_eq_left (show len ≥ 1#usize from (UScalar.le_equiv _ _).mpr hlen)]
    apply WP.spec_bind (fwd_blocks w m len (2^k) hlen hnb h2 (h3.mono (by omega)))
    rintro ⟨w1, m1⟩ ⟨hm1, hw1⟩
    simp only at hm1 hw1
    step as ⟨len1, hlen1⟩
    · rcases System.Platform.numBits_eq with h | h <;> simp [h]
    have hlen1' : len1.val = len.val / 2 := by rw [hlen1]; simp [Nat.shiftRight_eq_div_pow]
    refine ⟨?_, by simp only; rw [hm1, pow_succ]; omega, ?_, fun i hi => ?_⟩
    · simp only; rw [hlen1', hL, show 8 - (k+1) = 7 - k by omega]
    · refine cover hnb fun c hc j hj => ?_
      obtain ⟨-, -, b1, b2, b3, b4⟩ := hw1 c hc j hj
      have hle := Nat.mul_le_mul_left (2 * len.val) (show c + 1 ≤ 2^k from hc)
      rw [Nat.mul_succ] at hle
      obtain ⟨c1, c2⟩ := h3 (2 * len.val * c + j) (by omega)
      push_cast; omega
    · simp only
      rw [show 8 - (k+1) = 7 - k by omega, ← h4 i hi]
      refine layer_blk hk (fun c hc j hj => ?_) i hi
      obtain ⟨a1, a2, -⟩ := hw1 c hc j (by rwa [hL])
      simp only [h2L, ← hL]; exact ⟨a1, a2⟩
  · rintro ⟨w, m, len⟩ ⟨h1, -, h3, h4⟩
    simp only at h1 h3 h4
    pass ntt.ntt_into_loop1_loop0.body
    rw [ite_eq_right (show ¬ len ≥ 1#usize by norm_num at h1; scalar_tac)]
    exact (WP.spec_ok _).mpr ⟨fun i hi => (blk_one _ i _).symm.trans (h4 i hi), h3.mono (by norm_num)⟩

/-- the first loop copies the input -/
theorem fwd_copy {N : Std.Usize} (w w_hat : Std.Array Poly N) :
    ntt.ntt_into_loop0 (enumAt w_hat 0#usize) (fun e => e) w ⦃ r => ∀ k < N.val, (written w_hat r.iter)⟦k⟧ = w⟦k⟧ ⦄ := by
  unfold ntt.ntt_into_loop0
  apply for_enum w_hat (fun k _ y => y = w⟦k⟧) (fun r => r)
  · intro i j back hi hj
    pass ntt.ntt_into_loop0.body
    rw [at_ w i hi, bind_ok]
    exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩
  · intro back; pass ntt.ntt_into_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- the second loop transforms every polynomial in place -/
theorem fwd_each {N : Std.Usize} (w : Std.Array Poly N) (hB : ∀ k < N.val, Bd (q-1) w⟦k⟧) :
    ntt.ntt_into_loop1 (mutAt w 0) (fun e => e) ⦃ r => ∀ k < N.val, Hat (co w⟦k⟧) (written w (r.2 r.1))⟦k⟧ ⦄ := by
  unfold ntt.ntt_into_loop1
  apply for_mut w (fun _ x => Hat (co x)) (fun r : Mut Poly × (Mut Poly → Mut Poly) => r.2 r.1)
  · intro k hk back
    pass ntt.ntt_into_loop1.body
    apply WP.spec_bind (fwd_layers _ (hB k hk))
    intro y hy
    exact (WP.spec_ok _).mpr ⟨y, rfl, hy⟩
  · intro back; pass ntt.ntt_into_loop1.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- **`ntt_into`** computes the NTT of every polynomial, for coefficients in (−q, q). -/
theorem ntt_into_spec {N : Std.Usize} (w w_hat : Std.Array Poly N) {f : ℕ → ℕ → ℤ} (hf : ∀ k < N.val, ∀ n < 256, co w⟦k⟧ n = f k n)
    (hB : ∀ k < N.val, ∀ n < 256, |f k n| ≤ q - 1) : ntt.ntt_into w w_hat ⦃ r => ∀ k < N.val, Hat (f k) r⟦k⟧ ⦄ := by
  unfold ntt.ntt_into
  tidy
  apply WP.spec_bind (fwd_copy w w_hat)
  intro c hc
  apply WP.spec_bind (fwd_each _ fun k hk n hn => by rw [hc k hk, hf k hk n hn]; exact abs_le.mp (hB k hk n hn))
  rintro r hr
  exact (WP.spec_ok _).mpr fun k hk => (hr k hk).congr fun n hn => by rw [hc k hk, hf k hk n hn]

/-- **`ntt`** -/
theorem ntt_spec {N : Std.Usize} (w : Std.Array Poly N) {f : ℕ → ℕ → ℤ} (hf : ∀ k < N.val, ∀ n < 256, co w⟦k⟧ n = f k n)
    (hB : ∀ k < N.val, ∀ n < 256, |f k n| ≤ q - 1) : ntt.ntt w ⦃ r => ∀ k < N.val, Hat (f k) r⟦k⟧ ⦄ := ntt_into_spec w _ hf hB

/-! ## Inverse -/

/-- inverse butterfly with twiddle z: (x, y) ↦ (x + y, z·(x − y)) -/
def Inv (z : Zq) (x y x' y' : ℤ) : Prop :=
  x' = x + y ∧ (y' : Zq) = z * (x - y) ∧ -(q-1) ≤ y' ∧ y' ≤ q-1

theorem inv_pairs (len start fin : Std.Usize) (zeta : Std.I32) (a : Poly) (m : ℕ) (hz : zeta.val = -Zt m)
    (hlen : 0 < len.val) (hfin : fin.val = start.val + len.val) (hr : start.val + 2 * len.val ≤ 256)
    (hB : ∀ n, start.val ≤ n → n < 256 → -1072693248 ≤ co a n ∧ co a n ≤ 1072693248) :
    ntt.inv_ntt_into_loop1_loop0_loop0_loop0 { start := start, «end» := fin } a len zeta ⦃ r =>
      (∀ n, start.val ≤ n → n < start.val + len.val →
        Inv (-ζ^(brv8 m)) (co a n) (co a (n + len.val)) (co r n) (co r (n + len.val))) ∧
      ∀ n, n < start.val ∨ start.val + 2 * len.val ≤ n → co r n = co a n ⦄ := by
  unfold ntt.inv_ntt_into_loop1_loop0_loop0_loop0
  apply pairs (Inv (-ζ^(brv8 m))) a hfin
  · intro i j w h1 h2 hj e1 e2
    pass ntt.inv_ntt_into_loop1_loop0_loop0_loop0.body
    have b1 := hB i.val h1 (by omega)
    have b2 := hB (i.val + len.val) (by omega) (by omega)
    obtain ⟨z1, z2⟩ := Zt_bd m
    rw [at256 w i (by omega), bind_ok]
    have e1' : (w⟦i.val⟧).val = co a i.val := e1
    step as ⟨k, hk⟩
    rw [at256 w k (by omega), bind_ok]
    have e2' : (w⟦k.val⟧).val = co a (i.val + len.val) := by rw [hk]; exact e2
    step as ⟨i2, hi2⟩
    rw [put256 w i i2 (by omega), bind_ok, at256 _ k (by omega), bind_ok]
    have e3 : ((w.set i i2)⟦k.val⟧).val = co a (i.val + len.val) := by
      show co _ _ = _; rw [co_set _ _ _ (by omega), ite_eq_right (by omega), hk, e2]
    step as ⟨i4, hi4⟩
    rw [put256 _ k i4 (by omega), bind_ok]
    step as ⟨i5, hi5⟩
    rw [at256 _ k (by omega), bind_ok]
    have e4 : (((w.set i i2).set k i4)⟦k.val⟧).val = co a i.val - co a (i.val + len.val) := by
      show co _ _ = _; rw [co_set _ _ _ (by omega), ite_eq_left rfl, hi4, e3, e1']
    step as ⟨i7, hi7⟩
    rw [e4] at hi7
    have hp := mul_bd (A := q) (B := 2145386496) (x := i5.val) (y := i7.val) (by omega) (by omega)
    step as ⟨i8, hi8⟩
    step as ⟨i9, t1, t2, t3⟩
    rw [put256 _ k i9 (by omega), bind_ok]
    refine (WP.spec_ok _).mpr ⟨_, rfl, ?_, fun n n1 n2 => ?_⟩
    · rw [co_set _ _ _ (by omega), ite_eq_right (by omega), co_set _ _ _ (by omega), ite_eq_right (by omega), co_set _ _ _ (by omega),
        ite_eq_left rfl, co_set _ _ _ (by omega), ite_eq_left hk.symm]
      refine ⟨by rw [hi2, e1', e2'], ?_, by omega, by omega⟩
      rw [t3, hi8, hi5, hi7, hz, Int.cast_mul, mul_right_comm, Int.cast_neg, neg_mul, Zt_cast, Int.cast_sub]
    · rw [co_set _ _ _ (by omega), ite_eq_right (by omega), co_set _ _ _ (by omega), ite_eq_right (by omega), co_set _ _ _ (by omega),
        ite_eq_right n1]
  · intro w; pass ntt.inv_ntt_into_loop1_loop0_loop0_loop0.body

theorem inv_blocks (a : Poly) (m0 len : Std.Usize) (nb : ℕ) (hlen : 0 < len.val) (hnb : 2 * len.val * nb = 256)
    (hm : m0.val = 2 * nb) (hB : Bd 1072693248 a) :
    ntt.inv_ntt_into_loop1_loop0_loop0 a m0 len 0#usize ⦃ r => r.2.val = nb ∧
      ∀ c < nb, ∀ j < len.val, let n := 2 * len.val * c + j
        Inv (-ζ^(brv8 (2*nb - 1 - c))) (co a n) (co a (n + len.val)) (co r.1 n) (co r.1 (n + len.val)) ⦄ := by
  unfold ntt.inv_ntt_into_loop1_loop0_loop0
  apply WP.spec_mono (blocks (fun c => Inv (-ζ^(brv8 (2*nb - 1 - c)))) (fun b => 2 * nb - b) a hlen hnb (by omega) ?_ ?_)
  · rintro r ⟨h1, h2⟩; exact ⟨by have : r.2.val = 2 * nb - nb := h1; omega, h2⟩
  · intro b hb w m st h1 h2 h3 h4
    have hnb' : nb ≤ 128 := by have := Nat.mul_le_mul_right nb (show 2 ≤ 2 * len.val by omega); omega
    have h1 : m.val = 2 * nb - b := h1
    pass ntt.inv_ntt_into_loop1_loop0_loop0.body
    rw [ite_eq_left (show st < 256#usize by scalar_tac)]
    have : 1 ≤ m.val := by omega
    step as ⟨m1, hm1⟩
    step with table_spec as ⟨tab, htab⟩
    rw [at256 tab m1 (by omega), bind_ok]
    have hz0 : (tab⟦m1.val⟧).val = Zt (2 * nb - 1 - b) := by
      rw [show (tab⟦m1.val⟧).val = Zt m1.val from htab _ (by omega)]; congr 1; omega
    have := Zt_bd (2 * nb - 1 - b)
    step as ⟨zeta, hzeta⟩
    rw [hz0] at hzeta
    step as ⟨fin, hfin⟩
    apply WP.spec_bind (inv_pairs len st fin zeta w _ hzeta hlen hfin h3 fun n h5 h6 => by rw [h4 n h5]; exact hB n h6)
    rintro w1 ⟨g1, g2⟩
    step as ⟨i2, hi2⟩
    step as ⟨st1, hst1⟩
    exact ⟨w1, m1, st1, rfl, by omega, by omega, g1, g2⟩
  · intro w m st h
    pass ntt.inv_ntt_into_loop1_loop0_loop0.body
    rw [ite_eq_right (show ¬ st < 256#usize by scalar_tac)]

/-- the eight layers, from the smallest blocks up: the values at the 256 roots end up 256 times the input -/
theorem inv_layers (a : Poly) (hB : Bd (q-1) a) :
    ntt.inv_ntt_into_loop1_loop0 a 256#usize 1#usize ⦃ r =>
      (∀ i < 256, NTT (cz r) i = 256 * cz a i) ∧ Bd (256*(q-1)) r ⦄ := by
  unfold ntt.inv_ntt_into_loop1_loop0
  apply iterate (fun s (p : Poly × Std.Usize × Std.Usize) => p.2.2.val = 2^s ∧ p.2.1.val = 2^(8-s) ∧
      Bd (2^s*(q-1)) p.1 ∧ ∀ i < 256, blk (cz p.1) (2^s) i (root i) = 2^s * cz a i) (Nat.zero_le 8)
    ⟨by norm_num, by norm_num, by simpa using hB, fun i _ => by rw [pow_zero, pow_zero, one_mul]; exact blk_one _ i _⟩
  · rintro s ⟨w, m, len⟩ _ hs ⟨h1, h2, h3, h4⟩
    simp only at h1 h2 h3 h4
    pass ntt.inv_ntt_into_loop1_loop0.body
    obtain ⟨k, hk, hks⟩ : ∃ k < 8, s = 7 - k := ⟨7 - s, by omega, by omega⟩
    obtain ⟨h2L, hnb, hlen, hlen', -, -⟩ := sizes k hk
    have hL : len.val = 2^(7-k) := by rw [h1, hks]
    rw [← hL] at h2L hnb hlen hlen'
    have hm : m.val = 2 * 2^k := by rw [h2, ← pow_succ']; congr 1; omega
    have hs : (2:ℤ)^s = len.val := by rw [h1]; push_cast; rfl
    rw [hs] at h3
    rw [ite_eq_left ((UScalar.lt_equiv _ _).mpr (show len.val < 256 by omega))]
    apply WP.spec_bind (inv_blocks w m len (2^k) hlen hnb hm (h3.mono (by omega)))
    rintro ⟨w1, m1⟩ ⟨hm1, hw1⟩
    simp only at hm1 hw1
    step as ⟨len1, hlen1⟩
    · rcases System.Platform.numBits_eq with h | h <;> simp [h]
    have hlen1' : len1.val = 2 * len.val := by
      have := usize_big
      rw [hlen1, Nat.shiftLeft_eq, Nat.mod_eq_of_lt]
      · ring
      · rw [usize_size]; omega
    refine ⟨by simp only; rw [hlen1', h1, pow_succ]; ring, by simp only; rw [hm1]; congr 1; omega, ?_, fun i hi => ?_⟩
    · refine cover hnb fun c hc j hj => ?_
      obtain ⟨b1, -, b3, b4⟩ := hw1 c hc j hj
      have hle := Nat.mul_le_mul_left (2 * len.val) (show c + 1 ≤ 2^k from hc)
      rw [Nat.mul_succ] at hle
      obtain ⟨c1, c2⟩ := h3 (2 * len.val * c + j) (by omega)
      obtain ⟨c3, c4⟩ := h3 (2 * len.val * c + j + len.val) (by omega)
      simp only [pow_succ, hs]; omega
    · simp only
      have L : Layer k (cz w1) (fun p => 2 * cz w p) := by
        intro c hc j hj
        obtain ⟨a1, a2, -⟩ := hw1 c hc j (by rwa [hL])
        have t := tw_inv k hk c hc
        rw [pow_succ', ← sub_eq_zero] at t
        simp only [h2L, ← hL]
        have a1' : cz w1 (2 * len.val * c + j) = cz w (2 * len.val * c + j) + cz w (2 * len.val * c + j + len.val) := by
          unfold cz; rw [a1, Int.cast_add]
        have a2' : cz w1 (2 * len.val * c + j + len.val) = -ζ^(brv8 (2 * 2^k - 1 - c)) *
          (cz w (2 * len.val * c + j) - cz w (2 * len.val * c + j + len.val)) := a2
        rw [a1', a2']
        constructor
        · linear_combination -(cz w (2 * len.val * c + j) - cz w (2 * len.val * c + j + len.val)) * t
        · linear_combination (cz w (2 * len.val * c + j) - cz w (2 * len.val * c + j + len.val)) * t
      have := layer_blk hk L i hi
      rw [blk_smul, ← hks, h4 i hi, show 8 - k = s + 1 by omega] at this
      rw [← this, pow_succ]; ring
  · rintro ⟨w, m, len⟩ ⟨h1, -, h3, h4⟩
    simp only at h1 h3 h4
    pass ntt.inv_ntt_into_loop1_loop0.body
    rw [ite_eq_right (show ¬ len < 256#usize by norm_num at h1; scalar_tac)]
    refine (WP.spec_ok _).mpr ⟨fun i hi => ?_, h3.mono (by norm_num)⟩
    have := h4 i hi
    rw [show 2^8 = 256 by norm_num, blk_all _ i hi] at this
    rw [this]; norm_num

@[step]
theorem fmont_spec : ntt.inv_ntt_into.F_MONT ⦃ f => f.val = 41978 ⦄ := by
  unfold ntt.inv_ntt_into.F_MONT
  have hq : (IScalar.cast .I128 Q : Std.I128).val = q := by simp [IScalar.cast_val_eq, Q]
  step as ⟨i, hi⟩
  have hi' : i.val = 18446744073709551616 := by
    rw [hi, show ((1:ℤ) <<< (64:ℕ)) = 18446744073709551616 by decide]
    apply Int.bmod_eq_of_le <;> simp [I128.size, I128.numBits]
  step as ⟨i1, hi1⟩
  have hi1' : i1.val = q := by rw [hi1, hq]
  step as ⟨i2, hi2⟩
  have hi2' : i2.val = 2365951 := by rw [hi2, hi', hi1']; decide
  step as ⟨i3, hi3⟩
  have hi3' : i3.val = 19750204209631 := by rw [hi3, hi2']; norm_num
  step as ⟨i4, hi4⟩
  have hi4' : i4.val = q := by rw [hi4, hq]
  step as ⟨i5, hi5⟩
  have hi5' : i5.val = 41978 := by rw [hi5, hi3', hi4']; decide
  rw [IScalar.cast_val_eq, hi5']; decide

/-- the scaling loop: multiply by 2^32/256 and reduce into [0, q) -/
theorem inv_scale (a : Poly) (hB : Bd (256*(q-1)) a) :
    ntt.inv_ntt_into_loop1_loop1 (mutAt a 0) (fun e => e) ⦃ r =>
      Canon (written a (r.2 r.1)) ∧ ∀ n < 256, cz (written a (r.2 r.1)) n = 16382 * cz a n ⦄ := by
  unfold ntt.inv_ntt_into_loop1_loop1
  apply WP.spec_mono (for_mut a (fun _ x y => (0 ≤ y.val ∧ y.val < q) ∧ (y.val : Zq) = 16382 * x.val) (fun r => r.2 r.1) ?_ fun v => by
      pass ntt.inv_ntt_into_loop1_loop1.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩)
  · intro r hr; exact ⟨fun n hn => (hr n hn).1, fun n hn => (hr n hn).2⟩
  · intro n hn back
    pass ntt.inv_ntt_into_loop1_loop1.body
    obtain ⟨b1, b2⟩ := hB n hn
    have hx : (a.val[n]!).val = co a n := rfl
    step as ⟨i1, hi1⟩
    step as ⟨f, hf⟩
    have hp : -100000000000000 ≤ f.val * i1.val ∧ f.val * i1.val ≤ 100000000000000 := by rw [hf, hi1, hx]; omega
    step as ⟨i3, hi3⟩
    step as ⟨i4, t1, t2, t3⟩
    step as ⟨i5, hi5⟩
    refine ⟨i5, rfl, by omega, by omega, ?_⟩
    rw [zq_eq (a := i5.val) (b := i4.val) (by omega), t3, hi3, hf, hi1, Int.cast_mul,
      show (16382 : Zq) = (41978 : ℤ) * Rinv by decide +kernel]
    ring

/-- the first loop: every coefficient reduced into (−q, q); for one polynomial … -/
theorem inv_reduce_poly {N : Std.Usize} (a : Std.Array Poly N) (k : Std.Usize) (hk : k.val < N.val)
    (hB : Bd 2143289343 a⟦k.val⟧) (o : Poly) :
    ntt.inv_ntt_into_loop0_loop0 (enumAt o 0#usize) (fun e => e) a k ⦃ r =>
      Bd (q-1) (written o (r.2 r.1).iter) ∧ ∀ n < 256, cz (written o (r.2 r.1).iter) n = cz a⟦k.val⟧ n ⦄ := by
  unfold ntt.inv_ntt_into_loop0_loop0
  apply WP.spec_mono (for_enum o (fun n _ y => (-q < y.val ∧ y.val < q) ∧ (y.val : Zq) = cz a⟦k.val⟧ n)
    (fun r => r.2 r.1) ?_ ?_)
  · intro r hr; exact ⟨fun n hn => by have := (hr n hn).1; unfold co nth; omega, fun n hn => (hr n hn).2⟩
  · intro n m back hn hm
    pass ntt.inv_ntt_into_loop0_loop0.body
    have b := hB n.val hn
    rw [at_ a k hk, bind_ok, at256 _ n hn, bind_ok]
    have hx : (a⟦k.val⟧⟦n.val⟧).val = co a⟦k.val⟧ n.val := rfl
    step as ⟨y, t1, t2, t3⟩
    exact ⟨y, rfl, t1, t2, zq_eq t3⟩
  · intro back; pass ntt.inv_ntt_into_loop0_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- … and for all -/
theorem inv_reduce {N : Std.Usize} (a o : Std.Array Poly N) (hB : ∀ k < N.val, Bd 2143289343 a⟦k⟧) :
    ntt.inv_ntt_into_loop0 (enumAt o 0#usize) (fun e => e) a ⦃ r =>
      ∀ k < N.val, Bd (q-1) (written o r.iter)⟦k⟧ ∧ ∀ n < 256, cz (written o r.iter)⟦k⟧ n = cz a⟦k⟧ n ⦄ := by
  unfold ntt.inv_ntt_into_loop0
  apply for_enum o (fun k _ y => Bd (q-1) y ∧ ∀ n < 256, cz y n = cz a⟦k⟧ n) (fun r => r)
  · intro k j back hk hj
    pass ntt.inv_ntt_into_loop0.body
    tidy
    apply WP.spec_bind (inv_reduce_poly a k hk (hB _ hk) _)
    intro r hr
    exact (WP.spec_ok _).mpr ⟨_, rfl, hr⟩
  · intro back; pass ntt.inv_ntt_into_loop0.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- `r` holds the inverse NTT of `v`·2^32, with coefficients in [0, q) -/
def IsInvNTT (v r : Poly) : Prop := Canon r ∧ ∀ n < 256, cz r n = invNTT (fun i => cz v i * 2^32) n

/-- the second loop: layers and scaling, for every polynomial in place -/
theorem inv_each {N : Std.Usize} (x v : Std.Array Poly N) (hB : ∀ k < N.val, Bd (q-1) x⟦k⟧)
    (hx : ∀ k < N.val, ∀ n < 256, cz x⟦k⟧ n = cz v⟦k⟧ n) :
    ntt.inv_ntt_into_loop1 (mutAt x 0) (fun e => e) ⦃ r => ∀ k < N.val, IsInvNTT v⟦k⟧ (written x (r.2 r.1))⟦k⟧ ⦄ := by
  unfold ntt.inv_ntt_into_loop1
  apply for_mut x (fun k _ y => IsInvNTT v⟦k⟧ y) (fun r : Mut Poly × (Mut Poly → Mut Poly) => r.2 r.1)
  · intro k hk back
    pass ntt.inv_ntt_into_loop1.body
    apply WP.spec_bind (inv_layers _ (hB k hk))
    rintro y ⟨h1, h2⟩
    tidy
    apply WP.spec_bind (inv_scale y h2)
    rintro z ⟨h3, h4⟩
    refine (WP.spec_ok _).mpr ⟨_, rfl, h3, eq_invNTT fun n hn => ?_⟩
    rw [NTT_congr h4, show NTT (fun n => 16382 * cz y n) n = 16382 * NTT (cz y) n by
      unfold NTT; rw [Finset.mul_sum]; exact Finset.sum_congr rfl fun _ _ => mul_assoc _ _ _, h1 n hn,
      hx k hk n hn,
      ← mul_assoc, show (16382 * 256 : Zq) = 2^32 by decide +kernel, mul_comm]
  · intro back; pass ntt.inv_ntt_into_loop1.body; exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩

/-- **`inv_ntt_into`** computes 2^32 times the inverse NTT of every polynomial. -/
theorem inv_ntt_into_spec {N : Std.Usize} (v o : Std.Array Poly N) (hB : ∀ k < N.val, Bd 2143289343 v⟦k⟧) :
    ntt.inv_ntt_into v o ⦃ r => ∀ k < N.val, IsInvNTT v⟦k⟧ r⟦k⟧ ⦄ := by
  unfold ntt.inv_ntt_into
  tidy
  apply WP.spec_bind (inv_reduce v o hB)
  intro x hx
  apply WP.spec_bind (inv_each _ v (fun k hk => (hx k hk).1) fun k hk => (hx k hk).2)
  intro r hr
  exact (WP.spec_ok _).mpr hr

/-- **`inv_ntt`** -/
theorem inv_ntt_spec {N : Std.Usize} (v : Std.Array Poly N) (hB : ∀ k < N.val, Bd 2143289343 v⟦k⟧) :
    ntt.inv_ntt v ⦃ r => ∀ k < N.val, IsInvNTT v⟦k⟧ r⟦k⟧ ⦄ := inv_ntt_into_spec v _ hB
end fips204
