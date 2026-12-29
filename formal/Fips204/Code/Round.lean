module
public import Fips204.Code.Reduce
/-!
# Rounding and hints (`high_low.rs`)

Each function returns what its algorithm in `Spec` returns, for both values of γ2.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- γ2 as the crate passes it -/
def G (g : Std.I32) : Prop := g = 95232#i32 ∨ g = 261888#i32
theorem G_is {g : Std.I32} (h : G g) : IsG g.val := by rcases h with rfl | rfl <;> simp [IsG]

theorem and15 (x : Std.I32) (h0 : 0 ≤ x.val) : (x &&& 15#i32).val = x.val % 16 := by
  rw [and_val x 15#i32 4 h0 (by simp) (by simp)]; push_cast; omega

/-- the two multiply-and-shift divisions, checked against the interval number -/
theorem div44 (a t u : ℤ) (h0 : 0 ≤ a) (h1 : a < 8380417) (ht : t = (a + 127) / 128)
    (hu : u = (t * 11275 + 8388608) / 16777216) :
    0 ≤ u ∧ u ≤ 44 ∧ -95232 < a - u * 190464 ∧ a - u * 190464 ≤ 95232 := by
  have h : 0 ≤ u ∧ u ≤ 44 := by omega
  have : 16777216 * u ≤ t * 11275 + 8388608 ∧ t * 11275 + 8388608 < 16777216 * u + 16777216 := by omega
  rcases eq_or_lt_of_le h.1 with rfl | h1 <;> omega
theorem div16 (a t u : ℤ) (h0 : 0 ≤ a) (h1 : a < 8380417) (ht : t = (a + 127) / 128)
    (hu : u = (t * 1025 + 2097152) / 4194304) :
    0 ≤ u ∧ u ≤ 16 ∧ -261888 < a - u * 523776 ∧ a - u * 523776 ≤ 261888 := by
  have h : 0 ≤ u ∧ u ≤ 16 := by omega
  have : 4194304 * u ≤ t * 1025 + 2097152 ∧ t * 1025 + 2097152 < 4194304 * u + 4194304 := by omega
  rcases eq_or_lt_of_le h.1 with rfl | h1 <;> omega

/-- the multiply-and-shift division both branches start with, in front of whatever follows it -/
theorem mul_shift {α : Type} {k : Std.I32 → Result α} {post : α → Prop} (r M S T : Std.I32) (h0 : 0 ≤ r.val ∧ r.val < q)
    (hM : 0 ≤ M.val ∧ M.val ≤ 11275) (hS : 0 ≤ S.val ∧ S.val ≤ 23) (hT : 0 ≤ T.val ∧ T.val < 32)
    (h : ∀ x : Std.I32, x.val = ((r.val + 127) / 128 * M.val + 2^S.val.toNat) / 2^T.val.toNat → k x ⦃ y => post y ⦄) :
    (do let a ← lift (core.num.I32.wrapping_add r 127#i32)
        let b ← a >>> 7#i32
        let c ← lift (core.num.I32.wrapping_mul b M)
        let d ← 1#i32 <<< S
        let e ← lift (core.num.I32.wrapping_add c d)
        let x ← e >>> T
        k x) ⦃ y => post y ⦄ := by
  have ha : (core.num.I32.wrapping_add r 127#i32).val = r.val + 127 := wadd _ _ (by simp; omega) (by simp; omega)
  simp only [lift, bind_ok]
  step as ⟨b, hb⟩
  have hb : b.val = (r.val + 127) / 128 := by rw [hb, ha, Int.shiftRight_eq_div_pow]; norm_num
  have hm : 0 ≤ b.val * M.val ∧ b.val * M.val ≤ 65473 * 11275 :=
    ⟨mul_nonneg (by omega) hM.1, mul_le_mul (by omega) hM.2 hM.1 (by norm_num)⟩
  have hc := wmul b M (by omega) (by omega)
  have hp : (2:ℤ)^S.val.toNat ≤ 2^23 := pow_le_pow_right₀ (by norm_num) (by omega)
  have hp0 : (0:ℤ) < 2^S.val.toNat := by positivity
  apply WP.spec_bind (shl' 1#i32 S (by omega) (by simp) (by simp; omega))
  intro d hd
  have hd : d.val = 2^S.val.toNat := by rw [hd]; simp
  have he := wadd (core.num.I32.wrapping_mul b M) d (by omega) (by omega)
  step as ⟨x, hx⟩
  exact h x (by rw [hx, he, hc, hd, hb, Int.shiftRight_eq_div_pow]; push_cast; rfl)

/-- the high part: u is the number of the interval of width 2γ2 that holds r mod q, except that the last one wraps -/
theorem dec_high (g r i1 : Std.I32) (hg : G g) (h0 : 0 ≤ r.val ∧ r.val < q) (hi : i1 = g &&& 131072#i32) :
    (if i1 = 0#i32 then (do
      let i2 ← lift (core.num.I32.wrapping_add r 127#i32)
      let xr11 ← i2 >>> 7#i32
      let i3 ← lift (core.num.I32.wrapping_mul xr11 11275#i32)
      let i4 ← 1#i32 <<< 23#i32
      let i5 ← lift (core.num.I32.wrapping_add i3 i4)
      let xr12 ← i5 >>> 24#i32
      let i6 ← lift (core.num.I32.wrapping_sub 43#i32 xr12)
      let i7 ← helpers.neg_mask i6
      let i8 ← lift (44#i32 &&& i7)
      ok (core.num.I32.wrapping_sub xr12 i8)) else (do
      let i2 ← lift (core.num.I32.wrapping_add r 127#i32)
      let xr11 ← i2 >>> 7#i32
      let i3 ← lift (core.num.I32.wrapping_mul xr11 1025#i32)
      let i4 ← 1#i32 <<< 21#i32
      let i5 ← lift (core.num.I32.wrapping_add i3 i4)
      let xr12 ← i5 >>> 22#i32
      ok (xr12 &&& 15#i32))) ⦃ x => ∃ u : ℤ, 0 ≤ u ∧ u * (2*g.val) ≤ q - 1 ∧
        -g.val < r.val - u * (2*g.val) ∧ r.val - u * (2*g.val) ≤ g.val ∧
        x.val = if u * (2*g.val) = q - 1 then 0 else u ⦄ := by
  rcases hg with rfl | rfl
  · rw [ite_eq_left (by rw [hi]; decide)]
    refine mul_shift r _ _ _ h0 (by decide) (by decide) (by decide) fun x hx => ?_
    obtain ⟨u1, u2, u3, u4⟩ := div44 r.val _ x.val h0.1 h0.2 rfl (by rw [hx]; norm_num)
    simp only [lift, bind_ok]
    have h6 : (core.num.I32.wrapping_sub 43#i32 x).val = 43 - x.val := wsub _ _ (by simp; omega) (by simp; omega)
    step as ⟨m, hm⟩
    have h8 : (44#i32 &&& m).val = if 43 - x.val < 0 then 44 else 0 := by rw [hm, and_mask, h6]; simp
    refine ⟨x.val, u1, by simp; omega, by simp; omega, by simp; omega, ?_⟩
    rw [wsub _ _ (by rw [h8]; split <;> omega) (by rw [h8]; split <;> omega), h8]
    norm_num; split <;> split <;> omega
  · rw [ite_eq_right (by rw [hi]; decide)]
    refine mul_shift r _ _ _ h0 (by decide) (by decide) (by decide) fun x hx => ?_
    obtain ⟨u1, u2, u3, u4⟩ := div16 r.val _ x.val h0.1 h0.2 rfl (by rw [hx]; norm_num)
    rw [WP.spec_ok]
    refine ⟨x.val, u1, by simp; omega, by simp; omega, by simp; omega, ?_⟩
    rw [and15 x u1]; norm_num; split <;> omega

/-- **`decompose`** is Algorithm 36 -/
theorem decompose_spec (g r : Std.I32) (hg : G g) (h1 : -2143289344 < r.val) (h2 : r.val < 2143289344) :
    high_low.decompose g r ⦃ a b => (a.val, b.val) = Decompose g.val r.val ∧
      0 ≤ a.val ∧ a.val < (q-1)/(2*g.val) ∧ -4190209 < b.val ∧ b.val ≤ 4190208 ⦄ := by
  have hgv := G_is hg
  have hq := q_val
  unfold high_low.decompose
  step as ⟨rp, hrp⟩
  have h0 : 0 ≤ rp.val ∧ rp.val < q := by omega
  apply WP.spec_bind (shl' 1#i32 17#i32 (by decide) (by decide) (by decide))
  intro i hi
  obtain rfl : i = 131072#i32 := IScalar.eq_of_val_eq (by rw [hi]; norm_num)
  step as ⟨i1, hi1⟩
  apply WP.spec_bind (dec_high g rp i1 hg h0 (IScalar.eq_of_val_eq hi1))
  rintro x ⟨u, u1, u2, u3, u4, hx⟩
  simp only [lift, bind_ok]
  -- the low part, with everything that can be said about x·2γ2
  have hc : (u * (2*g.val) = q - 1 ∧ x.val = 0) ∨ (u * (2*g.val) ≠ q - 1 ∧ x.val = u) := by
    rw [hx]; split <;> simp_all
  have hxb : (0 ≤ x.val ∧ x.val ≤ 44 ∧ x.val < (q-1)/(2*g.val)) ∧ 0 ≤ x.val * 2 * g.val ∧ x.val * 2 * g.val ≤ q - 1 := by
    rcases hgv with e | e <;> rw [e] at u2 hc ⊢ <;> norm_num at u2 hc ⊢ <;> omega
  have e2 := wmul x 2#i32 (by simp; omega) (by simp; omega)
  rw [show (2#i32 : Std.I32).val = 2 from rfl] at e2
  have e3 := wmul (core.num.I32.wrapping_mul x 2#i32) g (by rw [e2]; omega) (by rw [e2]; omega)
  rw [e2] at e3
  have e4 := wsub rp (core.num.I32.wrapping_mul (core.num.I32.wrapping_mul x 2#i32) g) (by omega) (by omega)
  rw [e3] at e4
  generalize core.num.I32.wrapping_sub rp _ = x0 at e4 ⊢
  step as ⟨i5, hi5⟩
  have hi5 : i5.val = 4190208 := hi5
  have e6 := wsub i5 x0 (by omega) (by omega)
  step as ⟨m, hm⟩
  have e8 : (m &&& Q).val = if i5.val - x0.val < 0 then 8380417 else 0 := by rw [hm, mask_and, hq, e6]
  have ey := wsub x0 (m &&& Q) (by rw [e8]; split <;> omega) (by rw [e8]; split <;> omega)
  generalize core.num.I32.wrapping_sub x0 _ = y at ey ⊢
  rw [e8, hi5] at ey
  -- agreement with the standard
  have key : (x.val, y.val) = Decompose g.val r.val ∧ -4190209 < y.val ∧ y.val ≤ 4190208 := by
    rw [dec_eq hgv r.val u (by rw [← hrp]; exact u3) (by rw [← hrp]; exact u4), ← hrp, ey, e4]
    rcases hc with ⟨c1, c2⟩ | ⟨c1, c2⟩ <;> [rw [ite_eq_left c1, c2]; rw [ite_eq_right c1, c2]] <;>
      rcases hgv with e | e <;> rw [e] at u3 u4 c1 u2 ⊢ <;> norm_num at u3 u4 c1 u2 ⊢ <;> omega
  exact ⟨key.1, hxb.1.1, hxb.1.2.2, key.2⟩

/-- `high_bits` is HighBits (Algorithm 37) -/
@[step]
theorem high_bits_spec (g r : Std.I32) (hg : G g) (h1 : -2143289344 < r.val) (h2 : r.val < 2143289344) :
    high_low.high_bits g r ⦃ a => a.val = HighBits g.val r.val ∧ 0 ≤ a.val ∧ a.val < (q-1)/(2*g.val) ⦄ := by
  unfold high_low.high_bits
  apply WP.spec_bind (decompose_spec g r hg h1 h2)
  rintro ⟨a, b⟩ ⟨e, a1, a2, _⟩
  exact (WP.spec_ok a).mpr ⟨congrArg Prod.fst e, a1, a2⟩

/-- `low_bits` is LowBits (Algorithm 38) -/
@[step]
theorem low_bits_spec (g r : Std.I32) (hg : G g) (h1 : -2143289344 < r.val) (h2 : r.val < 2143289344) :
    high_low.low_bits g r ⦃ b => b.val = LowBits g.val r.val ∧ -4190209 < b.val ∧ b.val ≤ 4190208 ⦄ := by
  unfold high_low.low_bits
  apply WP.spec_bind (decompose_spec g r hg h1 h2)
  rintro ⟨a, b⟩ ⟨e, _, _, b1, b2⟩
  exact (WP.spec_ok b).mpr ⟨congrArg Prod.snd e, b1, b2⟩

/-- `make_hint` is MakeHint (Algorithm 39) -/
@[step]
theorem make_hint_spec (g z r : Std.I32) (hg : G g) (h1 : -1071644672 < r.val) (h2 : r.val < 1071644672)
    (h3 : -1071644672 < z.val) (h4 : z.val < 1071644672) :
    high_low.make_hint g z r ⦃ h => h.val = MakeHint g.val z.val r.val ⦄ := by
  unfold high_low.make_hint core.num.I32.wrapping_neg
  have hm : (q-1)/(2*g.val) ≤ 44 := by rcases hg with rfl | rfl <;> decide
  step as ⟨r1, a1, a2, a3⟩
  step as ⟨i, hi⟩
  have hi' : i.val = r.val + z.val := by rw [hi, wadd _ _ (by omega) (by omega)]
  step as ⟨v1, b1, b2, b3⟩
  step as ⟨i1, hi1⟩
  obtain ⟨c1, c2, c3⟩ := xor_val r1 v1 a2 (by omega) b2 (by omega)
  have hi1' : i1 = r1 ^^^ v1 := IScalar.eq_of_val_eq hi1
  rw [← hi1'] at c1 c2 c3
  step as ⟨i3, hi3⟩
  have hn : (core.num.I32.wrapping_sub 0#i32 i1).val = -i1.val := by
    rw [wsub _ _ (by simp; omega) (by simp; omega)]; simp
  rw [hn] at hi3
  rw [hi3, mask_and]
  unfold MakeHint
  rw [← hi', ← a1, ← b1]
  by_cases e : r1.val = v1.val
  · have := c3.mpr e
    rw [ite_eq_right (by omega), ite_eq_right (by simpa using e)]
  · have : i1.val ≠ 0 := fun h => e (c3.mp h)
    rw [ite_eq_left (by omega), ite_eq_left e]; rfl

theorem gt0 (b : Std.I32) : (b > 0#i32) = (0 < b.val) := by rw [gt_iff_lt, IScalar.lt_equiv]; rfl
theorem eqv (a : Std.I32) (c : Std.I32) : (a = c) = (a.val = c.val) := propext ⟨congrArg _, IScalar.eq_of_val_eq⟩

/-- `use_hint` is UseHint (Algorithm 40) -/
theorem use_hint_spec (g h r : Std.I32) (hg : G g) (hh : h.val = 0 ∨ h.val = 1)
    (h1 : -2143289344 < r.val) (h2 : r.val < 2143289344) :
    high_low.use_hint g h r ⦃ a => a.val = UseHint g.val h.val r.val ⦄ := by
  unfold high_low.use_hint
  apply WP.spec_bind (decompose_spec g r hg h1 h2)
  rintro ⟨a, b⟩ ⟨e, a1, a2, _⟩
  have ea : HighBits g.val r.val = a.val := (congrArg Prod.fst e).symm
  have eb : LowBits g.val r.val = b.val := (congrArg Prod.snd e).symm
  unfold UseHint
  simp only [ea, eb, uncurry_apply_pair, eqv, gt0, show (0#i32 : Std.I32).val = 0 from rfl]
  rcases hh with h0 | h0
  · rw [ite_eq_left h0, WP.spec_ok, h0]; simp
  rw [ite_eq_right (by rw [h0]; decide), h0]
  apply WP.spec_bind (shl' 1#i32 17#i32 (by decide) (by decide) (by decide))
  intro i hi
  obtain rfl : i = 131072#i32 := IScalar.eq_of_val_eq (by rw [hi]; norm_num)
  simp only [lift, bind_ok]
  have low (x : Std.I32) (h : -1 ≤ x.val) : (x &&& 15#i32).val = x.val % 16 := by
    by_cases hx : x.val = -1
    · rw [show x = (-1)#i32 from IScalar.eq_of_val_eq hx]; decide
    · exact and15 x (by omega)
  rcases hg with rfl | rfl
  · rw [ite_eq_left (by decide)]
    norm_num at a2 ⊢
    split <;> split <;> first
      | (rw [WP.spec_ok]; simp; omega)
      | (step as ⟨x, hx⟩; omega)
  · rw [ite_eq_right (by decide)]
    norm_num at a2 ⊢
    split <;> step as ⟨x, hx⟩ <;> rw [low x (by omega), hx]
    omega

/-! ## Power2Round -/

/-- **`power2round`** is Algorithm 35 -/
theorem power2round_spec (r : Poly) (hB : Canon r) :
    high_low.power2round r ⦃ p => ∀ n < 256, co p.1 n = (Power2Round (co r n)).1 ∧ co p.2 n = (Power2Round (co r n)).2 ⦄ := by
  unfold high_low.power2round
  -- the high part
  apply WP.spec_bind (build (fun n (x : Std.I32) => x.val = (co r n + 4095) / 8192) fun n hn => by
      have hn : n.val < 256 := hn
      simp only [high_low.power2round.closure.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut]
      obtain ⟨b1, b2⟩ := hB n.val hn
      have ex : (r⟦n.val⟧).val = co r n.val := rfl
      rw [at256 _ n hn, bind_ok]
      have hD := D_val
      step as ⟨i1, hi1⟩
      have hi1' : i1.val = 12 := by rw [hi1, D_val]
      step with shl as ⟨i2, hi2⟩
      rw [hi1'] at hi2
      have hi2' : i2.val = 4096 := by rw [hi2]; norm_num
      step as ⟨i3, hi3⟩
      step as ⟨i4, hi4⟩
      step as ⟨i5, hi5⟩
      rw [hi5, D_val, Int.shiftRight_eq_div_pow, show i4.val = co r n.val + 4095 by omega]; norm_num)
  intro r1 h1
  -- the low part
  apply WP.spec_bind (build (fun n (x : Std.I32) => x.val = co r n - co r1 n * 8192) fun n hn => by
      have hn : n.val < 256 := hn
      simp only [high_low.power2round.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeI32.call_mut, uncurry_apply_pair]
      obtain ⟨b1, b2⟩ := hB n.val hn
      have b3 : co r1 n.val = (co r n.val + 4095) / 8192 := h1 _ hn
      have ex : (r⟦n.val⟧).val = co r n.val := rfl
      have ey : (r1⟦n.val⟧).val = co r1 n.val := rfl
      rw [at256 _ n hn, bind_ok, at256 _ n hn, bind_ok]
      apply WP.spec_bind (shl (r1⟦n.val⟧) D (by rw [D_val]; norm_num) (by omega) (by rw [D_val]; omega))
      intro i2 hi2
      rw [D_val, ey] at hi2
      step as ⟨i3, hi3⟩
      rw [hi3, hi2, ex]; norm_num)
  intro r0 h0
  refine (WP.spec_ok _).mpr fun n hn => ?_
  have b := hB n hn
  have a1 : co r1 n = (co r n + 4095) / 8192 := h1 n hn
  have a0 : co r0 n = co r n - co r1 n * 8192 := h0 n hn
  simp only [Power2Round, modpm, Int.emod_eq_of_lt b.1 b.2]
  norm_num
  split <;> omega
end fips204
