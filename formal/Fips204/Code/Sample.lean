module
public import Fips204.Lib.Sim
public import Fips204.Lib.Hash
public import Fips204.Lib.Arith
public import Fips204.Math.Sample
/-!
# The samplers

`sample_in_ball_sim` and `expand_a_sim`: the code agrees with Algorithms 29 and 32 on the output of SHAKE. That covers
ending: the code returns exactly when the algorithm does.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec
variable {H G : List ℕ → ℕ → ℕ}

theorem co_out (p : Poly) (n : ℕ) (h : 256 ≤ n) : co p n = 0 := by
  unfold co nth; rw [getElem!_neg _ _ (by simpa using h)]; rfl
theorem co_update (p : Poly) (i : Std.Usize) (x : Std.I32) (h : i.val < 256) :
    co (p.set i x) = Function.update (co p) i.val x.val := by
  funext n; rw [co_set p i x h, Function.update_apply]
theorem co_zeros {z : Poly} (hz : z = Std.Array.repeat 256#usize 0#i32) : co z = fun _ => 0 := by
  funext n
  by_cases h : n < 256
  · rw [hz]; exact co_zero n h
  · exact co_out z n (by omega)

theorem from_usize (b : Std.U8) : (core.convert.num.FromUsizeU8.from b).val = b.val := by simp

/-! ## SampleInBall -/

/-- the first index still to be done, given where the iterator is -/
def pos (it : core.ops.range.RangeInclusive Std.Usize) : ℕ := if it.exhausted then 256 else it.start.val

theorem inclusive_next (it : core.ops.range.RangeInclusive Std.Usize) (he : it.end.val = 255) (hp : pos it ≤ 256) :
    core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepUsize it ⦃ r =>
      (r.1 = none ∧ pos it = 256) ∨
      (∃ i : Std.Usize, r.1 = some i ∧ pos it = i.val ∧ i.val < 256 ∧ r.2.end.val = 255 ∧ pos r.2 = i.val + 1) ⦄ := by
  apply WP.spec_mono (core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next_Usize_spec it)
  rintro ⟨o, it1⟩ ho
  simp only [WP.uncurry'] at ho
  unfold pos at hp ⊢
  split at ho
  · rename_i h
    left; refine ⟨ho.1, ?_⟩
    split
    · rfl
    · rename_i h'; rw [ite_eq_right h'] at hp; rcases h with h | h
      · exact absurd h h'
      · omega
  · rename_i h
    have hx : it.exhausted = false := by by_contra hh; exact h (Or.inl (by simpa using hh))
    rw [hx] at hp ⊢
    right
    split at ho <;> obtain ⟨a, b, c, d⟩ := ho <;> refine ⟨it.start, a, rfl, by omega, by rw [c]; exact he, ?_⟩ <;> rw [d]
    · exact b
    · simp; omega

set_option maxRecDepth 4096 in
/-- **SampleInBall** is Algorithm 29 -/
theorem sample_in_ball_sim (hS : IsShake H G) {τ : ℕ} (tau : Std.I32) (rho : Slice Std.U8) (ht : tau.val = τ)
    (h1 : 1 ≤ τ) (h2 : τ ≤ 64) :
    Sim (fun r c => co r = c) (hashing.sample_in_ball false tau rho) (SampleInBall τ (H (bytes rho.val))) := by
  obtain ⟨At, hstart, -, hread⟩ := hS.shake256
  unfold hashing.sample_in_ball hashing.sample_in_ball_loop0 hashing.sample_in_ball_loop0.body
    hashing.sample_in_ball_loop0_loop0 hashing.sample_in_ball_loop0_loop0.body SampleInBall
  generalize (call_in% ml_dsa.mu DigestXofReader.read 2) = read at hread ⊢
  obtain ⟨u, hu, e⟩ := to_usize tau (by omega)
  have hu : u.val = τ := by omega
  rw [e]
  simp only [bind_ok, core.result.Result.expect, lift]
  have hj : join (Array.to_slice (Array.make 1#usize [rho])) = bytes rho.val := by simp [join, Array.to_slice]
  refine Sim.step (hstart _) fun x0 hx0 => ?_
  rw [hj] at hx0
  generalize bytes rho.val = m at hx0 ⊢
  refine Sim.step (hread.array hx0 _) ?_
  rintro ⟨x1, s2⟩ ⟨hx1, hh⟩
  simp only [uncurry_apply_pair, zero_add] at hx1 hh ⊢
  generalize Array.from_slice (Std.Array.repeat 8#usize 0#u8) s2 = h at hh ⊢
  refine Sim.step (p := fun i : Std.Usize => i.val = 256 - τ) (by step as ⟨r, hr⟩; omega) fun i hi => ?_
  refine Sim.step (core.ops.range.RangeInclusive.new_spec i 255#usize) ?_
  rintro it ⟨h3, h4, h5⟩
  refine Sim.loop (fun p s => p.1.end.val = 255 ∧ pos p.1 = s.1 ∧ 256 - τ ≤ s.1 ∧ s.1 ≤ 256 ∧ At p.2.2 m s.2.1 ∧
    co p.2.1 = s.2.2) (fun s => ?_) ?_ ⟨by rw [h4]; rfl, by unfold pos; rw [h5, h3, hi]; rfl, le_refl _,
      by simp only; omega, hx1, co_zeros R0_zero⟩
  · exact Run.mono_ite (Run.mono_bind (Run.mono_loop (fun _ => Run.mono_pure _) _) fun _ => Run.mono_pure _) (Run.mono_pure _)
  rintro ⟨it, c, x⟩ ⟨i, n, b⟩ ⟨k1, k2, k3, k4, k5, rfl⟩
  simp only at k1 k2 k3 k4 k5 ⊢
  refine Sim.step (inclusive_next it k1 (by omega)) ?_
  rintro ⟨o, it1⟩ (⟨rfl, hp⟩ | ⟨i', rfl, hp, hi', r1, r2⟩)
  · rw [ite_eq_right (by omega)]; exact Sim.ret rfl
  obtain rfl : i = i'.val := by omega
  rw [ite_eq_left (by omega)]
  simp only [Bool.false_eq_true, ite_false, Array.to_slice_mut, uncurry_apply_pair] at r1 r2 ⊢
  refine Sim.step (p := fun _ => True) ?_ fun i1 _ => ?_
  · exact WP.spec_mono (Array.index_usize_spec _ 0#usize (by simp)) fun _ _ => trivial
  -- the first byte
  refine Sim.step (p := fun r => At r.1 m (n+1) ∧ (r.2⟦0⟧).val = H m n) ?_ ?_
  · apply WP.spec_bind (hread.array k5 _)
    rintro ⟨x1, s1⟩ ⟨a1, a2⟩
    exact (WP.spec_ok _).mpr ⟨a1, byte_of a2 0 (by simp)⟩
  rintro ⟨x1, j⟩ hj
  -- the search
  refine Sim.bind (Run.mono_loop (fun _ => Run.mono_pure _) _) (fun _ => Run.mono_pure _)
    (Sim.loop (fun p n => At p.1 m (n+1) ∧ (p.2⟦0⟧).val = H m n) (fun _ => Run.mono_pure _) (Q := fun p n => At p.1 m (n+1) ∧ (p.2⟦0⟧).val = H m n) ?_ hj) ?_
  · rintro ⟨x, j⟩ n ⟨a1, a2⟩
    refine Sim.det ?_
    simp only at a1 a2 ⊢
    rw [at_ j 0#usize (by simp), bind_ok]
    simp only [gt_iff_lt, UScalar.lt_equiv, from_usize, show (j⟦(0#usize : Std.Usize).val⟧).val = H m n from a2]
    split
    · apply WP.spec_bind (hread.array a1 _)
      rintro ⟨x1, s1⟩ ⟨b1, b2⟩
      exact (WP.spec_ok _).mpr ⟨b1, byte_of b2 0 (by simp)⟩
    · exact (WP.spec_ok _).mpr ⟨a1, a2⟩
  rintro ⟨x2, j2⟩ n' ⟨hx2, hj2⟩
  -- the swap, and the sign: bit i + τ − 256 of the first 8 bytes
  refine Sim.det ?_
  simp only [uncurry_apply_pair] at hx2 hj2 ⊢
  rw [at_ j2 0#usize (by simp), bind_ok]
  have hj2 : (j2⟦(0#usize : Std.Usize).val⟧).val = H m n' := hj2
  generalize j2⟦(0#usize : Std.Usize).val⟧ = b at hj2 ⊢
  have hb : b.val < 256 := b.bv.isLt
  have hF := from_usize b
  rw [at_ c _ (by rw [hF]; exact hb), bind_ok, put_ c i' _ hi', bind_ok]
  step as ⟨i5, h5⟩
  step as ⟨k, hk⟩
  step as ⟨i6, h6⟩
  · rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> decide
  have h6 : i6.val = (i'.val + τ - 256) / 8 := by rw [h6, Nat.shiftRight_eq_div_pow]; omega
  rw [at_ h i6 (by show i6.val < 8; omega), bind_ok]
  have hbyte := byte_of hh i6.val (by show i6.val < 8; omega)
  generalize h⟦i6.val⟧ = bite at hbyte ⊢
  have h7 : (k &&& 7#usize).val = (i'.val + τ - 256) % 8 := by
    rw [show i'.val + τ - 256 = k.val by omega, UScalar.val_and]; exact Nat.and_two_pow_sub_one_eq_mod _ 3
  step as ⟨sh, hsh⟩
  have hbit : (sh &&& 1#u8).val = sh.val % 2 := by simp only [UScalar.val_and]; exact Nat.and_one_is_mod _
  apply WP.spec_bind (from_u8 _)
  intro y hy
  step as ⟨z, hz⟩
  step as ⟨s, hs⟩
  have hsign : s.val = (-1)^(H m ((i'.val + τ - 256) / 8) / 2^((i'.val + τ - 256) % 8) % 2) := by
    rw [← h6, ← hbyte, ← h7, ← Nat.shiftRight_eq_div_pow, ← hsh, hs, hz, hy, hbit]
    rcases Nat.mod_two_eq_zero_or_one sh.val with e | e <;> rw [e] <;> norm_num
  rw [put_ _ _ _ (by rw [hF]; exact hb), bind_ok]
  refine (WP.spec_ok _).mpr ⟨r1, r2, by simp only; omega, by simp only; omega, hx2, ?_⟩
  simp only
  funext n
  rw [co_update _ _ _ (by rw [hF]; exact hb), Function.update_apply, hF, hj2, hsign, co_update _ _ _ hi',
    Function.update_apply, ← hj2]
  rfl

/-! ## ExpandA -/

/-- Algorithm 14, CoeffFromThreeBytes -/
theorem coeff3 (b : Std.Array Std.U8 3#usize) :
    conversion.coeff_from_three_bytes false b ⦃ r =>
      match r, CoeffFromThreeBytes (b⟦0⟧).val (b⟦1⟧).val (b⟦2⟧).val with
      | .Ok x, some z => x.val = z
      | .Err _, none => True
      | _, _ => False ⦄ := by
  unfold conversion.coeff_from_three_bytes CoeffFromThreeBytes
  rw [at_ b 2#usize (by simp), bind_ok, at_ b 1#usize (by simp), at_ b 0#usize (by simp)]
  simp only [show (0#usize : Std.Usize).val = 0 from rfl, show (1#usize : Std.Usize).val = 1 from rfl,
    show (2#usize : Std.Usize).val = 2 from rfl]
  have b0 : (b⟦0⟧).val ≤ 255 := by scalar_tac
  have b1 : (b⟦1⟧).val ≤ 255 := by scalar_tac
  have h1 : (b⟦2⟧ &&& 127#u8).val = (b⟦2⟧).val % 128 := by
    simp only [UScalar.val_and]; exact Nat.and_two_pow_sub_one_eq_mod _ 7
  have hm : (b⟦2⟧).val % 128 < 128 := Nat.mod_lt _ (by norm_num)
  simp only [lift, bind_ok, Bool.false_eq_true, ite_false]
  generalize b⟦0⟧ = x0 at b0 ⊢
  generalize b⟦1⟧ = x1 at b1 ⊢
  generalize (b⟦2⟧).val % 128 = x2 at h1 hm ⊢
  apply WP.spec_bind (from_u8 _)
  intro y2 h2
  rw [h1] at h2
  apply WP.spec_bind (shl' y2 16#i32 (by decide) (by omega) (by rw [h2]; norm_num; omega))
  intro z2 hz2
  apply WP.spec_bind (from_u8 _)
  intro y1 h1
  apply WP.spec_bind (shl' y1 8#i32 (by decide) (by omega) (by rw [h1]; norm_num; omega))
  intro z1 hz1
  have e2 : z2.val = 65536 * (x2 : ℤ) := by rw [hz2, h2]; norm_num; ring
  have e1 : z1.val = 256 * (x1.val : ℤ) := by rw [hz1, h1]; norm_num; ring
  have o1 := or_val z1 z2 16 x2 (by omega) (by omega) (by omega) (by omega) (by omega)
  rw [or_comm32] at o1
  apply WP.spec_bind (from_u8 _)
  intro y0 h0
  have o0 := or_val y0 (z2 ||| z1) 8 (256 * x2 + x1.val) (by omega) (by omega) (by omega) (by omega) (by omega)
  rw [or_comm32] at o0
  have hQ := q_val
  split
  · rename_i hlt
    have hlt : ((z2 ||| z1) ||| y0).val < Q.val := by scalar_tac
    rw [WP.spec_ok, ite_eq_left (by omega)]; push_cast; omega
  · rename_i hlt
    have hlt : ¬ ((z2 ||| z1) ||| y0).val < Q.val := by scalar_tac
    rw [WP.spec_ok, ite_eq_right (by omega)]; trivial

/-! A sampler writes into a buffer with unknown content. `SameUpTo j`: the first j coefficients are the algorithm's; from 256 on there
are none. -/

def SameUpTo (j : ℕ) (a : Poly) (b : ℕ → ℤ) : Prop := ∀ n, n < j ∨ 256 ≤ n → co a n = b n

theorem SameUpTo.start (a : Poly) : SameUpTo 0 a fun _ => 0 := fun n hn => co_out a n (by omega)
theorem SameUpTo.put {j : ℕ} {a : Poly} {b : ℕ → ℤ} (h : SameUpTo j a b) (i : Std.Usize) (hi : i.val = j) (hj : j < 256) (x : Std.I32) :
    SameUpTo (j+1) (a.set i x) (Function.update b j x.val) := by
  intro n hn
  rw [co_update _ _ _ (by omega), hi, Function.update_apply, Function.update_apply]
  split
  · rfl
  · exact h n (by omega)
theorem SameUpTo.all {j : ℕ} {a : Poly} {b : ℕ → ℤ} (h : SameUpTo j a b) (hj : 256 ≤ j) : co a = b := funext fun n => h n (by omega)

/-- **RejNTTPoly** is Algorithm 30, whatever the buffer holds -/
theorem rej_ntt_poly_sim (hS : IsShake H G) (rhos : Std.Array (Slice Std.U8) 3#usize) {m : List ℕ} (hm : join (Array.to_slice rhos) = m)
    (a0 : Poly) : Sim (fun r a => co r = a) (hashing.rej_ntt_poly false rhos a0) (RejNTTPoly (G m)) := by
  obtain ⟨At, hstart, hread⟩ := hS.shake128
  unfold hashing.rej_ntt_poly hashing.rej_ntt_poly_loop hashing.rej_ntt_poly_loop.body RejNTTPoly
  generalize (call_in% hashing.rej_ntt_poly_loop.body DigestXofReader.read 2) = read at hread ⊢
  simp only [lift, bind_ok, Array.to_slice_mut, uncurry_apply_pair]
  refine Sim.step (hstart _) fun x0 hx0 => ?_
  rw [hm] at hx0
  refine Sim.loop (fun p s => p.2.1.val = s.1 ∧ At p.2.2 m s.2.1 ∧ SameUpTo s.1 p.1 s.2.2) (fun _ => Run.mono_pure _) ?_
    ⟨rfl, hx0, .start a0⟩
  rintro ⟨a, j, x⟩ ⟨_, i, b⟩ ⟨rfl, h2, h3⟩
  refine Sim.det ?_
  simp only [UScalar.lt_equiv, UScalar.ofNatCore_val_eq] at h2 h3 ⊢
  split
  · rename_i hj
    apply WP.spec_bind (hread.array h2 _)
    rintro ⟨x1, s1⟩ ⟨hx1, hb⟩
    simp only [uncurry_apply_pair] at hx1 hb ⊢
    apply WP.spec_bind (coeff3 _)
    intro r hr
    rw [byte_of hb 0 (by simp), byte_of hb 1 (by simp), byte_of hb 2 (by simp), add_zero] at hr
    split at hr
    · rename_i v z hz
      simp only [hz]
      rw [put_ a j v hj, bind_ok]
      step as ⟨j1, hj1⟩
      exact ⟨hj1, hx1, hr ▸ h3.put j rfl hj v⟩
    · rename_i hz
      rw [hz]
      exact (WP.spec_ok _).mpr ⟨rfl, hx1, h3⟩
    · exact hr.elim
  · exact (WP.spec_ok _).mpr (h3.all (by omega))

/-- one entry of the matrix; the two indices are bytes -/
theorem entry_sim (hS : IsShake H G) (rho : Std.Array Std.U8 32#usize) (r s : Std.Usize) (hr : r.val < 256) (hs : s.val < 256) (a0 : Poly) :
    Sim (fun x a => co x = a) (hashing.rej_ntt_poly false (Array.make 3#usize [Array.to_slice rho,
      Array.to_slice (Array.make 1#usize [UScalar.cast .U8 s]), Array.to_slice (Array.make 1#usize [UScalar.cast .U8 r])]) a0)
      (RejNTTPoly (G (bytes rho.val ++ [s.val, r.val]))) := by
  have c (x : Std.Usize) (hx : x.val < 256) : (UScalar.cast .U8 x : Std.U8).val = x.val := by
    rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt hx
  exact rej_ntt_poly_sim hS _ (by simp [join, Array.to_slice, bytes, c s hs, c r hr]) a0

/-- one row of the matrix -/
def RowIs {L : Std.Usize} (row : Std.Array Poly L) (l : List (ℕ → ℤ)) : Prop := l.length = L.val ∧ ∀ j (hj : j < l.length), co row⟦j⟧ = l[j]

/-- the inner loop samples row r -/
theorem row_sim (hS : IsShake H G) {p : Params} {L : Std.Usize} (hL : L.val = p.l) (hL' : p.l ≤ 256) (rho : Std.Array Std.U8 32#usize)
    (r : Std.Usize) (hr : r.val < 256) (row : Std.Array Poly L) :
    Sim (fun x l => RowIs (written row (x.2 x.1).iter) l) (hashing.expand_a_loop0_loop0 false (enumAt row 0#usize) (fun e => e) rho r)
      (matRow p G (bytes rho.val) r.val) := by
  unfold hashing.expand_a_loop0_loop0
  refine Sim.weaken (Sim.writes row (fun x => x.2 x.1) (fun _ => mono_rejNTTPoly _) (fun x a => co x = a) hL ?_ ?_) ?_
  · intro j m back hj hm
    pass hashing.expand_a_loop0_loop0.body
    tidy
    exact (entry_sim hS rho r j hr (by omega) _).after fun x a h => (WP.spec_ok _).mpr ⟨x, rfl, h⟩
  · intro back
    pass hashing.expand_a_loop0_loop0.body
    exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩
  · exact fun _ _ h => ⟨h.1.trans hL.symm, h.2⟩

/-- **ExpandA** is Algorithm 32 -/
theorem expand_a_sim (hS : IsShake H G) {p : Params} {K L : Std.Usize} (hK : K.val = p.k) (hL : L.val = p.l)
    (hK' : p.k ≤ 256) (hL' : p.l ≤ 256) (rho : Std.Array Std.U8 32#usize) (A0 : Std.Array (Std.Array Poly L) K) :
    Sim (fun r A => ∀ k < p.k, ∀ j < p.l, co r⟦k⟧⟦j⟧ = A k j) (hashing.expand_a false rho A0) (ExpandA p G (bytes rho.val)) := by
  unfold hashing.expand_a hashing.expand_a_loop0
  tidy
  refine Sim.map (Q := fun r A => A.length = p.k ∧ ∀ i (hi : i < A.length), RowIs r⟦i⟧ A[i]) matOf (Sim.after (Sim.writes A0 (fun r => r)
    (mono_matRow p G _) RowIs hK ?_ ?_) fun _ _ h => (WP.spec_ok _).mpr h) ?_
  · intro k m back hk hm
    pass hashing.expand_a_loop0.body
    tidy
    exact (row_sim hS hL hL' rho k (by omega) A0.val[k.val]!).after fun r l h => (WP.spec_ok _).mpr ⟨_, rfl, h⟩
  · intro back
    pass hashing.expand_a_loop0.body
    exact (WP.spec_ok _).mpr ⟨_, rfl, rfl⟩
  · rintro r A ⟨h1, h2⟩ k hk j hj
    obtain ⟨h3, h4⟩ := h2 k (by omega)
    exact (h4 j (by omega)).trans (by simp [matOf, List.getD, show k < A.length by omega, show j < A[k].length by omega])
end fips204
