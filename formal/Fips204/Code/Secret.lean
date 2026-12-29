module
public import Fips204.Lib.Arith
public import Fips204.Code.Sample
public import Mathlib.Tactic.IntervalCases
public import Fips204.Lib.Sim
/-!
# Sampling the secret vectors

`rej_bounded_poly` is Algorithm 31 and `expand_s` is Algorithm 33, for a hash that satisfies `IsShakeWiped`.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec
variable {H : List ℕ → ℕ → ℕ}

/-- **`coeff_from_half_byte`** is Algorithm 15 -/
theorem coeff_from_half_byte_spec (eta : Std.I32) (b : Std.U8) {η : ℕ} (hη : eta.val = η) (h : η = 2 ∨ η = 4) (hb : b.val < 16) :
    conversion.coeff_from_half_byte false eta b ⦃ r =>
      match r, CoeffFromHalfByte η b.val with
      | .Ok x, some z => x.val = z
      | .Err _, none => True
      | _, _ => False ⦄ := by
  have m5 : conversion.coeff_from_half_byte.M5 ⦃ r => r.val = 3355444 ⦄ := by
    unfold conversion.coeff_from_half_byte.M5
    apply WP.spec_bind (one_shl 24#i32 24 (by decide) (by norm_num))
    intro x hx
    step as ⟨y, hy⟩
    step as ⟨z, hz⟩
    rw [hz, hy, hx]; norm_num
  unfold conversion.coeff_from_half_byte CoeffFromHalfByte
  simp only [Bool.false_eq_true, ite_false, bind_ok]
  apply WP.spec_bind (from_u8 b)
  intro x hx
  rcases h with rfl | rfl
  · obtain rfl : eta = 2#i32 := IScalar.eq_of_val_eq hη
    rw [ite_eq_left rfl]
    by_cases c : b.val < 15
    · rw [ite_eq_left (by show _ < _; rw [IScalar.lt_equiv]; show x.val < 15; omega), ite_eq_left ⟨rfl, c⟩]
      apply WP.spec_bind m5
      intro m hm
      step as ⟨y, hy⟩
      step as ⟨u, hu⟩
      step as ⟨w, hw⟩
      step as ⟨r, hr⟩
      step as ⟨s, hs⟩
      have : u.val = x.val / 5 := by
        rw [hu, hy, hm, hx]; interval_cases b.val <;> rfl
      omega
    · have d : ¬ x < 15#i32 := by rw [IScalar.lt_equiv]; show ¬ x.val < 15; omega
      simp [d, c]
  · obtain rfl : eta = 4#i32 := IScalar.eq_of_val_eq hη
    rw [ite_eq_right (by decide), ite_eq_left rfl]
    by_cases c : b.val < 9
    · have d : x < 9#i32 := by rw [IScalar.lt_equiv]; show x.val < 9; omega
      simp only [d, c, ite_true, and_true, show ¬ (4 = 2 ∧ b.val < 15) by omega, ite_false]
      step as ⟨y, hy⟩
      omega
    · have d : ¬ x < 9#i32 := by rw [IScalar.lt_equiv]; show ¬ x.val < 9; omega
      simp [d, c]

/-- overwriting a slice of bytes returns -/
theorem zeroize_ok (s : Slice Std.U8) :
    Slice.Insts.ZeroizeZeroize.zeroize U8.Insts.ZeroizeDefaultIsZeroes s ⦃ _ => True ⦄ := by
  obtain ⟨z, hz⟩ : ∃ z, U8.Insts.ZeroizeDefaultIsZeroes.coredefaultDefaultInst.default = ok z := ⟨_, rfl⟩
  unfold Slice.Insts.ZeroizeZeroize.zeroize
  rw [hz, bind_ok]
  exact (WP.spec_ok _).mpr trivial

instance : Inhabited (Slice Std.U8) := ⟨Slice.new _⟩

/-- the first loop absorbs the three parts of the seed -/
theorem absorb_loop {Core Buffer : Type} {Abs : Core → Buffer → List ℕ → Prop} {N : Std.Usize}
    {body : core.array.iter.IntoIter (Slice Std.U8) N × Core × Buffer →
      Result (ControlFlow (core.array.iter.IntoIter (Slice Std.U8) N × Core × Buffer) (Core × Buffer))}
    (rhos : Std.Array (Slice Std.U8) N) {c : Core} {b : Buffer} (h0 : Abs c b [])
    (hs : ∀ (k : ℕ) (c : Core) (b : Buffer) (m : List ℕ), k < N.val → Abs c b m → body (⟨rhos, k⟩, c, b) ⦃ r => ∃ c' b',
      r = .cont (⟨rhos, k+1⟩, c', b') ∧ Abs c' b' (m ++ bytes (rhos.val[k]!).val) ⦄)
    (he : ∀ c b, body (⟨rhos, N.val⟩, c, b) = ok (.done (c, b))) :
    loop body (⟨rhos, 0⟩, c, b) ⦃ r => Abs r.1 r.2 (join (Array.to_slice rhos)) ⦄ := by
  apply iterate (fun k (p : core.array.iter.IntoIter (Slice Std.U8) N × Core × Buffer) =>
    p.1 = ⟨rhos, k⟩ ∧ Abs p.2.1 p.2.2 ((rhos.val.take k).flatMap fun s => bytes s.val)) (Nat.zero_le N.val) ⟨rfl, by simpa using h0⟩
  · rintro k ⟨_, c, b⟩ _ hk ⟨rfl, h⟩
    apply WP.spec_mono (hs k c b _ hk h)
    rintro _ ⟨c', b', rfl, h'⟩
    have hl : k < rhos.val.length := by simpa using hk
    refine ⟨rfl, ?_⟩
    simp only
    rw [List.take_succ_eq_append_getElem hl, List.flatMap_append]
    simpa [getElem!_pos rhos.val k hl] using h'
  · rintro ⟨_, c, b⟩ ⟨rfl, h⟩
    rw [List.take_of_length_le (by simp)] at h
    rw [he]
    exact (WP.spec_ok _).mpr (by simpa [join, Array.to_slice] using h)

/-- **`rej_bounded_poly`** is Algorithm 31, whatever the buffer holds -/
theorem rej_bounded_poly_sim (hS : IsShakeWiped H) (eta : Std.I32) {η : ℕ} (hη : eta.val = η) (h24 : η = 2 ∨ η = 4)
    (rhos : Std.Array (Slice Std.U8) 3#usize) {m : List ℕ} (hj : join (Array.to_slice rhos) = m) (a0 : Poly) :
    Sim (fun r a => co r = a) (hashing.rej_bounded_poly false eta rhos a0) (RejBoundedPoly η (H m)) := by
  obtain ⟨Abs, At, B⟩ := hS
  unfold hashing.rej_bounded_poly hashing.rej_bounded_poly_loop0 hashing.rej_bounded_poly_loop0.body
    hashing.rej_bounded_poly_loop1 hashing.rej_bounded_poly_loop1.body RejBoundedPoly
  generalize (call_in% hashing.rej_bounded_poly Shake256Core.Insts.CoreDefaultDefault.default 0) = c0 at B ⊢
  generalize (call_in% hashing.rej_bounded_poly BlockBuffer.Insts.CoreDefaultDefault.default 0) = b0 at B ⊢
  generalize (call_in% hashing.rej_bounded_poly_loop0.body digest_blocks_core 3) = absorb at B ⊢
  generalize (call_in% hashing.rej_bounded_poly finalize_xof_core 2) = finish at B ⊢
  generalize (call_in% hashing.rej_bounded_poly read_block 1) = next at B ⊢
  generalize (call_in% hashing.rej_bounded_poly_loop1.body deref 1) = read at B ⊢
  generalize (call_in% hashing.rej_bounded_poly pad_with_zeros 1) = pad at B ⊢
  generalize (call_in% hashing.rej_bounded_poly as_mut_slice 1) = write at B ⊢
  obtain ⟨c, b, rfl, rfl, hcb⟩ := B.start
  simp only [lift, bind_ok,
    show Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter rhos = ok ⟨rhos, 0⟩ from rfl]
  -- absorb the seed
  refine Sim.step (absorb_loop rhos hcb ?_ ?_) ?_
  · intro k c b m hk h
    simp only
    rw [array_next _ _ hk, bind_ok]
    simp only [uncurry_apply_pair]
    apply WP.spec_bind (B.absorb c b m _ h)
    rintro ⟨b', c'⟩ h'
    exact (WP.spec_ok _).mpr ⟨c', b', rfl, h'⟩
  · intro c b
    simp only
    rw [array_end, bind_ok]
    rfl
  rintro ⟨c, b⟩ hm
  rw [hj] at hm
  refine Sim.step (B.finish c b m hm) ?_
  rintro ⟨x, _, b'⟩ hx
  simp only at hx ⊢
  refine Sim.step (B.pad b') fun ⟨g, _⟩ _ => ?_
  refine Sim.step (B.write g) fun ⟨s, _⟩ _ => ?_
  refine Sim.step (zeroize_ok s) fun _ _ => ?_
  refine Sim.step (B.next x m 0 hx) ?_
  rintro ⟨block, x1⟩ ⟨hx1, hb⟩
  simp only [uncurry_apply_pair] at hx1 hb ⊢
  -- squeeze; `n` bytes were given out before the current block
  refine Sim.after (Q := fun (r : Poly × _) a => co r.1 = a) ?_ ?_
  swap
  · rintro ⟨a, block⟩ a' ha
    simp only [uncurry_apply_pair] at ha ⊢
    apply WP.spec_bind (B.write block)
    rintro ⟨s, _⟩ _
    apply WP.spec_bind (zeroize_ok s)
    intro _ _
    exact (WP.spec_ok _).mpr ha
  refine Sim.loop (fun p s => p.2.1.val = s.1 ∧ SameUpTo s.1 p.1 s.2.2 ∧ ∃ n, At p.2.2.1 m (n + 136) ∧ s.2.1 = n + p.2.2.2.2.val ∧
    p.2.2.2.2.val ≤ 136 ∧ ∃ s, read p.2.2.2.1 = ok s ∧ bytes s.val = (List.range 136).map fun i => H m (n + i))
    (fun _ => Run.mono_pure _) ?_ ⟨rfl, .start a0, 0, hx1, rfl, by simp, hb⟩
  rintro ⟨a, j, x, block, pos⟩ ⟨_, i, a'⟩ ⟨rfl, h2, n, h3, h4, h5, s, h6, h7⟩
  refine Sim.det ?_
  simp only [UScalar.lt_equiv, UScalar.ofNatCore_val_eq] at h2 h3 h4 h5 h6 ⊢
  by_cases hj : j.val < 256
  swap
  · rw [ite_eq_right hj, ite_eq_right hj]; exact (WP.spec_ok _).mpr (h2.all (by omega))
  rw [ite_eq_left hj, ite_eq_left hj, h6, bind_ok]
  have hl : s.val.length = 136 := by have := congrArg List.length h7; simpa [bytes] using this
  -- a new block when the current one is used up
  apply WP.spec_bind (Pₘ := fun r => ∃ n, At r.1 m (n + 136) ∧ i = n + r.2.2.val ∧ r.2.2.val < 136 ∧
    ∃ s, read r.2.1 = ok s ∧ bytes s.val = (List.range 136).map fun i => H m (n + i))
  · split
    · rename_i e
      apply WP.spec_bind (B.write block)
      rintro ⟨s', _⟩ _
      apply WP.spec_bind (zeroize_ok s')
      rintro _ _
      apply WP.spec_bind (B.next x m _ h3)
      rintro ⟨b2, x2⟩ ⟨k1, k2⟩
      have e : pos.val = 136 := by rw [e]; simpa using hl
      exact (WP.spec_ok _).mpr ⟨n + 136, k1, by show i = n + 136 + 0; omega, by simp, k2⟩
    · rename_i e
      have e : pos.val ≠ 136 := fun h => e (UScalar.eq_of_val_eq (by rw [h]; simpa using hl.symm))
      exact (WP.spec_ok _).mpr ⟨n, h3, h4, by simp only; omega, s, h6, h7⟩
  rintro ⟨x, block, pos⟩ ⟨n, k1, rfl, k2, s, k3, k4⟩
  simp only [uncurry_apply_pair] at k1 k2 k3 k4 ⊢
  rw [k3, bind_ok]
  have hl : s.val.length = 136 := by have := congrArg List.length k4; simpa [bytes] using this
  rw [read_ s pos (by omega), bind_ok]
  have hz : (byt s pos.val).val = H m (n + pos.val) := by rw [byt_val, k4]; simp [List.getD, k2]
  generalize byt s pos.val = z at hz ⊢
  have hz' : z.val < 256 := z.bv.isLt
  step as ⟨pos2, hp2⟩
  have lo : (z &&& 15#u8).val = H m (n + pos.val) % 16 := by
    rw [← hz]; simp only [UScalar.val_and]; exact Nat.and_two_pow_sub_one_eq_mod _ 4
  apply WP.spec_bind (coeff_from_half_byte_spec eta _ hη h24 (by rw [lo]; omega))
  intro z0 hz0
  step as ⟨hi, hhi⟩
  have hhi : hi.val = H m (n + pos.val) / 16 := by rw [hhi, ← hz, Nat.shiftRight_eq_div_pow]
  apply WP.spec_bind (coeff_from_half_byte_spec eta _ hη h24 (by rw [hhi, ← hz]; omega))
  intro z1 hz1
  rw [lo] at hz0
  rw [hhi] at hz1
  -- the low half
  split at hz0
  on_goal 3 => exact hz0.elim
  on_goal 1 =>
    rename_i v w e0
    apply WP.spec_bind (Pₘ := fun r => r.2.val = j.val + 1 ∧ SameUpTo (j.val + 1) r.1 (Function.update a' j.val w))
    · simp only
      rw [put_ a j v hj, bind_ok]
      step as ⟨j1, hj1⟩
      exact ⟨hj1, hz0 ▸ h2.put j rfl hj v⟩
  on_goal 2 =>
    rename_i e0
    apply WP.spec_bind (Pₘ := fun r => r.2.val = j.val ∧ SameUpTo j.val r.1 a') ((WP.spec_ok (a, j)).mpr ⟨rfl, h2⟩)
  -- the high half, if there is room for it
  all_goals
    rintro ⟨a1, j1⟩ ⟨g1, g2⟩
    simp only [uncurry_apply_pair, e0, ← g1] at g2 ⊢
    split at hz1
    · rename_i v w e1
      simp only [e1]
      split
      · rename_i hj1
        rw [put_ a1 j1 v hj1, bind_ok]
        step as ⟨j2, hj2⟩
        exact ⟨hj2, hz1 ▸ g2.put j1 rfl hj1 v, n, k1, by simp only; omega, by simp only; omega, s, k3, k4⟩
      · exact (WP.spec_ok _).mpr ⟨rfl, g2, n, k1, by simp only; omega, by simp only; omega, s, k3, k4⟩
    · rename_i e1
      simp only [e1]
      exact (WP.spec_ok _).mpr ⟨rfl, g2, n, k1, by simp only; omega, by simp only; omega, s, k3, k4⟩
    · exact hz1.elim

/-- one entry of ExpandS: the seed is ρ′ and a 16-bit number below 256 -/
theorem secret_entry (hS : IsShakeWiped H) (eta : Std.I32) {η : ℕ} (hη : eta.val = η) (h24 : η = 2 ∨ η = 4)
    (rho : Std.Array Std.U8 64#usize) (n : Std.Usize) (hn : n.val < 256) (a0 : Poly) :
    Sim (fun r a => co r = a) (hashing.rej_bounded_poly false eta (Array.make 3#usize [Array.to_slice rho,
      Array.to_slice (Array.make 1#usize [UScalar.cast .U8 n]), Array.to_slice (Array.make 1#usize [0#u8])]) a0)
      (RejBoundedPoly η (H (bytes rho.val ++ twoBytes n.val))) := by
  have c : (UScalar.cast .U8 n : Std.U8).val = n.val := by
    rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt hn
  exact rej_bounded_poly_sim hS eta hη h24 _
    (by simp [join, Array.to_slice, bytes, twoBytes, c, Nat.mod_eq_of_lt hn, Nat.div_eq_of_lt hn]) a0

/-- **`expand_s`** is Algorithm 33 -/
theorem expand_s_sim (hS : IsShakeWiped H) {p : Params} (h24 : p.η = 2 ∨ p.η = 4) {K L : Std.Usize} (hK : K.val = p.k)
    (hL : L.val = p.l) (hb : p.k + p.l ≤ 256) (eta : Std.I32) (hη : eta.val = p.η) (rho : Std.Array Std.U8 64#usize)
    (s10 : Std.Array Poly L) (s20 : Std.Array Poly K) :
    Sim (fun r s => (∀ j < p.l, co r.1⟦j⟧ = s.1 j) ∧ ∀ j < p.k, co r.2⟦j⟧ = s.2 j)
      (hashing.expand_s false eta rho s10 s20) (ExpandS p H (bytes rho.val)) := by
  unfold hashing.expand_s hashing.expand_s_loop0 hashing.expand_s_loop1 ExpandS
  tidy
  refine Sim.bind (Run.mono_mapM (fun _ => mono_rejBoundedPoly _ _) _) (fun _ => Run.mono_bind (Run.mono_mapM (fun _ => mono_rejBoundedPoly _ _) _)
    fun _ => Run.mono_pure _) (Sim.fills (fun _ => mono_rejBoundedPoly _ _) (fun _ x a => co x = a) hL ?_ ?_) ?_
  · intro i j v hi hj
    pass hashing.expand_s_loop0.body
    tidy
    rw [get_mut_ v i hi, bind_ok]
    exact (secret_entry hS eta hη h24 rho i (by omega) _).after fun x a hx => (WP.spec_ok _).mpr ⟨x, rfl, hx⟩
  · intro v
    pass hashing.expand_s_loop0.body
  rintro s1 l1 ⟨h1, h2⟩
  refine Sim.bind (Run.mono_mapM (fun _ => mono_rejBoundedPoly _ _) _) (fun _ => Run.mono_pure _)
    (Sim.fills (fun _ => mono_rejBoundedPoly _ _) (fun _ x a => co x = a) hK ?_ ?_) ?_
  · intro i j v hi hj
    pass hashing.expand_s_loop1.body
    tidy
    refine Sim.step (p := fun x : Std.Usize => x.val = i.val + p.l) (by step as ⟨x, hx⟩; omega) fun x hx => ?_
    rw [get_mut_ v i hi, bind_ok, ← hx]
    exact (secret_entry hS eta hη h24 rho x (by omega) _).after fun x a h => (WP.spec_ok _).mpr ⟨x, rfl, h⟩
  · intro v
    pass hashing.expand_s_loop1.body
  rintro r l2 ⟨h3, h4⟩
  refine Sim.ret ⟨fun j hj => ?_, fun j hj => ?_⟩
  · rw [h2 j (by omega)]; simp [List.getD, show j < l1.length by omega]
  · exact (h4 j (by omega)).trans (by simp [List.getD, show j < l2.length by omega])
end fips204
