/- What FIPS 204 says of its own algorithms, proved of `Spec.lean`. Nothing here is about the crate, and the theorem uses none of it. A mistake of
`Spec.lean` in rounding, in an encoding or in the order of the steps would break some of these, so they are evidence that it is the standard; a
mistake in what is hashed would not. Whoever builds on one of them has to read its statement. -/
import Fips204.Math.Sign
open Spec Finset
namespace Standard
variable {p : Params} {H G : List ℕ → ℕ → ℕ}

/-! ## Keys and signatures -/

/-- the lengths of the keys that Algorithm 6 returns -/
theorem generated_length {ξ pk sk : List ℕ} (h : (KeyGen_internal p H G ξ).Returns (pk, sk)) : pk.length = 32 + p.k * 320 ∧ sk.length = skLen p := by
  obtain ⟨n, e⟩ := h
  unfold KeyGen_internal at e
  have hsl : (first 128 (H (ξ ++ [p.k, p.l]))).length = 128 := by simp [first]
  generalize first 128 (H (ξ ++ [p.k, p.l])) = hs at hsl e
  obtain ⟨A, e1, e⟩ := Run.bind_some.mp e
  obtain ⟨⟨s1, s2⟩, e2, e⟩ := Run.bind_some.mp e
  have e := Prod.mk.inj (Run.pure_some.mp e)
  have lr : (hs.take 32).length = 32 := by rw [List.length_take]; omega
  rw [← e.1, ← e.2]
  exact ⟨length_pkEncode lr _, length_skEncode lr (by rw [List.length_drop]; omega) (by simp [first]) _ _ _⟩

/-- what a round of Algorithm 7 returns, if it returns something, has the length of a signature -/
theorem reply_length {y : ℕ → ℕ → ℤ} {w : ℕ → ℕ → Zq} {s1 s2 t0 : ℕ → ℕ → ℤ} {c' : List ℕ} {c : ℕ → ℤ} {σ : List ℕ} (hc : c'.length = p.lam4)
    (e : reply p y w s1 s2 t0 c' c = some σ) : σ.length = sigLen p := by
  unfold reply at e
  dsimp only at e
  split_ifs at e with _ _ _ hω
  obtain rfl := Option.some.inj e
  rw [← upTo_length p.k (signHint_01 p w s2 t0 c)] at hω
  have hω : (upTo (signHint p w s2 t0 c) p.k).length ≤ p.ω := by exact_mod_cast hω
  have hl (z : ℕ → ℕ → ℤ) : ∀ i, (BitPack (zbits p) p.γ1 (z i)).length = 32 * zbits p := fun i => length_pack _ _
  unfold sigEncode sigLen
  rw [List.length_append, List.length_append, hc, length_rows (hl _), hintBitPack_eq]
  simp only [List.length_append, List.length_replicate, List.length_map, List.length_range]
  omega

/-- the length of a signature that Algorithm 7 returns -/
theorem signed_length {limit : ℕ} {sk M rnd σ : List ℕ} (h : (Sign_internal p H G limit sk M rnd).Returns (some σ)) : σ.length = sigLen p := by
  obtain ⟨n, h⟩ := h
  rw [sign_internal_eq] at h
  obtain ⟨A, -, h⟩ := Run.bind_some.mp h
  refine Run.inv_loop (fun _ => True) (fun r : Option (List ℕ) => ∀ σ, r = some σ → σ.length = sigLen p) (fun x n t _ e => ?_) trivial ⟨n, h⟩ σ rfl
  split at e
  · obtain rfl := Run.pure_some.mp e; intro σ h; cases h
  obtain ⟨o, e2, e⟩ := Run.bind_some.mp e
  obtain rfl := Run.pure_some.mp e
  cases o with
  | none => trivial
  | some σ' =>
    intro σ h
    obtain rfl := Option.some.inj h
    rw [attempt_eq] at e2
    obtain ⟨c, -, e2⟩ := Run.bind_some.mp e2
    exact reply_length (first_length _ _) (Run.pure_some.mp e2)

/-- **Table 2**: these lengths, in bytes -/
theorem table2 : (32 + mldsa44.k * 320, skLen mldsa44, sigLen mldsa44) = (1312, 2560, 2420) ∧
    (32 + mldsa65.k * 320, skLen mldsa65, sigLen mldsa65) = (1952, 4032, 3309) ∧
    (32 + mldsa87.k * 320, skLen mldsa87, sigLen mldsa87) = (2592, 4896, 4627) := by decide +kernel

/-- **ML-DSA is correct**: for a pair of keys that Algorithm 6 generates, Algorithm 3 accepts every signature that Algorithm 2 returns -/
theorem keygen_sign_verify (hp : p.Approved) {limit : ℕ} {ξ pk sk M ctx rnd σ : List ℕ} (hg : (KeyGen_internal p H G ξ).Returns (pk, sk))
    (hs : (MLDSA_Sign p H G limit sk M ctx rnd).Returns (some σ)) : (MLDSA_Verify p H G pk M σ ctx).Returns true := by
  obtain ⟨A, ⟨n, eA⟩, e, -, -⟩ := generated_agree hp hg
  have hl : 32 ≤ sk.length := by rw [(generated_length hg).2]; unfold skLen offT0 offS2; omega
  exact MLDSA_sign_verifies hp hl (generated_ok hp hg) ⟨n, Run.bind_some.mpr ⟨A, eA, Run.pure_some.mpr e⟩⟩ hs

/-- … and Algorithm 5 every signature that Algorithm 4 returns -/
theorem keygen_hash_sign_verify (hp : p.Approved) {limit : ℕ} {ξ pk sk oid digest ctx rnd σ : List ℕ}
    (hg : (KeyGen_internal p H G ξ).Returns (pk, sk)) (hs : (HashMLDSA_Sign p H G limit sk oid digest ctx rnd).Returns (some σ)) :
    (HashMLDSA_Verify p H G pk oid digest σ ctx).Returns true := by
  obtain ⟨A, ⟨n, eA⟩, e, -, -⟩ := generated_agree hp hg
  have hl : 32 ≤ sk.length := by rw [(generated_length hg).2]; unfold skLen offT0 offS2; omega
  exact HashMLDSA_sign_verifies hp hl (generated_ok hp hg) ⟨n, Run.bind_some.mpr ⟨A, eA, Run.pure_some.mpr e⟩⟩ hs

/-! ## Rounding (Algorithms 36 to 40) -/

/-- **Decompose splits r**: r is HighBits·2γ2 + LowBits modulo q -/
theorem decompose_sum {g : ℤ} (hg : IsG g) (r : ℤ) : (HighBits g r * (2*g) + LowBits g r) % q = r % q := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  have h0 := Int.emod_nonneg r (show (q:ℤ) ≠ 0 by norm_num)
  have h1 := Int.emod_lt_of_pos r (show (0:ℤ) < q by norm_num)
  unfold HighBits LowBits
  rw [dec_eq hg r u u3 u4]
  generalize r % 8380417 = a at *
  rcases hg with rfl | rfl <;> norm_num at * <;> split_ifs <;> omega

/-- the high bits are one of the (q − 1)/(2γ2) numbers from 0 on -/
theorem highBits_range {g : ℤ} (hg : IsG g) (r : ℤ) : 0 ≤ HighBits g r ∧ HighBits g r < (q - 1) / (2*g) := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  have h1 := Int.emod_lt_of_pos r (show (0:ℤ) < q by norm_num)
  unfold HighBits
  rw [dec_eq hg r u u3 u4]
  generalize r % 8380417 = a at *
  rcases hg with rfl | rfl <;> norm_num at * <;> split_ifs <;> omega

/-- for a v that UseHint can return, r − v·2γ2 taken modulo q is the difference of r mod q and v·2γ2, or q more if that is negative -/
theorem near_emod {g : ℤ} (hg : IsG g) (h r : ℤ) :
    0 ≤ r % q - UseHint g h r * (2*g) ∧ (r - UseHint g h r * (2*g)) % q = r % q - UseHint g h r * (2*g) ∨
    r % q - UseHint g h r * (2*g) < 0 ∧ (r - UseHint g h r * (2*g)) % q = r % q - UseHint g h r * (2*g) + q := by
  have hv := useHint_range hg h r
  generalize UseHint g h r = v at hv ⊢
  rcases hg with rfl | rfl <;> norm_num at hv ⊢ <;> omega

/-- **A hint moves the high bits one step at most**: modulo q, r is within 2γ2 + 1 of UseHint(h, r)·2γ2, … -/
theorem useHint_near {g : ℤ} (hg : IsG g) (h r : ℤ) : |modpm (r - UseHint g h r * (2*g)) q| ≤ 2*g + 1 := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  have h0 := Int.emod_nonneg r (show (q:ℤ) ≠ 0 by norm_num)
  have h1 := Int.emod_lt_of_pos r (show (0:ℤ) < q by norm_num)
  rw [abs_le]; unfold modpm
  rcases near_emod hg h r with ⟨hs, hx⟩ | ⟨hs, hx⟩ <;> rw [hx] <;> clear hx <;> unfold UseHint HighBits LowBits at hs ⊢ <;>
    rw [dec_eq hg r u u3 u4] at hs ⊢ <;> generalize r % 8380417 = a at * <;> rcases hg with rfl | rfl <;> norm_num at * <;>
    split_ifs at * <;> omega

/-- … and within γ2 where the hint is not 1 -/
theorem useHint_near_zero {g : ℤ} (hg : IsG g) {h : ℤ} (hh : h ≠ 1) (r : ℤ) : |modpm (r - UseHint g h r * (2*g)) q| ≤ g := by
  obtain ⟨u, u1, u2, u3, u4⟩ := dec_ex hg r
  have h0 := Int.emod_nonneg r (show (q:ℤ) ≠ 0 by norm_num)
  have h1 := Int.emod_lt_of_pos r (show (0:ℤ) < q by norm_num)
  rw [abs_le]; unfold modpm
  rcases near_emod hg h r with ⟨hs, hx⟩ | ⟨hs, hx⟩ <;> rw [hx] <;> clear hx <;> unfold UseHint HighBits LowBits at hs ⊢ <;>
    rw [dec_eq hg r u u3 u4] at hs ⊢ <;> generalize r % 8380417 = a at * <;> rcases hg with rfl | rfl <;> norm_num at * <;>
    split_ifs at * <;> omega

/-! ## Hints and signatures as bytes (Algorithms 20, 21, 26, 27) -/

/-- a hint that Algorithm 21 accepts has ω ones at most -/
theorem hint_weight {k ω : ℕ} {y : List ℕ} (hb : Bytes y) (hl : y.length = ω + k) (hy : HintOk k ω y) :
    ∑ i ∈ range k, ∑ n ∈ range 256, hint ω y i n ≤ ω := by
  rw [← upTo_length k fun i n => by unfold hint; split <;> simp, upTo_hint hb hl hy (le_refl k)]
  rcases Nat.eq_zero_or_pos k with rfl | h
  · simp [cut]
  · have := (hy.1 (k - 1) (by omega)).2.1; rw [show k - 1 + 1 = k by omega] at this; exact_mod_cast this

/-- **One encoding for each signature**: two strings of the length of a signature whose hints Algorithm 21 accepts, and which decode to the same
    c̃, z and h, are one string -/
theorem sig_unique {σ σ' : List ℕ} (hb : Bytes σ) (hl : σ.length = sigLen p) (hy : HintOk p.k p.ω (sigY p σ)) (hb' : Bytes σ')
    (hl' : σ'.length = sigLen p) (hy' : HintOk p.k p.ω (sigY p σ')) (c : sigC p σ = sigC p σ')
    (z : ∀ i < p.l, ∀ n < 256, sigZ p σ i n = sigZ p σ' i n) (h : ∀ i < p.k, ∀ n < 256, hint p.ω (sigY p σ) i n = hint p.ω (sigY p σ') i n) :
    σ = σ' :=
  encoded_unique (sigEncode_decode hb hl hy) (sigEncode_decode hb' hl' hy') c z h

/-! ## A test of signing that cannot fail -/

/-- **For ML-DSA-65 and ML-DSA-87 the first test of step 28 in Algorithm 7 never rejects**: the norm of c·t0 is below γ2 for every t0 that
    Algorithm 25 decodes and every c that Algorithm 29 samples, since τ·2^12 is. For ML-DSA-44 that gives nothing: 39·2^12 is more than γ2. -/
theorem ct0_below (hp : p = mldsa65 ∨ p = mldsa87) {S : ℕ → ℕ} {c : ℕ → ℤ} (hc : (SampleInBall p.τ S).Returns c) (sk : List ℕ) :
    Below p.k (fun i n => (times c (skDecodeT0 p sk) i n).val) p.γ2 := by
  have ht : ∀ i < p.k, ∀ n < 256, |skDecodeT0 p sk i n| ≤ 2^12 := fun i _ n _ => by
    have := bitUnpack_range 13 (2^12) (part (offT0 p) (32 * 13) i sk) n
    unfold skDecodeT0
    rw [abs_le]; constructor <;> omega
  intro i hi n hn
  have b := product_small (η := 2^12) (ball (by rcases hp with rfl | rfl <;> decide) hc) (fun n hn => by exact_mod_cast ht i hi n hn)
    (by rcases hp with rfl | rfl <;> decide) n hn
  rw [← times_eq c (skDecodeT0 p sk) i n hn] at b
  have g : (p.τ : ℤ) * (2^12 : ℕ) < p.γ2 := by rcases hp with rfl | rfl <;> decide
  exact lt_of_le_of_lt b g
end Standard
