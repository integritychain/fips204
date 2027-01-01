module
public import Fips204.Math.Private
public import Fips204.Math.Honest
public import Fips204.Math.Sample
/-!
# Signatures verify, and have one encoding

Entirely about the standard: no code. `sign_verifies`: a signature that Algorithm 7 returns for a private key passes
Algorithm 8 for the public key that belongs to it. `sigEncode_decode`: a string of the length of a signature whose hint Algorithm 21 accepts is the
encoding of what Algorithm 27 decodes from it, so no second string passes for the same c̃, z and h (`encoded_unique`).
-/
@[expose] public section
namespace Spec
open Finset
variable {p : Params} {H G : List ℕ → ℕ → ℕ}

/-! ## The hint -/

/-- the positions of the nonzero coefficients of h[i], as far as n -/
def ones (h : ℕ → ℕ → ℤ) (i n : ℕ) : List ℕ := (List.range n).filter fun n => h i n ≠ 0
/-- … and those of the rows before i -/
def upTo (h : ℕ → ℕ → ℤ) (i : ℕ) : List ℕ := (List.range i).flatMap fun i => ones h i 256

theorem ones_succ (h : ℕ → ℕ → ℤ) (i n : ℕ) : ones h i (n+1) = ones h i n ++ if h i n ≠ 0 then [n] else [] := by
  unfold ones; rw [List.range_succ, List.filter_append]; congr 1
  by_cases c : h i n = 0 <;> simp [c]
theorem ones_le (h : ℕ → ℕ → ℤ) (i : ℕ) {n m : ℕ} (hn : n ≤ m) : (ones h i n).length ≤ (ones h i m).length :=
  ((List.range_sublist.mpr hn).filter _).length_le
theorem upTo_succ (h : ℕ → ℕ → ℤ) (i : ℕ) : upTo h (i+1) = upTo h i ++ ones h i 256 := by
  unfold upTo; rw [List.range_succ, List.flatMap_append]; simp
theorem upTo_le (h : ℕ → ℕ → ℤ) {i k : ℕ} (hi : i ≤ k) : (upTo h i).length ≤ (upTo h k).length := by
  induction k, hi using Nat.le_induction with
  | base => exact le_refl _
  | succ k _ ih => rw [upTo_succ, List.length_append]; omega

theorem hintBitPack_eq (k ω : ℕ) (h : ℕ → ℕ → ℤ) : HintBitPack k ω h =
    upTo h k ++ List.replicate (ω - (upTo h k).length) 0 ++ (List.range k).map fun i => (upTo h (i + 1)).length := rfl

/-- how many positions there are -/
theorem upTo_length {f : ℕ → ℕ → ℤ} (k : ℕ) (hf : ∀ i n, f i n = 0 ∨ f i n = 1) :
    ((upTo f k).length : ℤ) = ∑ i ∈ range k, ∑ n ∈ range 256, f i n := by
  have row (i m : ℕ) : ((ones f i m).length : ℤ) = ∑ n ∈ range m, f i n := by
    induction m with
    | zero => simp [ones]
    | succ m ih =>
      rw [ones_succ, List.length_append, Nat.cast_add, ih, sum_range_succ]
      rcases hf i m with h | h <;> simp [h]
  induction k with
  | zero => simp [upTo]
  | succ k ih => rw [upTo_succ, List.length_append, Nat.cast_add, ih, row, sum_range_succ (fun i => ∑ n ∈ range 256, f i n)]

theorem getD_lt {l : List ℕ} {t : ℕ} (h : t < l.length) : l.getD t 0 = l[t] := by simp [List.getD, h]

/-- a byte of the hint: position t of row i -/
theorem getD_row (h : ℕ → ℕ → ℤ) {k ω i t : ℕ} (hi : i < k) (ht : t < (ones h i 256).length) :
    (HintBitPack k ω h).getD ((upTo h i).length + t) 0 = (ones h i 256).getD t 0 := by
  obtain ⟨d, rfl⟩ : ∃ d, k = i + 1 + d := ⟨k - i - 1, by omega⟩
  obtain ⟨r, hr⟩ : ∃ r, upTo h (i + 1 + d) = upTo h i ++ (ones h i 256 ++ r) := by
    unfold upTo
    rw [List.range_add, List.flatMap_append, List.range_succ, List.flatMap_append]
    exact ⟨(List.map (fun x => i + 1 + x) (List.range d)).flatMap fun i => ones h i 256, by simp⟩
  rw [hintBitPack_eq, hr]
  simp only [List.append_assoc, List.getD_eq_getElem?_getD]
  rw [List.getElem?_append_right (by omega), Nat.add_sub_cancel_left, List.getElem?_append_left ht]

theorem getD_count (h : ℕ → ℕ → ℤ) {k ω i : ℕ} (hi : i < k) (hω : (upTo h k).length ≤ ω) :
    (HintBitPack k ω h).getD (ω + i) 0 = (upTo h (i + 1)).length := by
  rw [hintBitPack_eq, List.getD_eq_getElem?_getD, List.getElem?_append_right (by simp; omega)]
  simp only [List.length_append, List.length_replicate, Nat.add_sub_cancel' hω, Nat.add_sub_cancel_left]
  simp [hi]

theorem cut_pack (h : ℕ → ℕ → ℤ) {k ω i : ℕ} (hi : i ≤ k) (hω : (upTo h k).length ≤ ω) :
    cut ω (HintBitPack k ω h) i = (upTo h i).length := by
  unfold cut
  split
  · subst i; simp [upTo]
  · rw [getD_count h (by omega) hω, show i - 1 + 1 = i by omega]

/-- `HintBitUnpack` accepts what `HintBitPack` writes … -/
theorem hintOk_pack (h : ℕ → ℕ → ℤ) {k ω : ℕ} (hω : (upTo h k).length ≤ ω) : HintOk k ω (HintBitPack k ω h) := by
  refine ⟨fun i hi => ?_, fun j h2 h1 => ?_⟩
  · rw [cut_pack h (by omega) hω, cut_pack h (by omega) hω, upTo_succ, List.length_append]
    have := upTo_le h (show i + 1 ≤ k by omega)
    rw [upTo_succ, List.length_append] at this
    refine ⟨by omega, by omega, fun j h2 h1 => ?_⟩
    obtain ⟨t, rfl⟩ : ∃ t, j = (upTo h i).length + (t + 1) := ⟨j - (upTo h i).length - 1, by omega⟩
    rw [show (upTo h i).length + (t + 1) - 1 = (upTo h i).length + t by omega, getD_row h hi (by omega), getD_row h hi (by omega)]
    have s : (ones h i 256).Pairwise (· < ·) := List.pairwise_lt_range.filter _
    have a1 : t < (ones h i 256).length := by omega
    have a2 : t + 1 < (ones h i 256).length := by omega
    rw [getD_lt a1, getD_lt a2]
    exact List.pairwise_iff_getElem.mp s t (t+1) a1 a2 (by omega)
  · rw [cut_pack h (le_refl _) hω] at h1
    rw [hintBitPack_eq, List.getD_eq_getElem?_getD, List.getElem?_append_left (by simp; omega), List.getElem?_append_right h1]
    simp [List.getElem?_replicate]; split <;> rfl

/-- … and gives the hint back -/
theorem hint_pack (h : ℕ → ℕ → ℤ) {k ω : ℕ} (hω : (upTo h k).length ≤ ω) {i : ℕ} (hi : i < k) (n : ℕ) (hn : n < 256) (h01 : h i n = 0 ∨ h i n = 1) :
    hint ω (HintBitPack k ω h) i n = h i n := by
  have e : Listed (HintBitPack k ω h) (cut ω (HintBitPack k ω h) i) (cut ω (HintBitPack k ω h) (i+1)) n ↔ h i n ≠ 0 := by
    rw [cut_pack h (by omega) hω, cut_pack h (by omega) hω, upTo_succ, List.length_append]
    have m : n ∈ ones h i 256 ↔ h i n ≠ 0 := by simp [ones, hn]
    rw [← m]
    constructor
    · rintro ⟨j, h2, h1, h3⟩
      obtain ⟨t, rfl⟩ : ∃ t, j = (upTo h i).length + t := ⟨j - (upTo h i).length, by omega⟩
      rw [getD_row h hi (by omega), getD_lt (by omega)] at h3
      exact h3 ▸ List.getElem_mem _
    · intro hm
      obtain ⟨t, ht, e⟩ := List.getElem_of_mem hm
      exact ⟨(upTo h i).length + t, by omega, by omega, by rw [getD_row h hi ht, getD_lt ht, e]⟩
  unfold hint
  rcases h01 with h0 | h0
  · rw [ite_eq_right (fun h' => e.mp h' h0), h0]
  · rw [ite_eq_left (e.mpr (by rw [h0]; norm_num)), h0]

/-! ## One encoding for each hint -/

section
variable {k ω : ℕ} {y : List ℕ}

/-- two lists of one length with the same entries -/
theorem ext_getD {l l' : List ℕ} (hl : l.length = l'.length) (h : ∀ j < l.length, l.getD j 0 = l'.getD j 0) : l = l' := by
  refine List.ext_getElem hl fun j h1 h2 => ?_
  have := h j h1
  rwa [getD_lt h1, getD_lt h2] at this

/-- a list of numbers below N that grows is what stays of 0, …, N − 1 when only its members are kept -/
theorem filter_mem_range {S : List ℕ} {N : ℕ} (hs : S.Pairwise (· < ·)) (hN : ∀ x ∈ S, x < N) :
    (List.range N).filter (fun n => decide (n ∈ S)) = S :=
  List.Pairwise.eq_of_mem_iff (List.pairwise_lt_range.filter _) hs fun a => by
    simp only [List.mem_filter, List.mem_range, decide_eq_true_eq]; exact ⟨fun h => h.2, fun h => ⟨hN a h, h⟩⟩

/-- the positions of row i, as the bytes list them -/
def listed (ω : ℕ) (y : List ℕ) (i : ℕ) : List ℕ := (List.range (cut ω y (i+1) - cut ω y i)).map fun t => y.getD (cut ω y i + t) 0

/-- the positions that `hint` reads from row i are the listed ones, in their order: the checks of Algorithm 21 make them grow -/
theorem ones_hint (hb : Bytes y) (hl : y.length = ω + k) (hy : HintOk k ω y) {i : ℕ} (hi : i < k) : ones (hint ω y) i 256 = listed ω y i := by
  obtain ⟨h1, h2, h3⟩ := hy.1 i hi
  have grow : ∀ d s, cut ω y i ≤ s → s + d + 1 < cut ω y (i+1) → y.getD s 0 < y.getD (s + d + 1) 0 := by
    intro d
    induction d with
    | zero => intro s a b; exact h3 (s + 1) b (by omega)
    | succ d ih => intro s a b; exact (ih s a (by omega)).trans (h3 (s + d + 1 + 1) b (by omega))
  have sorted : (listed ω y i).Pairwise (· < ·) := by
    refine List.pairwise_iff_getElem.mpr fun s t hs ht hst => ?_
    simp only [listed, List.length_map, List.length_range] at hs ht
    simp only [listed, List.getElem_map, List.getElem_range]
    obtain ⟨d, rfl⟩ : ∃ d, t = s + d + 1 := ⟨t - s - 1, by omega⟩
    have := grow d (cut ω y i + s) (by omega) (by omega)
    rwa [show cut ω y i + s + d + 1 = cut ω y i + (s + d + 1) by omega] at this
  have small : ∀ x ∈ listed ω y i, x < 256 := by
    intro x hx
    obtain ⟨t, ht, rfl⟩ := List.mem_map.mp hx
    rw [List.mem_range] at ht
    rw [getD_lt (show cut ω y i + t < y.length by omega)]; exact hb _ (List.getElem_mem _)
  have mem (n : ℕ) : Listed y (cut ω y i) (cut ω y (i+1)) n ↔ n ∈ listed ω y i := by
    unfold Listed listed
    rw [List.mem_map]
    constructor
    · rintro ⟨j, a, b, rfl⟩
      exact ⟨j - cut ω y i, List.mem_range.mpr (by omega), by rw [show cut ω y i + (j - cut ω y i) = j by omega]⟩
    · rintro ⟨t, ht, rfl⟩
      rw [List.mem_range] at ht
      exact ⟨cut ω y i + t, by omega, by omega, rfl⟩
  rw [← filter_mem_range sorted small]
  unfold ones
  refine List.filter_congr fun n _ => ?_
  unfold hint
  by_cases c : Listed y (cut ω y i) (cut ω y (i+1)) n
  · rw [ite_eq_left c]; simp [(mem n).mp c]
  · rw [ite_eq_right c]; simpa using fun h => c ((mem n).mpr h)

/-- so many positions stand before row i -/
theorem upTo_hint (hb : Bytes y) (hl : y.length = ω + k) (hy : HintOk k ω y) {i : ℕ} (hi : i ≤ k) : (upTo (hint ω y) i).length = cut ω y i := by
  induction i with
  | zero => simp [upTo, cut]
  | succ i ih =>
    have := (hy.1 i (by omega)).1
    rw [upTo_succ, List.length_append, ih (by omega), ones_hint hb hl hy (by omega)]
    simp only [listed, List.length_map, List.length_range]; omega

/-- **Encoding a hint undoes decoding**: ω + k bytes that Algorithm 21 accepts are what Algorithm 20 writes for the hint that it reads from them -/
theorem hintBitPack_unpack (hb : Bytes y) (hl : y.length = ω + k) (hy : HintOk k ω y) : HintBitPack k ω (hint ω y) = y := by
  have up {i : ℕ} (hi : i ≤ k) := upTo_hint hb hl hy hi
  have top : cut ω y k ≤ ω := by
    rcases Nat.eq_zero_or_pos k with rfl | h
    · simp [cut]
    · have := (hy.1 (k - 1) (by omega)).2.1; rwa [show k - 1 + 1 = k by omega] at this
  have hω : (upTo (hint ω y) k).length ≤ ω := by rw [up (le_refl k)]; exact top
  have len : (HintBitPack k ω (hint ω y)).length = ω + k := by
    rw [hintBitPack_eq]; simp only [List.length_append, List.length_replicate, List.length_map, List.length_range]; omega
  refine ext_getD (len.trans hl.symm) fun j hj => ?_
  rw [len] at hj
  by_cases c : ω ≤ j
  · obtain ⟨i, rfl⟩ : ∃ i, j = ω + i := ⟨j - ω, by omega⟩
    rw [getD_count _ (by omega) hω, up (by omega)]
    simp [cut]
  by_cases c' : cut ω y k ≤ j
  · rw [hy.2 j (by omega) c', hintBitPack_eq, List.getD_eq_getElem?_getD, List.getElem?_append_left (by simp; omega),
      List.getElem?_append_right (by rw [up (le_refl k)]; exact c')]
    simp [List.getElem?_replicate]; split <;> rfl
  have rows : ∀ i ≤ k, ∀ j < cut ω y i, (HintBitPack k ω (hint ω y)).getD j 0 = y.getD j 0 := by
    intro i
    induction i with
    | zero => intro _ j hj; simp [cut] at hj
    | succ i ih =>
      intro hi j hj
      by_cases d : j < cut ω y i
      · exact ih (by omega) j d
      obtain ⟨t, rfl⟩ : ∃ t, j = cut ω y i + t := ⟨j - cut ω y i, by omega⟩
      have e := ones_hint hb hl hy (show i < k by omega)
      have ht : t < (listed ω y i).length := by simp only [listed, List.length_map, List.length_range]; omega
      have := getD_row (hint ω y) (ω := ω) (show i < k by omega) (t := t) (by rw [e]; exact ht)
      rw [up (by omega), e] at this
      rw [this, getD_lt ht]
      simp only [listed, List.getElem_map, List.getElem_range]
  exact rows k (le_refl k) j (by omega)
end

/-! ## One round of Algorithm 7 -/

/-- step 26 of Algorithm 7: the hint -/
def signHint (p : Params) (w : ℕ → ℕ → Zq) (s2 t0 : ℕ → ℕ → ℤ) (c : ℕ → ℤ) (i n : ℕ) : ℤ :=
  MakeHint p.γ2 (-times c t0 i n).val (w i n - times c s2 i n + times c t0 i n).val

/-- steps 17 to 33 of Algorithm 7 for a given challenge c, with one check after the other -/
def reply (p : Params) (y : ℕ → ℕ → ℤ) (w : ℕ → ℕ → Zq) (s1 s2 t0 : ℕ → ℕ → ℤ) (c' : List ℕ) (c : ℕ → ℤ) : Option (List ℕ) :=
  let z i n : Zq := y i n + times c s1 i n
  let h := signHint p w s2 t0 c
  if ¬ Below p.l (fun i n => (z i n).val) (p.γ1 - p.β) then none else
  if ¬ Below p.k (fun i n => LowBits p.γ2 (w i n - times c s2 i n).val) (p.γ2 - p.β) then none else
  if ¬ Below p.k (fun i n => (times c t0 i n).val) p.γ2 then none else
  if ¬ ∑ i ∈ range p.k, ∑ n ∈ range 256, h i n ≤ p.ω then none else
  some (sigEncode p c' (fun i n => modpm (z i n).val q) h)

theorem signHint_01 (p : Params) (w : ℕ → ℕ → Zq) (s2 t0 : ℕ → ℕ → ℤ) (c : ℕ → ℤ) (i n : ℕ) : signHint p w s2 t0 c i n = 0 ∨ signHint p w s2 t0 c i n = 1 := by
  unfold signHint MakeHint; split <;> simp

/-- w = A·y -/
def commit (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (y : ℕ → ℕ → ℤ) (i : ℕ) : ℕ → Zq :=
  invNTT fun m => ∑ j ∈ range p.l, (A i j m : Zq) * NTT (fun n => y j n) m

theorem attempt_eq (p : Params) (H : List ℕ → ℕ → ℕ) (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 t0 : ℕ → ℕ → ℤ) (μ ρ : List ℕ) (κ : ℕ) :
    let y := ExpandMask p H ρ κ
    let c' := first p.lam4 (H (μ ++ w1Encode p fun i n => HighBits p.γ2 (commit p A y i n).val))
    Attempt p H A s1 s2 t0 μ ρ κ = (do let c ← SampleInBall p.τ (H c'); pure (reply p y (commit p A y) s1 s2 t0 c' c)) := by
  intro y c'
  unfold Attempt
  have two {P Q : Prop} [Decidable P] [Decidable Q] (a b : Run (Option (List ℕ))) :
      (if ¬ (P ∧ Q) then a else b) = if ¬ P then a else if ¬ Q then a else b := by by_cases P <;> by_cases Q <;> simp [*]
  refine congrArg (Bind.bind _) (funext fun c => ?_)
  unfold reply
  simp only [apply_ite (pure : Option (List ℕ) → Run (Option (List ℕ))), two]
  rfl

theorem sigEncode_congr {p : Params} {c : List ℕ} {z z' h : ℕ → ℕ → ℤ} (e : ∀ i < p.l, ∀ n < 256, z i n = z' i n) :
    sigEncode p c z h = sigEncode p c z' h := by
  unfold sigEncode
  rw [rows_congr fun i hi => bitPack_congr (e i hi)]

theorem mono_attempt (p : Params) (H : List ℕ → ℕ → ℕ) (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 t0 : ℕ → ℕ → ℤ) (μ ρ : List ℕ) (κ : ℕ) :
    (Attempt p H A s1 s2 t0 μ ρ κ).Mono := by
  rw [attempt_eq]; exact Run.mono_bind (mono_sampleInBall _ _) fun _ => Run.mono_pure _

/-- one round of `Sign_internal`, with its two results as one value -/
def after (a κ l : ℕ) : Option (List ℕ) → (ℕ × ℕ) ⊕ Option (List ℕ)
  | some σ => .inr (some σ)
  | none => .inl (a + 1, κ + l)

theorem sign_internal_eq (p : Params) (H G : List ℕ → ℕ → ℕ) (limit : ℕ) (sk M rnd : List ℕ) :
    Sign_internal p H G limit sk M rnd = (do
      let A ← ExpandA p G (skRho sk)
      let μ := first 64 (H (skTr sk ++ M))
      Run.loop (fun x : ℕ × ℕ => if x.1 = limit then pure (.inr none) else
        Attempt p H A (skDecodeS1 p sk) (skDecodeS2 p sk) (skDecodeT0 p sk) μ (first 64 (H (skK sk ++ rnd ++ μ))) x.2 >>=
          fun o => pure (after x.1 x.2 p.l o)) (0, 0)) := by
  unfold Sign_internal
  exact congrArg (Bind.bind _) (funext fun A => congrArg (fun f => Run.loop f (0, 0)) (funext fun ⟨a, κ⟩ =>
    ite_congr rfl (fun _ => rfl) fun _ => congrArg (Bind.bind _) (funext fun o => by cases o <;> rfl)))

/-! ## Signatures verify -/

/-- the three parts of an encoded signature -/
theorem sig_decode_encode (hp : p.Approved) {c : List ℕ} (hc : c.length = p.lam4) {z : ℕ → ℕ → ℤ} (h : ℕ → ℕ → ℤ)
    (hz : ∀ i < p.l, ∀ n < 256, -p.γ1 < z i n ∧ z i n ≤ p.γ1) :
    sigC p (sigEncode p c z h) = c ∧ (∀ i < p.l, ∀ n < 256, sigZ p (sigEncode p c z h) i n = z i n) ∧
      sigY p (sigEncode p c z h) = HintBitPack p.k p.ω h := by
  have nγ := hp.bounds.γ1
  have hl : ∀ i, (BitPack (zbits p) p.γ1 (z i)).length = 32 * zbits p := fun i => length_pack _ _
  refine ⟨?_, fun i hi n hn => ?_, ?_⟩
  · unfold sigC sigEncode; rw [List.append_assoc]; exact List.take_left' hc
  · unfold sigZ sigEncode
    rw [← hc, part_rows hl c _ hi, bitUnpack_pack (fun n hn => ?_) n hn]
    have := hz i hi n hn
    rcases nγ with ⟨a, b⟩ | ⟨a, b⟩ <;> rw [a] at this ⊢ <;> rw [b] <;> norm_num <;> omega
  · unfold sigY sigEncode
    exact List.drop_left' (by rw [List.length_append, hc, length_rows hl])

/-- the product as the algorithms compute it, and as a product of polynomials -/
theorem times_eq (c : ℕ → ℤ) (s : ℕ → ℕ → ℤ) (i n : ℕ) (hn : n < 256) : times c s i n = mul (fun n => c n) (fun n => s i n) n :=
  (eq_invNTT (fun m _ => NTT_mul _ _ m) n hn).symm

/-- β = τ·η bounds the coefficients of c·s, for c from the sampler and s with coefficients in [−η, η] -/
theorem product_small {τ η : ℕ} {c s : ℕ → ℤ} (hc : InBall τ c) (hs : ∀ n < 256, |s n| ≤ η) (hb : (τ : ℤ) * η ≤ 4190208)
    (n : ℕ) (hn : n < 256) : |srep (mul (fun n => c n) (fun n => s n) n)| ≤ τ * η := by
  let I : ℤ := ∑ i ∈ range 256, if i ≤ n then c i * s (n - i) else -(c i * s (256 + n - i))
  have e : mul (fun n => (c n : Zq)) (fun n => (s n : Zq)) n = (I : Zq) := by
    unfold mul
    rw [Int.cast_sum]
    exact sum_congr rfl fun i _ => by split <;> push_cast <;> rfl
  have b : |I| ≤ τ * η := by
    refine (abs_sum_le_sum_abs _ _).trans ?_
    rw [← hc.2, sum_mul]
    refine sum_le_sum fun i hi => ?_
    have hi := mem_range.mp hi
    split
    · rw [abs_mul]; exact mul_le_mul_of_nonneg_left (hs _ (by omega)) (abs_nonneg _)
    · rw [abs_neg, abs_mul]; exact mul_le_mul_of_nonneg_left (hs _ (by omega)) (abs_nonneg _)
  rw [e, srep_small (b.trans hb)]
  exact b

theorem low_small {g : ℤ} (hg : 0 < g ∧ g ≤ 4190208) (r : ℤ) : |LowBits g r| ≤ g := by
  unfold LowBits Decompose modpm
  simp only
  have h1 := Int.emod_nonneg (r % q) (b := 2*g) (by omega)
  have h2 := Int.emod_lt_of_pos (r % q) (b := 2*g) (by omega)
  generalize r % q % (2*g) = v at h1 h2 ⊢
  generalize r % q = u
  rw [abs_le]
  split <;> split <;> simp only <;> constructor <;> omega

theorem power2round_sum {t : ℤ} (h : 0 ≤ t ∧ t < q) : (Power2Round t).1 * 2^13 + (Power2Round t).2 = t := by
  unfold Power2Round modpm
  simp only
  rw [Int.emod_eq_of_lt h.1 h.2]
  norm_num
  split <;> omega

theorem commit_eq (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (y : ℕ → ℕ → ℤ) (i n : ℕ) (hn : n < 256) :
    commit p A y i n = ∑ j ∈ range p.l, mul (invNTT fun m => A i j m) (fun n => y j n) n :=
  (eq_invNTT (f := fun n => ∑ j ∈ range p.l, mul (invNTT fun m => A i j m) (fun n => y j n) n) (fun m hm =>
    (NTT_sum _ m).trans (sum_congr rfl fun j _ => by rw [NTT_mul, NTT_invNTT _ m hm])) n hn).symm

/-- what one round returns, when the key's parts agree, passes verification -/
theorem reply_verifies (hp : p.Approved) {A : ℕ → ℕ → ℕ → ℤ} {sk : List ℕ} (hl : (skRho sk).length = 32) (hR : InRange p sk)
    (ha : ∀ i < p.k, ∀ n < 256, skDecodeT0 p sk i n = skT0 p A sk i n) (Hc : List ℕ → List ℕ) (μ : List ℕ) {y : ℕ → ℕ → ℤ}
    {c : ℕ → ℤ} (hc : InBall p.τ c) (hH : ∀ m, (Hc m).length = p.lam4)
    {σ : List ℕ} (h : reply p y (commit p A y) (skDecodeS1 p sk) (skDecodeS2 p sk) (skDecodeT0 p sk)
      (Hc (μ ++ w1Encode p fun i n => HighBits p.γ2 (commit p A y i n).val)) c = some σ) :
    sigC p σ = Hc (μ ++ w1Encode p fun i n => HighBits p.γ2 (commit p A y i n).val) ∧
      Verify p Hc (fun i j m => A i j m) c (skPublic p A sk) μ σ := by
  obtain ⟨nk, nl, _, _, nτ, nβ, _, nγ, nγ2⟩ := hp.bounds
  have hβ : p.β = p.τ * p.η := by rcases hp with rfl | rfl | rfl <;> decide
  unfold reply at h
  simp only [ite_eq_iff, reduceCtorEq, and_false, false_or, not_not, Option.some.injEq] at h
  obtain ⟨z1, r1, t1, o1, h⟩ := h
  have f01 := signHint_01 p (commit p A y) (skDecodeS2 p sk) (skDecodeT0 p sk) c
  generalize hf : signHint p (commit p A y) (skDecodeS2 p sk) (skDecodeT0 p sk) c = f at h o1 f01
  have hω : (upTo f p.k).length ≤ p.ω := by rw [← upTo_length p.k f01] at o1; exact_mod_cast o1
  have zr : ∀ i < p.l, ∀ n < 256, |srep ((y i n : Zq) + times c (skDecodeS1 p sk) i n)| < p.γ1 - p.β := z1
  obtain ⟨d1, d2, d3⟩ := sig_decode_encode hp (hH (μ ++ w1Encode p fun i n => HighBits p.γ2 (commit p A y i n).val)) f
    (z := fun i n => srep ((y i n : Zq) + times c (skDecodeS1 p sk) i n)) fun i hi n hn => by
      have := zr i hi n hn
      generalize srep _ = v at this ⊢
      have := abs_lt.mp this
      constructor <;> omega
  have h : sigEncode p (Hc (μ ++ w1Encode p fun i n => HighBits p.γ2 (commit p A y i n).val))
    (fun i n => srep ((y i n : Zq) + times c (skDecodeS1 p sk) i n)) f = σ := h
  rw [h] at d1 d2 d3
  refine ⟨d1, honest_accepts hp (a := fun i j => invNTT fun m => A i j m) (y := fun j n => y j n) (s1 := fun j n => skDecodeS1 p sk j n)
    (s2 := fun i n => skDecodeS2 p sk i n) (t0 := fun i n => skDecodeT0 p sk i n)
    (w := fun i n => ∑ j ∈ range p.l, mul (invNTT fun m => A i j m) (fun n => y j n) n) ?_⟩
  constructor
  · exact fun i _ j _ m hm => (NTT_invNTT (fun m => (A i j m : Zq)) m hm).symm
  · intro i hi n hn
    have ht := fun i (_ : i < p.k) n (_ : n < 256) => t1_range (p := p) (A := A) (s1 := skDecodeS1 p sk) (s2 := skDecodeS2 p sk) i n
    have e : pkT1 (skPublic p A sk) i n = skT1 p A sk i n := by
      unfold skPublic
      exact (pk_decode_encode (p := p) hl (t1 := skT1 p A sk) fun i hi n hn => by have := ht i hi n hn; unfold skT1; omega).2 i hi n hn
    rw [e, ha i hi n hn]
    have hk := power2round_sum (keyT_range (p := p) (A := A) (s1 := skDecodeS1 p sk) (s2 := skDecodeS2 p sk) i n)
    show _ = ((keyT1 p A (skDecodeS1 p sk) (skDecodeS2 p sk) i n : ℤ) : Zq) * 2^13 + ((keyT0 p A (skDecodeS1 p sk) (skDecodeS2 p sk) i n : ℤ) : Zq)
    unfold keyT1 keyT0
    rw [← commit_eq p A (skDecodeS1 p sk) i n hn]
    refine Eq.trans ?_ (Eq.trans (congrArg (fun t : ℤ => (t : Zq)) hk).symm (by push_cast; norm_num))
    unfold keyT commit
    exact (by exact_mod_cast (ZMod.natCast_zmod_val _).symm)
  · exact fun _ _ => rfl
  · rw [d1]; exact congrArg (fun m => Hc (μ ++ m)) (w1Encode_congr fun i _ n hn => by rw [commit_eq p A y i n hn])
  · intro j hj n hn
    rw [d2 j hj n hn, srep_cast, times_eq _ _ _ _ hn]
  · rw [d3]; exact hintOk_pack f hω
  · intro i hi n hn
    rw [d3, hint_pack f hω hi n hn (f01 i n), ← hf, signHint, times_eq _ _ _ _ hn, times_eq _ _ _ _ hn, commit_eq p A y i n hn]
    generalize mul (fun n => (c n : Zq)) (fun n => (skDecodeT0 p sk i n : Zq)) n = x
    generalize _ + x = u
    unfold MakeHint
    rw [high_congr (a := (u.val : ℤ) + ((-x).val : ℕ)) (b := u.val + -srep x) ?_]
    have hx := zval (-srep x)
    rw [Int.cast_neg, srep_cast] at hx
    rw [hx, Int.add_emod_emod]
  · intro i hi n hn
    rw [hβ]; exact product_small hc (hR.2 i hi) (by rw [← hβ]; omega) n hn
  · intro j hj n hn
    rw [d2 j hj n hn]; exact zr j hj n hn
  · intro i hi n hn
    have := r1 i hi n hn
    beta_reduce at this
    rw [modpm_small ((low_small ⟨by omega, by omega⟩ _).trans (by omega)), times_eq _ _ _ _ hn, commit_eq p A y i n hn] at this
    exact this
  · intro i hi n hn
    have := t1 i hi n hn
    beta_reduce at this
    rw [times_eq _ _ _ _ hn] at this
    exact this.le

theorem first_length (n : ℕ) (f : ℕ → ℕ) : (first n f).length = n := by simp [first]

/-- **Signatures verify**: what Algorithm 7 returns for a private key passes Algorithm 8 with the public key that belongs
    to it, for the same message. The secret vectors must be in range and the parts of the key must agree. -/
theorem sign_verifies (hp : p.Approved) {H G : List ℕ → ℕ → ℕ} {limit : ℕ} {sk M rnd σ : List ℕ} {A : ℕ → ℕ → ℕ → ℤ}
    (hl : 32 ≤ sk.length) (hR : InRange p sk) (hA : (ExpandA p G (skRho sk)).Returns A) (ha : Agree p H A sk)
    (h : (Sign_internal p H G limit sk M rnd).Returns (some σ)) : (Verify_internal p H G (skPublic p A sk) M σ).Returns true := by
  obtain ⟨n, h⟩ := h
  rw [sign_internal_eq] at h
  obtain ⟨A', e1, h⟩ := Run.bind_some.mp h
  obtain rfl := Run.unique (mono_expandA _ _ _) hA ⟨n, e1⟩
  have hρ : (skRho sk).length = 32 := by unfold skRho; rw [List.length_take]; omega
  have hpk : pkRho (skPublic p A sk) = skRho sk := by unfold skPublic pkRho pkEncode; exact List.take_left' hρ
  refine Run.inv_loop (fun _ => True) (fun r : Option (List ℕ) => ∀ σ, r = some σ → (Verify_internal p H G (skPublic p A sk) M σ).Returns true)
    (fun x n t _ e => ?_) trivial ⟨n, h⟩ σ rfl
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
    obtain ⟨c, e3, e2⟩ := Run.bind_some.mp e2
    have e2 := Run.pure_some.mp e2
    have nτ := hp.bounds.τ
    obtain ⟨d, hv⟩ := reply_verifies hp hρ hR ha.1 (fun m => first p.lam4 (H m)) (first 64 (H (skTr sk ++ M))) (ball (by omega) ⟨n, e3⟩)
      (fun m => first_length _ _) e2
    obtain ⟨n1, e1⟩ := hA
    refine ⟨max n1 n, ?_⟩
    unfold Verify_internal
    rw [ite_eq_right (not_not.mpr hv.1)]
    refine Run.bind_some.mpr ⟨A, by rw [hpk]; exact mono_expandA _ _ _ (le_max_left _ _) e1, Run.bind_some.mpr ⟨c, ?_, ?_⟩⟩
    · rw [d]; exact mono_sampleInBall _ _ (le_max_right _ _) e3
    · rw [← ha.2]; exact congrArg some (decide_eq_true hv)

/-- what `PrivateKeyOk` and `PublicOf` say about one matrix Â -/
theorem PrivateKeyOk.elim {H G : List ℕ → ℕ → ℕ} {sk pk : List ℕ} (h : (PrivateKeyOk p H G sk).Returns true) (hq : (PublicOf p G sk).Returns pk) :
    ∃ A, InRange p sk ∧ (ExpandA p G (skRho sk)).Returns A ∧ Agree p H A sk ∧ skPublic p A sk = pk := by
  obtain ⟨n, h⟩ := h
  unfold PrivateKeyOk at h
  split at h
  · exact absurd (Run.pure_some.mp h) (by simp)
  rename_i hR
  obtain ⟨A, e1, h⟩ := Run.bind_some.mp h
  obtain ⟨k, hq⟩ := hq
  obtain ⟨A', e2, hq⟩ := Run.bind_some.mp hq
  obtain rfl := Run.unique (mono_expandA _ _ _) ⟨n, e1⟩ ⟨k, e2⟩
  exact ⟨A, not_not.mp hR, ⟨n, e1⟩, of_decide_eq_true (Run.pure_some.mp h), Run.pure_some.mp hq⟩

section
variable (hp : p.Approved) {H G : List ℕ → ℕ → ℕ} {limit : ℕ} {sk pk M ctx rnd σ oid digest : List ℕ} (hl : 32 ≤ sk.length)
  (hk : (PrivateKeyOk p H G sk).Returns true) (hq : (PublicOf p G sk).Returns pk)
include hp hl hk hq

/-- **Algorithm 3 accepts what Algorithm 2 returns**, for a private key that passes the checks and its public key -/
theorem MLDSA_sign_verifies (h : (MLDSA_Sign p H G limit sk M ctx rnd).Returns (some σ)) : (MLDSA_Verify p H G pk M σ ctx).Returns true := by
  obtain ⟨A, hR, hA, ha, rfl⟩ := PrivateKeyOk.elim hk hq
  unfold MLDSA_Sign at h; unfold MLDSA_Verify
  split at h
  · obtain ⟨n, h⟩ := h; exact absurd (Run.pure_some.mp h) (by simp)
  · rename_i hc; rw [ite_eq_right hc]; exact sign_verifies hp hl hR hA ha h

/-- **Algorithm 5 accepts what Algorithm 4 returns** -/
theorem HashMLDSA_sign_verifies (h : (HashMLDSA_Sign p H G limit sk oid digest ctx rnd).Returns (some σ)) :
    (HashMLDSA_Verify p H G pk oid digest σ ctx).Returns true := by
  obtain ⟨A, hR, hA, ha, rfl⟩ := PrivateKeyOk.elim hk hq
  unfold HashMLDSA_Sign at h; unfold HashMLDSA_Verify
  split at h
  · obtain ⟨n, h⟩ := h; exact absurd (Run.pure_some.mp h) (by simp)
  · rename_i hc; rw [ite_eq_right hc]; exact sign_verifies hp hl hR hA ha h
end
/-! ## One encoding for each signature -/

/-- the length of a signature -/
def sigLen (p : Params) : ℕ := p.lam4 + p.l * (32 * zbits p) + (p.ω + p.k)

theorem bytes_drop {b : List ℕ} (h : Bytes b) (n : ℕ) : Bytes (b.drop n) := fun x hx => h x (List.mem_of_mem_drop hx)

/-- **Encoding a signature undoes decoding**: a string of the length of a signature whose hint Algorithm 21 accepts is what Algorithm 26 writes for
    the c̃, z and h that Algorithm 27 reads from it -/
theorem sigEncode_decode {σ : List ℕ} (hb : Bytes σ) (hl : σ.length = sigLen p) (hy : HintOk p.k p.ω (sigY p σ)) :
    sigEncode p (sigC p σ) (sigZ p σ) (hint p.ω (sigY p σ)) = σ := by
  unfold sigLen at hl
  have rows : ((List.range p.l).flatMap fun i => BitPack (zbits p) p.γ1 (sigZ p σ i)) = (σ.drop p.lam4).take (p.l * (32 * zbits p)) := by
    rw [← rows_part]
    refine rows_congr fun i hi => ?_
    have : i * (32 * zbits p) + 32 * zbits p ≤ p.l * (32 * zbits p) := by rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ hi
    exact bitPack_unpack (bytes_part hb _ _ _) (length_part (by omega))
  have pack : HintBitPack p.k p.ω (hint p.ω (sigY p σ)) = sigY p σ :=
    hintBitPack_unpack (bytes_drop hb _) (by unfold sigY; rw [List.length_drop]; omega) hy
  unfold sigEncode
  rw [rows, pack]
  unfold sigC sigY
  rw [← List.take_add, List.take_append_drop]

theorem hintBitPack_congr {k ω : ℕ} {h h' : ℕ → ℕ → ℤ} (e : ∀ i < k, ∀ n < 256, h i n = h' i n) : HintBitPack k ω h = HintBitPack k ω h' := by
  have up : ∀ i ≤ k, upTo h i = upTo h' i := fun i hi => rows_congr fun j hj => List.filter_congr fun n hn => by
    rw [e j (by omega) n (List.mem_range.mp hn)]
  rw [hintBitPack_eq, hintBitPack_eq, up k (le_refl k)]
  congr 1
  exact List.map_congr_left fun i hi => by rw [up (i+1) (by have := List.mem_range.mp hi; omega)]

/-- two strings that are the encodings of what they decode to, with the same c̃, z and h, are one string -/
theorem encoded_unique {σ σ' : List ℕ} (e : sigEncode p (sigC p σ) (sigZ p σ) (hint p.ω (sigY p σ)) = σ)
    (e' : sigEncode p (sigC p σ') (sigZ p σ') (hint p.ω (sigY p σ')) = σ') (c : sigC p σ = sigC p σ')
    (z : ∀ i < p.l, ∀ n < 256, sigZ p σ i n = sigZ p σ' i n) (h : ∀ i < p.k, ∀ n < 256, hint p.ω (sigY p σ) i n = hint p.ω (sigY p σ') i n) :
    σ = σ' := by
  rw [← e, ← e', c, sigEncode_congr z]; unfold sigEncode; rw [hintBitPack_congr h]

/-- a signature that Algorithm 8 accepts has a hint that Algorithm 21 accepts -/
theorem verify_hintOk {pk M σ : List ℕ} (h : (Verify_internal p H G pk M σ).Returns true) : HintOk p.k p.ω (sigY p σ) := by
  by_contra c
  obtain ⟨n, e⟩ := h
  unfold Verify_internal at e
  rw [ite_eq_left c] at e
  exact absurd (Run.pure_some.mp e) (by simp)

/-- **What Algorithm 3 accepts is the one encoding of its c̃, z and h** -/
theorem MLDSA_verify_encoded {pk M σ ctx : List ℕ} (hb : Bytes σ) (hl : σ.length = sigLen p) (h : (MLDSA_Verify p H G pk M σ ctx).Returns true) :
    sigEncode p (sigC p σ) (sigZ p σ) (hint p.ω (sigY p σ)) = σ := by
  obtain ⟨n, e⟩ := h
  unfold MLDSA_Verify at e
  split at e
  · exact absurd (Run.pure_some.mp e) (by simp)
  · exact sigEncode_decode hb hl (verify_hintOk ⟨n, e⟩)

/-- … and so is what Algorithm 5 accepts -/
theorem HashMLDSA_verify_encoded {pk oid digest σ ctx : List ℕ} (hb : Bytes σ) (hl : σ.length = sigLen p)
    (h : (HashMLDSA_Verify p H G pk oid digest σ ctx).Returns true) : sigEncode p (sigC p σ) (sigZ p σ) (hint p.ω (sigY p σ)) = σ := by
  obtain ⟨n, e⟩ := h
  unfold HashMLDSA_Verify at e
  split at e
  · exact absurd (Run.pure_some.mp e) (by simp)
  · exact sigEncode_decode hb hl (verify_hintOk ⟨n, e⟩)
end Spec
