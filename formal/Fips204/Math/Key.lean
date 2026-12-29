module
public import Fips204.Math.Bits
/-!
# Encoding and decoding keys

Decoding undoes encoding (`pk_decode_encode`, `sk_decode_encode`), and encoding undoes decoding (`pkEncode_decode`,
`skEncode_decode`), for keys of the right length.
-/
@[expose] public section
namespace Spec
open Finset

theorem num_lt : ∀ (b : List ℕ), Bytes b → num b < 2^(8 * b.length)
  | [], _ => by simp [num]
  | x :: t, h => by
    have h1 := h x (by simp)
    have h2 := num_lt t fun y hy => h y (by simp [hy])
    simp only [num, List.foldr_cons, List.length_cons] at h2 ⊢
    rw [Nat.mul_succ, pow_add, show (2:ℕ)^8 = 256 by norm_num]
    omega

/-- cutting a number into groups of c bits and putting them together again -/
theorem groups_field (X c n : ℕ) : groups c (fun i => X / 2^(c*i) % 2^c) n = X % 2^(c*n) := by
  induction n with
  | zero => simp [groups, Nat.mod_one]
  | succ n ih => rw [groups_succ, ih, Nat.mul_succ c, pow_add, Nat.mod_mul]

/-- **Packing undoes unpacking** -/
theorem pack_field {c : ℕ} {b : List ℕ} (hb : Bytes b) (hl : b.length = 32*c) : pack c (field c b) = b := by
  refine (eq_pack hl fun j _ => ?_).symm
  have := num_lt b hb
  rw [hl, show 8 * (32*c) = c * 256 by ring] at this
  rw [show groups c (field c b) 256 = num b by unfold field; rw [groups_field, Nat.mod_eq_of_lt this], num_byte b hb]

theorem length_pack (c : ℕ) (f : ℕ → ℕ) : (pack c f).length = 32*c := by simp [pack]
theorem bytes_pack (c : ℕ) (f : ℕ → ℕ) : Bytes (pack c f) := by
  intro x hx; simp only [pack, List.mem_map] at hx; obtain ⟨_, _, rfl⟩ := hx; omega

theorem bitPack_congr {c : ℕ} {b : ℤ} {f g : ℕ → ℤ} (h : ∀ i < 256, f i = g i) : BitPack c b f = BitPack c b g :=
  pack_congr fun i hi => by rw [h i hi]
theorem bitPack_unpack {c : ℕ} {b : ℤ} {v : List ℕ} (hv : Bytes v) (hl : v.length = 32*c) :
    BitPack c b (BitUnpack c b v) = v := by
  unfold BitPack BitUnpack
  exact (pack_congr fun i _ => by simp).trans (pack_field hv hl)
theorem bitUnpack_pack {c : ℕ} {b : ℤ} {w : ℕ → ℤ} (hw : ∀ i < 256, 0 ≤ b - w i ∧ b - w i < 2^c) (i : ℕ) (hi : i < 256) :
    BitUnpack c b (BitPack c b w) i = w i := by
  unfold BitPack BitUnpack
  rw [field_pack (fun i hi => ?_) i hi]
  · have := (hw i hi).1; omega
  · have := hw i hi; have e : ((2^c : ℕ) : ℤ) = 2^c := by push_cast; rfl
    omega

/-! ## Blocks of equal length -/

theorem length_rows {f : ℕ → List ℕ} {n : ℕ} (h : ∀ i, (f i).length = n) (k : ℕ) :
    ((List.range k).flatMap f).length = k * n := by
  induction k with
  | zero => simp
  | succ k ih => rw [List.range_succ, List.flatMap_append, List.length_append, ih]; simp [h]; ring

/-- block i of a row of blocks -/
theorem part_rows {f : ℕ → List ℕ} {n : ℕ} (h : ∀ i, (f i).length = n) (a z : List ℕ) {k i : ℕ} (hi : i < k) :
    part a.length n i (a ++ (List.range k).flatMap f ++ z) = f i := by
  obtain ⟨d, rfl⟩ : ∃ d, k = i + (d + 1) := ⟨k - i - 1, by omega⟩
  rw [List.range_add, List.flatMap_append, List.range_succ_eq_map]
  unfold part
  have hl := length_rows h i
  have e : a ++ ((List.range i).flatMap f ++ (List.map (i + ·) (0 :: List.map Nat.succ (List.range d))).flatMap f) ++ z =
      (a ++ (List.range i).flatMap f) ++ (f i ++ ((List.map (i + ·) (List.map Nat.succ (List.range d))).flatMap f ++ z)) := by
    simp
  rw [e, List.drop_left' (by rw [List.length_append, hl]), List.take_left' (h i)]

/-- a string is its blocks -/
theorem rows_part (b : List ℕ) (off n k : ℕ) : (List.range k).flatMap (fun i => part off n i b) = (b.drop off).take (k*n) := by
  induction k with
  | zero => simp
  | succ k ih =>
    rw [List.range_succ, List.flatMap_append, ih, Nat.succ_mul, List.take_add, List.drop_drop]
    simp [part]

theorem bytes_part {b : List ℕ} (h : Bytes b) (off n i : ℕ) : Bytes (part off n i b) := fun x hx =>
  h x (List.mem_of_mem_drop (List.mem_of_mem_take hx))
theorem length_part {b : List ℕ} {off n i : ℕ} (h : off + i*n + n ≤ b.length) : (part off n i b).length = n := by
  unfold part; rw [List.length_take, List.length_drop]; omega

/-! ## Public keys -/

variable {p : Params}

theorem length_pkEncode {ρ : List ℕ} (h : ρ.length = 32) (t1 : ℕ → ℕ → ℤ) : (pkEncode p ρ t1).length = 32 + p.k * 320 := by
  unfold pkEncode; rw [List.length_append, h, length_rows (n := 320) fun i => length_pack _ _]

theorem pkEncode_congr {ρ : List ℕ} {f g : ℕ → ℕ → ℤ} (h : ∀ i < p.k, ∀ n < 256, f i n = g i n) : pkEncode p ρ f = pkEncode p ρ g := by
  unfold pkEncode
  exact congrArg (ρ ++ ·) (rows_congr fun i hi => pack_congr fun n hn => by rw [h i hi n hn])

theorem pk_decode_encode {ρ : List ℕ} (h : ρ.length = 32) {t1 : ℕ → ℕ → ℤ} (ht : ∀ i < p.k, ∀ n < 256, 0 ≤ t1 i n ∧ t1 i n < 2^10) :
    pkRho (pkEncode p ρ t1) = ρ ∧ ∀ i < p.k, ∀ n < 256, pkT1 (pkEncode p ρ t1) i n = t1 i n := by
  constructor
  · unfold pkRho pkEncode; exact List.take_left' h
  · intro i hi n hn
    have := part_rows (f := fun i => pack 10 fun n => (t1 i n).toNat) (n := 320) (fun i => length_pack _ _) ρ [] hi
    rw [List.append_nil, h] at this
    unfold pkT1 pkEncode
    rw [this]
    unfold SimpleBitUnpack
    rw [field_pack (fun n hn => ?_) n hn]
    · have := ht i hi n hn; omega
    · have := ht i hi n hn; omega

theorem pkEncode_decode {pk : List ℕ} (hb : Bytes pk) (hl : pk.length = 32 + p.k * 320) : pkEncode p (pkRho pk) (pkT1 pk) = pk := by
  have e : (List.range p.k).flatMap (fun i => pack 10 fun n => (pkT1 pk i n).toNat) =
      (List.range p.k).flatMap (fun i => part 32 320 i pk) := by
    refine rows_congr fun i hi => ?_
    have : i * 320 + 320 ≤ p.k * 320 := by rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ hi
    exact (pack_congr fun n _ => by simp [pkT1, SimpleBitUnpack]).trans
      (pack_field (bytes_part hb _ _ _) (length_part (by omega)))
  unfold pkEncode pkRho
  rw [e, rows_part, List.take_of_length_le (l := pk.drop 32) (by rw [List.length_drop]; omega), List.take_append_drop]

/-! ## Private keys -/

/-- all that the proofs use about the three parameter sets -/
structure Params.Bounds (p : Params) : Prop where
  k : 1 ≤ p.k ∧ p.k ≤ 8
  l : 1 ≤ p.l ∧ p.l ≤ 7
  lam4 : p.lam4 ≤ 64
  ω : p.ω ≤ 80
  τ : 1 ≤ p.τ ∧ p.τ ≤ 60
  β : 0 ≤ p.β ∧ p.β ≤ 196
  η : p.η = 2 ∧ sbits p = 3 ∨ p.η = 4 ∧ sbits p = 4
  γ1 : p.γ1 = 131072 ∧ zbits p = 18 ∨ p.γ1 = 524288 ∧ zbits p = 20
  γ2 : p.γ2 = 95232 ∧ wbits p = 6 ∨ p.γ2 = 261888 ∧ wbits p = 4

theorem Params.Approved.bounds (h : p.Approved) : p.Bounds := by
  rcases h with rfl | rfl | rfl <;> constructor <;> decide +kernel

/-- z and the entries of y, which BitUnpack takes from zbits p bits each, are in (−γ1, γ1] -/
theorem Params.Approved.z_range (h : p.Approved) (v : List ℕ) (n : ℕ) :
    -p.γ1 < BitUnpack (zbits p) p.γ1 v n ∧ BitUnpack (zbits p) p.γ1 v n ≤ p.γ1 := by
  have := bitUnpack_range (zbits p) p.γ1 v n
  rcases h.bounds.γ1 with ⟨a, b⟩ | ⟨a, b⟩ <;> rw [b] at this ⊢ <;> norm_num at this ⊢ <;> omega

/-- the length of a private key -/
def skLen (p : Params) : ℕ := offT0 p + p.k * (32 * 13)

/-- the coefficients of s1 and s2 are in [−η, η], and those of t0 in (−2^12, 2^12] -/
structure SkRange (p : Params) (s1 s2 t0 : ℕ → ℕ → ℤ) : Prop where
  s1 : ∀ i < p.l, ∀ n < 256, |s1 i n| ≤ p.η
  s2 : ∀ i < p.k, ∀ n < 256, |s2 i n| ≤ p.η
  t0 : ∀ i < p.k, ∀ n < 256, -2^12 < t0 i n ∧ t0 i n ≤ 2^12

section
variable {ρ K tr : List ℕ} (h1 : ρ.length = 32) (h2 : K.length = 32) (h3 : tr.length = 64) (s1 s2 t0 : ℕ → ℕ → ℤ)
include h1 h2 h3

theorem length_skEncode : (skEncode p ρ K tr s1 s2 t0).length = skLen p := by
  unfold skEncode skLen offT0 offS2 BitPack
  simp only [List.length_append, h1, h2, h3, length_rows fun _ => length_pack _ _]

omit h1 h2 h3 in
theorem bytes_skEncode (b1 : Bytes ρ) (b2 : Bytes K) (b3 : Bytes tr) : Bytes (skEncode p ρ K tr s1 s2 t0) := by
  intro x hx
  unfold skEncode BitPack at hx
  simp only [List.mem_append, List.mem_flatMap] at hx
  rcases hx with ((((h | h) | h) | ⟨_, _, h⟩) | ⟨_, _, h⟩) | ⟨_, _, h⟩
  · exact b1 x h
  · exact b2 x h
  · exact b3 x h
  all_goals exact bytes_pack _ _ x h

/-- **Decoding a private key undoes encoding** -/
theorem sk_decode_encode (hp : p.Approved) (hr : SkRange p s1 s2 t0) :
    let sk := skEncode p ρ K tr s1 s2 t0
    skRho sk = ρ ∧ skK sk = K ∧ skTr sk = tr ∧ (∀ i < p.l, ∀ n < 256, skDecodeS1 p sk i n = s1 i n) ∧
      (∀ i < p.k, ∀ n < 256, skDecodeS2 p sk i n = s2 i n) ∧ ∀ i < p.k, ∀ n < 256, skDecodeT0 p sk i n = t0 i n := by
  have hη := hp.bounds.η
  have small : ∀ x : ℤ, |x| ≤ p.η → 0 ≤ (p.η : ℤ) - x ∧ (p.η : ℤ) - x < 2^(sbits p) := by
    intro x hx
    rw [abs_le] at hx
    rcases hη with ⟨a, b⟩ | ⟨a, b⟩ <;> rw [a] at hx ⊢ <;> rw [b] <;> norm_num at hx ⊢ <;> omega
  have l1 : ∀ i, (BitPack (sbits p) p.η (s1 i)).length = 32 * sbits p := fun _ => length_pack _ _
  have l2 : ∀ i, (BitPack (sbits p) p.η (s2 i)).length = 32 * sbits p := fun _ => length_pack _ _
  have l3 : ∀ i, (BitPack 13 (2^12) (t0 i)).length = 32 * 13 := fun _ => length_pack _ _
  simp only
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold skRho skEncode
    simp only [List.append_assoc]; exact List.take_left' h1
  · unfold skK skEncode
    simp only [List.append_assoc]; rw [List.drop_left' h1, List.take_left' h2]
  · unfold skTr skEncode
    simp only [List.append_assoc]
    rw [← List.append_assoc, List.drop_left' (by rw [List.length_append, h1, h2]), List.take_left' h3]
  · intro i hi n hn
    unfold skDecodeS1
    have := part_rows l1 (ρ ++ K ++ tr) (((List.range p.k).flatMap fun i => BitPack (sbits p) p.η (s2 i)) ++
      (List.range p.k).flatMap fun i => BitPack 13 (2^12) (t0 i)) hi
    rw [← List.append_assoc, show (ρ ++ K ++ tr).length = 128 by simp [h1, h2, h3]] at this
    unfold skEncode; rw [this]
    exact bitUnpack_pack (fun n hn => small _ (hr.s1 i hi n hn)) n hn
  · intro i hi n hn
    unfold skDecodeS2
    have := part_rows l2 (ρ ++ K ++ tr ++ (List.range p.l).flatMap fun i => BitPack (sbits p) p.η (s1 i))
      ((List.range p.k).flatMap fun i => BitPack 13 (2^12) (t0 i)) hi
    rw [show (ρ ++ K ++ tr ++ (List.range p.l).flatMap fun i => BitPack (sbits p) p.η (s1 i)).length = offS2 p by
      rw [List.length_append, length_rows l1]; simp [h1, h2, h3, offS2]] at this
    unfold skEncode; rw [this]
    exact bitUnpack_pack (fun n hn => small _ (hr.s2 i hi n hn)) n hn
  · intro i hi n hn
    unfold skDecodeT0
    have := part_rows l3 (ρ ++ K ++ tr ++ ((List.range p.l).flatMap fun i => BitPack (sbits p) p.η (s1 i)) ++
      (List.range p.k).flatMap fun i => BitPack (sbits p) p.η (s2 i)) [] hi
    rw [List.append_nil, show (ρ ++ K ++ tr ++ ((List.range p.l).flatMap fun i => BitPack (sbits p) p.η (s1 i)) ++
      (List.range p.k).flatMap fun i => BitPack (sbits p) p.η (s2 i)).length = offT0 p by
      rw [List.length_append, List.length_append, length_rows l1, length_rows l2]; simp [h1, h2, h3, offS2, offT0]] at this
    unfold skEncode; rw [this]
    exact bitUnpack_pack (fun n hn => by have := hr.t0 i hi n hn; norm_num at this ⊢; omega) n hn
end

theorem skEncode_congr {ρ K tr : List ℕ} {s1 s1' s2 s2' t0 t0' : ℕ → ℕ → ℤ} (h1 : ∀ i < p.l, ∀ n < 256, s1 i n = s1' i n)
    (h2 : ∀ i < p.k, ∀ n < 256, s2 i n = s2' i n) (h3 : ∀ i < p.k, ∀ n < 256, t0 i n = t0' i n) :
    skEncode p ρ K tr s1 s2 t0 = skEncode p ρ K tr s1' s2' t0' := by
  unfold skEncode
  rw [rows_congr fun i hi => bitPack_congr (h1 i hi), rows_congr fun i hi => bitPack_congr (h2 i hi), rows_congr fun i hi => bitPack_congr (h3 i hi)]

/-- **Encoding a private key undoes decoding** -/
theorem skEncode_decode {sk : List ℕ} (hb : Bytes sk) (hl : sk.length = skLen p) :
    skEncode p (skRho sk) (skK sk) (skTr sk) (skDecodeS1 p sk) (skDecodeS2 p sk) (skDecodeT0 p sk) = sk := by
  have rows (off c k : ℕ) (b : ℤ) (h : off + k * (32*c) ≤ sk.length) :
      ((List.range k).flatMap fun i => BitPack c b (BitUnpack c b (part off (32*c) i sk))) = (sk.drop off).take (k * (32*c)) := by
    rw [← rows_part]
    refine rows_congr fun i hi => ?_
    have : i * (32*c) + 32*c ≤ k * (32*c) := by rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right _ hi
    exact bitPack_unpack (bytes_part hb _ _ _) (length_part (by omega))
  unfold skLen at hl
  unfold skEncode skDecodeS1 skDecodeS2 skDecodeT0 skRho skK skTr
  have e1 : offT0 p = offS2 p + p.k * (32 * sbits p) := rfl
  have e2 : offS2 p = 128 + p.l * (32 * sbits p) := rfl
  rw [rows _ _ _ _ (by omega), rows _ _ _ _ (by omega), rows _ _ _ _ (by omega)]
  have join (a b : ℕ) : sk.take a ++ (sk.drop a).take b = sk.take (a + b) := by rw [List.take_add]
  rw [join 32 32, join 64 64, join 128, ← e2, join, ← e1, join, ← hl, List.take_length]
end Spec
