import Fips204.Math.Ntt
import Mathlib.Tactic.LinearCombination
/-!
# `Spec.lean`, run on test vectors

`lake env lean --run check/SpecVectors.lean FILE`, with the FILE that `spec_vectors.py` writes; `c2sp.py` runs it for the tests of C2SP.
The definitions are far too slow to run as they stand. `KeyGen'`, `Sign'` and `Verify'` keep what is used more than once in tables, and compute the NTT
in layers; `keyGen_eq`, `sign_eq`, `verify_eq` and `external_eq` say that they are the same functions. SHAKE is written out here, so the vectors test it too.
-/
open Finset Spec

/-! ## SHAKE (FIPS 202) -/

def rc : Array UInt64 := #[0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
  0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009,
  0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002,
  0x8000000000000080, 0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001,
  0x8000000080008008]
def rotl (x : UInt64) (n : UInt64) : UInt64 := if n == 0 then x else x <<< n ||| x >>> (64 - n)
/-- Keccak-f[1600] of FIPS 202; lane (x, y) is entry x + 5y -/
def keccak (a : Array UInt64) : Array UInt64 := Id.run do
  let mut a := a
  for r in rc do
    let c := (Array.range 5).map fun x => a[x]! ^^^ a[x+5]! ^^^ a[x+10]! ^^^ a[x+15]! ^^^ a[x+20]!
    a := a.mapIdx fun i v => v ^^^ c[(i+4)%5]! ^^^ rotl c[(i+1)%5]! 1
    let mut (x, y, v) := (1, 0, a[1]!)
    for t in [0:24] do
      (x, y) := (y, (2*x+3*y)%5)
      let w := a[x+5*y]!
      a := a.set! (x+5*y) (rotl v (((t+1)*(t+2)/2%64).toUInt64))
      v := w
    let b := a
    a := b.mapIdx fun i v => v ^^^ (~~~ b[i/5*5+(i+1)%5]! &&& b[i/5*5+(i+2)%5]!)
    a := a.set! 0 (a[0]! ^^^ r)
  return a
/-- at least the first `n` bytes of SHAKE, for a rate in bytes -/
def shake (rate n : ℕ) (m : List ℕ) : Array ℕ := Id.run do
  let len := (m.length / rate + 1) * rate
  let p := (m.toArray.push 31 ++ Array.replicate (len - m.length - 1) 0)
  let p := p.set! (len-1) (p[len-1]! + 128)
  let mut a : Array UInt64 := Array.replicate 25 0
  for k in [0:len/rate] do
    for i in [0:rate] do   -- mod 256: with a mistake of `spec_changes.py`, the length of a context may be no byte
      a := a.modify (i/8) (· ^^^ ((p[k*rate+i]! % 256).toUInt64 <<< (8*(i%8)).toUInt64))
    a := keccak a
  let mut out := #[]
  while out.size < n do
    for i in [0:rate] do out := out.push ((a[i/8]! >>> (8*(i%8)).toUInt64) &&& 255).toNat
    a := keccak a
  return out

/-! ## Tables -/

def tab {α : Type} (n : ℕ) (f : ℕ → α) : Array α := Array.ofFn (n := n) fun i => f i
/-- `f`, read from a table as far as the table goes -/
def look {α : Type} (t : Array α) (f : ℕ → α) (i : ℕ) : α := if h : i < t.size then t[i] else f i
def tab2 {α : Type} (k n : ℕ) (f : ℕ → ℕ → α) : Array (Array α) := tab k fun i => tab n (f i)
def look2 {α : Type} (t : Array (Array α)) (f : ℕ → ℕ → α) (i : ℕ) : ℕ → α := look (t.getD i #[]) (f i)
def tab3 {α : Type} (k l n : ℕ) (f : ℕ → ℕ → ℕ → α) : Array (Array (Array α)) := tab k fun i => tab2 l n (f i)
def look3 {α : Type} (t : Array (Array (Array α))) (f : ℕ → ℕ → ℕ → α) (i : ℕ) : ℕ → ℕ → α := look2 (t.getD i #[]) (f i)

theorem look_tab {α : Type} (n : ℕ) (f : ℕ → α) : look (tab n f) f = f := by
  funext i; unfold look tab; split <;> simp
theorem getD_tab {α : Type} (n : ℕ) (f : ℕ → Array α) (i : ℕ) : (tab n f).getD i #[] = f i ∨ (tab n f).getD i #[] = #[] := by
  unfold tab; by_cases h : i < n
  · left; simp [Array.getD, h]
  · right; simp [Array.getD, h]
theorem look2_tab {α : Type} (k n : ℕ) (f : ℕ → ℕ → α) : look2 (tab2 k n f) f = f := by
  funext i; unfold look2 tab2
  rcases getD_tab k (fun i => tab n (f i)) i with h | h <;> rw [h]
  · exact look_tab n (f i)
  · funext j; simp [look]
theorem look3_tab {α : Type} (k l n : ℕ) (f : ℕ → ℕ → ℕ → α) : look3 (tab3 k l n f) f = f := by
  funext i; unfold look3 tab3
  rcases getD_tab k (fun i => tab2 l n (f i)) i with h | h <;> rw [h]
  · exact look2_tab l n (f i)
  · funext j m; simp [look2, look]

/-- a hash as `Spec` takes it, from one that gives a table -/
def rd (T : List ℕ → Array ℕ) (m : List ℕ) (i : ℕ) : ℕ := (T m).getD i 0
def bytes (T : List ℕ → Array ℕ) (n : ℕ) (m : List ℕ) : List ℕ := let t := T m; first n fun i => t.getD i 0

/-- `pack` and `BitUnpack` turn a whole string into one number for every byte or coefficient; once is enough -/
def packT (c : ℕ) (f : ℕ → ℕ) : List ℕ :=
  let V := ∑ i ∈ range 256, 2^(c*i) * f i
  (List.range (32*c)).map fun j => V / 2^(8*j) % 256
def unpackT (k c : ℕ) (b : ℤ) (v : ℕ → List ℕ) : Array (Array ℤ) := tab k fun i =>
  let N := num (v i)
  tab 256 fun n => b - (N / 2^(c*n) % 2^c : ℕ)
theorem pack_eq : packT = pack := rfl
theorem unpack_eq (k c : ℕ) (b : ℤ) (v : ℕ → List ℕ) : unpackT k c b v = tab2 k 256 fun i => BitUnpack c b (v i) := rfl

/-! ## The NTT by layers

`Math/Ntt.lean` has the facts about a layer. -/

theorem tab_congr {α : Type} {n : ℕ} {f g : ℕ → α} (h : ∀ i < n, f i = g i) : tab n f = tab n g := by
  unfold tab; exact congrArg _ (funext fun i => h i i.2)

/-- the powers of ζ that the layers use -/
def zetas : Array Zq := tab 256 fun m => ζ^(brv8 m)
def zeta (Z : Array Zq) : ℕ → Zq := look Z fun m => ζ^(brv8 m)
/-- layer k, and one that undoes it up to a factor 2 -/
def layer (Z : Array Zq) (k : ℕ) (a : ℕ → Zq) (i : ℕ) : Zq :=
  let L := 2^(7-k)
  let c := i / (2*L)
  if i % (2*L) < L then a i + zeta Z (2^k + c) * a (i + L) else a (i - L) - zeta Z (2^k + c) * a i
def unlayer (Z : Array Zq) (k : ℕ) (a : ℕ → Zq) (i : ℕ) : Zq :=
  let L := 2^(7-k)
  if i % (2*L) < L then a i + a (i + L) else -zeta Z (2^(k+1) - 1 - i / (2*L)) * (a (i - L) - a i)
/-- `l 0`, …, `l 7`, with a table after each -/
def run (l : ℕ → (ℕ → Zq) → ℕ → Zq) (a : ℕ → Zq) : Array Zq :=
  (List.range 8).foldl (fun t k => tab 256 (l k fun i => t.getD i 0)) (tab 256 a)
def ntt (Z : Array Zq) (k : ℕ) (f : ℕ → ℕ → Zq) : Array (Array Zq) := tab k fun i =>
  let t := run (layer Z) (f i)
  tab 256 fun n => t.getD n 0
def inv (Z : Array Zq) (k : ℕ) (f : ℕ → ℕ → Zq) : Array (Array Zq) := tab k fun i =>
  let t := run (fun s => unlayer Z (7 - s)) (f i)
  tab 256 fun n => 8347681 * t.getD n 0

theorem run_ind {l : ℕ → (ℕ → Zq) → ℕ → Zq} {a : ℕ → Zq} (I : ℕ → (ℕ → Zq) → Prop) (h0 : ∀ t, (∀ i < 256, t i = a i) → I 0 t)
    (hs : ∀ k < 8, ∀ t r, I k t → (∀ i < 256, r i = l k t i) → I (k+1) r) : I 8 fun i => (run l a).getD i 0 := by
  have get (f : ℕ → Zq) (i : ℕ) (h : i < 256) : (tab 256 f).getD i 0 = f i := by simp [tab, Array.getD, h]
  have H : ∀ k ≤ 8, I k fun i => ((List.range k).foldl (fun t k => tab 256 (l k fun i => t.getD i 0)) (tab 256 a)).getD i 0 := by
    intro k
    induction k with
    | zero => intro _; simp only [List.range_zero, List.foldl_nil]; exact h0 _ (get a)
    | succ k ih =>
      intro hk
      have h := ih (by omega)
      simp only [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]
      generalize List.foldl _ _ _ = t at h ⊢
      exact hs k hk _ _ h (get _)
  exact H 8 (le_refl 8)

/-- where the two halves of a block are -/
theorem place {L c j : ℕ} (hj : j < L) : (2*L*c + j) / (2*L) = c ∧ (2*L*c + j) % (2*L) = j ∧ (2*L*c + j + L) / (2*L) = c ∧
    (2*L*c + j + L) % (2*L) = j + L := by
  have h : 0 < 2 * L := by omega
  rw [add_assoc]
  simp only [Nat.mul_add_div h, Nat.mul_add_mod, Nat.div_eq_of_lt (show j < 2*L by omega), Nat.div_eq_of_lt (show j + L < 2*L by omega),
    Nat.mod_eq_of_lt (show j < 2*L by omega), Nat.mod_eq_of_lt (show j + L < 2*L by omega), add_zero, and_self]

theorem zeta_eq : zeta zetas = fun m => ζ^(brv8 m) := look_tab _ _

theorem ntt_eq (k : ℕ) (f : ℕ → ℕ → Zq) : ntt zetas k f = tab2 k 256 fun i => NTT (f i) := by
  refine tab_congr fun x _ => tab_congr fun n hn => ?_
  have h := run_ind (l := layer zetas) (a := f x) (fun k t => ∀ i < 256, blk t (2^(8-k)) i (root i) = NTT (f x) i)
    (fun t ht i hi => (blk_all t i hi).trans (NTT_congr ht i)) fun k hk t r ht hr i hi => ?_
  · have := h n hn; rwa [show 2^(8-8) = 1 by norm_num, blk_one] at this
  · rw [← ht i hi, show 8 - (k+1) = 7 - k by omega]
    obtain ⟨e, hb, h0, -⟩ := sizes k hk
    refine layer_blk hk (fun c hc j hj => ?_) i hi
    have hle := Nat.mul_le_mul_left (2 * 2^(7-k)) (show c + 1 ≤ 2^k from hc)
    rw [Nat.mul_succ] at hle
    obtain ⟨p1, p2, p3, p4⟩ := place (c := c) hj
    simp only [e]
    rw [hr _ (by omega), hr _ (by omega)]
    unfold layer
    simp only [p1, p2, p3, p4, zeta_eq, ite_eq_left hj, ite_eq_right (show ¬ j + 2^(7-k) < 2^(7-k) by omega), Nat.add_sub_cancel]
    exact ⟨rfl, rfl⟩
theorem inv_eq (k : ℕ) (f : ℕ → ℕ → Zq) : inv zetas k f = tab2 k 256 fun i => invNTT (f i) := by
  refine tab_congr fun x _ => tab_congr fun n hn => ?_
  have h := run_ind (l := fun s => unlayer zetas (7 - s)) (a := f x) (fun s t => ∀ i < 256, blk t (2^s) i (root i) = 2^s * f x i)
    (fun t ht i hi => by rw [pow_zero, pow_zero, one_mul, blk_one, ht i hi]) fun s hs t r ht hr i hi => ?_
  · refine eq_invNTT (f := fun n => 8347681 * (run (fun s => unlayer zetas (7 - s)) (f x)).getD n 0) (fun i hi => ?_) n hn
    have := h i hi
    rw [show 2^8 = 256 by norm_num, blk_all _ i hi] at this
    rw [show NTT (fun n => 8347681 * (run (fun s => unlayer zetas (7 - s)) (f x)).getD n 0) i = 8347681 *
      NTT (fun n => (run (fun s => unlayer zetas (7 - s)) (f x)).getD n 0) i by
        unfold NTT; rw [mul_sum]; exact sum_congr rfl fun _ _ => mul_assoc _ _ _, this, ← mul_assoc]
    rw [show (8347681 * 2^8 : Zq) = 1 by decide +kernel, one_mul]
  · obtain ⟨k, hk, rfl⟩ : ∃ k < 8, s = 7 - k := ⟨7 - s, by omega, by omega⟩
    rw [show 7 - (7 - k) = k by omega] at hr
    obtain ⟨e, hb, h0, -⟩ := sizes k hk
    have L : Layer k r (fun p => 2 * t p) := fun c hc j hj => by
      have hle := Nat.mul_le_mul_left (2 * 2^(7-k)) (show c + 1 ≤ 2^k from hc)
      rw [Nat.mul_succ] at hle
      obtain ⟨p1, p2, p3, p4⟩ := place (c := c) hj
      have h1 := tw_inv k hk c hc
      simp only [e]
      rw [hr _ (by omega), hr _ (by omega)]
      unfold unlayer
      simp only [p1, p2, p3, p4, zeta_eq, ite_eq_left hj, ite_eq_right (show ¬ j + 2^(7-k) < 2^(7-k) by omega), Nat.add_sub_cancel]
      generalize t (2 * 2^(7-k) * c + j) = u
      generalize t (2 * 2^(7-k) * c + j + 2^(7-k)) = v
      constructor <;> [linear_combination -(u - v) * h1; linear_combination (u - v) * h1]
    have := layer_blk hk L i hi
    rw [blk_smul, ht i hi, e] at this
    rw [show 2^(7-k+1) = 2 * 2^(7-k) from pow_succ' _ _, ← this, pow_succ]; ring

section
variable (p : Params) (T U : List ℕ → Array ℕ)
def ExpandA' (ρ : List ℕ) : Run (ℕ → ℕ → ℕ → ℤ) := do
  let rows ← (List.range p.k).mapM fun r => (List.range p.l).mapM fun s =>
    let t := U (ρ ++ [s, r]); RejNTTPoly fun i => t.getD i 0
  return fun r s => (rows.getD r []).getD s fun _ => 0
def ExpandS' (ρ : List ℕ) : Run ((ℕ → ℕ → ℤ) × (ℕ → ℕ → ℤ)) := do
  let s1 ← (List.range p.l).mapM fun r => let t := T (ρ ++ twoBytes r); RejBoundedPoly p.η fun i => t.getD i 0
  let s2 ← (List.range p.k).mapM fun r => let t := T (ρ ++ twoBytes (r + p.l)); RejBoundedPoly p.η fun i => t.getD i 0
  return (fun r => s1.getD r fun _ => 0, fun r => s2.getD r fun _ => 0)
theorem expandA_eq : ExpandA' p U = ExpandA p (rd U) := rfl
theorem expandS_eq : ExpandS' p T = ExpandS p (rd T) := rfl
theorem bytes_eq : bytes T = fun n m => first n (rd T m) := rfl
end

/-! ## The algorithms with tables -/

def KeyGen' (Z : Array Zq) (p : Params) (T U : List ℕ → Array ℕ) (ξ : List ℕ) : Run (List ℕ × List ℕ) := do
  let h := bytes T 128 (ξ ++ [p.k, p.l])
  let ρ := h.take 32
  let A ← ExpandA' p U ρ
  let AT := tab3 p.k p.l 256 A
  let (s1, s2) ← ExpandS' p T ((h.drop 32).take 64)
  let s1T := tab2 p.l 256 s1
  let s2T := tab2 p.k 256 s2
  let s1z := fun j n => ((look2 s1T s1 j n : ℤ) : Zq)
  let s1hT := ntt Z p.l s1z
  let w := fun i m => ∑ j ∈ range p.l, ((look3 AT A i j m : ℤ) : Zq) * look2 s1hT (fun j => NTT (s1z j)) j m
  let wT := inv Z p.k w
  let t := fun i n => ((look2 wT (fun i => invNTT (w i)) i n + ((look2 s2T s2 i n : ℤ) : Zq) : Zq).val : ℤ)
  let tT := tab2 p.k 256 t
  let t1 := fun i n => (Power2Round (look2 tT t i n)).1
  let t0 := fun i n => (Power2Round (look2 tT t i n)).2
  let t1T := tab2 p.k 256 t1
  let t0T := tab2 p.k 256 t0
  let pk := ρ ++ (List.range p.k).flatMap fun i => packT 10 fun n => (look2 t1T t1 i n).toNat
  let code := fun c (b : ℤ) k (w : ℕ → ℕ → ℤ) => (List.range k).flatMap fun i => packT c fun n => (b - w i n).toNat
  return (pk, ρ ++ h.drop 96 ++ bytes T 64 pk ++ code (sbits p) p.η p.l (look2 s1T s1) ++ code (sbits p) p.η p.k (look2 s2T s2) ++
    code 13 (2^12) p.k (look2 t0T t0))

theorem keyGen_eq (p : Params) (T U : List ℕ → Array ℕ) : KeyGen' zetas p T U = KeyGen_internal p (rd T) (rd U) := by
  funext ξ
  unfold KeyGen' KeyGen_internal
  simp only [ntt_eq, inv_eq, look2_tab, look3_tab, expandA_eq, expandS_eq, bytes_eq, pack_eq]
  rfl

/-- one round, with Â and the transforms of s1, s2 and t0 -/
def Attempt' (Z : Array Zq) (p : Params) (T : List ℕ → Array ℕ) (A : ℕ → ℕ → ℕ → ℤ) (s1h s2h t0h : ℕ → ℕ → Zq) (μ ρ : List ℕ) (κ : ℕ) :
    Run (Option (List ℕ)) := do
  let b := fun r => bytes T (32 * zbits p) (ρ ++ twoBytes (κ + r))
  let bT := tab p.l b
  let y := fun r => BitUnpack (zbits p) p.γ1 (look bT b r)
  let yT := unpackT p.l (zbits p) p.γ1 (look bT b)
  let yz := fun j n => ((look2 yT y j n : ℤ) : Zq)
  let yhT := ntt Z p.l yz
  let wh := fun i m => ∑ j ∈ range p.l, (A i j m : Zq) * look2 yhT (fun j => NTT (yz j)) j m
  let w := fun i => invNTT (wh i)
  let wT := inv Z p.k wh
  let w1 := fun i n => HighBits p.γ2 (look2 wT w i n).val
  let w1T := tab2 p.k 256 w1
  let c' := bytes T p.lam4 (μ ++ (List.range p.k).flatMap fun i => packT (wbits p) fun n => (look2 w1T w1 i n).toNat)
  let S := T c'
  let c ← SampleInBall p.τ fun i => S.getD i 0
  let cT := tab 256 c
  let cz := fun (_ : ℕ) n => ((look cT c n : ℤ) : Zq)
  let chT := ntt Z 1 cz
  let ch := fun m => look2 chT (fun i => NTT (cz i)) 0 m
  let cs1 := fun i m => ch m * s1h i m
  let cs1T := inv Z p.l cs1
  let z := fun i n => ((look2 yT y i n : ℤ) : Zq) + look2 cs1T (fun i => invNTT (cs1 i)) i n
  let zT := tab2 p.l 256 z
  let cs2 := fun i m => ch m * s2h i m
  let cs2T := inv Z p.k cs2
  let u := fun i n => look2 wT w i n - look2 cs2T (fun i => invNTT (cs2 i)) i n
  let uT := tab2 p.k 256 u
  if ¬ (Below p.l (fun i n => (look2 zT z i n).val) (p.γ1 - p.β) ∧
    Below p.k (fun i n => LowBits p.γ2 (look2 uT u i n).val) (p.γ2 - p.β)) then return none else
  let ct := fun i m => ch m * t0h i m
  let ct0 := fun i => invNTT (ct i)
  let ct0T := inv Z p.k ct
  let h := fun i n => MakeHint p.γ2 (-look2 ct0T ct0 i n).val (look2 uT u i n + look2 ct0T ct0 i n).val
  let hT := tab2 p.k 256 h
  if ¬ (Below p.k (fun i n => (look2 ct0T ct0 i n).val) p.γ2 ∧ ∑ i ∈ range p.k, ∑ n ∈ range 256, look2 hT h i n ≤ p.ω) then return none else
  return some (c' ++ ((List.range p.l).flatMap fun i => packT (zbits p) fun n => (p.γ1 - modpm (look2 zT z i n).val q).toNat) ++
    HintBitPack p.k p.ω (look2 hT h))

theorem attempt_eq (p : Params) (T : List ℕ → Array ℕ) (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 t0 : ℕ → ℕ → ℤ) :
    Attempt' zetas p T A (fun i => NTT fun n => s1 i n) (fun i => NTT fun n => s2 i n) (fun i => NTT fun n => t0 i n) =
      Attempt p (rd T) A s1 s2 t0 := by
  funext μ ρ κ
  unfold Attempt' Attempt
  simp only [ntt_eq, inv_eq, look_tab, look2_tab, bytes_eq, pack_eq, unpack_eq]
  rfl

def Sign' (Z : Array Zq) (p : Params) (T U : List ℕ → Array ℕ) (limit : ℕ) (sk M' rnd : List ℕ) : Run (Option (List ℕ)) := do
  let A ← ExpandA' p U (skRho sk)
  let AT := tab3 p.k p.l 256 A
  let s1T := unpackT p.l (sbits p) p.η fun i => part 128 (32 * sbits p) i sk
  let s1 := fun i n => ((look2 s1T (skDecodeS1 p sk) i n : ℤ) : Zq)
  let s1hT := ntt Z p.l s1
  let s2T := unpackT p.k (sbits p) p.η fun i => part (offS2 p) (32 * sbits p) i sk
  let s2 := fun i n => ((look2 s2T (skDecodeS2 p sk) i n : ℤ) : Zq)
  let s2hT := ntt Z p.k s2
  let t0T := unpackT p.k 13 (2^12) fun i => part (offT0 p) (32 * 13) i sk
  let t0 := fun i n => ((look2 t0T (skDecodeT0 p sk) i n : ℤ) : Zq)
  let t0hT := ntt Z p.k t0
  let μ := bytes T 64 (skTr sk ++ M')
  let ρ := bytes T 64 (skK sk ++ rnd ++ μ)
  .loop (σ := ℕ × ℕ) (fun (a, κ) => if a = limit then return .inr none else do
    match ← Attempt' Z p T (look3 AT A) (look2 s1hT fun i => NTT (s1 i)) (look2 s2hT fun i => NTT (s2 i)) (look2 t0hT fun i => NTT (t0 i)) μ ρ κ with
    | some σ => return .inr (some σ)
    | none => return .inl (a + 1, κ + p.l)) (0, 0)

theorem sign_eq (p : Params) (T U : List ℕ → Array ℕ) : Sign' zetas p T U = Sign_internal p (rd T) (rd U) := by
  funext limit sk M' rnd
  unfold Sign' Sign_internal
  have e1 (sk : List ℕ) : unpackT p.l (sbits p) p.η (fun i => part 128 (32 * sbits p) i sk) = tab2 p.l 256 (skDecodeS1 p sk) := rfl
  have e2 (sk : List ℕ) : unpackT p.k (sbits p) p.η (fun i => part (offS2 p) (32 * sbits p) i sk) = tab2 p.k 256 (skDecodeS2 p sk) := rfl
  have e3 (sk : List ℕ) : unpackT p.k 13 (2^12) (fun i => part (offT0 p) (32 * 13) i sk) = tab2 p.k 256 (skDecodeT0 p sk) := rfl
  simp only [e1, e2, e3, ntt_eq, look2_tab, look3_tab, attempt_eq, expandA_eq, bytes_eq]
  refine congrArg (Bind.bind _) (funext fun A => congrArg (fun f => Run.loop f (0, 0)) (funext fun x => ?_))
  split
  · rfl
  · exact congrArg (Bind.bind _) (funext fun o => by cases o <;> rfl)

/-! ## Verification -/

/-- steps 12 and 13 of Algorithm 8 -/
def Accept (l : ℕ) (z : ℕ → ℕ → ℤ) (B : ℤ) (c c' : List ℕ) : Prop := (∀ j < l, ∀ n < 256, |z j n| < B) ∧ c = c'
instance (l : ℕ) (z : ℕ → ℕ → ℤ) (B : ℤ) (c c' : List ℕ) : Decidable (Accept l z B c c') := by unfold Accept; infer_instance

def Verify' (Z : Array Zq) (p : Params) (T U : List ℕ → Array ℕ) (pk M' sig : List ℕ) : Run Bool :=
  if ¬ HintOk p.k p.ω (sigY p sig) then return false else do
  let A ← ExpandA' p U (pkRho pk)
  let AT := tab3 p.k p.l 256 A
  let μ := bytes T 64 (bytes T 64 pk ++ M')
  let S := T (sigC p sig)
  let c ← SampleInBall p.τ fun i => S.getD i 0
  let cT := tab 256 c
  let cz := fun (_ : ℕ) n => ((look cT c n : ℤ) : Zq)
  let chT := ntt Z 1 cz
  let zT := unpackT p.l (zbits p) p.γ1 fun j => part p.lam4 (32 * zbits p) j sig
  let zz := fun j n => ((look2 zT (sigZ p sig) j n : ℤ) : Zq)
  let zhT := ntt Z p.l zz
  let t1T := tab2 p.k 256 (pkT1 pk)
  let tz := fun i n => ((look2 t1T (pkT1 pk) i n : ℤ) : Zq) * 2^13
  let thT := ntt Z p.k tz
  let wh := fun i m => ∑ j ∈ range p.l, ((look3 AT A i j m : ℤ) : Zq) * look2 zhT (fun j => NTT (zz j)) j m -
    look2 chT (fun i => NTT (cz i)) 0 m * look2 thT (fun i => NTT (tz i)) i m
  let wT := inv Z p.k wh
  let h := hint p.ω (sigY p sig)
  let hT := tab2 p.k 256 h
  let w1 := fun i n => UseHint p.γ2 (look2 hT h i n) (look2 wT (fun i => invNTT (wh i)) i n).val
  let w1T := tab2 p.k 256 w1
  return decide (Accept p.l (look2 zT (sigZ p sig)) (p.γ1 - p.β) (sigC p sig)
    (bytes T p.lam4 (μ ++ (List.range p.k).flatMap fun i => packT (wbits p) fun n => (look2 w1T w1 i n).toNat)))

theorem verify_eq (p : Params) (T U : List ℕ → Array ℕ) : Verify' zetas p T U = Verify_internal p (rd T) (rd U) := by
  funext pk M' sig
  unfold Verify' Verify_internal
  have e (sig : List ℕ) : unpackT p.l (zbits p) p.γ1 (fun j => part p.lam4 (32 * zbits p) j sig) = tab2 p.l 256 (sigZ p sig) := rfl
  by_cases ok : HintOk p.k p.ω (sigY p sig)
  · simp only [ok, not_true_eq_false, ite_false, e, ntt_eq, inv_eq, look_tab, look2_tab, look3_tab, expandA_eq, bytes_eq, pack_eq]
    refine congrArg (Bind.bind _) (funext fun A => congrArg (Bind.bind _) (funext fun c => congrArg pure ?_))
    exact decide_eq_decide.mpr ⟨fun h => ⟨ok, h⟩, fun h => h.2⟩
  · simp only [ok, not_false_eq_true, ite_true]

/-! ## Algorithms 2 to 5, which call these two -/

section
variable (Z : Array Zq) (p : Params) (T U : List ℕ → Array ℕ)
def MLDSA_Sign' (limit : ℕ) (sk M ctx rnd : List ℕ) : Run (Option (List ℕ)) :=
  if ctx.length > 255 then return none else Sign' Z p T U limit sk ([0, ctx.length] ++ ctx ++ M) rnd
def HashMLDSA_Sign' (limit : ℕ) (sk oid digest ctx rnd : List ℕ) : Run (Option (List ℕ)) :=
  if ctx.length > 255 then return none else Sign' Z p T U limit sk ([1, ctx.length] ++ ctx ++ oid ++ digest) rnd
def MLDSA_Verify' (pk M sig ctx : List ℕ) : Run Bool :=
  if ctx.length > 255 then return false else Verify' Z p T U pk ([0, ctx.length] ++ ctx ++ M) sig
def HashMLDSA_Verify' (pk oid digest sig ctx : List ℕ) : Run Bool :=
  if ctx.length > 255 then return false else Verify' Z p T U pk ([1, ctx.length] ++ ctx ++ oid ++ digest) sig

theorem external_eq : MLDSA_Sign' zetas p T U = MLDSA_Sign p (rd T) (rd U) ∧ HashMLDSA_Sign' zetas p T U = HashMLDSA_Sign p (rd T) (rd U) ∧
    MLDSA_Verify' zetas p T U = MLDSA_Verify p (rd T) (rd U) ∧ HashMLDSA_Verify' zetas p T U = HashMLDSA_Verify p (rd T) (rd U) := by
  unfold MLDSA_Sign' HashMLDSA_Sign' MLDSA_Verify' HashMLDSA_Verify'
  rw [sign_eq, verify_eq]
  exact ⟨rfl, rfl, rfl, rfl⟩
end

/-! ## Algorithm 21

`HintOk` and `hint` have another form than the standard, so here are its loops. -/

/-- HintBitUnpack, line by line; `none` is ⊥, and j is Index in the inner loop -/
def HintBitUnpack (k ω : ℕ) (y : List ℕ) : Option (ℕ → ℕ → ℤ) := do
  let mut h : ℕ → ℕ → ℤ := fun _ _ => 0                                        -- 1
  let mut index := 0                                                           -- 2
  for i in List.range k do                                                     -- 3
    let next := y.getD (ω + i) 0
    if next < index ∨ next > ω then none                                       -- 4, 5
    let first := index                                                         -- 6
    for j in List.range' first (next - first) do                               -- 7
      if j > first ∧ y.getD (j - 1) 0 ≥ y.getD j 0 then none                   -- 8 to 11
      h := fun i' n => if i' = i ∧ y.getD j 0 = n then 1 else h i' n           -- 12
    index := next                                                              -- 13
  for j in List.range' index (ω - index) do if y.getD j 0 ≠ 0 then none        -- 16 to 18
  return h

open Classical in
/-- a loop over a, …, b − 1 that gives ⊥ when C j fails; S j is the state before pass j -/
theorem forIn_range {β : Type} {f : ℕ → β → Option (ForInStep β)} {a b : ℕ} (hab : a ≤ b) (C : ℕ → Prop) (S : ℕ → β)
    (h : ∀ j < b, a ≤ j → f j (S j) = if C j then some (.yield (S (j+1))) else none) :
    forIn (List.range' a (b - a)) (S a) f = if ∀ j < b, a ≤ j → C j then some (S b) else none := by
  obtain ⟨n, rfl⟩ := Nat.exists_eq_add_of_le hab
  rw [Nat.add_sub_cancel_left]
  induction n generalizing a with
  | zero => rw [ite_eq_left fun j h1 h2 => by omega]; rfl
  | succ n ih =>
    rw [List.range'_succ, List.forIn_cons, h a (by omega) (le_refl a)]
    by_cases c : C a
    · rw [ite_eq_left c, show a + (n+1) = a + 1 + n by omega] at *
      refine (ih (by omega) fun j h1 h2 => h j (by omega) (by omega)).trans (if_congr ⟨fun g j h1 h2 => ?_, fun g j h1 h2 => g j h1 (by omega)⟩ rfl rfl)
      rcases Nat.eq_or_lt_of_le h2 with rfl | h2
      · exact c
      · exact g j h1 h2
    · rw [ite_eq_right c, ite_eq_right fun g => c (g a (by omega) (le_refl a))]; rfl

theorem hintBitUnpack_eq (k ω : ℕ) (y : List ℕ) :
    HintBitUnpack k ω y = if HintOk k ω y then some fun i n => if i < k then hint ω y i n else 0 else none := by
  classical
  have next (i : ℕ) : y.getD (ω + i) 0 = cut ω y (i+1) := by simp [cut]
  -- what is asked of row i, and the variables before it
  let R (i : ℕ) := cut ω y i ≤ cut ω y (i+1) ∧ cut ω y (i+1) ≤ ω ∧ ∀ j < cut ω y (i+1), cut ω y i < j → y.getD (j-1) 0 < y.getD j 0
  let S (i : ℕ) : (ℕ → ℕ → ℤ) × ℕ := (fun i' n => if i' < i then hint ω y i' n else 0, cut ω y i)
  unfold HintBitUnpack
  simp only [next]
  rw [show List.range k = List.range' 0 (k - 0) from List.range_eq_range', show ((fun _ _ => 0, 0) : (ℕ → ℕ → ℤ) × ℕ) = S 0 by simp [S, cut],
    forIn_range (Nat.zero_le k) R S fun i hi _ => ?_]
  · by_cases hR : ∀ i < k, R i
    swap
    · rw [ite_eq_right fun h => hR fun i hi => h i hi (Nat.zero_le i), ite_eq_right fun h : HintOk k ω y => hR h.1]; rfl
    rw [ite_eq_left fun i hi _ => hR i hi]
    simp only [S, Option.bind_eq_bind, Option.bind_some]
    rw [forIn_range (S := fun _ => PUnit.unit) (by cases k with | zero => simp [cut] | succ k => exact (hR k (by omega)).2.1) (fun j => y.getD j 0 = 0)
      fun j _ _ => by split <;> simp_all]
    simp only [show HintOk k ω y ↔ ∀ j < ω, cut ω y k ≤ j → y.getD j 0 = 0 from ⟨fun h => h.2, fun h => ⟨hR, h⟩⟩]
    split <;> rfl
  · simp only [S]
    by_cases c : cut ω y (i+1) < cut ω y i ∨ cut ω y (i+1) > ω
    · rw [ite_eq_left c, ite_eq_right fun h : R i => by have := h.1; have := h.2.1; omega]; rfl
    -- the positions in row i, one after the other
    let T (j : ℕ) (i' n : ℕ) : ℤ := if i' = i ∧ Listed y (cut ω y i) j n then 1 else if i' < i then hint ω y i' n else 0
    rw [ite_eq_right c, show (fun i' n => if i' < i then hint ω y i' n else 0) = T (cut ω y i) by
        funext i' n; exact (ite_eq_right (by rintro ⟨-, j, h1, h2, -⟩; omega)).symm,
      forIn_range (by omega) (fun j => ¬ (j > cut ω y i ∧ y.getD (j - 1) 0 ≥ y.getD j 0)) T fun j _ h => ?_]
    · simp only [show R i ↔ ∀ j < cut ω y (i+1), cut ω y i ≤ j → ¬ (j > cut ω y i ∧ y.getD (j - 1) 0 ≥ y.getD j 0) from
        ⟨fun h j h1 _ h3 => by have := h.2.2 j h1 h3.1; omega, fun h => ⟨by omega, by omega, fun j h1 h2 => by have := h j h1 h2.le; omega⟩⟩]
      split
      · refine congrArg (fun h => some (ForInStep.yield (h, cut ω y (i+1)))) (funext₂ fun i' n => ?_)
        simp only [T, hint]
        rcases Nat.lt_trichotomy i' i with h | rfl | h
        · simp [h, h.ne, show i' < i + 1 by omega]
        · simp
        · simp [h.ne', show ¬ i' < i by omega, show ¬ i' < i + 1 by omega]
      · rfl
    · by_cases g : j > cut ω y i ∧ y.getD (j - 1) 0 ≥ y.getD j 0
      · rw [ite_eq_left g, ite_eq_right (not_not.mpr g)]; rfl
      rw [ite_eq_right g, ite_eq_left g]
      refine congrArg (fun h => some (ForInStep.yield h)) (funext₂ fun i' n => ?_)
      have l : Listed y (cut ω y i) (j+1) n ↔ y.getD j 0 = n ∨ Listed y (cut ω y i) j n := by
        unfold Listed
        simp only [Nat.lt_succ_iff_lt_or_eq, or_and_right, exists_or, exists_eq_left, h, true_and, or_comm]
      simp only [T, l]
      split <;> split <;> simp_all

/-- Algorithm 11, of which the vectors show little: x modulo 256², in base 256, the least significant digit first -/
theorem num_twoBytes (x : ℕ) : num (twoBytes x) = x % 2^16 := by simp only [num, twoBytes, List.foldr]; omega

/-! ## The test -/

def unhex (s : String) : List ℕ :=
  let d (c : Char) : ℕ := if c.isDigit then c.toNat - 48 else c.toNat - 87
  let rec go : List Char → List ℕ
    | a :: b :: r => (16 * d a + d b) :: go r
    | _ => []
  go s.toList

def params (set : String) : Params := if set = "ML-DSA-44" then mldsa44 else if set = "ML-DSA-65" then mldsa65 else mldsa87
-- as many bytes as the algorithms need; with too few, a vector would come out different
def H := shake 136 680
def G := shake 168 840
def n := 5000   -- more rounds than any loop takes

/-- What C2SP's tests hash for number i (`c2sp.py`): how it is rounded, or the i-th public key with a signature of nothing -/
def accumulated (Z : Array Zq) (test : String) (i : ℕ) : ByteArray :=
  if test = "rounding" then
    let two (γ2 : ℤ) := [UseHint γ2 0 i, UseHint γ2 1 i, LowBits γ2 i, |LowBits γ2 i|]
    let r := [modpm i q, |modpm i q|, (Power2Round i).1, (Power2Round i).2 % q] ++ two mldsa44.γ2 ++ two mldsa65.γ2
    (String.join (r.map fun x => s!"{x}\n")).toUTF8
  else
    let p := params test
    let ξ := (shake 168 (32*i + 32) []).toList.drop (32*i) |>.take 32
    let run : Run (List ℕ) := do
      let (pk, sk) ← KeyGen' Z p H G ξ
      return pk ++ ((← MLDSA_Sign' Z p H G 821 sk [] [] (List.replicate 32 0)).getD [])
    ⟨((run n).getD []).toArray.map (·.toUInt8)⟩

def main (args : List String) : IO UInt32 := do
  let Z := zetas
  if let [test, first, last] := args then
    for i in [first.toNat!:last.toNat!] do (← IO.getStdout).write (accumulated Z test i)
    return 0
  let mut bad : UInt32 := 0
  for line in ← IO.FS.lines args.head! do
    let kind :: id :: set :: x := line.splitOn " " | throw (IO.userError "bad line")
    let p := params set
    let approved (oid digest : List ℕ) := preHash.lookup oid == some digest.length
    let signed (σ : List ℕ) := if σ = [] then none else some σ   -- no signature: signing fails
    let ok ← match kind, x.map unhex with
      | "keyGen", [ξ, pk, sk] => pure (KeyGen' Z p H G ξ n == some (pk, sk))
      | "internal", [sk, rnd, M', σ] => pure (Sign' Z p H G 821 sk M' rnd n == some (some σ))
      -- Algorithm 7 from step 7 on: here the hash of tr and an empty M' is μ
      | "mu", [sk, rnd, μ, σ] => pure (Sign' Z p (fun m => if m = (sk.drop 64).take 64 then μ.toArray else H m) G 821 sk [] rnd n == some (some σ))
      | "sign", [sk, rnd, ctx, M, σ] => pure (MLDSA_Sign' Z p H G 821 sk M ctx rnd n == some (signed σ))
      | "hashSign", [sk, rnd, ctx, oid, digest, σ] => pure (approved oid digest && HashMLDSA_Sign' Z p H G 821 sk oid digest ctx rnd n == some (signed σ))
      | "internalVerify", [pk, σ, M', t] => pure (Verify' Z p H G pk M' σ n == some (t == [1]))
      | "verify", [pk, σ, ctx, M, t] => pure (MLDSA_Verify' Z p H G pk M σ ctx n == some (t == [1]))
      | "hashVerify", [pk, σ, ctx, oid, digest, t] => pure (approved oid digest && HashMLDSA_Verify' Z p H G pk oid digest σ ctx n == some (t == [1]))
      | _, _ => throw (IO.userError "bad line")
    unless ok do bad := bad + 1
    IO.println s!"{kind} {id} {set}: {if ok then "agrees" else "DIFFERENT"}"
    (← IO.getStdout).flush
  return if bad = 0 then 0 else 1
