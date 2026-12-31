module
public import Mathlib.Data.ZMod.Basic
/-!
# FIPS 204

Written from the standard, with no reference to the Rust code. Byte strings are lists of numbers below 256;
polynomials are functions of an index below 256. What the public functions compute:

* verification: `MLDSA_Verify` (Algorithm 3) and `HashMLDSA_Verify` (Algorithm 5), through `Verify_internal` (Algorithm 8);
* keys: `KeyGen_internal` (Algorithm 6), which `KeyGen` (Algorithm 1) calls on 32 random bytes;
* signing: `MLDSA_Sign` (Algorithm 2) and `HashMLDSA_Sign` (Algorithm 4), through `Sign_internal` (Algorithm 7).

The last section has the crate's own rules. These algorithms have no definition of their own: 9, 10, 12 and 13 turn bits into numbers, and
here a byte string is read as one number (`num`); 23, 25 and 27 cut a string into its parts; 41 and 42 are loops for `NTT` and `invNTT`, which are
given by formula (2.1); 44 to 48 are written out where they are used (`wApprox`, `keyT`, `times`); 49 is a way to multiply that no algorithm calls.

"NIST's list" is the list of potential corrections at <https://csrc.nist.gov/pubs/fips/204/final>, as of 31 July 2026. The comments on `root`,
`MLDSA_Verify` and `Sign_internal` say what it changes here.
-/
@[expose] public section
namespace Spec
open Finset

/-- the modulus; a notation, so that it is a plain numeral in ℕ and in ℤ alike -/
scoped notation "q" => 8380417
abbrev Zq := ZMod q

/-! ## Parameters (Tables 1 and 2) -/

structure Params where
  /-- rows of the matrix -/
  k : ℕ
  /-- columns of the matrix -/
  l : ℕ
  /-- λ/4: bytes in the commitment hash c̃ -/
  lam4 : ℕ
  /-- range of the mask -/
  γ1 : ℤ
  /-- low-order rounding range -/
  γ2 : ℤ
  /-- number of ±1s in the challenge -/
  τ : ℕ
  /-- largest number of 1s in the hint -/
  ω : ℕ
  /-- τ·η -/
  β : ℤ
  /-- range of the secret coefficients -/
  η : ℕ

def mldsa44 : Params := ⟨4, 4, 32, 2^17, (q - 1) / 88, 39, 80, 78, 2⟩
def mldsa65 : Params := ⟨6, 5, 48, 2^19, (q - 1) / 32, 49, 55, 196, 4⟩
def mldsa87 : Params := ⟨8, 7, 64, 2^19, (q - 1) / 32, 60, 75, 120, 2⟩

/-- the three approved parameter sets -/
def Params.Approved (p : Params) : Prop := p = mldsa44 ∨ p = mldsa65 ∨ p = mldsa87

/-! ## Bit strings (Algorithms 9 to 19)

BytesToBits puts the least significant bit of each byte first, so a byte string is one little-endian number and
a run of bits in it is a quotient and a remainder. `num_testBit` in `Math/Bits.lean` says exactly that. -/

/-- number of bits of a positive number -/
def bitlen (n : ℕ) : ℕ := Nat.log2 n + 1

/-- a byte string as a number -/
def num (b : List ℕ) : ℕ := b.foldr (fun x n => x + 256 * n) 0

/-- the i-th group of c bits, as a number -/
def field (c : ℕ) (b : List ℕ) (i : ℕ) : ℕ := num b / 2^(c*i) % 2^c

/-- Algorithm 18, SimpleBitUnpack(v, 2^c − 1) -/
def SimpleBitUnpack (c : ℕ) (v : List ℕ) (i : ℕ) : ℤ := field c v i

/-- Algorithm 19, BitUnpack(v, a, b), where c = bitlen(a + b) -/
def BitUnpack (c : ℕ) (b : ℤ) (v : List ℕ) (i : ℕ) : ℤ := b - field c v i

/-- 32c bytes holding 256 groups of c bits (Algorithms 16 and 17) -/
def pack (c : ℕ) (f : ℕ → ℕ) : List ℕ :=
  (List.range (32*c)).map fun j => (∑ i ∈ range 256, 2^(c*i) * f i) / 2^(8*j) % 256

/-- Algorithm 11, IntegerToBytes(x, 2) -/
def twoBytes (x : ℕ) : List ℕ := [x % 256, x / 256 % 256]

/-- part i of the parts of length n that start at `off` -/
def part (off n i : ℕ) (b : List ℕ) : List ℕ := (b.drop (off + i*n)).take n

/-! ## Hint encoding (Algorithm 21)

`y` holds ω positions followed by k running totals. The standard has a loop, which gives the same: `hintBitUnpack_eq` in `check/SpecVectors.lean`. -/

/-- where the positions of row i start (Index when the loop reaches row i) -/
def cut (ω : ℕ) (y : List ℕ) (i : ℕ) : ℕ := if i = 0 then 0 else y.getD (ω + (i - 1)) 0

/-- HintBitUnpack(y) does not return ⊥ -/
def HintOk (k ω : ℕ) (y : List ℕ) : Prop :=
  (∀ i < k, cut ω y i ≤ cut ω y (i+1) ∧ cut ω y (i+1) ≤ ω ∧
    ∀ j < cut ω y (i+1), cut ω y i < j → y.getD (j-1) 0 < y.getD j 0) ∧
  ∀ j < ω, cut ω y k ≤ j → y.getD j 0 = 0
instance (k ω : ℕ) (y : List ℕ) : Decidable (HintOk k ω y) := by unfold HintOk; infer_instance

/-- position n is listed among bytes a, …, b − 1 -/
def Listed (y : List ℕ) (a b n : ℕ) : Prop := ∃ j < b, a ≤ j ∧ y.getD j 0 = n
instance (y : List ℕ) (a b n : ℕ) : Decidable (Listed y a b n) := by unfold Listed; infer_instance

/-- coefficient n of h[i] = HintBitUnpack(y)[i] -/
def hint (ω : ℕ) (y : List ℕ) (i n : ℕ) : ℤ :=
  if Listed y (cut ω y i) (cut ω y (i+1)) n then 1 else 0

/-! ## Rounding (Algorithms 35 to 40) -/

/-- m mod± α, the representative in (−α/2, α/2] (Section 2.3) -/
def modpm (m α : ℤ) : ℤ := if m % α > α / 2 then m % α - α else m % α

/-- Algorithm 36 -/
def Decompose (γ2 r : ℤ) : ℤ × ℤ :=
  let rp := r % q
  let r0 := modpm rp (2*γ2)
  if rp - r0 = q - 1 then (0, r0 - 1) else ((rp - r0) / (2*γ2), r0)

/-- Algorithms 37 and 38 -/
def HighBits (γ2 r : ℤ) : ℤ := (Decompose γ2 r).1
def LowBits (γ2 r : ℤ) : ℤ := (Decompose γ2 r).2

/-- Algorithm 39 -/
def MakeHint (γ2 z r : ℤ) : ℤ := if HighBits γ2 r ≠ HighBits γ2 (r + z) then 1 else 0

/-- Algorithm 40 -/
def UseHint (γ2 h r : ℤ) : ℤ :=
  let m := (q - 1) / (2*γ2)
  if h = 1 ∧ LowBits γ2 r > 0 then (HighBits γ2 r + 1) % m
  else if h = 1 ∧ LowBits γ2 r ≤ 0 then (HighBits γ2 r - 1) % m
  else HighBits γ2 r

/-! ## The number-theoretic transform (Section 7.5) -/

/-- Algorithm 43, BitRev8 -/
def brv8 (n : ℕ) : ℕ := ∑ j ∈ range 8, (n / 2^j % 2) * 2^(7-j)

/-- ζ = 1753, a 512th root of unity -/
def ζ : Zq := 1753

/-- the point at which the i-th output of the NTT evaluates. After (2.1) and (7.1) the standard has "w(ζ^…)" for it, a slip that NIST's list mends. -/
def root (i : ℕ) : Zq := ζ^(2 * brv8 i + 1)

/-- NTT(w), as the values of w at the 256 roots of X^256 + 1 (Section 2.5) -/
def NTT (w : ℕ → Zq) (i : ℕ) : Zq := ∑ j ∈ range 256, w j * root i ^ j

/-- the inverse transform; 8347681 = 256⁻¹ mod q, as in Algorithm 42 -/
def invNTT (v : ℕ → Zq) (j : ℕ) : Zq := 8347681 * ∑ i ∈ range 256, v i * (root i)⁻¹ ^ j

/-! ## Loops that may not end

The samplers read hash output until they have found enough usable values. Nothing is assumed about that output, so here they may
never find enough. An algorithm that samples is written as a `Run`: its result when each loop may take at most `n` rounds, or `none`. -/

abbrev Run := ReaderT ℕ Option

/-- at most `n` rounds of `step`; a round gives the next state (`inl`) or the loop's result (`inr`) -/
def rounds {σ γ : Type} (step : σ → Option (σ ⊕ γ)) : ℕ → σ → Option γ
  | 0, _ => none
  | n + 1, s => match step s with
    | some (.inl s') => rounds step n s'
    | some (.inr r) => some r
    | none => none

/-- repeat `step`, starting from `s` -/
def Run.loop {σ γ : Type} (step : σ → Run (σ ⊕ γ)) (s : σ) : Run γ := fun n => rounds (fun s => step s n) n s

/-- the algorithm returns `a` -/
def Run.Returns {α : Type} (m : Run α) (a : α) : Prop := ∃ n, m n = some a

/-! ## Sampling (Section 7.3)

`S` is the output stream of SHAKE128 or SHAKE256 on the seed: `S i` is byte i. -/

/-- Algorithm 14 -/
def CoeffFromThreeBytes (b0 b1 b2 : ℕ) : Option ℕ :=
  let z := 2^16 * (b2 % 2^7) + 2^8 * b1 + b0
  if z < q then some z else none

/-- Algorithm 30, RejNTTPoly. State: j, the number of bytes read, and a. -/
def RejNTTPoly (S : ℕ → ℕ) : Run (ℕ → ℤ) :=
  .loop (σ := ℕ × ℕ × (ℕ → ℤ)) (fun (j, i, a) => pure <|
    if j < 256 then .inl <| match CoeffFromThreeBytes (S i) (S (i+1)) (S (i+2)) with
      | some x => (j + 1, i + 3, Function.update a j x)
      | none => (j, i + 3, a)
    else .inr a) (0, 0, fun _ => 0)

/-- Algorithm 29, SampleInBall. State: i, the number of bytes read, and c. The inner loop is steps 7 to 10: it ends at
    the first byte that is at most i. -/
def SampleInBall (τ : ℕ) (S : ℕ → ℕ) : Run (ℕ → ℤ) :=
  let h (k : ℕ) := S (k / 8) / 2^(k % 8) % 2
  .loop (σ := ℕ × ℕ × (ℕ → ℤ)) (fun (i, n, c) =>
    if i ≤ 255 then do
      let n ← .loop (fun n => pure (if S n > i then .inl (n + 1) else .inr n)) n
      let j := S n
      return .inl (i + 1, n + 1, fun m => if m = j then (-1)^h (i + τ - 256) else if m = i then c j else c m)
    else return .inr c) (256 - τ, 8, fun _ => 0)

/-! ## Decoding keys and signatures, encoding w1 (Algorithms 23, 27, 28) -/

section
variable (p : Params)

/-- bits per coefficient of z, and of w1 -/
def zbits : ℕ := 1 + bitlen (p.γ1 - 1).toNat
def wbits : ℕ := bitlen ((q - 1) / (2*p.γ2) - 1).toNat

/-- ρ and t1 from a public key; 10 = bitlen(q − 1) − d -/
def pkRho (pk : List ℕ) : List ℕ := pk.take 32
def pkT1 (pk : List ℕ) (i : ℕ) : ℕ → ℤ := SimpleBitUnpack 10 (part 32 320 i pk)

/-- c̃, z and the hint bytes from a signature -/
def sigC (sig : List ℕ) : List ℕ := sig.take p.lam4
def sigZ (sig : List ℕ) (j : ℕ) : ℕ → ℤ := BitUnpack (zbits p) p.γ1 (part p.lam4 (32 * zbits p) j sig)
def sigY (sig : List ℕ) : List ℕ := sig.drop (p.lam4 + p.l * (32 * zbits p))

/-- w1Encode(w1) -/
def w1Encode (w1 : ℕ → ℕ → ℤ) : List ℕ :=
  (List.range p.k).flatMap fun i => pack (wbits p) fun n => (w1 i n).toNat

/-! ## Verification (Algorithm 8, from step 8) -/

/-- step 9: w'_Approx = NTT⁻¹(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1·2^d)), row i, with coefficients in [0, q) -/
def wApprox (A : ℕ → ℕ → ℕ → Zq) (c : ℕ → ℤ) (t1 z : ℕ → ℕ → ℤ) (i n : ℕ) : ℤ :=
  (invNTT (fun m => ∑ j ∈ range p.l, A i j m * NTT (fun n => z j n) m
    - NTT (fun n => c n) m * NTT (fun n => t1 i n * 2^13) m) n).val

/-- step 10 -/
def w1' (A : ℕ → ℕ → ℕ → Zq) (c : ℕ → ℤ) (pk sig : List ℕ) (i n : ℕ) : ℤ :=
  UseHint p.γ2 (hint p.ω (sigY p sig) i n) (wApprox p A c (pkT1 pk) (sigZ p sig) i n)

/-- **Algorithm 8**, given Â = ExpandA(ρ), c = SampleInBall(c̃), the message representative µ, and
    H = SHAKE256 with λ/4 bytes of output. -/
def Verify (H : List ℕ → List ℕ) (A : ℕ → ℕ → ℕ → Zq) (c : ℕ → ℤ) (pk μ sig : List ℕ) : Prop :=
  HintOk p.k p.ω (sigY p sig) ∧
  (∀ j < p.l, ∀ n < 256, |sigZ p sig j n| < p.γ1 - p.β) ∧
  sigC p sig = H (μ ++ w1Encode p (w1' p A c pk sig))
instance (H : List ℕ → List ℕ) (A : ℕ → ℕ → ℕ → Zq) (c : ℕ → ℤ) (pk μ sig : List ℕ) : Decidable (Verify p H A c pk μ sig) := by
  unfold Verify; infer_instance

/-! ## The verification functions

`H m` and `G m` are the output streams of SHAKE256 and SHAKE128 on the bytes m. -/

variable (H G : List ℕ → ℕ → ℕ)

/-- the first n bytes of a stream -/
def first (n : ℕ) (S : ℕ → ℕ) : List ℕ := (List.range n).map S

/-- Algorithm 32, ExpandA -/
def ExpandA (ρ : List ℕ) : Run (ℕ → ℕ → ℕ → ℤ) := do
  let A ← (List.range p.k).mapM fun r => (List.range p.l).mapM fun s => RejNTTPoly (G (ρ ++ [s, r]))
  return fun r s => (A.getD r []).getD s fun _ => 0

/-- **Algorithm 8**, ML-DSA.Verify_internal, for a message M' of whole bytes -/
def Verify_internal (pk M' sig : List ℕ) : Run Bool :=
  -- steps 2 to 4: a signature that does not decode is rejected
  if ¬ HintOk p.k p.ω (sigY p sig) then return false else do
  let A ← ExpandA p G (pkRho pk)                  -- step 5
  let tr := first 64 (H pk)                       -- step 6
  let μ := first 64 (H (tr ++ M'))                -- step 7
  let c ← SampleInBall p.τ (H (sigC p sig))       -- step 8
  return decide (Verify p (fun m => first p.lam4 (H m)) (fun i j m => A i j m) c pk μ sig)

/-- **Algorithm 3**, ML-DSA.Verify, for a message of whole bytes. For a context that is too long the standard says ⊥, NIST's list `false`. -/
def MLDSA_Verify (pk M sig ctx : List ℕ) : Run Bool :=
  if ctx.length > 255 then return false else
  Verify_internal p H G pk ([0, ctx.length] ++ ctx ++ M) sig

/-- **Algorithm 5**, HashML-DSA.Verify, from step 18: `oid` and `digest` are OID and PH_M, chosen by steps 5 to 17 -/
def HashMLDSA_Verify (pk oid digest sig ctx : List ℕ) : Run Bool :=
  if ctx.length > 255 then return false else
  Verify_internal p H G pk ([1, ctx.length] ++ ctx ++ oid ++ digest) sig
end

/-- the DER encodings of the OIDs of the approved hash functions (2.16.840.1.101.3.4.2.x), each with the length of its digest in bytes.
    Algorithm 5 prints three of the twelve cases; NIST's test vectors have them all. -/
def preHash : List (List ℕ × ℕ) :=
  let oid (x : ℕ) := [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, x]
  [ (oid 4, 28),    -- SHA-224
    (oid 1, 32),    -- SHA-256
    (oid 2, 48),    -- SHA-384
    (oid 3, 64),    -- SHA-512
    (oid 5, 28),    -- SHA-512/224
    (oid 6, 32),    -- SHA-512/256
    (oid 7, 28),    -- SHA3-224
    (oid 8, 32),    -- SHA3-256
    (oid 9, 48),    -- SHA3-384
    (oid 10, 64),   -- SHA3-512
    (oid 11, 32),   -- SHAKE128, 256 bits
    (oid 12, 64) ]  -- SHAKE256, 512 bits

/-! ## Key generation -/

/-- Algorithm 35 -/
def Power2Round (r : ℤ) : ℤ × ℤ :=
  let rp := r % q
  let r0 := modpm rp (2^13)
  ((rp - r0) / 2^13, r0)

/-- Algorithm 15 -/
def CoeffFromHalfByte (η b : ℕ) : Option ℤ :=
  if η = 2 ∧ b < 15 then some (2 - (b % 5 : ℕ))
  else if η = 4 ∧ b < 9 then some (4 - b)
  else none

/-- Algorithm 31, RejBoundedPoly. State: j, the number of bytes read, and a. -/
def RejBoundedPoly (η : ℕ) (S : ℕ → ℕ) : Run (ℕ → ℤ) :=
  .loop (σ := ℕ × ℕ × (ℕ → ℤ)) (fun (j, i, a) => pure <|
    if j < 256 then
      let z := S i
      let (j, a) := match CoeffFromHalfByte η (z % 16) with              -- steps 6 and 8 to 11
        | some z0 => (j + 1, Function.update a j z0)
        | none => (j, a)
      let (j, a) := match CoeffFromHalfByte η (z / 16) with              -- steps 7 and 12 to 15
        | some z1 => if j < 256 then (j + 1, Function.update a j z1) else (j, a)
        | none => (j, a)
      .inl (j, i + 1, a)
    else .inr a) (0, 0, fun _ => 0)

/-- Algorithm 17, BitPack(w, a, b), where c = bitlen(a + b) -/
def BitPack (c : ℕ) (b : ℤ) (w : ℕ → ℤ) : List ℕ := pack c fun n => (b - w n).toNat

section
variable (p : Params) (H G : List ℕ → ℕ → ℕ)

/-- Algorithm 33, ExpandS -/
def ExpandS (ρ : List ℕ) : Run ((ℕ → ℕ → ℤ) × (ℕ → ℕ → ℤ)) := do
  let s1 ← (List.range p.l).mapM fun r => RejBoundedPoly p.η (H (ρ ++ twoBytes r))
  let s2 ← (List.range p.k).mapM fun r => RejBoundedPoly p.η (H (ρ ++ twoBytes (r + p.l)))
  return (fun r => s1.getD r fun _ => 0, fun r => s2.getD r fun _ => 0)

/-- Algorithm 22, pkEncode; 10 = bitlen(q − 1) − d -/
def pkEncode (ρ : List ℕ) (t1 : ℕ → ℕ → ℤ) : List ℕ :=
  ρ ++ (List.range p.k).flatMap fun i => pack 10 fun n => (t1 i n).toNat

/-- bits per coefficient of s1 and s2 -/
def sbits : ℕ := bitlen (2 * p.η)

/-- Algorithm 24, skEncode; 13 = d -/
def skEncode (ρ K tr : List ℕ) (s1 s2 t0 : ℕ → ℕ → ℤ) : List ℕ :=
  ρ ++ K ++ tr ++ ((List.range p.l).flatMap fun i => BitPack (sbits p) p.η (s1 i))
    ++ ((List.range p.k).flatMap fun i => BitPack (sbits p) p.η (s2 i))
    ++ ((List.range p.k).flatMap fun i => BitPack 13 (2^12) (t0 i))

/-- step 5 of Algorithm 6: t = NTT⁻¹(Â ∘ NTT(s1)) + s2, row i, with coefficients in [0, q) -/
def keyT (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 : ℕ → ℕ → ℤ) (i n : ℕ) : ℤ :=
  (invNTT (fun m => ∑ j ∈ range p.l, (A i j m : Zq) * NTT (fun n => s1 j n) m) n + s2 i n : Zq).val

/-- **Algorithm 6**, ML-DSA.KeyGen_internal: the public key and the private key -/
def KeyGen_internal (ξ : List ℕ) : Run (List ℕ × List ℕ) := do
  let h := first 128 (H (ξ ++ [p.k, p.l]))                       -- step 1
  let ρ := h.take 32
  let ρ' := (h.drop 32).take 64
  let K := h.drop 96
  let A ← ExpandA p G ρ                                          -- step 3
  let (s1, s2) ← ExpandS p H ρ'                                  -- step 4
  let t := keyT p A s1 s2                                        -- step 5
  let t1 i n := (Power2Round (t i n)).1                          -- step 6
  let t0 i n := (Power2Round (t i n)).2
  let pk := pkEncode p ρ t1                                      -- step 8
  let tr := first 64 (H pk)                                      -- step 9
  return (pk, skEncode p ρ K tr s1 s2 t0)                        -- steps 10 and 11

/-! ## Decoding a private key (Algorithm 25) -/

/-- where s2 and t0 start -/
def offS2 : ℕ := 128 + p.l * (32 * sbits p)
def offT0 : ℕ := offS2 p + p.k * (32 * sbits p)

variable (sk : List ℕ)
/-- ρ, K and tr -/
def skRho : List ℕ := sk.take 32
def skK : List ℕ := (sk.drop 32).take 32
def skTr : List ℕ := (sk.drop 64).take 64
/-- s1, s2 and t0 -/
def skDecodeS1 (i : ℕ) : ℕ → ℤ := BitUnpack (sbits p) p.η (part 128 (32 * sbits p) i sk)
def skDecodeS2 (i : ℕ) : ℕ → ℤ := BitUnpack (sbits p) p.η (part (offS2 p) (32 * sbits p) i sk)
def skDecodeT0 (i : ℕ) : ℕ → ℤ := BitUnpack 13 (2^12) (part (offT0 p) (32 * 13) i sk)
end

/-! ## Signing -/

section
variable (p : Params) (H G : List ℕ → ℕ → ℕ)

/-- Algorithm 34, ExpandMask(ρ, μ), row r -/
def ExpandMask (ρ : List ℕ) (μ r : ℕ) : ℕ → ℤ :=
  BitUnpack (zbits p) p.γ1 (first (32 * zbits p) (H (ρ ++ twoBytes (μ + r))))

/-- Algorithm 20, HintBitPack, for at most ω nonzero coefficients: their positions, row after row, zeros up to ω bytes,
    and for each row how many there are up to its end -/
def HintBitPack (k ω : ℕ) (h : ℕ → ℕ → ℤ) : List ℕ :=
  let upTo i := (List.range i).flatMap fun i => (List.range 256).filter fun n => h i n ≠ 0
  upTo k ++ List.replicate (ω - (upTo k).length) 0 ++ (List.range k).map fun i => (upTo (i + 1)).length

/-- Algorithm 26, sigEncode -/
def sigEncode (c : List ℕ) (z h : ℕ → ℕ → ℤ) : List ℕ :=
  c ++ ((List.range p.l).flatMap fun i => BitPack (zbits p) p.γ1 (z i)) ++ HintBitPack p.k p.ω h

/-- ‖w‖∞ < B, for k polynomials (Section 2.3) -/
def Below (k : ℕ) (w : ℕ → ℕ → ℤ) (B : ℤ) : Prop := ∀ i < k, ∀ n < 256, |modpm (w i n) q| < B
instance (k : ℕ) (w : ℕ → ℕ → ℤ) (B : ℤ) : Decidable (Below k w B) := by unfold Below; infer_instance

/-- NTT⁻¹(ĉ ∘ NTT(s)) for each polynomial of s -/
def times (c : ℕ → ℤ) (s : ℕ → ℕ → ℤ) (i : ℕ) : ℕ → Zq := invNTT fun m => NTT (fun n => c n) m * NTT (fun n => s i n) m

/-- one round of the loop in Algorithm 7, steps 11 to 28: the signature, or `none` when (z, h) = ⊥. The parts of the key are
    given, with Â = ExpandA(ρ), the message representative μ, and ρ″. A coefficient in Z_q stands for its value in [0, q). -/
def Attempt (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 t0 : ℕ → ℕ → ℤ) (μ ρ'' : List ℕ) (κ : ℕ) : Run (Option (List ℕ)) := do
  let y := ExpandMask p H ρ'' κ                                                       -- step 11
  let w i := invNTT fun m => ∑ j ∈ range p.l, (A i j m : Zq) * NTT (fun n => y j n) m  -- step 12
  let w1 i n := HighBits p.γ2 (w i n).val                                             -- step 13
  let c' := first p.lam4 (H (μ ++ w1Encode p w1))                                     -- step 15
  let c ← SampleInBall p.τ (H c')                                                     -- step 16
  let z i n : Zq := y i n + times c s1 i n                                            -- steps 17, 18 and 20
  let u i n : Zq := w i n - times c s2 i n                                            -- step 19
  let r0 i n := LowBits p.γ2 (u i n).val                                              -- step 21
  if ¬ (Below p.l (fun i n => (z i n).val) (p.γ1 - p.β) ∧ Below p.k r0 (p.γ2 - p.β)) then return none else  -- step 23
  let ct0 := times c t0                                                               -- step 25
  let h i n := MakeHint p.γ2 (-ct0 i n).val (u i n + ct0 i n).val                     -- step 26
  if ¬ (Below p.k (fun i n => (ct0 i n).val) p.γ2 ∧ ∑ i ∈ range p.k, ∑ n ∈ range 256, h i n ≤ p.ω) then return none else  -- step 28
  return some (sigEncode p c' (fun i n => modpm (z i n).val q) h)                     -- step 33

/-- **Algorithm 7**, ML-DSA.Sign_internal, for a message M' of whole bytes, with the limit on the number of rounds that Appendix C allows: at least
    814, in NIST's list 821. `none` when it is reached. State: the number of rounds, and κ. -/
def Sign_internal (limit : ℕ) (sk M' rnd : List ℕ) : Run (Option (List ℕ)) := do
  let A ← ExpandA p G (skRho sk)                                                      -- step 5
  let μ := first 64 (H (skTr sk ++ M'))                                               -- step 6
  let ρ'' := first 64 (H (skK sk ++ rnd ++ μ))                                        -- step 7
  .loop (σ := ℕ × ℕ) (fun (a, κ) => if a = limit then return .inr none else do
    match ← Attempt p H A (skDecodeS1 p sk) (skDecodeS2 p sk) (skDecodeT0 p sk) μ ρ'' κ with
    | some σ => return .inr (some σ)
    | none => return .inl (a + 1, κ + p.l)) (0, 0)                                    -- step 31

/-- **Algorithm 2**, ML-DSA.Sign, for a message of whole bytes and the 32 random bytes rnd: `none` is ⊥ -/
def MLDSA_Sign (limit : ℕ) (sk M ctx rnd : List ℕ) : Run (Option (List ℕ)) :=
  if ctx.length > 255 then return none else
  Sign_internal p H G limit sk ([0, ctx.length] ++ ctx ++ M) rnd

/-- **Algorithm 4**, HashML-DSA.Sign, from step 23: `oid` and `digest` are OID and PH_M, chosen by steps 10 to 22 -/
def HashMLDSA_Sign (limit : ℕ) (sk oid digest ctx rnd : List ℕ) : Run (Option (List ℕ)) :=
  if ctx.length > 255 then return none else
  Sign_internal p H G limit sk ([1, ctx.length] ++ ctx ++ oid ++ digest) rnd
end

/-! ## The rules of the crate

Not from the standard: which private keys load, and which OIDs and digests the pre-hash functions accept. -/

/-- the two halves of t -/
def keyT1 (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 : ℕ → ℕ → ℤ) (i n : ℕ) : ℤ := (Power2Round (keyT p A s1 s2 i n)).1
def keyT0 (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (s1 s2 : ℕ → ℕ → ℤ) (i n : ℕ) : ℤ := (Power2Round (keyT p A s1 s2 i n)).2

/-- s1 and s2, as decoded, are in range: the crate's check beyond Algorithm 25 -/
def InRange (p : Params) (sk : List ℕ) : Prop :=
  (∀ i < p.l, ∀ n < 256, |skDecodeS1 p sk i n| ≤ p.η) ∧ ∀ i < p.k, ∀ n < 256, |skDecodeS2 p sk i n| ≤ p.η
instance (p : Params) (sk : List ℕ) : Decidable (InRange p sk) := by unfold InRange; infer_instance

/-- t1 and t0 as key generation computes them from the ρ, s1 and s2 in a private key; A is ExpandA(ρ) -/
def skT1 (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (sk : List ℕ) : ℕ → ℕ → ℤ := keyT1 p A (skDecodeS1 p sk) (skDecodeS2 p sk)
def skT0 (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (sk : List ℕ) : ℕ → ℕ → ℤ := keyT0 p A (skDecodeS1 p sk) (skDecodeS2 p sk)
/-- the public key that belongs to a private key, given A -/
def skPublic (p : Params) (A : ℕ → ℕ → ℕ → ℤ) (sk : List ℕ) : List ℕ := pkEncode p (skRho sk) (skT1 p A sk)

/-- **The public key that belongs to a private key**: ρ, and t1 computed from ρ, s1 and s2 as in Algorithm 6 -/
def PublicOf (p : Params) (G : List ℕ → ℕ → ℕ) (sk : List ℕ) : Run (List ℕ) := do
  let A ← ExpandA p G (skRho sk)
  return skPublic p A sk

/-- the parts of a private key agree: its t0 and tr are what key generation computes from its ρ, s1 and s2 -/
def Agree (p : Params) (H : List ℕ → ℕ → ℕ) (A : ℕ → ℕ → ℕ → ℤ) (sk : List ℕ) : Prop :=
  (∀ i < p.k, ∀ n < 256, skDecodeT0 p sk i n = skT0 p A sk i n) ∧ skTr sk = first 64 (H (skPublic p A sk))
instance (p : Params) (H : List ℕ → ℕ → ℕ) (A : ℕ → ℕ → ℕ → ℤ) (sk : List ℕ) : Decidable (Agree p H A sk) := by unfold Agree; infer_instance

/-- **What loading a private key checks**, beyond Algorithm 25: s1 and s2 are in [−η, η], and the parts of the key agree.
    This is the crate's own rule; the standard says to run skDecode on trusted input only. -/
def PrivateKeyOk (p : Params) (H G : List ℕ → ℕ → ℕ) (sk : List ℕ) : Run Bool :=
  if ¬ InRange p sk then return false else do
  let A ← ExpandA p G (skRho sk)
  return decide (Agree p H A sk)

/-- What the crate accepts as OID and digest: a DER-encoded OID; a digest of at most 1024 bytes that is as long as the
    function's output if the OID is one of the approved functions, and not empty otherwise. This is the crate's own rule:
    in Algorithm 5 the function is chosen from a list, so OID and digest always fit. -/
def PreHashOk (oid digest : List ℕ) : Prop :=
  (3 ≤ oid.length ∧ oid.getD 0 0 = 0x06 ∧ oid.getD 1 0 < 0x80 ∧ oid.getD 1 0 = oid.length - 2) ∧ digest.length ≤ 1024 ∧
  match preHash.lookup oid with
  | some n => digest.length = n
  | none => digest ≠ []
end Spec
