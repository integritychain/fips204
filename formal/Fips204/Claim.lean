module
public import Fips204.Spec
public import Fips204.Rust.Funs
/-!
# What is assumed, and what is proved

`Claim`, at the end, is what `correct` in `Correct.lean` proves. It is about the translated crate (`Rust/`). To understand it, read this file, `Spec.lean`, and
the library models in `Models.lean` and `TypeModels.lean`.

`f x = ok r` says that the call `f(x)` returns r: it does not panic, and it ends. If the Rust function returns a `Result` of its own, r is `.Ok v` or `.Err e`.
`f x = fail e` says that it panics, and `f x = div` that it never ends. A call has one of these three outcomes (`outcomes`). `toStr "…"` is the text of an error.
`f x ⦃ r => P r ⦄` says that `f x` returns some r, and that P r holds. `f · y` is the function that takes x to `f x y`.
`g.Returns c` says that the algorithm g of `Spec.lean` ends with the result c. Some algorithms have loops that need not end; none of those here has two
results (`one_result` in `check/Unique.lean`).
`_root_.sha3` is the crate `sha3`. Without `_root_`, a module `sha3` of fips204 itself would come first, if there were one.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec

/-- a byte string -/
def bytes (s : List Std.U8) : List ℕ := s.map (·.val)

/-- the bytes of several slices, one slice after another -/
def join (parts : Slice (Slice Std.U8)) : List ℕ := parts.val.flatMap fun s => bytes s.val

/-- a call returns, panics, or never ends -/
theorem outcomes {T : Type} (r : Result T) : (∃ v, r = ok v) ∨ (∃ e, r = fail e) ∨ r = div := by
  cases r using Result.cases with
  | ret v => exact .inl ⟨v, rfl⟩
  | vis i k =>
    cases i with
    | fail e => exact .inr (.inl ⟨e, by rw [Result.fail_eq_vis]; congr 1; funext x; exact x.elim⟩)
  | div => exact .inr (.inr rfl)

/-! ## Assumed: SHAKE

This is about functions of other crates alone: `sha3`, and `digest`, `block-buffer` and `generic-array`, on which it is built. `IsShake` says that they
behave as streams. For secret data fips204 calls `sha3` at a lower level, so that it can wipe the buffers; `IsShakeWiped` says the same of those calls. -/

open Lean Elab Term Meta in
/-- `call_in% f g k`: the call of an outside function named `… .g` in the translation of `f`, without its last k arguments; or, for a g of the form
    `Trait.method`, that method of an implementation of the trait which `f` hands to another function. A function of this crate with such a name is refused:
    nothing may be assumed about it. -/
elab "call_in% " f:ident g:ident k:num : term => do
  let some v := (← getConstInfo (← realizeGlobalConstNoOverload f)).value? | throwError "no body"
  let find (g : Name) (v : Expr) := v.find? fun e => (e.getAppFn.constName?.map (g.isSuffixOf ·)).getD false
  let handed ← (find g.getId.getPrefix v).bindM (m := MetaM) unfoldDefinition?
  let some e := find g.getId v <|> handed.bind (find g.getId) | throwError "no call"
  unless (← getConstInfo e.getAppFn.constName!) matches .axiomInfo _ do throwError "{e.getAppFn} has a body"
  return e.stripArgsN k.getNat

/-- `read` gives out the stream `S m`, in order. `At x m n`: the reader x has absorbed m and has given out n bytes. -/
def Reads {X : Type} (read : X → Slice Std.U8 → Result (X × Slice Std.U8)) (S : List ℕ → ℕ → ℕ)
    (At : X → List ℕ → ℕ → Prop) : Prop :=
  ∀ x m n out, At x m n → read x out ⦃ r => At r.1 m (n + out.val.length) ∧
    bytes r.2.val = (List.range out.val.length).map fun i => S m (n + i) ⦄

/-- Hashing a message in pieces: a hasher from `start` absorbs them, and `finish` turns it into a reader. `Abs c m`: the hasher c has absorbed m. The functions
    are parameters here, so that `check/Assumptions.lean` can show that some functions meet this. -/
structure Stream {Hasher Reader : Type} (S : List ℕ → ℕ → ℕ) (start : Result Hasher) (absorb : Hasher → Slice Std.U8 → Result Hasher)
    (finish : Hasher → Result Reader) (read : Reader → Slice Std.U8 → Result (Reader × Slice Std.U8))
    (Abs : Hasher → List ℕ → Prop) (At : Reader → List ℕ → ℕ → Prop) : Prop where
  start : start ⦃ c => Abs c [] ⦄
  absorb : ∀ c m s, Abs c m → absorb c s ⦃ c => Abs c (m ++ bytes s.val) ⦄
  finish : ∀ c m, Abs c m → finish c ⦃ x => At x m 0 ⦄
  read : Reads read S At

/-- **The assumption**: `default`, `update`, `finalize_xof` and `read` of `Shake256` and `Shake128` (in Rust, `Shake256` is `CoreWrapper<Shake256Core>`) give
    out the streams of SHAKE. `H m` is that of SHAKE256 on the bytes m, and `G m` that of SHAKE128. -/
def IsShake (H G : List ℕ → ℕ → ℕ) : Prop :=
  (∃ Abs At, Stream (Hasher := _root_.digest.core_api.wrapper.CoreWrapper _root_.sha3.Shake256Core ..) H
    (call_in% hashing.h256_xof CoreDefaultDefault.default 0) (call_in% hashing.h256_xof DigestUpdate.update 0)
    (call_in% hashing.h256_xof finalize_xof 1) (call_in% ml_dsa.mu DigestXofReader.read 2) Abs At) ∧
  (∃ Abs At, Stream (Hasher := _root_.digest.core_api.wrapper.CoreWrapper _root_.sha3.Shake128Core ..) G
    (call_in% hashing.g128_xof CoreDefaultDefault.default 0) (call_in% hashing.g128_xof DigestUpdate.update 0)
    (call_in% hashing.g128_xof finalize_xof 1) (call_in% hashing.rej_ntt_poly_loop.body DigestXofReader.read 2) Abs At)

/-- SHAKE256 one block at a time. `Abs c b m`: core c and buffer b have absorbed m. `At x m n`: the reader x has absorbed
    m and has given out n bytes. A block is 136 bytes. -/
structure Blocks {Core Buffer Reader Block : Type} (H : List ℕ → ℕ → ℕ) (core : Result Core) (buffer : Result Buffer)
    (absorb : Buffer → Slice Std.U8 → Core → Result (Buffer × Core))
    (finish : Core → Buffer → Result (Reader × Core × Buffer)) (next : Reader → Result (Block × Reader))
    (read : Block → Result (Slice Std.U8)) (pad : Buffer → Result (Block × (Block → Buffer)))
    (write : Block → Result (Slice Std.U8 × (Slice Std.U8 → Block)))
    (Abs : Core → Buffer → List ℕ → Prop) (At : Reader → List ℕ → ℕ → Prop) : Prop where
  start : ∃ c b, core = ok c ∧ buffer = ok b ∧ Abs c b []
  absorb : ∀ c b m s, Abs c b m → absorb b s c ⦃ r => Abs r.2 r.1 (m ++ bytes s.val) ⦄
  finish : ∀ c b m, Abs c b m → finish c b ⦃ r => At r.1 m 0 ⦄
  next : ∀ x m n, At x m n → next x ⦃ r => At r.2 m (n + 136) ∧
    ∃ s, read r.1 = ok s ∧ bytes s.val = (List.range 136).map fun i => H m (n + i) ⦄
  /-- the calls that only serve to wipe a buffer or a block return -/
  pad : ∀ b, pad b ⦃ _ => True ⦄
  write : ∀ b, write b ⦃ _ => True ⦄

/-- **The assumption for secret input**: the block-level calls in `rej_bounded_poly`, which are those of `shake256_wiped` too, are SHAKE256 one block at
    a time -/
def IsShakeWiped (H : List ℕ → ℕ → ℕ) : Prop :=
  ∃ Abs At, Blocks H (call_in% hashing.rej_bounded_poly Shake256Core.Insts.CoreDefaultDefault.default 0)
    (call_in% hashing.rej_bounded_poly BlockBuffer.Insts.CoreDefaultDefault.default 0)
    (call_in% hashing.rej_bounded_poly_loop0.body digest_blocks_core 3)
    (call_in% hashing.rej_bounded_poly finalize_xof_core 2) (call_in% hashing.rej_bounded_poly read_block 1)
    (call_in% hashing.rej_bounded_poly_loop1.body deref 1) (call_in% hashing.rej_bounded_poly pad_with_zeros 1)
    (call_in% hashing.rej_bounded_poly as_mut_slice 1) Abs At

/-! ## Proved: verifying -/

/-- `call` does what the algorithm `alg` does: it returns what `alg` returns, and where `alg` does not end, it does not end. So it never panics. -/
structure Does {T : Type} (call : Result T) (alg : Run T) : Prop where
  returns : ∀ b, alg.Returns b → call = ok b
  endless : (∀ b, ¬ alg.Returns b) → call = div

/-- σ is the encoding of what it decodes to: Algorithm 26 makes σ again of its c̃, its z and its hint. Two such strings with the same c̃, z and hint
    are one string (`encoded_unique` in `Math/Sign.lean`). For a string of the length of a signature, as the claim has it, this says that
    Algorithm 21 accepts its hint. -/
def OneEncoding (p : Params) (σ : List ℕ) : Prop := sigEncode p (sigC p σ) (sigZ p σ) (hint p.ω (sigY p σ)) = σ

/-- **What is proved** of a loaded key and the methods of `Verifier`: they do what the algorithm of FIPS 204 does, for every message, signature and
    context. `pk` is the byte string that the key was loaded from. -/
structure Verifies (p : Params) (H G : List ℕ → ℕ → ℕ) (pk : List ℕ) {K L SIG : Std.Usize}
    (V : traits.Verifier (types.PublicKey K L) (Std.Array Std.U8 SIG)) (key : types.PublicKey K L) : Prop where
  /-- Algorithm 3 -/
  verify : ∀ message sig ctx, Does (V.verify key message sig ctx) (MLDSA_Verify p H G pk (bytes message.val) (bytes sig.val) (bytes ctx.val))
  /-- Algorithm 3, for a message in parts -/
  multipart_verify : ∀ message sig ctx, Does (V.multipart_verify key message sig ctx)
    (MLDSA_Verify p H G pk (join message) (bytes sig.val) (bytes ctx.val))
  /-- Algorithm 5, for an OID and digest that pass the crate's checks (`PreHashOk`) -/
  hash_verify : ∀ digest sig ctx oid, PreHashOk (bytes oid.val) (bytes digest.val) →
    Does (V.hash_verify key digest sig ctx oid) (HashMLDSA_Verify p H G pk (bytes oid.val) (bytes digest.val) (bytes sig.val) (bytes ctx.val))
  /-- any other OID and digest are rejected -/
  hash_reject : ∀ digest sig ctx oid, ¬ PreHashOk (bytes oid.val) (bytes digest.val) →
    V.hash_verify key digest sig ctx oid = ok false
  /-- **a signature that one of the three accepts has one encoding**: no other bytes pass for its c̃, z and hint -/
  one_encoding : ∀ message parts digest sig ctx oid, V.verify key message sig ctx = ok true ∨
    V.multipart_verify key parts sig ctx = ok true ∨ V.hash_verify key digest sig ctx oid = ok true → OneEncoding p (bytes sig.val)

/-! ## Proved: signing -/

/-- a call returns the signature that an algorithm returns, and the error `text` when the algorithm returns `none`. Where the algorithm does not end, it
    does not end. So it never panics. -/
structure SignsAs {SIG : Std.Usize} (call : Result (core.result.Result (Std.Array Std.U8 SIG) Str)) (alg : Run (Option (List ℕ))) (text : Str) : Prop where
  signature : ∀ σ', alg.Returns (some σ') → ∃ σ, call = ok (.Ok σ) ∧ bytes σ.val = σ'
  error : alg.Returns none → call = ok (.Err text)
  endless : (∀ o, ¬ alg.Returns o) → call = div

/-- The text when Algorithm 2 or 4 returns ⊥. Either the context is too long, which the two say in their own words (`long`). Or there is no signature
    after 821 rounds: then the text is always the same, as Appendix C asks. -/
def bottom (ctx : Slice Std.U8) (long : Str) : Str := if ctx.val.length ≤ 255 then toStr "ML-DSA.Sign: too many attempts" else long

/-- the text for an OID and digest that `PreHashOk` refuses: it names the first of the crate's checks that fails -/
def preHashError (oid digest : List ℕ) : Str :=
  if oid = [] then toStr "HashML-DSA.Sign: OID is empty"
  else if ¬ (3 ≤ oid.length ∧ oid.getD 0 0 = 0x06 ∧ oid.getD 1 0 < 0x80 ∧ oid.getD 1 0 = oid.length - 2) then toStr "HashML-DSA.Sign: OID is not DER encoded"
  else if digest.length > 1024 then toStr "Hash of message is too long, should not be more than 1KiB"
  else if (preHash.lookup oid).isSome then toStr "HashML-DSA.Sign: digest length does not match the OID"
  else toStr "HashML-DSA.Sign: digest is empty"

/-- the buffer that the crate hands to a random number generator -/
noncomputable abbrev zeros32 : Std.Array Std.U8 32#usize := Std.Array.repeat 32#usize 0#u8
/-- the crate asks the generator `rng` for 32 bytes -/
noncomputable abbrev ask {R : Type} (I : rand_core.CryptoRngCore R) (rng : R) := I.RngCoreInst.try_fill_bytes rng (Array.to_slice zeros32)
/-- The generator succeeds: the buffer then holds `rnd`, and the generator's state is `rng'`. In Rust the buffer keeps its length of 32. Its type here
    allows another length; the crate would then find the buffer as it was, with 32 zero bytes (`Array.from_slice`). -/
def Fills {R : Type} (I : rand_core.CryptoRngCore R) (rng rng' : R) (rnd : Std.Array Std.U8 32#usize) : Prop :=
  ∃ s, ask I rng = ok (.Ok (), rng', s) ∧ Array.from_slice zeros32 s = rnd
/-- the generator returns an error -/
def Fails {R : Type} (I : rand_core.CryptoRngCore R) (rng rng' : R) : Prop := ∃ e s, ask I rng = ok (.Err e, rng', s)

/-- `random` asks the generator once, and does as the generator does. On the 32 bytes that the generator writes it is `seeded`; it returns the error `text`
    when the generator returns an error; it panics when the generator panics, and it never ends when the generator never ends. `valid` is what is
    checked before the generator is asked. -/
structure Draws {T R : Type} (valid : Prop) (I : rand_core.CryptoRngCore R) (random : R → Result (core.result.Result T Str × R))
    (seeded : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)) (text : Str) : Prop where
  drawn : valid → ∀ rng rng' rnd, Fills I rng rng' rnd → random rng = (do let r ← seeded rnd; ok (r, rng'))
  failed : valid → ∀ rng rng', Fails I rng rng' → random rng = ok (.Err text, rng')
  panics : valid → ∀ rng e, ask I rng = fail e → random rng = fail e
  hangs : valid → ∀ rng, ask I rng = div → random rng = div
  /-- for other input the generator is not asked, and its state stays: the result is what `seeded` returns, which is then the same for all 32 bytes -/
  refused : ¬ valid → ∀ rng rnd, random rng = (do let r ← seeded rnd; ok (r, rng))

/-- The random number generator of the operating system: `OsRng` of the crate `rand_core`. Nothing is known about it. fips204 calls only its
    `try_fill_bytes`, so only that is in the translation; the other methods are filled in from fips204's own `SystemRng`, where they panic. -/
noncomputable abbrev Os : rand_core.CryptoRngCore rand_core.os.OsRng := rand_core.CryptoRngCore.Blanket {}
  { traits.SystemRng.Insts.Rand_coreRngCore with try_fill_bytes := _root_.rand_core.os.OsRng.Insts.Rand_coreRngCore.try_fill_bytes }

/-- **What is proved** of the methods of `Signer` that sign, for the object `key` of the private key `sk` -/
structure Signs (p : Params) (H G : List ℕ → ℕ → ℕ) (sk : List ℕ) {K L SIG : Std.Usize}
    (S : traits.Signer (types.PrivateKey K L) (Std.Array Std.U8 SIG) (types.PublicKey K L)) (key : types.PrivateKey K L) : Prop where
  /-- Algorithm 2, where the caller gives the random bytes -/
  sign : ∀ rnd message ctx, SignsAs (S.try_sign_with_seed key rnd message ctx)
    (MLDSA_Sign p H G 821 sk (bytes message.val) (bytes ctx.val) (bytes rnd.val)) (bottom ctx (toStr "ML-DSA.Sign: ctx too long"))
  /-- … and for a message in parts -/
  multipart_sign : ∀ rnd message ctx, SignsAs (S.try_multipart_sign_with_seed key rnd message ctx)
    (MLDSA_Sign p H G 821 sk (join message) (bytes ctx.val) (bytes rnd.val)) (bottom ctx (toStr "ML-DSA.Sign: ctx too long"))
  /-- Algorithm 4, for an OID and digest that pass the crate's checks (`PreHashOk`) -/
  hash_sign : ∀ rnd digest ctx oid, PreHashOk (bytes oid.val) (bytes digest.val) →
    SignsAs (S.try_hash_sign_with_seed key rnd digest ctx oid)
      (HashMLDSA_Sign p H G 821 sk (bytes oid.val) (bytes digest.val) (bytes ctx.val) (bytes rnd.val))
      (bottom ctx (toStr "HashML-DSA.Sign: ctx too long"))
  /-- any other OID and digest give an error; the context is checked first -/
  hash_error : ∀ rnd digest ctx oid, ¬ PreHashOk (bytes oid.val) (bytes digest.val) → S.try_hash_sign_with_seed key rnd digest ctx oid =
    ok (.Err (if ctx.val.length ≤ 255 then preHashError (bytes oid.val) (bytes digest.val) else toStr "HashML-DSA.Sign: ctx too long"))
  /-- the same three, with the caller's random number generator -/
  sign_with_rng : ∀ {R : Type} (I : rand_core.CryptoRngCore R) message ctx, Draws (ctx.val.length ≤ 255) I
    (S.try_sign_with_rng I key · message ctx) (S.try_sign_with_seed key · message ctx) (toStr "ML-DSA.Sign: random number generator failed")
  multipart_sign_with_rng : ∀ {R : Type} (I : rand_core.CryptoRngCore R) message ctx, Draws (ctx.val.length ≤ 255) I
    (S.try_multipart_sign_with_rng I key · message ctx) (S.try_multipart_sign_with_seed key · message ctx)
    (toStr "ML-DSA.Sign: random number generator failed")
  hash_sign_with_rng : ∀ {R : Type} (I : rand_core.CryptoRngCore R) digest ctx oid,
    Draws (ctx.val.length ≤ 255 ∧ PreHashOk (bytes oid.val) (bytes digest.val)) I (S.try_hash_sign_with_rng I key · digest ctx oid)
      (S.try_hash_sign_with_seed key · digest ctx oid) (toStr "ML-DSA.Sign: random number generator failed")
  /-- … and with that of the operating system -/
  sign_with_os : ∀ message ctx, S.try_sign key message ctx = (do let (r, _) ← S.try_sign_with_rng Os key () message ctx; ok r)
  multipart_sign_with_os : ∀ message ctx, S.try_multipart_sign key message ctx =
    (do let (r, _) ← S.try_multipart_sign_with_rng Os key () message ctx; ok r)
  hash_sign_with_os : ∀ digest ctx oid, S.try_hash_sign key digest ctx oid =
    (do let (r, _) ← S.try_hash_sign_with_rng Os key () digest ctx oid; ok r)

/-! ## Proved: a module -/

/-- the functions of one module: `KeyGen`, `SerDes` for both kinds of key, `Signer` and `Verifier`, two that belong to no trait, and
    `clone` for both kinds of key -/
structure Api (KG : Type) (K L PK SK SIG : Std.Usize) where
  keygen : traits.KeyGen KG (types.PublicKey K L) (types.PrivateKey K L)
  pubkey : traits.SerDes (types.PublicKey K L) (Std.Array Std.U8 PK) (Std.Array Std.U8 PK)
  privkey : traits.SerDes (types.PrivateKey K L) (Std.Array Std.U8 SK) (zeroize.Zeroizing (Std.Array Std.U8 SK))
  verifier : traits.Verifier (types.PublicKey K L) (Std.Array Std.U8 SIG)
  signer : traits.Signer (types.PrivateKey K L) (Std.Array Std.U8 SIG) (types.PublicKey K L)
  try_keygen : Result (core.result.Result (types.PublicKey K L × types.PrivateKey K L) Str)
  try_keygen_with_rng {R : Type} : rand_core.CryptoRngCore R → R → Result (core.result.Result (types.PublicKey K L × types.PrivateKey K L) Str × R)
  clone_public : types.PublicKey K L → Result (types.PublicKey K L)
  clone_private : types.PrivateKey K L → Result (types.PrivateKey K L)

/-- the text for a private key that `PrivateKeyOk` refuses: it names the first of the three checks that fails. A is the matrix of the key. -/
def LoadError (p : Params) (G : List ℕ → ℕ → ℕ) (sk : List ℕ) (m : Str) : Prop :=
  (¬ InRange p sk → m = toStr "Alg 25: s1 or s2 out of range") ∧ (InRange p sk → ∀ A, (ExpandA p G (skRho sk)).Returns A →
    ((∃ i < p.k, ∃ n < 256, skDecodeT0 p sk i n ≠ skT0 p A sk i n) → m = toStr "Alg 25: t0 does not match s1 and s2") ∧
    ((∀ i < p.k, ∀ n < 256, skDecodeT0 p sk i n = skT0 p A sk i n) → m = toStr "Alg 25: tr does not match the public key"))

section
variable {KG : Type} {K L PK SK SIG : Std.Usize} (p : Params) (H G : List ℕ → ℕ → ℕ) (api : Api KG K L PK SK SIG)

/-- `key` is the object for the public key `pk`: it verifies as the standard says, and `to_bytes` gives `pk` -/
structure IsPublicKey (pk : List ℕ) (key : types.PublicKey K L) : Prop where
  verifies : Verifies p H G pk api.verifier key
  to_bytes : ∃ b, api.pubkey.to_bytes key = ok b ∧ bytes b.val = pk

/-- `key` is the object for the private key `sk`, to which the public key `pk` belongs -/
structure IsPrivateKey (sk pk : List ℕ) (key : types.PrivateKey K L) : Prop where
  /-- `sk` passes the checks for loading -/
  passes : (PrivateKeyOk p H G sk).Returns true
  belongs : (PublicOf p G sk).Returns pk
  /-- signing with it is as the standard says -/
  signs : Signs p H G sk api.signer key
  to_bytes : ∃ b, api.privkey.to_bytes key = ok b ∧ bytes b.val = sk
  get_public_key : ∃ k, api.signer.get_public_key key = ok k ∧ IsPublicKey p H G api pk k

/-- σ is a signature that a method returns with some seed, with some random number generator, or with that of the operating system -/
def Makes {T : Type} (seeded : Std.Array Std.U8 32#usize → Result (core.result.Result T Str))
    (random : ∀ {R : Type}, rand_core.CryptoRngCore R → R → Result (core.result.Result T Str × R)) (os : Result (core.result.Result T Str)) (σ : T) : Prop :=
  (∃ rnd, seeded rnd = ok (.Ok σ)) ∨ (∃ (R : Type) (I : rand_core.CryptoRngCore R) (rng rng' : R), random I rng = ok (.Ok σ, rng')) ∨ os = ok (.Ok σ)

/-- `pubkey` accepts every signature that `key` makes -/
structure Accepts (key : types.PrivateKey K L) (pubkey : types.PublicKey K L) : Prop where
  sign : ∀ message ctx σ, Makes (api.signer.try_sign_with_seed key · message ctx) (fun I rng => api.signer.try_sign_with_rng I key rng message ctx)
    (api.signer.try_sign key message ctx) σ → api.verifier.verify pubkey message σ ctx = ok true
  /-- for a message in parts -/
  multipart_sign : ∀ message ctx σ, Makes (api.signer.try_multipart_sign_with_seed key · message ctx)
    (fun I rng => api.signer.try_multipart_sign_with_rng I key rng message ctx) (api.signer.try_multipart_sign key message ctx) σ →
      api.verifier.multipart_verify pubkey message σ ctx = ok true
  /-- for a message that is hashed first -/
  hash_sign : ∀ digest ctx oid σ, Makes (api.signer.try_hash_sign_with_seed key · digest ctx oid)
    (fun I rng => api.signer.try_hash_sign_with_rng I key rng digest ctx oid) (api.signer.try_hash_sign key digest ctx oid) σ →
      api.verifier.hash_verify pubkey digest σ ctx oid = ok true

/-- **What is proved** of a module -/
structure ModuleCorrect : Prop where
  /-- `keygen_from_seed` is Algorithm 6: where the algorithm returns a pair of keys, it returns the objects for them, … -/
  keygen_from_seed : ∀ (ξ : Std.Array Std.U8 32#usize) pk sk, (KeyGen_internal p H G (bytes ξ.val)).Returns (pk, sk) →
    ∃ a b, api.keygen.keygen_from_seed ξ = ok (a, b) ∧ IsPublicKey p H G api pk a ∧ IsPrivateKey p H G api sk pk b
  /-- … and where the algorithm does not end, it does not end. So it never panics. -/
  keygen_endless : ∀ ξ : Std.Array Std.U8 32#usize, (∀ r, ¬ (KeyGen_internal p H G (bytes ξ.val)).Returns r) → api.keygen.keygen_from_seed ξ = div
  /-- `try_keygen_with_rng` is Algorithm 1: it calls `keygen_from_seed` on the 32 bytes that the generator writes, and returns
      an error when the generator does -/
  keygen_with_rng : ∀ {R : Type} (I : rand_core.CryptoRngCore R), Draws True I (api.keygen.try_keygen_with_rng I)
    (fun ξ => (do let r ← api.keygen.keygen_from_seed ξ; ok (.Ok r))) (toStr "KeyGen: Random number generator failed")
  /-- `try_keygen` does this with the generator of the operating system -/
  keygen_with_os : api.keygen.try_keygen = (do let (r, _) ← api.keygen.try_keygen_with_rng Os (); ok r)
  /-- the two functions of the module itself are the methods of these names -/
  keygen_free : api.try_keygen = api.keygen.try_keygen ∧
    ∀ {R : Type} (I : rand_core.CryptoRngCore R) rng, api.try_keygen_with_rng I rng = api.keygen.try_keygen_with_rng I rng
  /-- every byte string of the right length loads as a public key -/
  load_public : ∀ b : Std.Array Std.U8 PK, ∃ key, api.pubkey.try_from_bytes b = ok (.Ok key) ∧ IsPublicKey p H G api (bytes b.val) key
  /-- a private key loads when it passes `PrivateKeyOk`, … -/
  load_private : ∀ b : Std.Array Std.U8 SK, (PrivateKeyOk p H G (bytes b.val)).Returns true →
    ∃ key pk, api.privkey.try_from_bytes b = ok (.Ok key) ∧ IsPrivateKey p H G api (bytes b.val) pk key
  /-- … is an error when it does not, … -/
  load_private_error : ∀ b : Std.Array Std.U8 SK, (PrivateKeyOk p H G (bytes b.val)).Returns false →
    ∃ m, api.privkey.try_from_bytes b = ok (.Err m) ∧ LoadError p G (bytes b.val) m
  /-- … and where the check does not end, loading does not end. So it never panics. -/
  load_private_endless : ∀ b : Std.Array Std.U8 SK, (∀ a, ¬ (PrivateKeyOk p H G (bytes b.val)).Returns a) → api.privkey.try_from_bytes b = div
  /-- **a signature that `key` makes is accepted** by the object for the public key that belongs to it -/
  accepts : ∀ sk pk key pubkey, IsPrivateKey p H G api sk pk key → IsPublicKey p H G api pk pubkey → Accepts api key pubkey
  /-- the clone of a key is the same key -/
  clone : (∀ key, api.clone_public key = ok key) ∧ ∀ key, api.clone_private key = ok key
end

/-- the module `ml_dsa_44` -/
noncomputable abbrev api44 : Api ml_dsa_44.KG 4#usize 4#usize 1312#usize 2560#usize 2420#usize where
  keygen := ml_dsa_44.KG.Insts.Fips204TraitsKeyGenPublicKey44PrivateKey44
  pubkey := types.PublicKey44.Insts.Fips204TraitsSerDesArrayU81312ArrayU81312
  privkey := types.PrivateKey44.Insts.Fips204TraitsSerDesArrayU82560ZeroizingArrayU82560
  verifier := types.PublicKey44.Insts.Fips204TraitsVerifierArrayU82420
  signer := types.PrivateKey44.Insts.Fips204TraitsSignerArrayU82420PublicKey44
  try_keygen := ml_dsa_44.try_keygen
  try_keygen_with_rng := ml_dsa_44.try_keygen_with_rng
  clone_public := types.PublicKey.Insts.CoreCloneClone.clone
  clone_private := types.PrivateKey44.Insts.CoreCloneClone.clone

/-- the module `ml_dsa_65` -/
noncomputable abbrev api65 : Api ml_dsa_65.KG 6#usize 5#usize 1952#usize 4032#usize 3309#usize where
  keygen := ml_dsa_65.KG.Insts.Fips204TraitsKeyGenPublicKey65PrivateKey65
  pubkey := types.PublicKey65.Insts.Fips204TraitsSerDesArrayU81952ArrayU81952
  privkey := types.PrivateKey65.Insts.Fips204TraitsSerDesArrayU84032ZeroizingArrayU84032
  verifier := types.PublicKey65.Insts.Fips204TraitsVerifierArrayU83309
  signer := types.PrivateKey65.Insts.Fips204TraitsSignerArrayU83309PublicKey65
  try_keygen := ml_dsa_65.try_keygen
  try_keygen_with_rng := ml_dsa_65.try_keygen_with_rng
  clone_public := types.PublicKey.Insts.CoreCloneClone.clone
  clone_private := types.PrivateKey65.Insts.CoreCloneClone.clone

/-- the module `ml_dsa_87` -/
noncomputable abbrev api87 : Api ml_dsa_87.KG 8#usize 7#usize 2592#usize 4896#usize 4627#usize where
  keygen := ml_dsa_87.KG.Insts.Fips204TraitsKeyGenPublicKey87PrivateKey87
  pubkey := types.PublicKey87.Insts.Fips204TraitsSerDesArrayU82592ArrayU82592
  privkey := types.PrivateKey87.Insts.Fips204TraitsSerDesArrayU84896ZeroizingArrayU84896
  verifier := types.PublicKey87.Insts.Fips204TraitsVerifierArrayU84627
  signer := types.PrivateKey87.Insts.Fips204TraitsSignerArrayU84627PublicKey87
  try_keygen := ml_dsa_87.try_keygen
  try_keygen_with_rng := ml_dsa_87.try_keygen_with_rng
  clone_public := types.PublicKey.Insts.CoreCloneClone.clone
  clone_private := types.PrivateKey87.Insts.CoreCloneClone.clone

/-- The public constants: the lengths of public keys, private keys and signatures (Table 2), and the OIDs of `preHash` under their names -/
def Constants : Prop :=
  (ml_dsa_44.PK_LEN, ml_dsa_44.SK_LEN, ml_dsa_44.SIG_LEN) = (1312#usize, 2560#usize, 2420#usize) ∧
  (ml_dsa_65.PK_LEN, ml_dsa_65.SK_LEN, ml_dsa_65.SIG_LEN) = (1952#usize, 4032#usize, 3309#usize) ∧
  (ml_dsa_87.PK_LEN, ml_dsa_87.SK_LEN, ml_dsa_87.SIG_LEN) = (2592#usize, 4896#usize, 4627#usize) ∧
  [types.pre_hash.SHA2_224, types.pre_hash.SHA2_256, types.pre_hash.SHA2_384, types.pre_hash.SHA2_512, types.pre_hash.SHA2_512_224,
    types.pre_hash.SHA2_512_256, types.pre_hash.SHA3_224, types.pre_hash.SHA3_256, types.pre_hash.SHA3_384, types.pre_hash.SHA3_512,
    types.pre_hash.SHAKE_128, types.pre_hash.SHAKE_256].map (fun oid => bytes oid.val) = preHash.map (·.1)

/-- **The claim**: the constants are right, and if `H` and `G` are what the crate gets from SHAKE256 and SHAKE128, the three modules are correct -/
def Claim : Prop := Constants ∧ ∀ H G, IsShake H G → IsShakeWiped H →
  ModuleCorrect mldsa44 H G api44 ∧ ModuleCorrect mldsa65 H G api65 ∧ ModuleCorrect mldsa87 H G api87
end fips204
