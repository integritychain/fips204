module
public import Fips204.Code.PublicVerify
public import Fips204.Code.Sign
/-!
# The public functions for signing

`signs_of_key`: for an object that holds a private key, the methods of `Signer` are Algorithms 2 and 4 (`Signs`), with the
limit of 821 rounds that the crate sets. `Correct.lean` puts this together with keys and verification.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
attribute [local irreducible] ml_dsa.sign_internal  -- as in `Sign`
open Spec
variable {H G : List ℕ → ℕ → ℕ}

/-! ## Facts about `SignsAs` and `Draws` -/

theorem SignsAs.of_sim {SIG : Std.Usize} {call : Result (core.result.Result (Std.Array Std.U8 SIG) Str)} {alg : Run (Option (List ℕ))}
    (h : Sim Reply call alg) : SignsAs call alg (toStr "ML-DSA.Sign: too many attempts") := by
  refine ⟨fun σ' ⟨n, e⟩ => ?_, fun ⟨n, e⟩ => ?_, h.endless⟩
  · obtain ⟨r, e, hr⟩ := ex_ok (h.total e)
    cases r with
    | Ok σ => exact ⟨σ, e, hr⟩
    | Err m => exact hr.elim
  · obtain ⟨r, e, hr⟩ := ex_ok (h.total e)
    cases r with
    | Ok σ => exact hr.elim
    | Err m => rw [e, show m = _ from hr]

/-- an error at once, where the algorithm returns ⊥ at once -/
theorem SignsAs.refused {SIG : Std.Usize} (text : Str) : SignsAs (SIG := SIG) (ok (.Err text)) (pure none) text :=
  ⟨fun σ' ⟨n, e⟩ => (by cases Run.pure_some.mp e), fun _ => rfl, fun n => (n none ⟨0, rfl⟩).elim⟩

/-- a signature that the call returns is one of the algorithm -/
theorem SignsAs.of_ok {SIG : Std.Usize} {call : Result (core.result.Result (Std.Array Std.U8 SIG) Str)} {alg : Run (Option (List ℕ))} {text : Str}
    (h : SignsAs call alg text) {σ : Std.Array Std.U8 SIG} (e : call = ok (.Ok σ)) : alg.Returns (some (bytes σ.val)) := by
  by_cases n : ∀ o, ¬ alg.Returns o
  · rw [h.endless n] at e; simp at e
  obtain ⟨o, ho⟩ := not_forall_not.mp n
  cases o with
  | none => have e' := h.error ho; rw [e] at e'; simp at e'
  | some σ' =>
    obtain ⟨σ1, e', h1⟩ := h.signature σ' ho
    rw [e] at e'
    obtain rfl : σ = σ1 := by simpa using e'
    rw [h1]; exact ho

/-- hash, then sign: M' is what follows tr in the hash input -/
theorem hash_then_sign (hS : IsShake H G) (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {K L LD W1 SIG : Std.Usize}
    {β γ1 γ2 ω τ : Std.I32} (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) {sk : List ℕ} {key : types.PrivateKey K L}
    (hg : GoodPrivate p sk key) (rnd : Std.Array Std.U8 32#usize) (head tail : Slice (Slice Std.U8)) {M' : List ℕ}
    (h : join head ++ join tail = bytes key.tr.val ++ M') :
    SignsAs (do let mu ← ml_dsa.mu head tail; ml_dsa.sign_internal false LD SIG W1 β γ1 γ2 ω τ key mu rnd)
      (Sign_internal p H G 821 sk M' (bytes rnd.val)) (toStr "ML-DSA.Sign: too many attempts") := by
  obtain ⟨μ, e, hμ⟩ := ex_ok (mu_spec hS head tail)
  rw [h, hg.key.tr] at hμ
  rw [e, bind_ok]
  exact .of_sim (sign_internal_sim hS hW hp U hg M' μ hμ rnd)

/-- the zeroed buffer after the generator has written `a` to it -/
theorem filled (a : Std.Array Std.U8 32#usize) : Array.from_slice (Std.Array.repeat 32#usize 0#u8) (Array.to_slice a) = a := by
  apply Std.Array.ext
  rw [Array.from_slice_val _ _ (by simp [Array.to_slice])]; simp [Array.to_slice]

/-- what a method with a generator returns, the method with a seed returns for some seed -/
theorem Draws.seed {T R : Type} {valid : Prop} {I : rand_core.CryptoRngCore R} {random : R → Result (core.result.Result T Str × R)}
    {seeded : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)} {text : Str} (d : Draws valid I random seeded text) {rng rng' : R} {σ : T}
    (h : random rng = ok (.Ok σ, rng')) : ∃ rnd, seeded rnd = ok (.Ok σ) := by
  have of {rnd rng1} (e : random rng = (do let r ← seeded rnd; ok (r, rng1))) : ∃ rnd, seeded rnd = ok (.Ok σ) := by
    obtain ⟨r, e, e'⟩ := bind_inv (e.symm.trans h)
    simp only [ok.injEq, Prod.mk.injEq] at e'
    exact ⟨rnd, by rw [e, e'.1]⟩
  by_cases v : valid
  · rcases outcomes (ask I rng) with ⟨⟨_ | x, rng1, s⟩, g⟩ | ⟨x, g⟩ | g
    · exact of (d.drawn v _ _ _ ⟨s, g, rfl⟩)
    · have e := d.failed v _ _ ⟨x, s, g⟩; rw [h] at e; simp at e
    · rw [d.panics v _ _ g] at h; simp at h
    · rw [d.hangs v _ g] at h; simp at h
  · exact of (d.refused v rng zeros32)

/-! ## Asking the generator -/

/-- ask the generator for 32 bytes and go on with them; `m` is the message when it fails -/
noncomputable def draw {T R : Type} (I : rand_core.RngCore R) (m : Str) (rng : R) (work : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)) :
    Result (core.result.Result T Str × R) := do
  let (r, rng1, s) ← I.try_fill_bytes rng (Array.to_slice zeros32)
  match r with
  | .Ok _ => do
    let r ← work (Array.from_slice zeros32 s)
    ok (r, rng1)
  | .Err _ => ok (.Err m, rng1)

theorem draw_draws {T R : Type} (I : rand_core.CryptoRngCore R) (m : Str) (work : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)) :
    Draws True I (draw I.RngCoreInst m · work) work m where
  drawn := by rintro _ rng rng' _ ⟨s, h, rfl⟩; simp only [ask] at h; simp only [draw, h, bind_ok, uncurry_apply_pair]
  failed := by rintro _ rng rng' ⟨e, s, h⟩; simp only [ask] at h; simp only [draw, h, bind_ok, uncurry_apply_pair]
  panics := by intro _ rng e h; simp only [ask] at h; simp only [draw, h, bind_fail]
  hangs := by intro _ rng h; simp only [ask] at h; simp only [draw, h, bind_div]
  refused h := absurd trivial h

/-- the generator behind the methods that take none passes on what `Os` answers: the bytes, or the error -/
theorem system_os : rand_core.CryptoRngCore.Blanket traits.SystemRng.Insts.Rand_coreCryptoRng traits.SystemRng.Insts.Rand_coreRngCore = Os := by
  have h : traits.SystemRng.Insts.Rand_coreRngCore.try_fill_bytes = rand_core.os.OsRng.Insts.Rand_coreRngCore.try_fill_bytes := by
    funext u buffer
    refine (congrArg (Std.bind _) (funext fun ⟨r, _, s⟩ => ?_)).trans (Std.bind_pure _)
    cases r <;> simp only [uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch, residual_err, bind_ok]
  unfold Os; rw [← h]

/-- the generator behind the methods that take a seed writes that seed -/
noncomputable abbrev Dummy := rand_core.CryptoRngCore.Blanket traits.DummyRng.Insts.Rand_coreCryptoRng traits.DummyRng.Insts.Rand_coreRngCore
theorem dummy_fills (seed : Std.Array Std.U8 32#usize) : Fills Dummy { data := seed } { data := seed } seed := by
  refine ⟨Array.to_slice seed, ?_, filled seed⟩
  show traits.DummyRng.Insts.Rand_coreRngCore.try_fill_bytes _ _ = _
  unfold traits.DummyRng.Insts.Rand_coreRngCore.try_fill_bytes
  simp only [lift, bind_ok]
  obtain ⟨s, e, hs⟩ := ex_ok (core.slice.Slice.copy_from_slice.step_spec core.marker.CopyU8 (Array.to_slice (Std.Array.repeat 32#usize 0#u8))
    (Array.to_slice seed) (by simp [Array.to_slice]))
  rw [e, bind_ok, hs]

/-- A method with a generator, for one input: when the input is valid it asks the generator and goes on with `work`, otherwise it returns an error.
    `failure` and `refusal` are the texts when the generator fails and when the input is not valid. -/
structure Asks {T : Type} (valid : Prop) (call : ∀ {R : Type}, rand_core.CryptoRngCore R → R → Result (core.result.Result T Str × R))
    (work : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)) (failure refusal : Str) : Prop where
  asks : valid → ∀ {R : Type} (I : rand_core.CryptoRngCore R) rng, call I rng = draw I.RngCoreInst failure rng work
  refuses : ¬ valid → ∀ {R : Type} (I : rand_core.CryptoRngCore R) rng, call I rng = ok (.Err refusal, rng)

section
variable {T : Type} {valid : Prop} {call : ∀ {R : Type}, rand_core.CryptoRngCore R → R → Result (core.result.Result T Str × R)}
  {work : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)} {failure refusal : Str}

/-- the method that takes a seed instead -/
noncomputable def seeded (call : ∀ {R : Type}, rand_core.CryptoRngCore R → R → Result (core.result.Result T Str × R)) (rnd : Std.Array Std.U8 32#usize) :
    Result (core.result.Result T Str) := do
  let (r, _) ← call Dummy { data := rnd }
  ok r

theorem Asks.seeded (h : Asks valid call work failure refusal) (v : valid) (rnd : Std.Array Std.U8 32#usize) : fips204.seeded call rnd = work rnd := by
  unfold fips204.seeded
  simp only [h.asks v]
  rw [(draw_draws Dummy failure work).drawn trivial _ _ rnd (dummy_fills rnd)]
  simp only [Std.bind_assoc, bind_ok, uncurry_apply_pair]
  exact Std.bind_pure _

theorem Asks.refused (h : Asks valid call work failure refusal) (v : ¬ valid) (rnd : Std.Array Std.U8 32#usize) :
    fips204.seeded call rnd = ok (.Err refusal) := by
  unfold fips204.seeded; simp only [h.refuses v, bind_ok, uncurry_apply_pair]

theorem Asks.draws (h : Asks valid call work failure refusal) {R : Type} (I : rand_core.CryptoRngCore R) :
    Draws valid I (call I) (fips204.seeded call) failure := by
  by_cases v : valid
  · have e := h.asks v I
    have d := draw_draws I failure work
    exact ⟨fun _ rng rng' rnd hf => by rw [e, h.seeded v]; exact d.drawn trivial _ _ _ hf, fun _ rng rng' hf => by rw [e]; exact d.failed trivial _ _ hf,
      fun _ rng x g => by rw [e]; exact d.panics trivial _ _ g, fun _ rng g => by rw [e]; exact d.hangs trivial _ g, fun h => absurd v h⟩
  · exact ⟨fun h => absurd h v, fun h => absurd h v, fun h => absurd h v, fun h => absurd h v,
      fun _ rng rnd => by rw [h.refuses v, h.refused v, bind_ok]⟩
end

/-! ## Signing, for any numbers -/

/-- The bodies of the two methods that the macro writes out, with the numbers as parameters and in terms of `draw`. -/
structure Bodies {K L SIG : Std.Usize} (S : traits.Signer (types.PrivateKey K L) (Std.Array Std.U8 SIG) (types.PublicKey K L))
    (LD W1 : Std.Usize) (β γ1 γ2 ω τ : Std.I32) : Prop where
  sign : ∀ {R : Type} (I : rand_core.CryptoRngCore R) key rng message ctx, S.try_multipart_sign_with_rng I key rng message ctx =
    if Slice.len ctx < 256#usize then (do
      let b ← Array.index_usize (core.num.Usize.to_le_bytes (Slice.len ctx)) 0#usize
      draw I.RngCoreInst (toStr "ML-DSA.Sign: random number generator failed") rng fun rnd => do
        let mu ← ml_dsa.mu (Array.to_slice (Array.make 4#usize [Array.to_slice key.tr, Array.to_slice (Array.make 1#usize [0#u8]),
          Array.to_slice (Array.make 1#usize [b]), ctx])) message
        ml_dsa.sign_internal false LD SIG W1 β γ1 γ2 ω τ key mu rnd)
    else ok (.Err (toStr "ML-DSA.Sign: ctx too long"), rng)
  hash : ∀ {R : Type} (I : rand_core.CryptoRngCore R) key rng digest ctx oid, S.try_hash_sign_with_rng I key rng digest ctx oid =
    if Slice.len ctx < 256#usize then (do
      let r ← check_pre_hash digest oid
      match r with
      | .Ok _ => do
        let b ← Array.index_usize (core.num.Usize.to_le_bytes (Slice.len ctx)) 0#usize
        draw I.RngCoreInst (toStr "ML-DSA.Sign: random number generator failed") rng fun rnd => do
          let mu ← ml_dsa.mu (Array.to_slice (Array.make 6#usize [Array.to_slice key.tr, Array.to_slice (Array.make 1#usize [1#u8]),
            Array.to_slice (Array.make 1#usize [b]), ctx, oid, digest])) (Array.to_slice (Std.Array.empty (Slice Std.U8)))
          ml_dsa.sign_internal false LD SIG W1 β γ1 γ2 ω τ key mu rnd
      | .Err m => ok (.Err m, rng))
    else ok (.Err (toStr "HashML-DSA.Sign: ctx too long"), rng)

section
variable {K L SIG : Std.Usize} {S : traits.Signer (types.PrivateKey K L) (Std.Array Std.U8 SIG) (types.PublicKey K L)}

/-- the methods that the crate defines once, in the trait -/
structure Defaults (S : traits.Signer (types.PrivateKey K L) (Std.Array Std.U8 SIG) (types.PublicKey K L)) : Prop where
  sign_with_rng : ∀ {R : Type} (I : rand_core.CryptoRngCore R), S.try_sign_with_rng I = traits.Signer.try_sign_with_rng.default S I
  sign : S.try_sign_with_seed = traits.Signer.try_sign_with_seed.default S
  multipart_sign : S.try_multipart_sign_with_seed = traits.Signer.try_multipart_sign_with_seed.default S
  hash_sign : S.try_hash_sign_with_seed = traits.Signer.try_hash_sign_with_seed.default S
  sign_os : S.try_sign = traits.Signer.try_sign.default S
  multipart_sign_os : S.try_multipart_sign = traits.Signer.try_multipart_sign.default S
  hash_sign_os : S.try_hash_sign = traits.Signer.try_hash_sign.default S

/-- **All methods of `Signer` that sign, for a key object that holds the private key `sk`** -/
theorem signs_of_key (hS : IsShake H G) (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {LD W1 : Std.Usize}
    {β γ1 γ2 ω τ : Std.I32} (U : Args p K L LD W1 SIG β γ1 γ2 ω τ) (B : Bodies S LD W1 β γ1 γ2 ω τ) (D : Defaults S)
    {sk : List ℕ} {key : types.PrivateKey K L} (hg : GoodPrivate p sk key) : Signs p H G sk S key := by
  have hl (ctx : Slice Std.U8) : (Slice.len ctx).val = ctx.val.length := by simp
  have lt (ctx : Slice Std.U8) : Slice.len ctx < 256#usize ↔ ctx.val.length ≤ 255 := by
    have := hl ctx
    rw [UScalar.lt_equiv, this]; exact Nat.lt_succ_iff
  -- what the two methods do with the 32 bytes
  have a1 (message ctx) : ∃ work, Asks (ctx.val.length ≤ 255) (fun I rng => S.try_multipart_sign_with_rng I key rng message ctx) work
      (toStr "ML-DSA.Sign: random number generator failed") (toStr "ML-DSA.Sign: ctx too long") ∧
      (ctx.val.length ≤ 255 → ∀ rnd, SignsAs (work rnd) (MLDSA_Sign p H G 821 sk (join message) (bytes ctx.val) (bytes rnd.val))
        (toStr "ML-DSA.Sign: too many attempts")) := by
    by_cases h : ctx.val.length ≤ 255
    · obtain ⟨b, e, hb⟩ := low_byte_usize (Slice.len ctx) (by have := hl ctx; omega)
      refine ⟨_, ⟨fun _ _ I rng => by rw [B.sign, ite_eq_left ((lt ctx).mpr h), hb, bind_ok], fun h' => absurd h h'⟩, fun _ rnd => ?_⟩
      unfold MLDSA_Sign
      rw [bytes_length, ite_eq_right (by omega)]
      exact hash_then_sign hS hW hp U hg rnd _ _ (by rw [hl] at e; simp [join, Array.to_slice, bytes, e])
    · exact ⟨fun _ => ok (.Err (toStr "ML-DSA.Sign: ctx too long")),
        ⟨fun h' => absurd h' h, fun _ _ I rng => by rw [B.sign, ite_eq_right fun h' => h ((lt ctx).mp h')]⟩, fun h' => absurd h' h⟩
  have a2 (digest ctx oid) : ∃ work, Asks (ctx.val.length ≤ 255 ∧ PreHashOk (bytes oid.val) (bytes digest.val))
      (fun I rng => S.try_hash_sign_with_rng I key rng digest ctx oid) work (toStr "ML-DSA.Sign: random number generator failed")
      (if ctx.val.length ≤ 255 then preHashError (bytes oid.val) (bytes digest.val) else toStr "HashML-DSA.Sign: ctx too long") ∧
      (ctx.val.length ≤ 255 ∧ PreHashOk (bytes oid.val) (bytes digest.val) → ∀ rnd, SignsAs (work rnd)
        (HashMLDSA_Sign p H G 821 sk (bytes oid.val) (bytes digest.val) (bytes ctx.val) (bytes rnd.val)) (toStr "ML-DSA.Sign: too many attempts")) := by
    by_cases h : ctx.val.length ≤ 255
    · rw [ite_eq_left h]
      obtain ⟨b, e, hb⟩ := low_byte_usize (Slice.len ctx) (by have := hl ctx; omega)
      obtain ⟨r, e0, hr⟩ := ex_ok (check_pre_hash_spec digest oid)
      cases r with
      | Err m =>
        obtain ⟨hr, rfl⟩ := hr
        exact ⟨fun _ => ok (.Err (preHashError (bytes oid.val) (bytes digest.val))),
          ⟨fun h' => absurd h'.2 hr, fun _ _ I rng => by rw [B.hash, ite_eq_left ((lt ctx).mpr h), e0, bind_ok]⟩, fun h' => absurd h'.2 hr⟩
      | Ok u =>
        refine ⟨_, ⟨fun _ _ I rng => by
          rw [B.hash, ite_eq_left ((lt ctx).mpr h), e0, bind_ok]; simp only [hb, bind_ok]; rfl, fun h' => absurd ⟨h, hr⟩ h'⟩, fun _ rnd => ?_⟩
        unfold HashMLDSA_Sign
        rw [bytes_length, ite_eq_right (by omega)]
        exact hash_then_sign hS hW hp U hg rnd _ _ (by rw [hl] at e; simp [join, Array.to_slice, bytes, e, Std.Array.empty])
    · rw [ite_eq_right h]
      exact ⟨fun _ => ok (.Err (toStr "HashML-DSA.Sign: ctx too long")),
        ⟨fun h' => absurd h'.1 h, fun _ _ I rng => by rw [B.hash, ite_eq_right fun h' => h ((lt ctx).mp h')]⟩, fun h' => absurd h'.1 h⟩
  -- the methods that the trait defines
  have s1 (rnd message ctx) : S.try_multipart_sign_with_seed key rnd message ctx =
      seeded (fun I rng => S.try_multipart_sign_with_rng I key rng message ctx) rnd := by rw [D.multipart_sign]; rfl
  have s2 (rnd digest ctx oid) : S.try_hash_sign_with_seed key rnd digest ctx oid =
      seeded (fun I rng => S.try_hash_sign_with_rng I key rng digest ctx oid) rnd := by rw [D.hash_sign]; rfl
  have one {R : Type} (I : rand_core.CryptoRngCore R) (rng message ctx) : S.try_sign_with_rng I key rng message ctx =
      S.try_multipart_sign_with_rng I key rng (Array.to_slice (Array.make 1#usize [message])) ctx := by
    rw [D.sign_with_rng]; unfold traits.Signer.try_sign_with_rng.default; simp only [lift, bind_ok]
  have s0 (rnd message ctx) : S.try_sign_with_seed key rnd message ctx =
      S.try_multipart_sign_with_seed key rnd (Array.to_slice (Array.make 1#usize [message])) ctx := by
    rw [D.sign, s1]; unfold traits.Signer.try_sign_with_seed.default seeded; simp only [one]
  have t1 (rnd message ctx) : SignsAs (S.try_multipart_sign_with_seed key rnd message ctx)
      (MLDSA_Sign p H G 821 sk (join message) (bytes ctx.val) (bytes rnd.val)) (bottom ctx (toStr "ML-DSA.Sign: ctx too long")) := by
    obtain ⟨work, a, hw⟩ := a1 message ctx
    by_cases h : ctx.val.length ≤ 255
    · rw [s1, a.seeded h]; unfold bottom; rw [ite_eq_left h]; exact hw h rnd
    · unfold MLDSA_Sign
      rw [bytes_length, ite_eq_left (by omega), s1, a.refused h rnd]; unfold bottom; rw [ite_eq_right h]; exact .refused _
  constructor
  · intro rnd message ctx
    have := t1 rnd (Array.to_slice (Array.make 1#usize [message])) ctx
    rwa [join_one, ← s0] at this
  · exact t1
  · intro rnd digest ctx oid ho
    obtain ⟨work, a, hw⟩ := a2 digest ctx oid
    by_cases h : ctx.val.length ≤ 255
    · rw [s2, a.seeded ⟨h, ho⟩]; unfold bottom; rw [ite_eq_left h]; exact hw ⟨h, ho⟩ rnd
    · unfold HashMLDSA_Sign
      rw [bytes_length, ite_eq_left (by omega), s2, a.refused (fun h' => h h'.1) rnd]; unfold bottom; rw [ite_eq_right h, ite_eq_right h]; exact .refused _
  · intro rnd digest ctx oid ho
    obtain ⟨work, a, -⟩ := a2 digest ctx oid
    rw [s2]; exact a.refused (fun h => ho h.2) rnd
  · intro R I message ctx
    obtain ⟨work, a, -⟩ := a1 (Array.to_slice (Array.make 1#usize [message])) ctx
    simp only [one, s0, s1]; exact a.draws I
  · intro R I message ctx
    obtain ⟨work, a, -⟩ := a1 message ctx
    simp only [s1]; exact a.draws I
  · intro R I digest ctx oid
    obtain ⟨work, a, -⟩ := a2 digest ctx oid
    simp only [s2]; exact a.draws I
  · intro message ctx; rw [D.sign_os, ← system_os]; rfl
  · intro message ctx; rw [D.multipart_sign_os, ← system_os]; rfl
  · intro digest ctx oid; rw [D.hash_sign_os, ← system_os]; rfl
end

end fips204
