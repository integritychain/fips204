module
public import Fips204.Code.PublicSign
public import Fips204.Code.Keys
meta import Lean.Elab.Tactic.Basic
meta import Lean.Meta.Tactic.Delta
/-!
# The theorem

`correct`, at the end: the three modules make, load and write keys, sign, and verify as FIPS 204 says. `Claim.lean` has the exact statement.
Its field `accepts` is proved from the other fields alone: if that fails one day, one of them says too little.
-/
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow
namespace fips204
open Spec
variable {H G : List ℕ → ℕ → ℕ}

/-! ## One proof for the three modules -/

/-- `key_gen` asks the generator for ξ. It is given the buffer for ξ, and gives it back. -/
theorem key_gen_draw {R : Type} (I : rand_core.CryptoRngCore R) {K L PK : Std.Usize} (rng : R) (η : Std.I32) :
    (do let (r, rng1, _) ← ml_dsa.key_gen false K L PK I.RngCoreInst rng η zeros32; ok (r, rng1)) =
      draw I.RngCoreInst (toStr "KeyGen: Random number generator failed") rng fun ξ =>
        (do let r ← ml_dsa.key_gen_internal false K L PK η ξ; ok (.Ok r)) := by
  unfold ml_dsa.key_gen draw
  tidy
  refine (Std.bind_assoc _ _ _).trans (congrArg (Std.bind _) (funext fun ⟨r, rng1, s⟩ => ?_))
  cases r <;> simp only [uncurry_apply_pair, core.result.Result.map_err, core.result.Result.Insts.CoreOpsTry.branch, residual_err, bind_ok, bind_tc_ok,
    Std.bind_assoc, ml_dsa.key_gen.closure.Insts.CoreOpsFunctionFnOnceTupleErrorShared2Str.call_once]

/-- whichever way it was made, some seed gives it -/
theorem Makes.seed {T : Type} {valid : Prop} {seeded : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)}
    {random : ∀ {R : Type}, rand_core.CryptoRngCore R → R → Result (core.result.Result T Str × R)} {os : Result (core.result.Result T Str)} {σ : T}
    (h : Makes seeded random os σ) (d : ∀ {R : Type} (I : rand_core.CryptoRngCore R), Draws valid I (random I) seeded)
    (ho : os = (do let (r, _) ← random Os (); ok r)) : ∃ rnd, seeded rnd = ok (.Ok σ) := by
  obtain h | ⟨R, I, rng, rng', h⟩ | h := h
  · exact h
  · exact (d I).seed h
  · obtain ⟨⟨r, u⟩, e, e'⟩ := bind_inv (ho.symm.trans h)
    simp only [uncurry_apply_pair, ok.injEq] at e'
    exact (d Os).seed (e'▸ e)

theorem clone_array {T : Type} {N : Std.Usize} {inst : core.clone.Clone T} (a : Std.Array T N) (h : ∀ x, inst.clone x = ok x) :
    core.array.CloneArray.clone inst a = ok a := by
  obtain ⟨b, e, rfl⟩ := ex_ok (core.array.CloneArray.clone_spec inst a fun x _ => h x); exact e
theorem clone_polys {N : Std.Usize} (a : Std.Array types.T N) : core.array.CloneArray.clone types.T.Insts.CoreCloneClone a = ok a :=
  clone_array a fun t => by
    show types.T.Insts.CoreCloneClone.clone t = _
    unfold types.T.Insts.CoreCloneClone.clone; rw [clone_array _ fun _ => rfl, bind_ok]
theorem clone_public {K L : Std.Usize} (key : types.PublicKey K L) : types.PublicKey.Insts.CoreCloneClone.clone key = ok key := by
  unfold types.PublicKey.Insts.CoreCloneClone.clone
  rw [clone_array _ fun _ => rfl, bind_ok, clone_array _ fun _ => rfl, bind_ok, clone_polys, bind_ok]
theorem clone_private {K L : Std.Usize} (key : types.PrivateKey K L) : types.PrivateKey.copy key = ok key := by
  unfold types.PrivateKey.copy; simp only [clone_polys, bind_ok]

/-- The facts about one module: its numbers are those of p, and its methods call the functions that the three modules share with them. -/
structure Module (p : Params) {KG : Type} {K L PK SK SIG : Std.Usize} (api : Api KG K L PK SK SIG) (LD W1 : Std.Usize) (η β γ1 γ2 ω τ : Std.I32) : Prop where
  keyArgs : KeyArgs p K L PK SK η
  args : Args p K L LD W1 SIG β γ1 γ2 ω τ
  keygen_from_seed : ∀ ξ, api.keygen.keygen_from_seed ξ = ml_dsa.key_gen_internal false K L PK η ξ
  keygen_with_rng : ∃ m, ∀ {R : Type} (I : rand_core.CryptoRngCore R) rng, api.keygen.try_keygen_with_rng I rng =
    draw I.RngCoreInst m rng fun ξ => (do let r ← ml_dsa.key_gen_internal false K L PK η ξ; ok (.Ok r))
  keygen_with_os : api.keygen.try_keygen = traits.KeyGen.try_keygen.default api.keygen
  keygen_free : api.try_keygen = api.keygen.try_keygen ∧
    ∀ {R : Type} (I : rand_core.CryptoRngCore R) rng, api.try_keygen_with_rng I rng = api.keygen.try_keygen_with_rng I rng
  load_public : ∀ b, api.pubkey.try_from_bytes b = (do let key ← ml_dsa.expand_public K L b; ok (.Ok key))
  load_private : ∀ b, api.privkey.try_from_bytes b = ml_dsa.expand_private K L PK η b
  get_public_key : ∀ key, api.signer.get_public_key key = ml_dsa.private_to_public_key key
  write_public : ∃ r e, (∀ key, api.pubkey.to_bytes key = writePublic PK r key) ∧ Maps (fun x => x >>> D) r e
  write_private : ∀ key, api.privkey.to_bytes key = writePrivate SK η key
  clone_public : ∀ key, api.clone_public key = types.PublicKey.Insts.CoreCloneClone.clone key
  clone_private : ∀ key, api.clone_private key = types.PrivateKey.copy key
  verify : api.verifier.verify = traits.Verifier.verify.default api.verifier
  multipart_verify : ∀ key message sig ctx, api.verifier.multipart_verify key message sig ctx = multipart LD W1 β γ1 γ2 ω τ key message sig ctx
  hash_verify : ∀ key digest sig ctx oid, api.verifier.hash_verify key digest sig ctx oid = hashed LD W1 β γ1 γ2 ω τ key digest sig ctx oid
  signs : Bodies api.signer LD W1 β γ1 γ2 ω τ
  signs_default : Defaults api.signer

theorem module_correct (hS : IsShake H G) (hW : IsShakeWiped H) {p : Params} (hp : p.Approved) {KG : Type} {K L PK SK SIG LD W1 : Std.Usize}
    {η β γ1 γ2 ω τ : Std.I32} {api : Api KG K L PK SK SIG} (c : Module p api LD W1 η β γ1 γ2 ω τ) : ModuleCorrect p H G api := by
  have U := c.keyArgs
  have hpub {pk key} (h : GoodPublic p H pk key) : IsPublicKey p H G api pk key := by
    obtain ⟨r, e, write, hr⟩ := c.write_public
    exact ⟨verifies_of_key hS hp c.args c.verify c.multipart_verify c.hash_verify h.key, by rw [write]; exact ex_ok (writePublic_spec hp U.K U.PK hr h)⟩
  have hpriv {sk key A} (h : GoodPrivate p sk key) (hA : (ExpandA p G (skRho sk)).Returns A)
      (ht : skTr sk = first 64 (H (skPublic p A sk))) (hk : (PrivateKeyOk p H G sk).Returns true) :
      IsPrivateKey p H G api sk (skPublic p A sk) key := by
    obtain ⟨n, eA⟩ := id hA
    refine ⟨hk, ⟨n, Run.bind_some.mpr ⟨A, eA, rfl⟩⟩, signs_of_key hS hW hp c.args c.signs c.signs_default h,
      by rw [c.write_private]; exact ex_ok (writePrivate_spec hp U h), ?_⟩
    obtain ⟨k, e, hk⟩ := ex_ok (private_to_public_key_spec hS hp U h hA ht)
    exact ⟨k, (c.get_public_key key).trans e, hpub hk⟩
  have hlen {sk pk key} (h : IsPrivateKey p H G api sk pk key) : 32 ≤ sk.length := by
    obtain ⟨b, -, rfl⟩ := h.to_bytes
    rw [bytes_length, show b.val.length = SK.val by simp, U.SK]
    unfold skLen offT0 offS2; omega
  have load (b : Std.Array Std.U8 SK) := expand_private_sim (PK := PK) hS hp U b
  constructor
  · intro ξ pk sk h
    obtain ⟨n, e⟩ := id h
    obtain ⟨⟨a, b⟩, e, g1, g2⟩ := ex_ok ((key_gen_internal_sim hS hW hp U ξ).total e)
    obtain ⟨A, hA, e1, -, h2⟩ := generated_agree hp h
    exact ⟨a, b, (c.keygen_from_seed ξ).trans e, hpub g1, by rw [← e1]; exact hpriv g2 hA h2.2 (generated_ok hp h)⟩
  · intro ξ r e
    obtain ⟨⟨pk, sk⟩, h, -⟩ := dspec_of (key_gen_internal_sim hS hW hp U ξ).part ((c.keygen_from_seed ξ).symm.trans e)
    exact ⟨pk, sk, h⟩
  · intro ξ e; rw [c.keygen_from_seed]; exact (key_gen_internal_sim hS hW hp U ξ).safe e
  · intro R I
    obtain ⟨m, e⟩ := c.keygen_with_rng
    have := draw_draws I m fun ξ => (do let r ← ml_dsa.key_gen_internal false K L PK η ξ; ok (.Ok r))
    rw [show api.keygen.try_keygen_with_rng I = _ from funext (e I)]
    simpa only [c.keygen_from_seed] using this
  · rw [c.keygen_with_os, ← system_os]; rfl
  · exact c.keygen_free
  · intro b
    obtain ⟨key, e, hk⟩ := ex_ok (expand_public_spec (L := L) hp hS U.K U.PK b)
    exact ⟨key, by rw [c.load_public, e, bind_ok], hpub ⟨bytes_ok _, by rw [bytes_length, ← U.PK]; simp, hk⟩⟩
  · intro b h
    obtain ⟨n, e⟩ := id h
    obtain ⟨r, e1, hr⟩ := ex_ok ((load b).total e)
    cases r with
    | Err m => exact absurd hr (by simp [Loaded])
    | Ok key =>
      -- the matrix, and what the check says
      have hb := h
      unfold PrivateKeyOk at hb
      obtain ⟨n, e⟩ := hb
      split at e
      · exact absurd (Run.pure_some.mp e) (by simp)
      obtain ⟨A, e2, e⟩ := Run.bind_some.mp e
      have ha : Agree p H A (bytes b.val) := of_decide_eq_true (Run.pure_some.mp e)
      exact ⟨key, skPublic p A (bytes b.val), (c.load_private b).trans e1, hpriv hr.2 ⟨n, e2⟩ ha.2 h⟩
  · intro b ⟨n, e⟩
    obtain ⟨r, e1, hr⟩ := ex_ok ((load b).total e)
    cases r with
    | Ok key => exact absurd hr.1 (by simp)
    | Err m => exact ⟨m, (c.load_private b).trans e1⟩
  · intro b r e
    obtain ⟨a, h, -⟩ := dspec_of (load b).part ((c.load_private b).symm.trans e)
    exact ⟨a, h⟩
  · intro b e; rw [c.load_private]; exact (load b).safe e
  · intro sk pk key pubkey h h'
    refine ⟨fun message ctx σ e => ?_, fun message ctx σ e => ?_, fun digest ctx oid σ e => ?_⟩
    · obtain ⟨rnd, e⟩ := e.seed (h.signs.sign_with_rng · message ctx) (h.signs.sign_with_os message ctx)
      exact (h'.verifies.verify _ _ _ _).mpr (MLDSA_sign_verifies hp (hlen h) h.passes h.belongs ((h.signs.sign _ _ _).of_ok e))
    · obtain ⟨rnd, e⟩ := e.seed (h.signs.multipart_sign_with_rng · message ctx) (h.signs.multipart_sign_with_os message ctx)
      exact (h'.verifies.multipart_verify _ _ _ _).mpr
        (MLDSA_sign_verifies hp (hlen h) h.passes h.belongs ((h.signs.multipart_sign _ _ _).of_ok e))
    · obtain ⟨rnd, e⟩ := e.seed (h.signs.hash_sign_with_rng · digest ctx oid) (h.signs.hash_sign_with_os digest ctx oid)
      by_cases ho : PreHashOk (bytes oid.val) (bytes digest.val)
      · exact (h'.verifies.hash_verify _ _ _ _ ho _).mpr
          (HashMLDSA_sign_verifies hp (hlen h) h.passes h.belongs ((h.signs.hash_sign _ _ _ _ ho).of_ok e))
      · obtain ⟨m, e'⟩ := h.signs.hash_error rnd _ ctx _ ho
        rw [e] at e'; simp at e'
  · exact ⟨fun key => (c.clone_public key).trans (clone_public key), fun key => (c.clone_private key).trans (clone_private key)⟩

/-! ## The three modules -/

/-- γ2 as `lib.rs` computes it -/
theorem gamma2 (d v : Std.I32) (h : d.val = 88 ∧ v.val = 95232 ∨ d.val = 32 ∧ v.val = 261888) :
    (do let i ← Q - 1#i32; i / d) = ok v := by
  obtain ⟨r, e, hr⟩ := ex_ok (m := do let i ← Q - 1#i32; i / d) (p := fun r => r.val = v.val) (by
    have := q_val
    step as ⟨i, hi⟩
    rcases h with ⟨a, b⟩ | ⟨a, b⟩ <;> · step as ⟨r, hr⟩; rw [hr, hi, a, b, this]; rfl)
  rw [e, IScalar.eq_of_val_eq hr]

/-- how `lib.rs` computes β, γ1 and γ2 -/
theorem numbers : (39#i32 * 2#i32 = ok 78#i32 ∧ 49#i32 * 4#i32 = ok 196#i32 ∧ 60#i32 * 2#i32 = ok 120#i32) ∧
    ((1#i32 : Std.I32) <<< 17#i32 = ok 131072#i32 ∧ (1#i32 : Std.I32) <<< 19#i32 = ok 524288#i32) ∧
    (do let i ← Q - 1#i32; i / 88#i32) = ok 95232#i32 ∧ (do let i ← Q - 1#i32; i / 32#i32) = ok 261888#i32 :=
  ⟨⟨rfl, rfl, rfl⟩, ⟨rfl, rfl⟩, gamma2 _ _ (by decide), gamma2 _ _ (by decide)⟩

/-- `usize::from(b) == 1` -/
theorem from_bool (b : Bool) : decide (core.convert.num.FromUsizeBool.from b = 1#usize) = b := by cases b <;> rfl

open Lean Meta Elab Tactic in
/-- The goal is an equation for a method of one module. Open the method, with its closures and constants, down to the functions that the three modules share.
    What belongs to one module only is known by its name, in which something ends in 44, 65 or 87. -/
local elab "open_method" : tactic => liftMetaTactic1 fun g => do
  let some (_, a, b) := (← instantiateMVars (← g.getType)).eq? | throwError "open_method: the goal is not an equation"
  let ofModule (n : Name) : Bool := n.components.any fun c => ["44", "65", "87"].any fun s => c.toString.endsWith s
  g.replaceTargetDefEq (← mkEq (← deltaExpand (← whnfR a) ofModule) b)

/-- the methods that sign: they check their input, ask the generator, and go on -/
local macro "open_sign" m:str : tactic => `(tactic| (
  refine ⟨toStr "ML-DSA.Sign: random number generator failed", toStr $m, fun I key rng a ctx => ?_⟩
  intros
  open_method
  unfold draw
  refine ite_congr rfl (fun _ => ?_) fun _ => rfl
  simp only [wipe_after_, numbers]
  tidy
  simp only [Std.bind_assoc]
  -- the check of the digest, for the second method
  try
    refine congrArg (Std.bind (check_pre_hash _ _)) (funext fun r => ?_)
    cases r <;> simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok, residual_err]
  refine congrArg (Std.bind _) (funext fun b => congrArg (Std.bind _) (funext fun ⟨r, rng1, s⟩ => ?_))
  cases r <;> simp only [uncurry_apply_pair, core.result.Result.map_err, core.result.Result.Insts.CoreOpsTry.branch, residual_err, bind_ok,
    bind_tc_ok, Std.bind_assoc]))

/-- One proof for the three modules, which come from one macro. -/
local macro "by_module" : term => `({
  keyArgs := by constructor <;> decide +kernel
  args := by constructor <;> decide +kernel
  keygen_from_seed _ := by open_method; rw [wipe_after_]
  keygen_with_rng := ⟨_, fun I rng => Eq.trans (by open_method; rw [wipe_after_]; tidy; exact Std.bind_pure _) (key_gen_draw I rng _)⟩
  keygen_with_os := rfl
  keygen_free := ⟨rfl, fun _ _ => rfl⟩
  load_public _ := by open_method; rfl
  load_private _ := by open_method; rw [wipe_after_]
  get_public_key _ := by open_method; rw [wipe_after_]
  write_public := ⟨_, _, fun _ => by open_method; rfl, by constructor <;> intros <;> rfl⟩
  write_private _ := by open_method; rw [wipe_after_]; tidy; simp only [Std.bind_pure]; rfl
  clone_public _ := rfl
  clone_private _ := by open_method; rw [wipe_after_]
  verify := rfl
  multipart_verify _ _ _ _ := by
    open_method
    simp only [wipe_after_, numbers, lift, take_all, bind_ok, uncurry_apply_pair, Std.bind_assoc, from_bool, Std.bind_pure]; rfl
  hash_verify _ _ _ _ _ := by
    open_method
    simp only [wipe_after_, numbers, lift, take_all, bind_ok, uncurry_apply_pair, Std.bind_assoc, from_bool, Std.bind_pure]; rfl
  signs := ⟨by open_sign "ML-DSA.Sign: ctx too long", by open_sign "HashML-DSA.Sign: ctx too long"⟩
  signs_default := by constructor <;> intros <;> rfl })

-- calls of these functions are compared by their arguments; a wrong one is then an error at once, not a timeout
attribute [local irreducible] ml_dsa.key_gen_internal ml_dsa.expand_private ml_dsa.verify_internal encodings.sk_encode

theorem module44 : Module mldsa44 api44 32#usize 768#usize 2#i32 78#i32 131072#i32 95232#i32 80#i32 39#i32 := by_module
theorem module65 : Module mldsa65 api65 48#usize 768#usize 4#i32 196#i32 524288#i32 261888#i32 55#i32 49#i32 := by_module
theorem module87 : Module mldsa87 api87 64#usize 1024#usize 2#i32 120#i32 524288#i32 261888#i32 75#i32 60#i32 := by_module

/-- **The crate computes what FIPS 204 specifies.** -/
theorem correct : Claim := ⟨by with_unfolding_all exact ⟨rfl, rfl, rfl, rfl⟩, fun _ _ hS hW =>
  ⟨module_correct hS hW (.inl rfl) module44, module_correct hS hW (.inr (.inl rfl)) module65, module_correct hS hW (.inr (.inr rfl)) module87⟩⟩
end fips204
