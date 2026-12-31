/- The claim fixes every result. `view` is what each function of a module returns, for every input, up to the text of an error. `view_eq`: two modules that meet
the claim have the same view. So a claim that left a choice, such as "signing returns the signature or an error", would not get through here. -/
import Fips204.Claim
import Fips204.Math.Sample
open Aeneas Aeneas.Std Result
namespace fips204
open Spec

/-! ## What a caller sees -/

section
variable {T V R : Type} (f : T → V)
/-- a result of Rust, when one sees `f v` of a value v, and of an error only that it is one -/
def seen : core.result.Result T Str → Option V
  | .Ok v => some (f v)
  | .Err _ => none
def call (c : Result (core.result.Result T Str)) : Result (Option V) := do let r ← c; ok (seen f r)

open Classical in
/-- a call that asks the generator `rng`, and the state in which it leaves it. Where neither the call nor the generator returns, the claim does not say
whether the call panics or never ends. -/
noncomputable def callRng (I : rand_core.CryptoRngCore R) (rng : R) (c : Result (core.result.Result T Str × R)) : Result (Option V × R) :=
  if (∃ x, c = ok x) ∨ ∃ x, I.RngCoreInst.try_fill_bytes rng (Array.to_slice zeros32) = ok x then do let (r, s) ← c; ok (seen f r, s) else div
/-- a call that asks the generator of the operating system -/
noncomputable def callOs (c : Result (core.result.Result T Str)) : Result (Option V × Unit) := callRng f Os () (do let r ← c; ok (r, ()))
end

section
variable {KG R : Type} {K L PK SK SIG : Std.Usize} (I : rand_core.CryptoRngCore R) (a : Api KG K L PK SK SIG)

/-- what one sees of a public key -/
def viewPublic (k : types.PublicKey K L) := (a.verifier.verify k, a.verifier.multipart_verify k, a.verifier.hash_verify k, a.pubkey.to_bytes k)

/-- what one sees of a private key, with the generator `I` -/
noncomputable def viewPrivate (k : types.PrivateKey K L) :=
  (fun r m c => call id (a.signer.try_sign_with_seed k r m c), fun r m c => call id (a.signer.try_multipart_sign_with_seed k r m c),
    fun r d c o => call id (a.signer.try_hash_sign_with_seed k r d c o), fun r m c => callRng id I r (a.signer.try_sign_with_rng I k r m c),
    fun r m c => callRng id I r (a.signer.try_multipart_sign_with_rng I k r m c), fun r d c o => callRng id I r (a.signer.try_hash_sign_with_rng I k r d c o),
    fun m c => callOs id (a.signer.try_sign k m c), fun m c => callOs id (a.signer.try_multipart_sign k m c),
    fun d c o => callOs id (a.signer.try_hash_sign k d c o),
    a.privkey.to_bytes k, do let u ← a.signer.get_public_key k; ok (viewPublic a u))
noncomputable def viewPair (x : types.PublicKey K L × types.PrivateKey K L) := (viewPublic a x.1, viewPrivate I a x.2)

/-- **what one sees of a module**, with the generator `I` -/
noncomputable def view :=
  (fun ξ => do let x ← a.keygen.keygen_from_seed ξ; ok (viewPair I a x),
    fun r => callRng (viewPair I a) I r (a.keygen.try_keygen_with_rng I r), callOs (viewPair I a) a.keygen.try_keygen,
    fun r => callRng (viewPair I a) I r (a.try_keygen_with_rng I r), callOs (viewPair I a) a.try_keygen,
    fun b => call (viewPublic a) (a.pubkey.try_from_bytes b), fun b => call (viewPrivate I a) (a.privkey.try_from_bytes b), a.clone_public, a.clone_private)
end

/-! ## It is the same for every module that meets the claim -/

theorem three {T : Type} (r : Result T) : (∃ v, r = ok v) ∨ (∃ e, r = fail e) ∨ r = div := by
  cases r using Result.cases with
  | ret v => exact .inl ⟨v, rfl⟩
  | vis i k =>
    cases i with
    | fail e => exact .inr (.inl ⟨e, by rw [Result.fail_eq_vis]; congr 1; funext x; exact x.elim⟩)
  | div => exact .inr (.inr rfl)
/-- a call that never panics, and returns only if P, does not end if not P -/
theorem div_of {T : Type} {r : Result T} {P : Prop} (n : ¬ P) (h : ∀ v, r = ok v → P) (h' : ∀ e, r ≠ fail e) : r = div := by
  rcases three r with ⟨v, e⟩ | ⟨x, e⟩ | e
  exacts [(n (h v e)).elim, (h' x e).elim, e]
/-- what is made of a call depends only on what one sees of it -/
theorem then_eq {A A' B C : Type} {c : Result A} {c' : Result A'} {f : A → B} {f' : A' → B} (g : B → C)
    (h : (do let x ← c; ok (f x)) = (do let x ← c'; ok (f' x))) : (do let x ← c; ok (g (f x))) = (do let x ← c'; ok (g (f' x))) := by
  rcases three c with ⟨v, rfl⟩ | ⟨e, rfl⟩ | rfl <;> rcases three c' with ⟨v', rfl⟩ | ⟨e', rfl⟩ | rfl <;> simp_all
theorem array_inj {N : Std.Usize} {a b : Std.Array Std.U8 N} (h : bytes a.val = bytes b.val) : a = b :=
  (Std.Array.eq_iff _ _).mpr (List.map_injective_iff.mpr (fun _ _ e => UScalar.eq_of_val_eq e) h)

theorem SignsAs.eq {SIG : Std.Usize} {c c' : Result (core.result.Result (Std.Array Std.U8 SIG) Str)} {alg : Run (Option (List ℕ))}
    (h : SignsAs c alg) (h' : SignsAs c' alg) : call id c = call id c' := by
  by_cases e : ∃ o, alg.Returns o
  · obtain ⟨_ | σ, e⟩ := e
    · obtain ⟨m, rfl⟩ := h.error e; obtain ⟨m', rfl⟩ := h'.error e; simp [call, seen]
    · obtain ⟨x, rfl, hx⟩ := h.signature σ e; obtain ⟨y, rfl, hy⟩ := h'.signature σ e; rw [array_inj (hx.trans hy.symm)]
  · rw [div_of e h.returns h.no_panic, div_of e h'.returns h'.no_panic]

theorem Draws.eq {T V R : Type} {valid : Prop} {I : rand_core.CryptoRngCore R} {c c' : R → Result (core.result.Result T Str × R)}
    {s s' : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)} {f f' : T → V} (d : Draws valid I c s) (d' : Draws valid I c' s')
    (h : ∀ rnd, call f (s rnd) = call f' (s' rnd)) (rng : R) : callRng f I rng (c rng) = callRng f' I rng (c' rng) := by
  by_cases v : valid
  · by_cases g : ∃ x, I.RngCoreInst.try_fill_bytes rng (Array.to_slice zeros32) = ok x
    · unfold callRng; rw [ite_eq_left (.inr g), ite_eq_left (.inr g)]
      obtain ⟨⟨_ | e, rng', out⟩, g⟩ := g
      · rw [d.drawn v _ _ _ ⟨out, g, rfl⟩, d'.drawn v _ _ _ ⟨out, g, rfl⟩]
        simpa [bind_tc_eq] using then_eq (·, rng') (h (Array.from_slice zeros32 out))
      · obtain ⟨m, e1⟩ := d.failed v _ _ ⟨e, out, g⟩; obtain ⟨m', e2⟩ := d'.failed v _ _ ⟨e, out, g⟩
        rw [e1, e2]; simp [seen]
    · have no {c s} (d : Draws (T := T) valid I c s) : ¬ ∃ x, c rng = ok x := fun ⟨x, e⟩ => by
        obtain ⟨r, ⟨_, o, k, -⟩ | ⟨_, o, k⟩⟩ := d.returned v _ _ e <;> exact g ⟨_, k⟩
      unfold callRng; rw [ite_eq_right (not_or.mpr ⟨no d, g⟩), ite_eq_right (not_or.mpr ⟨no d', g⟩)]
  · obtain ⟨m, e⟩ := d.refused v rng; obtain ⟨m', e'⟩ := d'.refused v rng
    unfold callRng; rw [e, e', ite_eq_left (.inl ⟨_, rfl⟩), ite_eq_left (.inl ⟨_, rfl⟩)]; simp [seen]

section
variable {KG R : Type} {K L PK SK SIG : Std.Usize} {p : Params} {H G : List ℕ → ℕ → ℕ} {a a' : Api KG K L PK SK SIG}

theorem viewPublic_eq {pk : List ℕ} {k k' : types.PublicKey K L} (h : IsPublicKey p H G a pk k) (h' : IsPublicKey p H G a' pk k') :
    viewPublic a k = viewPublic a' k' := by
  have same {c c' : Result Bool} {P : Bool → Prop} (h : ∀ b, c = ok b ↔ P b) (h' : ∀ b, c' = ok b ↔ P b) (n : ∀ e, c ≠ fail e)
      (n' : ∀ e, c' ≠ fail e) : c = c' := by
    by_cases e : ∃ b, P b
    · obtain ⟨b, e⟩ := e; rw [(h b).mpr e, (h' b).mpr e]
    · rw [div_of e (fun b k => ⟨b, (h b).mp k⟩) n, div_of e (fun b k => ⟨b, (h' b).mp k⟩) n']
  let u : Slice Std.U8 := Slice.new _
  let v : Slice (Slice Std.U8) := Slice.new _
  simp only [viewPublic, Prod.mk.injEq]
  refine ⟨funext₃ fun m s c => ?_, funext₃ fun m s c => ?_, funext₃ fun d s c => funext fun o => ?_, ?_⟩
  · exact same (h.verifies.verify m s c) (h'.verifies.verify m s c) (fun e => (h.verifies.no_panic m v u s c u e).1)
      fun e => (h'.verifies.no_panic m v u s c u e).1
  · exact same (h.verifies.multipart_verify m s c) (h'.verifies.multipart_verify m s c) (fun e => (h.verifies.no_panic u m u s c u e).2.1)
      fun e => (h'.verifies.no_panic u m u s c u e).2.1
  · by_cases x : PreHashOk (bytes o.val) (bytes d.val)
    · exact same (h.verifies.hash_verify d s c o x) (h'.verifies.hash_verify d s c o x) (fun e => (h.verifies.no_panic u v d s c o e).2.2)
        fun e => (h'.verifies.no_panic u v d s c o e).2.2
    · rw [h.verifies.hash_reject d s c o x, h'.verifies.hash_reject d s c o x]
  · obtain ⟨b, e, hb⟩ := h.to_bytes; obtain ⟨b', e', hb'⟩ := h'.to_bytes
    rw [e, e', array_inj (hb.trans hb'.symm)]

theorem callOs_eq {T V : Type} {f f' : T → V} {c c' : Result (core.result.Result T Str × rand_core.os.OsRng)} (h : callRng f Os () c = callRng f' Os () c') :
    callOs f (do let (r, _) ← c; ok r) = callOs f' (do let (r, _) ← c'; ok r) := by
  have e (c : Result (core.result.Result T Str × rand_core.os.OsRng)) : (do let r ← (do let (r, _) ← c; ok r); ok (r, ())) = c := by
    rcases three c with ⟨⟨_, _⟩, rfl⟩ | ⟨e, rfl⟩ | rfl <;> simp
  unfold callOs; rw [e, e, h]

theorem viewPrivate_eq (I : rand_core.CryptoRngCore R) {sk pk : List ℕ} {k k' : types.PrivateKey K L} (h : IsPrivateKey p H G a sk pk k)
    (h' : IsPrivateKey p H G a' sk pk k') : viewPrivate I a k = viewPrivate I a' k' := by
  have s := h.signs
  have s' := h'.signs
  have one r m c := (s.sign r m c).eq (s'.sign r m c)
  have parts r m c := (s.multipart_sign r m c).eq (s'.multipart_sign r m c)
  have hash r d c o : call id (a.signer.try_hash_sign_with_seed k r d c o) = call id (a'.signer.try_hash_sign_with_seed k' r d c o) := by
    by_cases x : PreHashOk (bytes o.val) (bytes d.val)
    · exact (s.hash_sign r d c o x).eq (s'.hash_sign r d c o x)
    · obtain ⟨m, e⟩ := s.hash_error r d c o x; obtain ⟨m', e'⟩ := s'.hash_error r d c o x; rw [e, e']; simp [call, seen]
  simp only [viewPrivate, Prod.mk.injEq, s.sign_with_os, s'.sign_with_os, s.multipart_sign_with_os, s'.multipart_sign_with_os, s.hash_sign_with_os,
    s'.hash_sign_with_os]
  refine ⟨funext₃ one, funext₃ parts, funext₃ fun r d c => funext fun o => hash r d c o,
    funext₃ fun r m c => (s.sign_with_rng I m c).eq (s'.sign_with_rng I m c) (one · m c) r,
    funext₃ fun r m c => (s.multipart_sign_with_rng I m c).eq (s'.multipart_sign_with_rng I m c) (parts · m c) r,
    funext₃ fun r d c => funext fun o => (s.hash_sign_with_rng I d c o).eq (s'.hash_sign_with_rng I d c o) (hash · d c o) r,
    funext₂ fun m c => callOs_eq ((s.sign_with_rng Os m c).eq (s'.sign_with_rng Os m c) (one · m c) ()),
    funext₂ fun m c => callOs_eq ((s.multipart_sign_with_rng Os m c).eq (s'.multipart_sign_with_rng Os m c) (parts · m c) ()),
    funext₃ fun d c o => callOs_eq ((s.hash_sign_with_rng Os d c o).eq (s'.hash_sign_with_rng Os d c o) (hash · d c o) ()), ?_, ?_⟩
  · obtain ⟨b, e, hb⟩ := h.to_bytes; obtain ⟨b', e', hb'⟩ := h'.to_bytes
    rw [e, e', array_inj (hb.trans hb'.symm)]
  · obtain ⟨u, e, hu⟩ := h.get_public_key; obtain ⟨u', e', hu'⟩ := h'.get_public_key
    rw [e, e']; simp [viewPublic_eq hu hu']

theorem view_eq (I : rand_core.CryptoRngCore R) (h : ModuleCorrect p H G a) (h' : ModuleCorrect p H G a') : view I a = view I a' := by
  have gen ξ : (do let x ← a.keygen.keygen_from_seed ξ; ok (viewPair I a x)) = (do let x ← a'.keygen.keygen_from_seed ξ; ok (viewPair I a' x)) := by
    by_cases e : ∃ pk sk, (KeyGen_internal p H G (bytes ξ.val)).Returns (pk, sk)
    · obtain ⟨pk, sk, e⟩ := e
      obtain ⟨x, y, e1, hx⟩ := h.keygen_from_seed ξ pk sk e; obtain ⟨x', y', e2, hx'⟩ := h'.keygen_from_seed ξ pk sk e
      rw [e1, e2]; simp [viewPair, viewPublic_eq hx.1 hx'.1, viewPrivate_eq I hx.2 hx'.2]
    · rw [div_of e (h.keygen_returns ξ) (h.keygen_no_panic ξ), div_of e (h'.keygen_returns ξ) (h'.keygen_no_panic ξ)]; simp
  have rng {R : Type} (I' : rand_core.CryptoRngCore R) (r : R) : callRng (viewPair I a) I' r (a.keygen.try_keygen_with_rng I' r) =
      callRng (viewPair I a') I' r (a'.keygen.try_keygen_with_rng I' r) := (h.keygen_with_rng I').eq (h'.keygen_with_rng I') (fun ξ => by
    simpa [call, seen, bind_tc_eq] using then_eq some (gen ξ)) r
  have os : callOs (viewPair I a) a.keygen.try_keygen = callOs (viewPair I a') a'.keygen.try_keygen := by
    rw [h.keygen_with_os, h'.keygen_with_os]; exact callOs_eq (rng Os ())
  simp only [view, Prod.mk.injEq, h.keygen_free, h'.keygen_free]
  refine ⟨funext gen, funext (rng I), os, funext (rng I), os, funext fun b => ?_, funext fun b => ?_, ?_, ?_⟩
  · obtain ⟨k, e, hk⟩ := h.load_public b; obtain ⟨k', e', hk'⟩ := h'.load_public b
    rw [e, e']; simp [call, seen, viewPublic_eq hk hk']
  · by_cases e : ∃ v, (PrivateKeyOk p H G (bytes b.val)).Returns v
    · obtain ⟨_ | _, e⟩ := e
      · obtain ⟨m, e1⟩ := h.load_private_error b e; obtain ⟨m', e2⟩ := h'.load_private_error b e; rw [e1, e2]; simp [call, seen]
      · obtain ⟨k, pk, e1, hk⟩ := h.load_private b e; obtain ⟨k', pk', e2, hk'⟩ := h'.load_private b e
        obtain rfl : pk = pk' := Run.unique (Run.mono_bind (mono_expandA _ _ _) fun _ => Run.mono_pure _) hk.belongs hk'.belongs
        rw [e1, e2]; simp [call, seen, viewPrivate_eq I hk hk']
    · rw [div_of e (h.load_private_returns b) (h.load_private_no_panic b), div_of e (h'.load_private_returns b) (h'.load_private_no_panic b)]; simp [call]
  · exact funext fun k => (h.clone.1 k).trans (h'.clone.1 k).symm
  · exact funext fun k => (h.clone.2 k).trans (h'.clone.2 k).symm
end

-- `view` leaves out no function of a module: it applies each method of each trait to the key that the trait is for, and it has the functions without a trait
open Lean in
run_cmd Elab.Command.liftTermElabM do
  let env ← getEnv
  let view ← Meta.deltaExpand (← getConstInfo ``view).value! [``viewPair, ``viewPublic, ``viewPrivate].contains
  for field in getStructureFields env ``Api do
    let field := ``Api ++ field
    let trait := ((← getConstInfo field).type.getForallBody.getAppFn.constName?).getD .anonymous
    let methods := if isStructure env trait then (getStructureFields env trait).filter (!·.toString.endsWith "Inst") else #[]
    unless (view.find? (·.isConstOf field)).isSome do throwError "`view` leaves out {field}"
    for m in methods do
      unless (view.find? fun e => e.isAppOf (trait ++ m) && e.getAppArgs.any (·.isAppOf field)).isSome do throwError "`view` leaves out {field}.{m}"
end fips204
