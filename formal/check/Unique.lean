/- The claim fixes every result. `view` is what each function of a module returns, for every input; of a key one sees what its methods return. `view_eq`:
two modules that meet the claim have the same view, with every random number generator. So a claim that left a choice, such as "signing returns the
signature or an error", would not get through here. `one_result`: an algorithm of the claim has one result at most. And what `view` cannot see is said
once more, in other words: the constants, that a signature is accepted, and that it has one encoding. A claim that said less there would not get
through either. -/
import Fips204.Claim
import Fips204.Math.Sign
open Aeneas Aeneas.Std Result
namespace fips204
open Spec

/-! ## What a caller sees -/

section
variable {T V R : Type} (f : T → V)
/-- a result of Rust, when one sees `f v` of a value v; an error is seen as it is -/
def seen : core.result.Result T Str → core.result.Result V Str
  | .Ok v => .Ok (f v)
  | .Err m => .Err m
def call (c : Result (core.result.Result T Str)) : Result (core.result.Result V Str) := do let r ← c; ok (seen f r)
/-- a call that asks a generator: its result, and the state in which it leaves the generator -/
def callRng (c : Result (core.result.Result T Str × R)) : Result (core.result.Result V Str × R) := do let x ← c; ok (seen f x.1, x.2)
end

section
variable {KG R : Type} {K L PK SK SIG : Std.Usize} (I : rand_core.CryptoRngCore R) (a : Api KG K L PK SK SIG)

/-- what one sees of a public key -/
def viewPublic (k : types.PublicKey K L) := (a.verifier.verify k, a.verifier.multipart_verify k, a.verifier.hash_verify k, a.pubkey.to_bytes k)

/-- what one sees of a private key, with the generator `I` -/
noncomputable def viewPrivate (k : types.PrivateKey K L) :=
  (a.signer.try_sign_with_seed k, a.signer.try_multipart_sign_with_seed k, a.signer.try_hash_sign_with_seed k, a.signer.try_sign_with_rng I k,
    a.signer.try_multipart_sign_with_rng I k, a.signer.try_hash_sign_with_rng I k, a.signer.try_sign k, a.signer.try_multipart_sign k,
    a.signer.try_hash_sign k, a.privkey.to_bytes k, do let u ← a.signer.get_public_key k; ok (viewPublic a u))
noncomputable def viewPair (x : types.PublicKey K L × types.PrivateKey K L) := (viewPublic a x.1, viewPrivate I a x.2)

/-- **what one sees of a module**, with the generator `I` -/
noncomputable def view :=
  (fun ξ => do let x ← a.keygen.keygen_from_seed ξ; ok (viewPair I a x),
    fun r => callRng (viewPair I a) (a.keygen.try_keygen_with_rng I r), call (viewPair I a) a.keygen.try_keygen,
    fun r => callRng (viewPair I a) (a.try_keygen_with_rng I r), call (viewPair I a) a.try_keygen,
    fun b => call (viewPublic a) (a.pubkey.try_from_bytes b), fun b => call (viewPrivate I a) (a.privkey.try_from_bytes b), a.clone_public, a.clone_private)
end

/-! ## It is the same for every module that meets the claim -/

/-- what is made of a call depends only on what one sees of it -/
theorem then_eq {A A' B C : Type} {c : Result A} {c' : Result A'} {f : A → B} {f' : A' → B} (g : B → C)
    (h : (do let x ← c; ok (f x)) = (do let x ← c'; ok (f' x))) : (do let x ← c; ok (g (f x))) = (do let x ← c'; ok (g (f' x))) := by
  rcases outcomes c with ⟨v, rfl⟩ | ⟨e, rfl⟩ | rfl <;> rcases outcomes c' with ⟨v', rfl⟩ | ⟨e', rfl⟩ | rfl <;> simp_all
theorem array_inj {N : Std.Usize} {a b : Std.Array Std.U8 N} (h : bytes a.val = bytes b.val) : a = b :=
  (Std.Array.eq_iff _ _).mpr (List.map_injective_iff.mpr (fun _ _ e => UScalar.eq_of_val_eq e) h)

theorem Does.eq {T : Type} {c c' : Result T} {alg : Run T} (h : Does c alg) (h' : Does c' alg) : c = c' := by
  by_cases e : ∀ b, ¬ alg.Returns b
  · rw [h.endless e, h'.endless e]
  · obtain ⟨b, e⟩ := not_forall_not.mp e; rw [h.returns b e, h'.returns b e]

theorem SignsAs.eq {SIG : Std.Usize} {c c' : Result (core.result.Result (Std.Array Std.U8 SIG) Str)} {alg : Run (Option (List ℕ))} {text : Str}
    (h : SignsAs c alg text) (h' : SignsAs c' alg text) : c = c' := by
  by_cases e : ∀ o, ¬ alg.Returns o
  · rw [h.endless e, h'.endless e]
  obtain ⟨_ | σ, e⟩ := not_forall_not.mp e
  · rw [h.error e, h'.error e]
  · obtain ⟨x, rfl, hx⟩ := h.signature σ e; obtain ⟨y, rfl, hy⟩ := h'.signature σ e; rw [array_inj (hx.trans hy.symm)]

/-- two methods that ask the generator agree, when what one sees of the methods with a seed agrees: whatever the generator does -/
theorem Draws.eq {T V R : Type} {valid : Prop} {I : rand_core.CryptoRngCore R} {c c' : R → Result (core.result.Result T Str × R)}
    {s s' : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)} {text : Str} {f f' : T → V} (d : Draws valid I c s text)
    (d' : Draws valid I c' s' text) (h : ∀ rnd, call f (s rnd) = call f' (s' rnd)) (rng : R) : callRng f (c rng) = callRng f' (c' rng) := by
  have of {rnd rng'} (e : c rng = (do let r ← s rnd; ok (r, rng'))) (e' : c' rng = (do let r ← s' rnd; ok (r, rng'))) :
      callRng f (c rng) = callRng f' (c' rng) := by
    rw [e, e']; simpa [callRng, bind_tc_eq] using then_eq (·, rng') (h rnd)
  by_cases v : valid
  · rcases outcomes (ask I rng) with ⟨⟨_ | x, rng', out⟩, g⟩ | ⟨x, g⟩ | g
    · exact of (d.drawn v _ _ _ ⟨out, g, rfl⟩) (d'.drawn v _ _ _ ⟨out, g, rfl⟩)
    · rw [d.failed v _ _ ⟨x, out, g⟩, d'.failed v _ _ ⟨x, out, g⟩]; simp [callRng, seen]
    · rw [d.panics v _ _ g, d'.panics v _ _ g]; simp [callRng]
    · rw [d.hangs v _ g, d'.hangs v _ g]; simp [callRng]
  · exact of (d.refused v rng zeros32) (d'.refused v rng zeros32)
/-- the same, when one sees the whole result -/
theorem Draws.same {T R : Type} {valid : Prop} {I : rand_core.CryptoRngCore R} {c c' : R → Result (core.result.Result T Str × R)}
    {s s' : Std.Array Std.U8 32#usize → Result (core.result.Result T Str)} {text : Str} (d : Draws valid I c s text) (d' : Draws valid I c' s' text)
    (h : ∀ rnd, s rnd = s' rnd) (rng : R) : c rng = c' rng := by
  by_cases v : valid
  · rcases outcomes (ask I rng) with ⟨⟨_ | x, rng', out⟩, g⟩ | ⟨x, g⟩ | g
    · rw [d.drawn v _ _ _ ⟨out, g, rfl⟩, d'.drawn v _ _ _ ⟨out, g, rfl⟩, h]
    · rw [d.failed v _ _ ⟨x, out, g⟩, d'.failed v _ _ ⟨x, out, g⟩]
    · rw [d.panics v _ _ g, d'.panics v _ _ g]
    · rw [d.hangs v _ g, d'.hangs v _ g]
  · rw [d.refused v rng zeros32, d'.refused v rng zeros32, h]

/-- a method that asks the generator of the operating system, and drops the generator's state -/
theorem os_eq {T V : Type} {f f' : T → V} {c c' : Result (core.result.Result T Str × rand_core.os.OsRng)} (h : callRng f c = callRng f' c') :
    call f (do let (r, _) ← c; ok r) = call f' (do let (r, _) ← c'; ok r) := by
  rcases outcomes c with ⟨⟨r, u⟩, rfl⟩ | ⟨e, rfl⟩ | rfl <;> rcases outcomes c' with ⟨⟨r', u'⟩, rfl⟩ | ⟨e', rfl⟩ | rfl <;>
    simp_all [call, callRng]

/-- the text for a refused private key is fixed -/
theorem LoadError.eq {p : Params} {H G : List ℕ → ℕ → ℕ} {sk : List ℕ} {m m' : Str} (e : (PrivateKeyOk p H G sk).Returns false)
    (t : LoadError p G sk m) (t' : LoadError p G sk m') : m = m' := by
  by_cases r : InRange p sk
  · obtain ⟨n, e⟩ := e
    unfold PrivateKeyOk at e
    split at e
    · rename_i nr; exact absurd r nr
    obtain ⟨A, eA, -⟩ := Run.bind_some.mp e
    obtain ⟨no, yes⟩ := t.2 r A ⟨n, eA⟩
    obtain ⟨no', yes'⟩ := t'.2 r A ⟨n, eA⟩
    by_cases x : ∀ i < p.k, ∀ n < 256, skDecodeT0 p sk i n = skT0 p A sk i n
    · rw [yes x, yes' x]
    · have x : ∃ i < p.k, ∃ n < 256, skDecodeT0 p sk i n ≠ skT0 p A sk i n := by push Not at x; exact x
      rw [no x, no' x]
  · rw [t.1 r, t'.1 r]

section
variable {KG R : Type} {K L PK SK SIG : Std.Usize} {p : Params} {H G : List ℕ → ℕ → ℕ} {a a' : Api KG K L PK SK SIG}

theorem viewPublic_eq {pk : List ℕ} {k k' : types.PublicKey K L} (h : IsPublicKey p H G a pk k) (h' : IsPublicKey p H G a' pk k') :
    viewPublic a k = viewPublic a' k' := by
  simp only [viewPublic, Prod.mk.injEq]
  refine ⟨funext₃ fun m s c => (h.verifies.verify m s c).eq (h'.verifies.verify m s c),
    funext₃ fun m s c => (h.verifies.multipart_verify m s c).eq (h'.verifies.multipart_verify m s c), funext₃ fun d s c => funext fun o => ?_, ?_⟩
  · by_cases x : PreHashOk (bytes o.val) (bytes d.val)
    · exact (h.verifies.hash_verify d s c o x).eq (h'.verifies.hash_verify d s c o x)
    · rw [h.verifies.hash_reject d s c o x, h'.verifies.hash_reject d s c o x]
  · obtain ⟨b, e, hb⟩ := h.to_bytes; obtain ⟨b', e', hb'⟩ := h'.to_bytes
    rw [e, e', array_inj (hb.trans hb'.symm)]

theorem viewPrivate_eq (I : rand_core.CryptoRngCore R) {sk pk : List ℕ} {k k' : types.PrivateKey K L} (h : IsPrivateKey p H G a sk pk k)
    (h' : IsPrivateKey p H G a' sk pk k') : viewPrivate I a k = viewPrivate I a' k' := by
  have s := h.signs
  have s' := h'.signs
  have one r m c := (s.sign r m c).eq (s'.sign r m c)
  have parts r m c := (s.multipart_sign r m c).eq (s'.multipart_sign r m c)
  have hash r d c o : a.signer.try_hash_sign_with_seed k r d c o = a'.signer.try_hash_sign_with_seed k' r d c o := by
    by_cases x : PreHashOk (bytes o.val) (bytes d.val)
    · exact (s.hash_sign r d c o x).eq (s'.hash_sign r d c o x)
    · rw [s.hash_error r d c o x, s'.hash_error r d c o x]
  -- with a generator
  have one' {R : Type} (I : rand_core.CryptoRngCore R) r m c : a.signer.try_sign_with_rng I k r m c = a'.signer.try_sign_with_rng I k' r m c :=
    (s.sign_with_rng I m c).same (s'.sign_with_rng I m c) (one · m c) r
  have parts' {R : Type} (I : rand_core.CryptoRngCore R) r m c :
      a.signer.try_multipart_sign_with_rng I k r m c = a'.signer.try_multipart_sign_with_rng I k' r m c :=
    (s.multipart_sign_with_rng I m c).same (s'.multipart_sign_with_rng I m c) (parts · m c) r
  have hash' {R : Type} (I : rand_core.CryptoRngCore R) r d c o :
      a.signer.try_hash_sign_with_rng I k r d c o = a'.signer.try_hash_sign_with_rng I k' r d c o :=
    (s.hash_sign_with_rng I d c o).same (s'.hash_sign_with_rng I d c o) (hash · d c o) r
  simp only [viewPrivate, Prod.mk.injEq]
  refine ⟨funext₃ one, funext₃ parts, funext₃ fun r d c => funext fun o => hash r d c o, funext₃ (one' I), funext₃ (parts' I),
    funext₃ fun r d c => funext fun o => hash' I r d c o, funext₂ fun m c => by rw [s.sign_with_os, s'.sign_with_os, one'],
    funext₂ fun m c => by rw [s.multipart_sign_with_os, s'.multipart_sign_with_os, parts'],
    funext₃ fun d c o => by rw [s.hash_sign_with_os, s'.hash_sign_with_os, hash'], ?_, ?_⟩
  · obtain ⟨b, e, hb⟩ := h.to_bytes; obtain ⟨b', e', hb'⟩ := h'.to_bytes
    rw [e, e', array_inj (hb.trans hb'.symm)]
  · obtain ⟨u, e, hu⟩ := h.get_public_key; obtain ⟨u', e', hu'⟩ := h'.get_public_key
    rw [e, e']; simp [viewPublic_eq hu hu']

theorem view_eq (I : rand_core.CryptoRngCore R) (h : ModuleCorrect p H G a) (h' : ModuleCorrect p H G a') : view I a = view I a' := by
  have gen ξ : (do let x ← a.keygen.keygen_from_seed ξ; ok (viewPair I a x)) = (do let x ← a'.keygen.keygen_from_seed ξ; ok (viewPair I a' x)) := by
    by_cases e : ∀ r, ¬ (KeyGen_internal p H G (bytes ξ.val)).Returns r
    · rw [h.keygen_endless ξ e, h'.keygen_endless ξ e]; simp
    obtain ⟨⟨pk, sk⟩, e⟩ := not_forall_not.mp e
    obtain ⟨x, y, e1, hx⟩ := h.keygen_from_seed ξ pk sk e; obtain ⟨x', y', e2, hx'⟩ := h'.keygen_from_seed ξ pk sk e
    rw [e1, e2]; simp [viewPair, viewPublic_eq hx.1 hx'.1, viewPrivate_eq I hx.2 hx'.2]
  have rng {R : Type} (I' : rand_core.CryptoRngCore R) (r : R) : callRng (viewPair I a) (a.keygen.try_keygen_with_rng I' r) =
      callRng (viewPair I a') (a'.keygen.try_keygen_with_rng I' r) := (h.keygen_with_rng I').eq (h'.keygen_with_rng I') (fun ξ => by
    simpa [call, seen, bind_tc_eq] using then_eq (C := core.result.Result _ Str) .Ok (gen ξ)) r
  have os : call (viewPair I a) a.keygen.try_keygen = call (viewPair I a') a'.keygen.try_keygen := by
    rw [h.keygen_with_os, h'.keygen_with_os]; exact os_eq (rng Os ())
  simp only [view, Prod.mk.injEq, h.keygen_free, h'.keygen_free]
  refine ⟨funext gen, funext (rng I), os, funext (rng I), os, funext fun b => ?_, funext fun b => ?_, ?_, ?_⟩
  · obtain ⟨k, e, hk⟩ := h.load_public b; obtain ⟨k', e', hk'⟩ := h'.load_public b
    rw [e, e']; simp [call, seen, viewPublic_eq hk hk']
  · by_cases e : ∀ v, ¬ (PrivateKeyOk p H G (bytes b.val)).Returns v
    · rw [h.load_private_endless b e, h'.load_private_endless b e]; simp [call]
    obtain ⟨_ | _, e⟩ := not_forall_not.mp e
    · obtain ⟨m, e1, t⟩ := h.load_private_error b e; obtain ⟨m', e2, t'⟩ := h'.load_private_error b e
      rw [e1, e2, LoadError.eq e t t']; simp [call, seen]
    · obtain ⟨k, pk, e1, hk⟩ := h.load_private b e; obtain ⟨k', pk', e2, hk'⟩ := h'.load_private b e
      obtain rfl : pk = pk' := Run.unique (Run.mono_bind (mono_expandA _ _ _) fun _ => Run.mono_pure _) hk.belongs hk'.belongs
      rw [e1, e2]; simp [call, seen, viewPrivate_eq I hk hk']
  · exact funext fun k => (h.clone.1 k).trans (h'.clone.1 k).symm
  · exact funext fun k => (h.clone.2 k).trans (h'.clone.2 k).symm

/-- **Every signature that a key makes is accepted**, written out for the nine ways to sign: `accepts` says no less -/
theorem accepted (h : ModuleCorrect p H G a) {sk pk : List ℕ} {key : types.PrivateKey K L} {pubkey : types.PublicKey K L}
    (hk : IsPrivateKey p H G a sk pk key) (hp : IsPublicKey p H G a pk pubkey) :
    (∀ rnd m c σ, a.signer.try_sign_with_seed key rnd m c = ok (.Ok σ) → a.verifier.verify pubkey m σ c = ok true) ∧
    (∀ {R : Type} (I : rand_core.CryptoRngCore R) rng rng' m c σ, a.signer.try_sign_with_rng I key rng m c = ok (.Ok σ, rng') →
      a.verifier.verify pubkey m σ c = ok true) ∧
    (∀ m c σ, a.signer.try_sign key m c = ok (.Ok σ) → a.verifier.verify pubkey m σ c = ok true) ∧
    (∀ rnd m c σ, a.signer.try_multipart_sign_with_seed key rnd m c = ok (.Ok σ) → a.verifier.multipart_verify pubkey m σ c = ok true) ∧
    (∀ {R : Type} (I : rand_core.CryptoRngCore R) rng rng' m c σ, a.signer.try_multipart_sign_with_rng I key rng m c = ok (.Ok σ, rng') →
      a.verifier.multipart_verify pubkey m σ c = ok true) ∧
    (∀ m c σ, a.signer.try_multipart_sign key m c = ok (.Ok σ) → a.verifier.multipart_verify pubkey m σ c = ok true) ∧
    (∀ rnd d c o σ, a.signer.try_hash_sign_with_seed key rnd d c o = ok (.Ok σ) → a.verifier.hash_verify pubkey d σ c o = ok true) ∧
    (∀ {R : Type} (I : rand_core.CryptoRngCore R) rng rng' d c o σ, a.signer.try_hash_sign_with_rng I key rng d c o = ok (.Ok σ, rng') →
      a.verifier.hash_verify pubkey d σ c o = ok true) ∧
    (∀ d c o σ, a.signer.try_hash_sign key d c o = ok (.Ok σ) → a.verifier.hash_verify pubkey d σ c o = ok true) := by
  have A := h.accepts sk pk key pubkey hk hp
  exact ⟨fun rnd m c σ e => A.sign m c σ (Or.inl ⟨rnd, e⟩), fun I rng rng' m c σ e => A.sign m c σ (Or.inr (Or.inl ⟨_, I, rng, rng', e⟩)),
    fun m c σ e => A.sign m c σ (Or.inr (Or.inr e)), fun rnd m c σ e => A.multipart_sign m c σ (Or.inl ⟨rnd, e⟩),
    fun I rng rng' m c σ e => A.multipart_sign m c σ (Or.inr (Or.inl ⟨_, I, rng, rng', e⟩)), fun m c σ e => A.multipart_sign m c σ (Or.inr (Or.inr e)),
    fun rnd d c o σ e => A.hash_sign d c o σ (Or.inl ⟨rnd, e⟩), fun I rng rng' d c o σ e => A.hash_sign d c o σ (Or.inr (Or.inl ⟨_, I, rng, rng', e⟩)),
    fun d c o σ e => A.hash_sign d c o σ (Or.inr (Or.inr e))⟩

/-- **A signature that is accepted has one encoding**, written out: `one_encoding` says no less -/
theorem encoded {pk : List ℕ} {key : types.PublicKey K L} (h : IsPublicKey p H G a pk key) (sig : Std.Array Std.U8 SIG) :
    (∀ m c, a.verifier.verify key m sig c = ok true →
      sigEncode p (sigC p (bytes sig.val)) (sigZ p (bytes sig.val)) (hint p.ω (sigY p (bytes sig.val))) = bytes sig.val) ∧
    (∀ m c, a.verifier.multipart_verify key m sig c = ok true →
      sigEncode p (sigC p (bytes sig.val)) (sigZ p (bytes sig.val)) (hint p.ω (sigY p (bytes sig.val))) = bytes sig.val) ∧
    (∀ d c o, a.verifier.hash_verify key d sig c o = ok true →
      sigEncode p (sigC p (bytes sig.val)) (sigZ p (bytes sig.val)) (hint p.ω (sigY p (bytes sig.val))) = bytes sig.val) := by
  let u : Slice Std.U8 := Slice.new _
  let v : Slice (Slice Std.U8) := Slice.new _
  exact ⟨fun m c e => h.verifies.one_encoding m v u sig c u (.inl e), fun m c e => h.verifies.one_encoding u m u sig c u (.inr (.inl e)),
    fun d c o e => h.verifies.one_encoding u v d sig c o (.inr (.inr e))⟩

/-- one of the three methods accepts the signature, for some message or digest and some context -/
def Accepted (a : Api KG K L PK SK SIG) (key : types.PublicKey K L) (sig : Std.Array Std.U8 SIG) : Prop :=
  (∃ m c, a.verifier.verify key m sig c = ok true) ∨ (∃ m c, a.verifier.multipart_verify key m sig c = ok true) ∨
    ∃ d c o, a.verifier.hash_verify key d sig c o = ok true

/-- So **no second encoding is accepted**: two signatures that are accepted, by whichever methods and keys, with the same c̃, z and hint, are the
    same bytes -/
theorem accepted_once {pk pk' : List ℕ} {key key' : types.PublicKey K L} (h : IsPublicKey p H G a pk key) (h' : IsPublicKey p H G a pk' key')
    {sig sig' : Std.Array Std.U8 SIG} (e : Accepted a key sig) (e' : Accepted a key' sig')
    (hc : sigC p (bytes sig.val) = sigC p (bytes sig'.val)) (hz : ∀ i < p.l, ∀ n < 256, sigZ p (bytes sig.val) i n = sigZ p (bytes sig'.val) i n)
    (hh : ∀ i < p.k, ∀ n < 256, hint p.ω (sigY p (bytes sig.val)) i n = hint p.ω (sigY p (bytes sig'.val)) i n) : sig = sig' := by
  have enc {pk : List ℕ} {key : types.PublicKey K L} (h : IsPublicKey p H G a pk key) {sig : Std.Array Std.U8 SIG} (e : Accepted a key sig) :
      sigEncode p (sigC p (bytes sig.val)) (sigZ p (bytes sig.val)) (hint p.ω (sigY p (bytes sig.val))) = bytes sig.val := by
    rcases e with ⟨m, c, e⟩ | ⟨m, c, e⟩ | ⟨d, c, o, e⟩
    · exact (encoded h sig).1 m c e
    · exact (encoded h sig).2.1 m c e
    · exact (encoded h sig).2.2 d c o e
  exact array_inj (encoded_unique (enc h e) (enc h' e') hc hz hh)
end

/-- **The public constants**, one by one: `Constants` says no less -/
theorem constants (h : Constants) :
    ml_dsa_44.PK_LEN = 1312#usize ∧ ml_dsa_44.SK_LEN = 2560#usize ∧ ml_dsa_44.SIG_LEN = 2420#usize ∧
    ml_dsa_65.PK_LEN = 1952#usize ∧ ml_dsa_65.SK_LEN = 4032#usize ∧ ml_dsa_65.SIG_LEN = 3309#usize ∧
    ml_dsa_87.PK_LEN = 2592#usize ∧ ml_dsa_87.SK_LEN = 4896#usize ∧ ml_dsa_87.SIG_LEN = 4627#usize ∧
    [types.pre_hash.SHA2_224, types.pre_hash.SHA2_256, types.pre_hash.SHA2_384, types.pre_hash.SHA2_512, types.pre_hash.SHA2_512_224,
      types.pre_hash.SHA2_512_256, types.pre_hash.SHA3_224, types.pre_hash.SHA3_256, types.pre_hash.SHA3_384, types.pre_hash.SHA3_512,
      types.pre_hash.SHAKE_128, types.pre_hash.SHAKE_256].map (fun oid => bytes oid.val) = preHash.map (·.1) := by
  obtain ⟨a, b, c, d⟩ := h
  simp only [Prod.mk.injEq] at a b c
  exact ⟨a.1, a.2.1, a.2.2, b.1, b.2.1, b.2.2, c.1, c.2.1, c.2.2, d⟩

/-! ## An algorithm has one result -/

/-- two results of an algorithm are equal -/
def One {α : Type} (m : Run α) : Prop := ∀ a b, m.Returns a → m.Returns b → a = b
theorem One.of {α : Type} {m : Run α} (h : m.Mono) : One m := fun _ _ => Run.unique h

/-- **An algorithm of the claim has one result at most**, and so does the sampling of the matrix, which `LoadError` names. This is about `Spec.lean`
    alone: more rounds never change a result (`Run.Mono`). -/
theorem one_result (p : Params) (H G : List ℕ → ℕ → ℕ) :
    (∀ pk M sig ctx, One (MLDSA_Verify p H G pk M sig ctx)) ∧ (∀ pk oid digest sig ctx, One (HashMLDSA_Verify p H G pk oid digest sig ctx)) ∧
    (∀ limit sk M ctx rnd, One (MLDSA_Sign p H G limit sk M ctx rnd)) ∧
    (∀ limit sk oid digest ctx rnd, One (HashMLDSA_Sign p H G limit sk oid digest ctx rnd)) ∧
    (∀ ξ, One (KeyGen_internal p H G ξ)) ∧ (∀ sk, One (PrivateKeyOk p H G sk)) ∧ (∀ sk, One (PublicOf p G sk)) ∧ ∀ ρ, One (ExpandA p G ρ) := by
  have ret {α : Type} (a : α) := Run.mono_pure a
  have A := mono_expandA p G
  have verify pk M sig : (Verify_internal p H G pk M sig).Mono :=
    Run.mono_ite (ret _) (Run.mono_bind (A _) fun _ => Run.mono_bind (mono_sampleInBall _ _) fun _ => ret _)
  have sign limit sk M rnd : (Sign_internal p H G limit sk M rnd).Mono := by
    rw [sign_internal_eq]
    exact Run.mono_bind (A _) fun _ => Run.mono_loop (fun _ => Run.mono_ite (ret _) (Run.mono_bind (mono_attempt ..) fun _ => ret _)) _
  exact ⟨fun _ _ _ _ => .of (Run.mono_ite (ret _) (verify ..)), fun _ _ _ _ _ => .of (Run.mono_ite (ret _) (verify ..)),
    fun _ _ _ _ _ => .of (Run.mono_ite (ret _) (sign ..)), fun _ _ _ _ _ _ => .of (Run.mono_ite (ret _) (sign ..)),
    fun _ => .of (Run.mono_bind (A _) fun _ => Run.mono_bind (mono_expandS ..) fun ⟨_, _⟩ => ret _),
    fun _ => .of (Run.mono_ite (ret _) (Run.mono_bind (A _) fun _ => ret _)), fun _ => .of (Run.mono_bind (A _) fun _ => ret _), fun _ => .of (A _)⟩

-- `view` leaves out no function of a module: it applies each method of each trait to the key that the trait is for, and it has the functions without a trait
open Lean in
run_cmd Elab.Command.liftTermElabM do
  let env ← getEnv
  let view ← Meta.deltaExpand (← getConstInfo ``view).value! [``viewPair, ``viewPublic, ``viewPrivate].contains
  for field in getStructureFields env ``Api do
    let field := ``Api ++ field
    let trait := ((← getConstInfo field).type.getForallBody.getAppFn.constName?).getD .anonymous
    -- the methods of the trait: its fields, but for a trait above it, which is a structure too
    let method (f : Name) := !(env.find? (trait ++ f)).any fun i => i.type.getForallBody.getAppFn.constName?.any (isStructure env)
    let methods := if isStructure env trait then (getStructureFields env trait).filter method else #[]
    unless (view.find? (·.isConstOf field)).isSome do throwError "`view` leaves out {field}"
    for m in methods do
      unless (view.find? fun e => e.isAppOf (trait ++ m) && e.getAppArgs.any (·.isAppOf field)).isSome do throwError "`view` leaves out {field}.{m}"
end fips204
