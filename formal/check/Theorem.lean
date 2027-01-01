/- Questions about `fips204.correct` and about the translated crate. Does `Claim.lean` leave out anything that the crate offers? Does anything here rest on an
axiom that says something? Does the crate use the heap, or does a function of it call itself? If all is well, it prints lists, name by name: what the theorem
rests on, what is public, and what the claim does not reach. `check.sh` compares them with `check/lists.txt`, so that every change of them shows in git.
The arguments are the modules to look at: `check.sh` gives all of `Fips204/` and of `check/`. Those of `check/` may rest on no more than the theorem does.
This program only reads the compiled files. No code of the project runs, so nothing there can change the answers. -/
import Lean
open Lean

/-- Offered, and not part of the claim: see "Not shown" in README.md. The translation leaves out that a value is dropped, so every destructor is
here, that of a private type too: it may only wipe what it drops, and dead stack. -/
def notShown : List Name := [`fips204.types.PrivateKey.Insts.ZeroizeZeroize.zeroize, `fips204.types.PrivateKey.Insts.CoreOpsDropDrop.drop,
  `fips204.types.R.Insts.CoreOpsDropDrop.drop, `fips204.types.T.Insts.CoreOpsDropDrop.drop, `fips204.helpers.Wipe.Insts.CoreOpsDropDrop.drop]

/-- An axiom that says nothing: a type, or a function that returns `Result …`. Something of such a type always exists, so it cannot make the
logic inconsistent. -/
def harmless (type : Expr) : Bool := type.getForallBody.isSort || type.getForallBody.isAppOf `Aeneas.Std.Result

/-- the constants that `roots` use, directly or through others, and the roots themselves -/
def reach (env : Environment) (roots : Array Name) : NameSet := Id.run do
  let mut seen : NameSet := {}
  let mut todo := roots
  while !todo.isEmpty do
    let c := todo.back!
    todo := todo.pop
    if seen.contains c then continue
    seen := seen.insert c
    if let some i := env.find? c then todo := todo ++ i.getUsedConstantsAsSet.toArray
  return seen

unsafe def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let modules := args.toArray.map (·.toName)
  withImportModules (modules.map ({ module := · })) {} fun env => do
    let module (c : Name) : Name := (env.getModuleIdxFor? c).elim .anonymous (env.header.moduleNames[·]!)
    let uses (c : Name) : Array Name := ((env.find? c).map (·.type.getUsedConstants)).getD #[]
    let isAxiom (c : Name) : Bool := (env.find? c).any (· matches .axiomInfo _)
    let all := env.constants.map₁.toList.map (·.1)
    let mut wrong := #[]
    unless env.contains `fips204.correct && module `fips204.Claim == `Fips204.Claim do
      wrong := wrong.push "fips204.correct is missing, or fips204.Claim is not that of Claim.lean"

    -- what the claim mentions
    let mut said : NameSet := {}
    let mut todo := #[`fips204.Claim]
    while !todo.isEmpty do
      let c := todo.back!
      todo := todo.pop
      if said.contains c then continue
      said := said.insert c
      if module c == `Fips204.Claim then todo := todo ++ (env.find? c).get!.getUsedConstantsAsSet.toArray
    -- what the crate offers: Aeneas says in a comment what is public, what is a trait, and what is a method of an implementation of one. Of a trait, its
    -- methods (`traits.….default` is what one does if an implementation does not say it); what implements a trait, when the trait or the type is public
    let mut pub := #[]
    let mut isPublic : NameSet := {}
    let mut traits : NameSet := {}
    let mut methods : NameSet := {}
    for c in all do
      let s := (← findDocString? env c).getD ""
      if s.contains "[fips204::" && s.contains "Visibility: public" then
        pub := pub.push c
        isPublic := isPublic.insert c
      if s.contains "Trait declaration" then traits := traits.insert c
      if s.contains "::{impl " then methods := methods.insert c
    -- a field of a trait: a method, or the trait above it, which is a structure too; and the body that a trait gives to a method
    let field : Name → Bool
      | .str s f => traits.contains s && (getStructureFields env s).contains (.mkSimple f)
      | _ => false
    let above (c : Name) : Bool := field c && c.getString!.endsWith "Inst" &&
      (env.find? c).any fun i => i.type.getForallBody.getAppFn.constName?.any (isStructure env)
    let body : Name → Bool
      | .str m "default" => field m
      | _ => false
    let implements := methods.contains
    let mut offered := #[]
    for c in pub do
      if traits.contains c then offered := offered ++ (getStructureFields env c).map (c ++ ·)
      else if implements c then
        if c.getString! == "drop" || (uses c ++ uses c.getPrefix).any isPublic.contains then offered := offered.push c
      else if module c != `Fips204.Rust.Types && !body c then offered := offered.push c
    if offered.isEmpty then wrong := wrong.push "nothing public found: do Aeneas' comments look different now?"
    -- for a method that implements a trait it is enough that the claim is about the instance
    let inClaim (c : Name) : Bool := said.contains c || said.contains c.getPrefix && implements c || above c
    for c in offered do
      unless inClaim c || notShown.contains c do wrong := wrong.push s!"Claim.lean says nothing about {c}"

    -- what everything here rests on
    let own := all.filter fun c => (`Fips204).isPrefixOf (module c) || modules.contains (module c)
    for a in (reach env own.toArray).toList.filter isAxiom do
      unless [`propext, `Classical.choice, `Quot.sound].contains a || harmless (env.find? a).get!.type do
        wrong := wrong.push s!"an axiom that says something: {a}"

    -- the claim is about functions of the crate as they are: each field of a module's `Api` is one of them, with nothing around it
    for c in own do
      let some (.defnInfo d) := env.find? c | continue
      unless d.type.getForallBody.isAppOf `fips204.Api && !c.isInternalDetail do continue
      unless d.type.isAppOf `fips204.Api && d.value.isAppOf `fips204.Api.mk do
        wrong := wrong.push s!"{c} is not written out, field by field"
        continue
      let fields := getStructureFields env `fips204.Api
      for (e, f) in (d.value.getAppArgs.extract (d.value.getAppNumArgs - fields.size)).zip fields do
        let e := e.eta
        let crate := e.getAppFn.constName?.any fun n => (`Fips204.Rust).isPrefixOf (module n)
        let bare := e.getAppArgs.all fun a => !a.hasLooseBVars && a.getUsedConstantsAsSet.toArray.all fun n =>   -- a number, with its proof
          !(`Fips204).isPrefixOf (module n) || (env.find? n).any (· matches .thmInfo _)
        unless crate && bare do wrong := wrong.push s!"{c}: its field {f} is more than a function of the crate"

    -- the crate: nothing of Rust's `alloc`, and no function that is defined by itself, in any of the ways that Lean has for that
    for c in all.filter fun c => (`Fips204.Rust).isPrefixOf (module c) do
      let some i := env.find? c | continue
      for n in i.getUsedConstantsAsSet.toArray do
        if n.components.contains `alloc then wrong := wrong.push s!"the heap: {c} uses {n}"
        let itself := n == c || n == `Lean.Order.fix || n.components.getLast? == some `brecOn ||
          (`WellFounded).isPrefixOf n && n.components.getLast? == some `fix
        if itself && i matches .defnInfo _ | .opaqueInfo _ then wrong := wrong.push s!"a function that calls itself: {c}"
    unless wrong.isEmpty do
      for w in wrong.push "See \"When the code has changed\" in README.md" do IO.println w
      return 1

    -- the lists
    let claim := reach env #[`fips204.Claim]
    let hidden := reach env notShown.toArray
    let function (c : Name) : Bool := [`Fips204.Rust.Funs, `Fips204.Rust.FunsExternal, `Fips204.Models].contains (module c) && !c.isInternalDetail &&
      (env.find? c).any (· matches .defnInfo _ | .axiomInfo _ | .opaqueInfo _) && !offered.contains c && !body c
    let assumed := [`fips204.IsShake, `fips204.IsShakeWiped].flatMap fun d => ((env.find? d).map (·.getUsedConstantsAsSet.toList)).getD []
    let list (title : String) (names : List Name) : IO Unit := do
      IO.println s!"== {title}"
      for n in (names.map toString).toArray.qsort (· < ·) do IO.println n
    IO.println "# check/Theorem.lean prints these lists, and check.sh compares them with check/lists.txt: a change of what is assumed or covered shows in git."
    IO.println "# To renew that file when check.sh has found other lists: cp .lake/lists.txt check/lists.txt. Then read what has changed."
    list "the theorem rests on: axioms of Lean, and items of other crates that have no body" <| (reach env #[`fips204.correct]).toList.filter isAxiom
    list "of these, the functions that Claim.lean assumes something about" <|
      assumed.eraseDups.filter fun c => isAxiom c && !(env.find? c).get!.type.getForallBody.isSort
    list "public, and in the claim" <| offered.toList.filter inClaim
    list "public, and not shown" <| offered.toList.filter fun c => !inClaim c
    list "not public, and used only by what is not shown" <| all.filter fun c => function c && !claim.contains c && hidden.contains c
    list "not public, and used by nothing public" <| all.filter fun c => function c && !claim.contains c && !hidden.contains c
    list "the bodies that a trait gives to its methods: each implementation has a copy, so nothing names them" <|
      all.filter fun c => body c && module c == `Fips204.Rust.Funs
    return 0
