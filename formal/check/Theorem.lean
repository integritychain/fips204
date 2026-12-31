/- Three questions about `fips204.correct`: does it say what `Claim.lean` says, does `Claim.lean` leave out anything that the crate offers, and
what does the proof rest on? The first argument is the module that proves it. The others are those of `check/`, which may rest on no more than that.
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

unsafe def main (args : List String) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let modules := args.toArray.map (·.toName)
  withImportModules (modules.map ({ module := · })) {} fun env => do
    let module (c : Name) : Name := (env.getModuleIdxFor? c).elim .anonymous (env.header.moduleNames[·]!)
    let uses (c : Name) : Array Name := ((env.find? c).map (·.type.getUsedConstants)).getD #[]
    let mut wrong := #[]
    unless (env.find? `fips204.correct).any (·.type == .const `fips204.Claim []) && module `fips204.Claim == `Fips204.Claim do
      wrong := wrong.push "fips204.correct does not say what Claim.lean says"

    -- what the claim mentions
    let mut said : NameSet := {}
    let mut todo := #[`fips204.Claim]
    while !todo.isEmpty do
      let c := todo.back!
      todo := todo.pop
      if said.contains c then continue
      said := said.insert c
      if module c == `Fips204.Claim then todo := todo ++ (env.find? c).get!.getUsedConstantsAsSet.toArray
    -- what the crate offers: Aeneas says in a comment what is public. Of a trait, its methods (`traits.….default` is what one does if an implementation does not
    -- say it); what implements a trait, when the trait or the type is public
    let comment (c : Name) : IO String := return (← findDocString? env c).getD ""
    let isPublic (c : Name) : IO Bool := return let s := ← comment c; s.contains "[fips204::" && s.contains "Visibility: public"
    let mut offered := #[]
    for (c, _) in env.constants.map₁.toList do
      unless ← isPublic c do continue
      if (← comment c).contains "Trait declaration" then offered := offered ++ (getStructureFields env c).map (c ++ ·)
      else if c.components.contains `Insts then
        if c.getString! == "drop" || (← (uses c ++ uses c.getPrefix).anyM isPublic) then offered := offered.push c
      else if module c != `Fips204.Rust.Types && !((`fips204.traits).isPrefixOf c && c.getString! == "default") then offered := offered.push c
    if offered.isEmpty then wrong := wrong.push "nothing public found: do Aeneas' comments look different now?"
    for c in offered do
      -- for a method that implements a trait it is enough that the claim is about the instance
      unless said.contains c || said.contains c.getPrefix && c.components.contains `Insts || notShown.contains c || c.getString!.endsWith "Inst" do
        wrong := wrong.push s!"Claim.lean says nothing about {c}"

    -- what the proof rests on
    let own := (env.constants.map₁.toList.map (·.1)).filter fun c => (`Fips204).isPrefixOf (module c) || modules.contains (module c)
    let mut seen : NameSet := {}
    let mut axioms := #[]
    todo := own.toArray
    while !todo.isEmpty do
      let c := todo.back!
      todo := todo.pop
      if seen.contains c then continue
      seen := seen.insert c
      let some i := env.find? c | throw <| IO.userError s!"{c}: not found"
      if i matches .axiomInfo _ then axioms := axioms.push c
      todo := todo ++ i.getUsedConstantsAsSet.toArray
    let outside := axioms.filter (· ∉ [`propext, `Classical.choice, `Quot.sound])
    let bad := outside.filter fun a => !harmless (env.find? a).get!.type
    for a in bad do wrong := wrong.push s!"an axiom that says something: {a}"
    unless wrong.isEmpty do
      for w in wrong.push "See \"When the code has changed\" in README.md" do IO.println w
      return 1
    IO.println s!"   {offered.size} public items are in the claim or under \"Not shown\""
    IO.println s!"   {own.length} declarations rest on the axioms of Lean and {outside.size} items without a body"
    return 0
