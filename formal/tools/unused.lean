/- Theorems and definitions that `correct` does not use: `lake lean tools/unused.lean`. A lemma that holds by `rfl` and serves `simp only` leaves no trace in
a proof, so `take_all` and `written_eq` show up here: compile without a lemma before you remove it. -/
import Fips204.Correct
open Lean
partial def add (env : Environment) (used : NameSet) (c : Name) : NameSet :=
  if used.contains c then used else match env.find? c with
    | some i => i.getUsedConstantsAsSet.foldl (add env) (used.insert c)
    | none => used
run_cmd do
  let env ← getEnv
  let used := add env {} `fips204.correct
  for (c, i) in env.constants.map₁.toList do
    let some m := env.getModuleIdxFor? c | continue
    let m := env.header.moduleNames[m]!
    unless (`Fips204).isPrefixOf m && !(`Fips204.Rust).isPrefixOf m && !used.contains c do continue
    -- without notations, and without what Lean and Aeneas generate
    if (i matches .thmInfo _ | .defnInfo _) && !i.type.isConstOf ``ParserDescr && !i.type.isConstOf ``TrailingParserDescr &&
      !env.isProjectionFn c && !c.isInternalDetail
      && c.getString! != "mvcgen_spec" && (← findDeclarationRangesCore? c).isSome then IO.println s!"{m} {c}"
