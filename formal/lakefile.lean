import Lake
open Lake DSL
require aeneas from git
  "https://github.com/AeneasVerif/aeneas" @ "e70d34ee2348bcac07f69e6ae5b0c874781d2965" / "backends" / "lean"
package fips204_proof
@[default_target] lean_lib Fips204 where
  globs := #[.submodules `Fips204]
-- not part of the proof: what `check.sh` asks of the claim, of the library models and of the specification
@[default_target] lean_lib Check where
  srcDir := "check"
  roots := #[`Assumptions, `Models, `SpecVectors, `Standard, `Unique, `Xtensa]
-- the claim with `sorry` for a proof, for Lean's judge. No default target, so that `lake build` meets no `sorry`
lean_lib Statement where
  srcDir := "check"
  roots := #[`Statement]
