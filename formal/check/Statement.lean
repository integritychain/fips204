/- The statement of the theorem, without its proof. `check.sh` gives it to `lake comparator`, the judge that comes with Lean, which finds out whether
`fips204.correct` in `Fips204/Correct.lean` proves exactly this, from the axioms that `check/lists.txt` names and no others. -/
import Fips204.Claim
theorem fips204.correct : fips204.Claim := sorry
