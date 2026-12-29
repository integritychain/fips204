# Puts the tools that setup.sh has downloaded to .tools in PATH. The scripts here read it themselves; to call lake or lean by hand: . tools/env.sh
tag=nightly-2026.12.24-e70d34e   # the release of Aeneas; Lean, the libraries and the Rust nightly have to fit it
tools=$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)/.tools; aeneas=$tools/aeneas-$tag
[ ! -d "$tools" ] || export ELAN_HOME=$tools/elan PATH=$aeneas:$tools/elan/bin:$PATH
# Not from outside: another version of Lean, which would compile the libraries again; and what git sets in a hook, with which translate.sh would commit here
unset ELAN_TOOLCHAIN $(git rev-parse --local-env-vars)
