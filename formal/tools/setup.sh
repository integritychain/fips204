#!/bin/bash
# setup.sh: download the exact tool versions of the proof (Linux x86-64) to .tools here, and the Lean libraries to .lake. Git ignores both.
# Run it again when a version has changed.
# Needs curl, git, perl, python3, a C compiler and rustup; 15 GB of disk and 8 GB of memory. It downloads 1.7 GB: 1 to 3 minutes with a fast network.
set -e; cd "$(dirname "$0")/.."
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "setup.sh is only for Linux on x86-64"; exit 1; }
for d in .tools .lake; do mkdir -p $d; echo '*' > $d/.gitignore; done   # for branches whose .gitignore does not know them
. tools/env.sh
if [ ! -x "$aeneas/aeneas" ]; then
  curl -sSfL -o "$tools/aeneas.tar.gz" "https://github.com/AeneasVerif/aeneas/releases/download/$tag/aeneas-linux-x86_64.tar.gz"
  echo "f23699501b10209661fd5f21882d1d51f474cb82cee581a7829e5e7ebeff2607  $tools/aeneas.tar.gz" | sha256sum -c -
  mkdir -p "$aeneas"; tar xzf "$tools/aeneas.tar.gz" -C "$aeneas"
fi
# Charon is a driver for one exact nightly compiler
rustup toolchain install "$(grep -oP 'channel = "\K[^"]+' "$aeneas/rust-toolchain")" --profile minimal -c rustc-dev -c llvm-tools -c rust-src --no-self-update
if [ ! -x "$ELAN_HOME/bin/lean" ]; then
  curl -sSfL -o "$tools/elan.tar.gz" https://github.com/leanprover/elan/releases/download/v4.5.0/elan-x86_64-unknown-linux-gnu.tar.gz
  echo "797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4  $tools/elan.tar.gz" | sha256sum -c -
  tar xzf "$tools/elan.tar.gz" -C "$tools"; "$tools/elan-init" -y --no-modify-path --default-toolchain none
fi
export MATHLIB_CACHE_DIR=$tools/cache
lake exe cache get        # clones Aeneas' Lean library and mathlib, and downloads the compiled mathlib
lake build Aeneas         # Aeneas' own library comes compiled too; if that download fails, it is compiled here
rm -rf "$tools"/{cache,elan-init,*.tar.gz}
aeneas -version; charon version; lean --version
