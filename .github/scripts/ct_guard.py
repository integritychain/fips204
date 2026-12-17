#!/usr/bin/env python3
"""Fail if a Thumb build has a conditional branch that the line table attributes to a sign-mask site,
or if the source writes a mask, absolute value, minimum or maximum without `neg_mask()`.

This catches a barrier removed or bypassed at an existing site. It is not a constant-time check:
a rewrite of one of these functions needs the compiled code read again.

usage: ct_guard.py <crate-root> <fips204 .s file> <rust-src library dir> <max signed branches on the `if a > 0` line>
"""
import re, sys, os
root, asm, libsrc, max_c = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
CC = "eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le".split()
COND = {"b" + c for c in CC} | {"cbz", "cbnz"}
SIGNED = {"bmi", "bpl", "bge", "blt", "bgt", "ble"}
CORE_FNS = {"wrapping_add", "wrapping_sub", "wrapping_abs", "unsigned_abs", "abs_diff"}

def lines_matching(path, pred):  # production code only: stops at the test module
    out = set()
    for n, l in enumerate(open(os.path.join(root, path), encoding="utf-8"), 1):
        if l.strip() == "#[cfg(test)]": break
        if pred(l): out.add(n)
    return out
code = lambda l: l.split("//")[0]
site = {
    "src/helpers.rs": lines_matching("src/helpers.rs", lambda l: "neg_mask(" in code(l)),
    "src/high_low.rs": lines_matching("src/high_low.rs", lambda l: "neg_mask(" in code(l)),
    "src/conversion.rs": lines_matching("src/conversion.rs", lambda l: "as u32) << bit_index" in code(l)),
}
a_gt_0 = lines_matching("src/conversion.rs", lambda l: code(l).strip() == "if a > 0 {")
assert all(site.values()) and len(a_gt_0) == 1, "guard is out of date with the source"
# make_hint(): neither build here shows a branch at its comparison, so its barrier is checked in
# the source
hint_src = open(os.path.join(root, "src/high_low.rs"), encoding="utf-8").read().split("#[cfg(test)]")[0]
assert "core::hint::black_box(r1 ^ v1) != 0" in hint_src, "make_hint(): the barrier on r1 ^ v1 is missing"

# D: a mask, absolute value, minimum or maximum written without the helper. The branch such a
# line compiles to is attributed to the line itself, which rules A and B do not look at, so the
# source is checked.
RAW = re.compile(r">>\s*31|abs_diff\(|unsigned_abs\(|\.abs\(\)|\.signum\(\)|\.max\(|\.min\(|\.clamp\(")
raw_sites = []
for path in ("src/helpers.rs", "src/high_low.rs", "src/conversion.rs", "src/ml_dsa.rs", "src/ntt.rs", "src/lib.rs"):
    for n in sorted(lines_matching(path, lambda l: RAW.search(code(l)) and "debug_assert" not in l and "fn neg_mask" not in l)):
        raw_sites.append(f"{path}:{n}")

enclosing = []  # line number -> name of the fn it is in, for int_macros.rs
cur = None
for l in open(os.path.join(libsrc, "core/src/num/int_macros.rs"), encoding="utf-8"):
    m = re.search(r"\bfn\s+(\w+)", l)
    if m and not l.lstrip().startswith("//"): cur = m.group(1)
    enclosing.append(cur)

files, loc, counts, shown, at_site = {}, None, {"A": 0, "B": 0, "C": 0}, 0, 0
for raw in open(asm, encoding="utf-8", errors="replace"):
    s = raw.strip()
    m = re.match(r'\.file\s+(\d+)\s+"([^"]*)"(?:\s+"([^"]*)")?', s)
    if m:
        files[int(m.group(1))] = os.path.join(m.group(2), m.group(3)) if m.group(3) else m.group(2); continue
    if s.startswith(".loc"):
        p = s.split(); loc = (files.get(int(p[1]), "?"), int(p[2])); continue
    if not s or s[0] in ".@#" or s.endswith(":") or loc is None: continue
    mn = re.sub(r"\.[nw]$", "", s.split()[0])
    f, line = loc
    at_site += any(f.endswith(k) and line in v for k, v in site.items())
    if mn not in COND: continue
    kind = None
    if f.endswith("core/src/num/int_macros.rs") and 0 < line <= len(enclosing) and enclosing[line - 1] in CORE_FNS: kind = "A"
    for k, v in site.items():
        if f.endswith(k) and line in v and mn in SIGNED: kind = "B"
    if f.endswith("src/conversion.rs") and line in a_gt_0 and mn in SIGNED: kind = "C"
    if kind:
        counts[kind] += 1
        if kind != "C" and shown < 5: shown += 1; print(f"  {mn} at {f.split('/library/')[-1].split('/src/')[-1]}:{line}")
assert at_site, "no instruction is attributed to a sign-mask site: is the line table missing?"
for r in raw_sites: print(f"  mask, absolute value, minimum or maximum without neg_mask() at {r}")
print(f"A={counts['A']} B={counts['B']} C={counts['C']} D={len(raw_sites)} (allowed: A=0 B=0 C<={max_c} D=0)")
sys.exit(1 if counts["A"] + counts["B"] + len(raw_sites) > 0 or counts["C"] > max_c else 0)
