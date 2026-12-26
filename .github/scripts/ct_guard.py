#!/usr/bin/env python3
"""Fail if a Thumb build has a conditional branch that the line table attributes to a sign-mask site
or to the body of `make_hint()`, or if the source writes a mask, absolute value, minimum or maximum
without `neg_mask()`.

This catches a barrier removed or bypassed at an existing site. It is not a constant-time check:
a rewrite of one of these functions needs the compiled code read again. Signing is generic over the
RNG, so the crate's own build has no compiled copy of it; CI also runs this on `.github/ct_sign`.

It also fails if signing builds a secret array by value again, or if a function that writes one is
inlined or its scrub is removed: each can leave secret values on the stack.

usage: ct_guard.py <crate-root> <fips204 or ct_sign .s file> <rust-src library dir> <max signed branches on the `if a > 0` line>
"""
import re, sys, os
if not __debug__: sys.exit("ct_guard.py checks with assert, which python -O removes")
root, asm, libsrc, max_c = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
CC = "eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le".split()
COND = {"b" + c for c in CC} | {"cbz", "cbnz"}
SIGNED = {"bmi", "bpl", "bge", "blt", "bgt", "ble"}
CORE_FNS = {"wrapping_add", "wrapping_sub", "wrapping_neg", "wrapping_abs", "unsigned_abs", "abs_diff"}

def lines_matching(path, pred):  # production code only: skips the test module
    out, end = set(), None
    for n, l in enumerate(open(os.path.join(root, path), encoding="utf-8"), 1):
        if l.strip() == "#[cfg(test)]": end = l[:l.index("#")] + "}\n"
        if end is None and pred(l): out.add(n)
        if l == end: end = None
    return out
code = lambda l: l.split("//")[0]
site = {
    "src/helpers.rs": lines_matching("src/helpers.rs", lambda l: "neg_mask(" in code(l)),
    "src/high_low.rs": lines_matching("src/high_low.rs", lambda l: "neg_mask(" in code(l)),
    "src/conversion.rs": lines_matching("src/conversion.rs", lambda l: "as u32) << bit_index" in code(l)),
}
a_gt_0 = lines_matching("src/conversion.rs", lambda l: code(l).strip() == "if a > 0 {")
# A mask that is replaced by a branch is no longer a site, so the sites are counted. When one is added
# or removed on purpose, read the compiled code again and then change the numbers.
n_sites = [len(v) for v in site.values()] + [len(a_gt_0)]
assert n_sites == [5, 3, 2, 1], f"the sign-mask sites in helpers.rs, high_low.rs and conversion.rs changed: {n_sites}"
# make_hint(): its whole body is a site. Testing the mask with `!= 0` can compile to a branch on
# 64-bit PowerPC, but not in the two builds here, so the last line is checked in the source.
hint = open(os.path.join(root, "src/high_low.rs"), encoding="utf-8").read().split("\n")
first = next(n for n, l in enumerate(hint, 1) if "fn make_hint(" in l)
last = hint.index("}", first)
site["src/high_low.rs"] |= set(range(first, last + 1))
assert code(hint[last - 1]).strip() == "neg_mask((r1 ^ v1).wrapping_neg()) & 1", "make_hint(): the bit is not taken from neg_mask()"

# Signing, steps 11 to 26: arrays that give the key away are written in place. By value are only the
# commitment w_1 (two nested `from_fn()`) and ĉ (one `ntt()`).
sign_src = open(os.path.join(root, "src/ml_dsa.rs"), encoding="utf-8").read()
steps = "\n".join(code(l) for l in sign_src[sign_src.index("// 11: y"):sign_src.index("// 26: h")].split("\n"))
by_value = [len(re.findall(r"\b" + f + r"\b", steps)) for f in ("from_fn", "ntt", "inv_ntt", "mat_vec_mul")]
assert by_value == [2, 1, 0, 0], f"sign_internal(): arrays built by value changed: {by_value}"
# What registers spilled is wiped, and what loading left is overwritten, only if these functions
# have frames of their own.
for path, fns in {"ntt": "ntt_into inv_ntt_into", "helpers": "mat_vec_mul_into", "conversion": "bit_unpack",
                  "ml_dsa": "challenge_product_into expand_private sign_internal", "hashing": "shake256_wiped scrub_hash_stack rej_bounded_poly"}.items():
    text = open(os.path.join(root, f"src/{path}.rs"), encoding="utf-8").read()
    for f in fns.split(): assert re.search(r"#\[inline\(never\)\]\n(pub\(crate\) )?fn " + f + r"\b", text), f"{f}(): is not #[inline(never)]"
assert "    inv_ntt_into(&product, out);\n    scrub_hash_stack();\n}" in sign_src, "challenge_times(): does not end with the scrub"
scrubs = [len(lines_matching(f"src/{p}.rs", lambda l: code(l).strip() == "scrub_hash_stack();")) for p in ("ml_dsa", "hashing")]
assert scrubs == [3, 3], f"the calls of scrub_hash_stack() in ml_dsa.rs and hashing.rs changed: {scrubs}"
wipes = [len(lines_matching(f"src/{p}.rs", lambda l: code(l).strip().endswith(".zeroize();"))) for p in ("ml_dsa", "hashing")]
assert wipes == [1, 6], f"the wipes in ml_dsa.rs and hashing.rs changed: {wipes}"

# D: a mask, absolute value, minimum or maximum written without the helper. The branch such a
# line compiles to is attributed to the line itself, which rules A and B do not look at, so the
# source is checked. `omega` is a public constant.
RAW = re.compile(r">>\s*31|abs_diff\(|unsigned_abs\(|\.abs\(\)|\.signum\(\)|\.max\(|\.min\(|\.clamp\(")
raw_sites = []
for path in ("src/helpers.rs", "src/high_low.rs", "src/conversion.rs", "src/ml_dsa.rs", "src/ntt.rs", "src/lib.rs", "src/encodings.rs", "src/hashing.rs"):
    for n in sorted(lines_matching(path, lambda l: RAW.search(code(l).replace("omega.unsigned_abs()", "")) and "debug_assert" not in l and "fn neg_mask" not in l)):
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
        # any condition counts, except in bit_pack(), whose lines also hold the test of a loop
        if f.endswith(k) and line in v and (mn in SIGNED or k != "src/conversion.rs"): kind = "B"
    if f.endswith("src/conversion.rs") and line in a_gt_0 and mn in SIGNED: kind = "C"
    if kind:
        counts[kind] += 1
        if kind != "C" and shown < 5: shown += 1; print(f"  {mn} at {f.split('/library/')[-1].split('/src/')[-1]}:{line}")
assert at_site, "no instruction is attributed to a sign-mask site: is the line table missing?"
for r in raw_sites: print(f"  mask, absolute value, minimum or maximum without neg_mask() at {r}")
print(f"A={counts['A']} B={counts['B']} C={counts['C']} D={len(raw_sites)} (allowed: A=0 B=0 C<={max_c} D=0)")
sys.exit(1 if counts["A"] + counts["B"] + len(raw_sites) > 0 or counts["C"] > max_c else 0)
