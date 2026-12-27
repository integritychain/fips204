#!/usr/bin/env python3
"""Fail if a Thumb build has a conditional branch that the line table attributes to a sign-mask site
or to the body of `make_hint()`, or if the source writes a mask, absolute value, minimum or maximum
without `neg_mask()`.

This catches a barrier removed or bypassed at an existing site. It is not a constant-time check:
a rewrite of one of these functions needs the compiled code read again.

It also fails if the source could leave a secret in memory where tests/wipe.rs does not look: if a call
is added, if the functions that overwrite the stack and the registers can be inlined, if a dropped key
or the C library no longer wipes what it should, or if the Python module makes another copy of a key.

usage: ct_guard.py <crate-root> <fips204 .s file> <rust-src library dir> <max signed branches on the `if a > 0` line>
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

# Every call that is given or makes a secret works inside wipe_after(), and tests/wipe.rs looks at what
# it leaves. When a call is added, do both and then change the numbers.
calls = [len(lines_matching("src/lib.rs", lambda l: name in code(l))) for name in ("ml_dsa::", "wipe_after::<")]
assert calls == [16, 9], f"lib.rs: the calls into ml_dsa.rs, or those of wipe_after(), changed: {calls}"
# What a call left is overwritten only if these functions have frames of their own
source = lambda path: open(os.path.join(root, path), encoding="utf-8").read()
for f in ("below", "run", "wipe_registers", "wipe_stack"):
    assert re.search(r"#\[inline\(never\)\]\n *(pub\(crate\) )?fn " + f + r"\b", source("src/helpers.rs")), f"{f}(): is not #[inline(never)]"
# tests/wipe.rs does not notice what the C functions, Python and the random generator of a browser leave,
# nor in every build that a dropped key no longer wipes the registers. A C function wipes its random seed,
# borrows a key where it was made and copies its bytes, as an assignment can go through the stack; Python
# copies a key only when it is asked for the bytes; random bytes of the system come from SystemRng.
assert "self.zeroize();\n        crate::helpers::wipe_registers();" in source("src/types.rs"), "PrivateKey::drop(): does not wipe the key and the registers"
in_c = [source("ffi/src/lib.rs").count(s) for s in ("Zeroizing::new(", "= &loaded else", "= &fips204::$pc::KG::keygen_from_seed(", "private_out.data.copy_from_slice(&")]
assert in_c == [1, 3, 1, 1], f"ffi/src/lib.rs: a random seed is not wiped, or a private key is moved: {in_c}"
in_python = source("ffi/python/fips204.py").count("bytes(self")
assert in_python == 3, f"fips204.py: the copies of a seed or a key changed: {in_python}"
in_js = [source("src/traits.rs").count(s) for s in ("OsRng", "OsRng.try_fill_bytes(&mut [0u8; 32])?")]
assert in_js == [3, 1], f"traits.rs: random bytes of the system can stay in the JavaScript buffer of getrandom: {in_js}"

# Step 23 of signing: an attempt whose z is rejected ends before the norm of r0 is computed
sign = "".join(map(code, source("src/ml_dsa.rs").split("\n")))
z_first = re.search(r"gamma1 - beta[^{;]*\{[^}]*continue; *\}.*&r0", sign)
assert z_first and sign.count("&r0") == 1, "sign_internal(): r0 is tested before z, or with it"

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

files, loc, counts, shown, at_hint = {}, None, {"A": 0, "B": 0, "C": 0}, 0, 0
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
    at_hint += f.endswith("src/high_low.rs") and first <= line <= last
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
assert at_hint, "no instruction is attributed to make_hint(), which only signing calls: is the line table missing, or signing generic?"
for r in raw_sites: print(f"  mask, absolute value, minimum or maximum without neg_mask() at {r}")
print(f"A={counts['A']} B={counts['B']} C={counts['C']} D={len(raw_sites)} (allowed: A=0 B=0 C<={max_c} D=0)")
sys.exit(1 if counts["A"] + counts["B"] + len(raw_sites) > 0 or counts["C"] > max_c else 0)
