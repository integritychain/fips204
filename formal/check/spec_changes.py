#!/usr/bin/env python3
"""spec_changes.py FILE: would a test notice a small mistake in Spec.lean? Each change below has to spoil the test beside it: a line of FILE, which is from
spec_vectors.py, or what becomes of one number in C2SP's test of rounding. selftest.sh runs it.

The program is Spec.lean with SpecVectors.lean, without the proofs. Some lines of Spec.lean are in SpecVectors.lean a second time, where proofs say that they
are the same, so a mistake would be in both."""
import re, subprocess, sys, tempfile
from multiprocessing.pool import ThreadPool

ctx = "if ctx.length > 255 then return %s else %s ([%s"
sign, hashSign = (ctx % ('none', "Sign' Z p T U limit sk", x) for x in '01')
verify, hashVerify = (ctx % ('false', "Verify' Z p T U pk", x) for x in '01')
CHANGES = [   # the test, the text in the program, and the mistake
    # parameters and coding
    ('keyGen 47 ML-DSA-65', '[p.k, p.l]', '[p.l, p.k]'),
    ('keyGen 11 ML-DSA-44', '[x % 256, x / 256 % 256]', '[x / 256 % 256, x % 256]'),
    # sampling
    ('keyGen 11 ML-DSA-44', 'b2 % 2^7', 'b2'),
    ('keyGen 29 ML-DSA-65', 'if z < q', 'if z ≤ q'),
    ('verify w149 ML-DSA-87', 'if z < q', 'if z < q - 1'),
    ('keyGen 11 ML-DSA-44', 'b < 15', 'b < 16'),
    ('keyGen 47 ML-DSA-65', 'b < 9', 'b < 10'),
    ('sign 242 ML-DSA-87', 'S n > i', 'S n ≥ i'),
    ('sign 241 ML-DSA-87', '2^(k % 8)', '2^(7 - k % 8)'),
    # rounding
    ('keyGen 27 ML-DSA-65', 'm % α > α / 2', 'm % α > α / 2 + 1'),
    ('keyGen 27 ML-DSA-65', 'm % α > α / 2', 'm % α ≥ α / 2'),
    ('keyGen 27 ML-DSA-65', 'modpm rp (2^13)', 'modpm (rp + 1) (2^13) - 1'),
    ('sign 241 ML-DSA-87', 'if rp - r0 = q - 1 then', 'if False then'),
    ('rounding 8380416', '(0, r0 - 1)', '(0, r0)'),
    ('verify w147 ML-DSA-44', 'LowBits γ2 r > 0', 'LowBits γ2 r ≥ 0'),
    ('rounding 1', 'LowBits γ2 r > 0', 'LowBits γ2 r > 1'),
    ('verify w148 ML-DSA-65', '(HighBits γ2 r + 1) % m', '(HighBits γ2 r + 1)'),
    ('verify w148 ML-DSA-65', '(HighBits γ2 r - 1) % m', '(HighBits γ2 r - 1)'),
    ('verify w148 ML-DSA-65', '(HighBits γ2 r - 1) % m', 'max 0 (HighBits γ2 r - 1)'),
    # the hint in a signature
    ('verify end-before-start ML-DSA-44', 'cut ω y i ≤ cut ω y (i+1) ∧', ''),
    ('verify w173 ML-DSA-87', 'cut ω y (i+1) ≤ ω ∧', ''),
    ('verify w173 ML-DSA-87', 'cut ω y (i+1) ≤ ω ∧', 'cut ω y (i+1) ≤ ω + 1 ∧'),
    ('verify w21 ML-DSA-87', 'y.getD (j-1) 0 < y.getD j 0', 'True'),
    ('verify w21 ML-DSA-87', 'y.getD (j-1) 0 < y.getD j 0', 'y.getD (j-1) 0 ≤ y.getD j 0'),
    ('verify w21 ML-DSA-87', 'cut ω y i < j', 'cut ω y i + 1 < j'),
    ('verify w18 ML-DSA-65', 'cut ω y k ≤ j → y.getD j 0 = 0', 'True'),
    ('verify padding-first ML-DSA-44', 'cut ω y k ≤ j', 'cut ω y k < j'),
    ('verify padding-last ML-DSA-44', '∀ j < ω, cut', '∀ j < ω - 1, cut'),
    # the length of the context
    ('sign w4 ML-DSA-87', sign, sign.replace('255', '254')),
    ('sign w5 ML-DSA-44', sign, sign.replace('255', '256')),
    ('hashSign 198 ML-DSA-44', hashSign, hashSign.replace('255', '254')),
    ('hashSign context-256 ML-DSA-44', hashSign, hashSign.replace('255', '256')),
    ('verify w4 ML-DSA-44', verify, verify.replace('255', '254')),
    ('verify w5 ML-DSA-44', verify, verify.replace('255', '256')),
    ('hashVerify context-255 ML-DSA-44', hashVerify, hashVerify.replace('255', '254')),
    ('hashVerify context-256 ML-DSA-44', hashVerify, hashVerify.replace('255', '256')),
    # what a signature has to meet, for the verifier and for the signer
    ('verify w61 ML-DSA-65', '|z j n| < B', '|z j n| < B - 1'),
    ('verify w139 ML-DSA-65', '|z j n| < B', '|z j n| ≤ B'),
    ('verify w91 ML-DSA-44', '∀ j < l, ∀ n < 256, |z j n|', '∀ j < min l 1, ∀ n < 256, |z j n|'),
    ('verify w111 ML-DSA-44', '∀ j < l, ∀ n < 256, |z j n|', '∀ j < l - 1, ∀ n < 256, |z j n|'),
    ('sign w46 ML-DSA-65', '(look2 zT z i n).val) (p.γ1 - p.β)', '(look2 zT z i n).val) (p.γ1 - p.β - 1)'),
    ('sign w43 ML-DSA-44', '(look2 zT z i n).val) (p.γ1 - p.β)', '(look2 zT z i n).val) (p.γ1 - p.β + 1)'),
    ('sign w44 ML-DSA-44', '(look2 uT u i n).val) (p.γ2 - p.β)', '(look2 uT u i n).val) (p.γ2 - p.β - 1)'),
    ('sign w40 ML-DSA-87', '(look2 uT u i n).val) (p.γ2 - p.β)', '(look2 uT u i n).val) (p.γ2 - p.β + 1)'),
    ('sign w65 ML-DSA-44', 'Below p.k (fun i n => (look2 ct0T ct0 i n).val) p.γ2 ∧', ''),
    ('sign w64 ML-DSA-44', '(look2 ct0T ct0 i n).val) p.γ2', '(look2 ct0T ct0 i n).val) (p.γ2 - p.β)'),
    ('sign w65 ML-DSA-44', '(look2 ct0T ct0 i n).val) p.γ2', '(look2 ct0T ct0 i n).val) (p.γ2 + 1)'),
    ('mu w66 ML-DSA-44', 'Below p.k (fun i n => (look2 ct0T', 'Below 1 (fun i n => (look2 ct0T'),
    ('sign w50 ML-DSA-65', 'look2 hT h i n ≤ p.ω', 'look2 hT h i n < p.ω'),
    ('sign w51 ML-DSA-65', 'look2 hT h i n ≤ p.ω', 'look2 hT h i n ≤ p.ω + 1'),
    ('sign 241 ML-DSA-87', '.inl (a + 1, κ + p.l)', '.inl (a + 1, κ + 1)'),
    ('mu w71 ML-DSA-44', 'twoBytes (κ + r)', 'twoBytes ((κ + r) % 256)')]
# the OIDs with the last number 1, 2, …
CHANGES += [(test, f'(oid {x},', f'(oid {x + 20},') for x, test in enumerate([
    'hashVerify 56 ML-DSA-65', 'hashVerify 59 ML-DSA-65', 'hashVerify 47 ML-DSA-65', 'hashVerify 25 ML-DSA-44', 'hashVerify 58 ML-DSA-65',
    'hashVerify 83 ML-DSA-87', 'hashVerify 89 ML-DSA-87', 'hashSign 77 ML-DSA-87', 'hashVerify 60 ML-DSA-65', 'hashSign 257 ML-DSA-87',
    'hashSign 17 ML-DSA-44', 'hashVerify 30 ML-DSA-44'], 1)]

spec, vectors = open('Fips204/Spec.lean').read(), open('check/SpecVectors.lean').read()
spec = re.sub('^module$|^public (?=import)|^@.* section$', '', spec, flags=re.M)
vectors = re.sub('^import .*', '', vectors, flags=re.M)
proof = r'^(?:open Classical in\n)?(?:/--(?:(?!-/)[^\0])*-/\n)?(?:theorem|example)\b.*\n(?:(?: .*)?\n)*'
program = spec + re.sub(proof, '', vectors, flags=re.M).replace(' 821 ', ' 100 ')   # enough rounds for these tests; with a mistake it may take all
lines = {' '.join(line.split(' ')[:3]): line for line in open(sys.argv[1])}

def results(test, text='', mistake=''):
    """what the program prints for the test, with the mistake in it"""
    assert text in program, text
    with tempfile.TemporaryDirectory() as d:
        open(f'{d}/program.lean', 'w').write(program.replace(text, mistake) if text else program)
        args = test.split(' ')
        if args[0] == 'rounding': args.append(str(int(args[1]) + 1))
        else: open(f'{d}/vector', 'w').write(lines[test]); args = [f'{d}/vector']
        return subprocess.run(['lake', 'env', 'lean', '--run', f'{d}/program.lean', *args], stdout=subprocess.PIPE, text=True).stdout

with ThreadPool() as pool:
    tests = sorted({test for test, *_ in CHANGES})
    right = dict(zip(tests, pool.map(results, tests)))
    wrong = pool.starmap(results, CHANGES)
bad = [f'without a mistake: {out}' for test, out in right.items() if not re.fullmatch(f'{test}: agrees\n|([-0-9]+\n){{12}}', out)]
bad += [f'{text} → {mistake}: {out}' for (test, text, mistake), out in zip(CHANGES, wrong)
        if out == right[test] or not re.fullmatch(f'{test}: DIFFERENT\n|([-0-9]+\n){{12}}', out)]
if bad: sys.exit('\n'.join(bad))
print(f'   {len(CHANGES)} small mistakes in Spec.lean')
