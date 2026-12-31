#!/usr/bin/env python3
"""c2sp.py TEST…: does Spec.lean give the hash that C2SP has published for a test? It is over many results, one after the other:

- rounding: what Algorithms 35 to 38 and 40 make of every number below q, for both values of γ2;
- ML-DSA-44, ML-DSA-65, ML-DSA-87: 100 public keys, each with a signature.

https://github.com/C2SP/CCTV/blob/50a8ecf2a220f4c8bdc4f085789b8e85c26829e7/ML-DSA/accumulated/README.md"""
import hashlib, subprocess, sys
from multiprocessing.pool import ThreadPool

TESTS = {   # how many results, how many of them for one run of Lean, and the hash
    'rounding': (8380417, 2**20, 'f930663417278156ab05d940294a77210a809c924d8ab63ec72f4526247602c7'),
    'ML-DSA-44': (100, 4, 'd51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4'),
    'ML-DSA-65': (100, 4, '8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199'),
    'ML-DSA-87': (100, 4, '8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b')}

for test in sys.argv[1:]:
    n, step, published = TESTS[test]
    def part(i): return subprocess.run(['lake', 'env', 'lean', '--run', 'check/SpecVectors.lean', test, str(i), str(min(i + step, n))],
                                       stdout=subprocess.PIPE, check=True).stdout
    hash = hashlib.shake_128()
    with ThreadPool() as pool:
        for results in pool.imap(part, range(0, n, step)): hash.update(results)
    if hash.hexdigest(32) != published: sys.exit(f'{test}: not the hash of C2SP')
    print(f'   {test}: {n} results have the hash of C2SP')
