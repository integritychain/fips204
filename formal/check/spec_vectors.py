#!/usr/bin/env python3
"""spec_vectors.py [all]: the input for SpecVectors.lean, one test on a line, from the vectors in the tests of the crate. For each parameter set:

- NIST: 25 key generations, and 3 signatures from each group: Algorithms 2, 4 and 7, deterministic or not;
  all 15 verifications of each group, valid and altered: Algorithms 3, 5 and 8;
- Wycheproof: the cases at a limit, of which NIST's vectors reach few: a context of 255 and of 256 bytes, z at its bound, ω hints, …; and the signatures that
  start from µ, twelve of which take 65 to 101 rounds.

With "all", every test whose key and signature the crate takes, but for NIST's that start from µ, and Wycheproof's that start from a seed. At the end come a
few tests of our own, for limits that no other test shows."""
import gzip, hashlib, json, os, sys

ALL = sys.argv[1:] == ['all']
TESTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../tests')
# name in the vectors: name in hashlib, last byte of the OID, bytes taken from SHAKE
HASHES = {'SHA2-256': ('sha256', 1), 'SHA2-384': ('sha384', 2), 'SHA2-512': ('sha512', 3), 'SHA2-224': ('sha224', 4),
          'SHA2-512/224': ('sha512_224', 5), 'SHA2-512/256': ('sha512_256', 6), 'SHA3-224': ('sha3_224', 7), 'SHA3-256': ('sha3_256', 8),
          'SHA3-384': ('sha3_384', 9), 'SHA3-512': ('sha3_512', 10), 'SHAKE-128': ('shake_128', 11, 32), 'SHAKE-256': ('shake_256', 12, 64)}

def groups(name):
    file = json.load(gzip.open(f'{TESTS}/nist_vectors/ML-DSA-{name}-FIPS204/internalProjection.json.gz'))
    return [g for g in file['testGroups'] if not g.get('externalMu')]

def message(group, test, internal, pure, hashed):
    """the kind of algorithm, and what stands for the message in its arguments"""
    m = test['message'].lower()
    if group['signatureInterface'] != 'external': return internal, [m]
    context = test['context'].lower()
    if group['preHash'] != 'preHash': return pure, [context, m]
    name, oid, *length = HASHES[test['hashAlg']]
    return hashed, [context, f'06096086480165030402{oid:02x}', hashlib.new(name, bytes.fromhex(m)).hexdigest(*length)]

for g in groups('keyGen'):
    for t in g['tests']:
        print('keyGen', t['tcId'], g['parameterSet'], t['seed'].lower(), t['pk'].lower(), t['sk'].lower())

for g in groups('sigGen'):
    for t in g['tests'][:None if ALL else 3]:
        kind, m = message(g, t, 'internal', 'sign', 'hashSign')
        print(kind, t['tcId'], g['parameterSet'], t['sk'].lower(), t.get('rnd', '00' * 32).lower(), *m, t['signature'].lower())

for g in groups('sigVer'):
    for t in g['tests']:
        kind, m = message(g, t, 'internalVerify', 'verify', 'hashVerify')
        print(kind, t['tcId'], g['parameterSet'], t['pk'].lower(), t['signature'].lower(), *m, f"{t['testPassed']:02x}")

def wycheproof(kind):
    for n in 44, 65, 87:
        for g in json.load(gzip.open(f'{TESTS}/wycheproof/mldsa_{n}_{kind}_test.json.gz'))['testGroups']:
            for t in g['tests']:
                flags = set(t['flags'])
                limit = {'BoundaryCondition', 'InvalidContext', 'InvalidHintsEncoding', 'MissingReduction'} & flags or len(t.get('ctx', '')) == 510
                # ten for each polynomial of z
                limit = limit or 'InfinityNormViolation' in flags and t['tcId'] % 10 == 1
                # InvalidSignature: one wrong byte in c̃, for every byte
                chosen = 'msg' not in t or limit and 'InvalidSignature' not in flags
                # the crate has no type for a key or a signature of another length, and does not load an invalid private key
                fits = not any(f.endswith('Length') for f in flags) and (kind == 'verify' or 'InvalidPrivateKey' not in flags)
                if fits if ALL else chosen: yield f"w{t['tcId']} ML-DSA-{n}", g, t, t.get('ctx', '')

for name, g, t, context in wycheproof('sign_noseed'):
    kind, m = ('sign', [context, t['msg']]) if 'msg' in t else ('mu', [t['mu']])
    print(kind, name, g['privateKey'], t.get('rnd', '00' * 32), *m, t['sig'])   # an empty signature: signing fails

for name, g, t, context in wycheproof('verify'):
    print('verify', name, g['publicKey'], t['sig'], context, t['msg'], f"{t['result'] == 'valid':02x}")

# Our own tests, for ML-DSA-44. With t1 = 0 in the public key and z = 0 in the signature, w' is 0 whatever c is, so nobody needs a private key to make c̃ fit.
# Each signature that has to be refused breaks one rule only, and beside it is one that has to be accepted.
def H(b, n): return hashlib.shake_256(b).digest(n)
def own(kind, name, accepted, context, *message, hint=bytes(84)):
    pk, m = bytes(1312), bytes([kind == 'hashVerify', len(context) % 256]) + context + b''.join(message)
    w1 = bytes([43 * hint[80]]) + bytes(767)   # a hint for coefficient 0 of row 0 makes 43 of 0
    z = sum(2**(18*i + 17) for i in range(256)).to_bytes(576, 'little') * 4
    sig = H(H(H(pk, 64) + m, 64) + w1, 32) + z + hint
    print(kind, name, 'ML-DSA-44', *(x.hex() for x in (pk, sig, context, *message, bytes([accepted]))))

oid, digest = bytes.fromhex('0609608648016503040201'), H(b'', 32)
own('hashVerify', 'context-255', True, bytes(255), oid, digest)
own('hashVerify', 'context-256', False, bytes(256), oid, digest)
own('verify', 'one-hint', True, b'', b'', hint=bytes(80) + b'\1\1\1\1')
own('verify', 'end-before-start', False, b'', b'', hint=bytes(80) + b'\1\1\1\0')
own('verify', 'padding-first', False, b'', b'', hint=b'\1' + bytes(83))
own('verify', 'padding-last', False, b'', b'', hint=bytes(79) + b'\1' + bytes(4))
sk = groups('sigGen')[0]['tests'][0]['sk'].lower()
print('hashSign', 'context-256', 'ML-DSA-44', sk, '00' * 32, '00' * 256, oid.hex(), digest.hex(), '')   # signing fails
