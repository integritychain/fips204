#!/usr/bin/env python3
"""spec_vectors.py: the input for SpecVectors.lean, one test on a line, from the vectors in the tests of the crate. For each parameter set:

- NIST: 25 key generations, and 3 signatures from each group: Algorithms 2, 4 and 7, deterministic or not;
  all 15 verifications of each group, valid and altered: Algorithms 3, 5 and 8;
- Wycheproof: the cases at a limit, of which NIST's vectors reach few: a context of 255 and of 256 bytes, z at its bound, ω hints, …

Tests that start from µ are left out: the standard has no algorithm for them."""
import gzip, hashlib, json, os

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
    for t in g['tests'][:25]:
        print('keyGen', t['tcId'], g['parameterSet'], t['seed'].lower(), t['pk'].lower(), t['sk'].lower())

for g in groups('sigGen'):
    for t in g['tests'][:3]:
        kind, m = message(g, t, 'internal', 'sign', 'hashSign')
        print(kind, t['tcId'], g['parameterSet'], t['sk'].lower(), t.get('rnd', '00' * 32).lower(), *m, t['signature'].lower())

for g in groups('sigVer'):
    for t in g['tests']:
        kind, m = message(g, t, 'internalVerify', 'verify', 'hashVerify')
        print(kind, t['tcId'], g['parameterSet'], t['pk'].lower(), t['signature'].lower(), *m, f"{t['testPassed']:02x}")

def limits(kind):
    for n in 44, 65, 87:
        for g in json.load(gzip.open(f'{TESTS}/wycheproof/mldsa_{n}_{kind}_test.json.gz'))['testGroups']:
            for t in g['tests']:
                limit = {'BoundaryCondition', 'InvalidContext', 'InvalidHintsEncoding', 'MissingReduction'} & set(t['flags']) or len(t.get('ctx', '')) == 510
                # InvalidSignature: one wrong byte in c̃, for every byte
                if limit and 'msg' in t and 'InvalidSignature' not in t['flags']: yield f"w{t['tcId']} ML-DSA-{n}", g, t, t.get('ctx', '')

for name, g, t, context in limits('sign_noseed'):
    print('sign', name, g['privateKey'], t.get('rnd', '00' * 32), context, t['msg'], t['sig'])   # an empty signature: signing fails

for name, g, t, context in limits('verify'):
    print('verify', name, g['publicKey'], t['sig'], context, t['msg'], f"{t['result'] == 'valid':02x}")
