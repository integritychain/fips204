#!/usr/bin/python3
"""Tests for fips204 python module

From the ffi/python/ directory, do:

FIPS204_PYTHON_TESTING_LIBRARY=../../target/debug/libfips204.so PYTHONPATH=. python3 test/nist.py

"""

from __future__ import annotations

import fips204
import copy
import gzip
import json
import re
from binascii import a2b_hex, b2a_hex
import logging
import os
import hashlib

from typing import Dict, Union, List, Sequence, TypedDict, Optional

if not __debug__:
    raise SystemExit("nist.py checks with assert, which python -O removes")


class TestData(TypedDict):
    tcId: int
    deferred: bool
    pk: str
    sk: str


class KeyGenTestData(TestData):
    seed: str


class SigTestData(TestData):
    message: str
    context: str
    hashAlg: str
    signature: str
    rnd: Optional[str]


class SigGenTestData(SigTestData):
    pass


class SigVerTestData(SigTestData):
    testPassed: bool


class Test:
    tcId: int

    def __init__(self, data: TestData) -> None:
        self.tcId = int(data["tcId"])
        self.deferred = data["deferred"]
        self.pk = a2b_hex(data["pk"])
        self.sk = a2b_hex(data["sk"])

    def run(self, g: TestGroup) -> None:
        raise NotImplementedError()


class TestGroupData(TypedDict):
    tgId: int
    testType: str
    parameterSet: str


class KeyGenTestGroupData(TestGroupData):
    tests: Sequence[KeyGenTestData]


class SigGenTestGroupData(TestGroupData):
    signatureInterface: str
    tests: Sequence[SigGenTestData]


class SigVerTestGroupData(TestGroupData):
    signatureInterface: str
    preHash: str
    tests: Sequence[SigVerTestData]


class TestGroupException(Exception):
    pass


class TestGroup:
    param_matcher = re.compile("^ML-DSA-(?P<strength>44|65|87)$")
    tgId: int
    testType: str
    tests: Sequence[Test]

    def __init__(self, d: TestGroupData) -> None:
        self.tgId = d["tgId"]
        self.testType: str = d["testType"]
        # https://pages.nist.gov/ACVP/draft-hammett-acvp-kas-ssc-ecc.html#name-test-types
        assert self.testType == "AFT"  # Algorithm Functional Test
        self.parameterSet: str = d["parameterSet"]
        m = self.param_matcher.match(self.parameterSet)
        assert m
        self.strength: int = int(m["strength"])

    def run(self) -> None:
        for t in self.tests:
            t.run(self)

    def __len__(self) -> int:
        return len(self.tests)


class KeyGenTest(Test):
    def __init__(self, data: KeyGenTestData) -> None:
        super().__init__(data)
        self.seed = a2b_hex(data["seed"])

    def run(self, group: TestGroup) -> None:
        seed = fips204.Seed(self.seed)
        pubkey, privkey = seed.keygen(group.strength)
        if bytes(pubkey) != self.pk:
            raise Exception(
                f"""test {self.tcId} (group {group.tgId}, str: {group.strength}) pubkey failed:
                   got: {b2a_hex(bytes(pubkey))!r}
                wanted: {b2a_hex(self.pk)!r}"""
            )
        if bytes(privkey) != self.sk:
            raise Exception(
                f"""test {self.tcId} (group {group.tgId}, str: {group.strength}) privkey failed:
                   got: {b2a_hex(bytes(privkey))!r}
                wanted: {b2a_hex(self.sk)!r}"""
            )
        logging.info(f"passed keyGen {self.tcId}")


class SigTest(Test):
    def __init__(self, data: SigTestData) -> None:
        super().__init__(data)
        self.signature = a2b_hex(data["signature"])
        self.message = a2b_hex(data["message"])
        self.context = a2b_hex(data["context"])
        self.hashAlg = data["hashAlg"]


# ACVP digest names, mapped to Python's own names so that no OpenSSL 3 alias is needed.
_DIGESTS: Dict[str, tuple[str, Optional[int]]] = {
    "SHA2-224": ("sha224", None),
    "SHA2-256": ("sha256", None),
    "SHA2-384": ("sha384", None),
    "SHA2-512": ("sha512", None),
    "SHA2-512/224": ("sha512_224", None),
    "SHA2-512/256": ("sha512_256", None),
    "SHA3-224": ("sha3_224", None),
    "SHA3-256": ("sha3_256", None),
    "SHA3-384": ("sha3_384", None),
    "SHA3-512": ("sha3_512", None),
    "SHAKE-128": ("shake_128", 32),
    "SHAKE-256": ("shake_256", 64),
}


def digest_message(alg: str, msg: bytes) -> bytes:
    name, dlen = _DIGESTS[alg]
    if dlen is not None:
        return hashlib.new(name, msg).digest(dlen)  # type: ignore[call-arg] # https://github.com/python/typeshed/issues/16480

    else:
        return hashlib.new(name, msg).digest()


class SigGenTest(SigTest):
    def __init__(self, data: SigGenTestData) -> None:
        super().__init__(data)
        self.rnd = None
        if "rnd" in data and isinstance(data["rnd"], str):
            self.rnd = a2b_hex(data["rnd"])

    def run(self, group: TestGroup) -> None:
        priv = fips204.PrivateKey(self.sk)
        sig: bytes
        if self.hashAlg == "none":
            sig = priv.sign(
                self.message,
                context=self.context,
                hedged=False if self.rnd is None else self.rnd,
            )
        else:
            sig = priv.hash_sign(
                digest_message(self.hashAlg, self.message),
                self.hashAlg,
                context=self.context,
                hedged=False if self.rnd is None else self.rnd,
            )
        if sig != self.signature:
            raise Exception(
                f"""test {self.tcId} (group {group.tgId}, str: {group.strength}) sigGen failed:
                   got: {b2a_hex(sig)!r}
                wanted: {b2a_hex(self.signature)!r}"""
            )
        logging.info(f"passed sigGen {self.tcId}")


class SigVerTest(SigTest):
    def __init__(self, data: SigVerTestData) -> None:
        super().__init__(data)
        self.testpassed = data["testPassed"]

    def run(self, group: TestGroup) -> None:
        pub = fips204.PublicKey(self.pk)
        if self.hashAlg == "none":
            verif = pub.verify(self.signature, self.message, context=self.context)
        else:
            verif = pub.hash_verify(
                self.signature,
                digest_message(self.hashAlg, self.message),
                self.hashAlg,
                context=self.context,
            )
        if verif != self.testpassed:
            raise Exception(
                f"""test {self.tcId} (group {group.tgId}, str: {group.strength}) sigVer failed
                   got: {verif}
                wanted: {self.testpassed}"""
            )
        logging.info(f"passed sigVer {self.tcId}")


class KeyGenTestGroup(TestGroup):
    def __init__(self, d: KeyGenTestGroupData) -> None:
        super().__init__(d)
        self.tests: Sequence[KeyGenTest] = []
        for t in d["tests"]:
            self.tests.append(KeyGenTest(t))


class SigGenTestGroup(TestGroup):
    def __init__(self, d: SigGenTestGroupData) -> None:
        super().__init__(d)
        self.tests: Sequence[SigGenTest] = []
        self.external = d["signatureInterface"] == "external"
        if self.external:
            for t in d["tests"]:
                self.tests.append(SigGenTest(t))

    def run(self) -> None:
        if self.external:
            super().run()
        else:
            raise TestGroupException(
                f"skipping sigGen test group {self.tgId}, not an external interface"
            )


class SigVerTestGroup(TestGroup):
    def __init__(self, d: SigVerTestGroupData) -> None:
        super().__init__(d)
        self.tests: Sequence[SigVerTest] = []
        self.external = d["signatureInterface"] == "external"
        self.prehash = d["preHash"] == "preHash"
        if self.external:
            for t in d["tests"]:
                self.tests.append(SigVerTest(t))

    def run(self) -> None:
        if self.external:
            super().run()
        else:
            raise TestGroupException(
                f"skipping sigVer test group {self.tgId}, not an external interface"
            )


# The published fips204 crate ships the keyGen vectors only; FIPS204_NIST_VECTORS can point at
# its copy, and a mode without a vector file is skipped.
VECTORS = os.environ.get("FIPS204_NIST_VECTORS") or "../../tests/nist_vectors"


def process(testtype: str) -> bool:
    path = os.path.join(
        VECTORS, f"ML-DSA-{testtype}-FIPS204", "internalProjection.json.gz"
    )
    if not os.path.exists(path):
        print(f"{testtype}: {path} not found, skipped")
        return False
    with gzip.open(path, "rt") as f:
        t = json.load(f)
        assert t["vsId"] == 42
        assert t["algorithm"] == "ML-DSA"
        assert t["revision"] == "FIPS204"
        assert t["isSample"] == False
        assert t["mode"] == testtype
        groups: List[TestGroup] = []
        if testtype == "keyGen":
            for g in t["testGroups"]:
                groups.append(KeyGenTestGroup(g))
        elif testtype == "sigGen":
            for g in t["testGroups"]:
                groups.append(SigGenTestGroup(g))
        elif testtype in ["sigVer"]:
            for g in t["testGroups"]:
                groups.append(SigVerTestGroup(g))
        else:
            raise Exception(f"Unknown Test Type {testtype}")
        tests = 0
        skipped = 0
        for group, data in zip(groups, t["testGroups"]):
            try:
                group.run()
                tests += len(group)
            except TestGroupException as e:
                logging.info(e)
                skipped += len(data["tests"])
        total = sum(len(g["tests"]) for g in t["testGroups"])
        print(
            f"{tests} {testtype} tests passed in {len(groups)} groups ({skipped} skipped)"
        )
        assert (
            tests + skipped == total
        ), f"{testtype}: {tests} ran and {skipped} skipped, of {total}"
        assert tests > 0, f"{testtype}: no tests ran"
    return True


if os.environ.get("VERBOSE", None) is not None:
    logging.basicConfig(level=logging.DEBUG)

# SHA256 and the other short names give the OIDs of the NIST names, which the vectors check.
for name, oid in fips204.HASH_OIDS.items():
    if name.startswith("SHA2-"):
        assert fips204.HASH_OIDS[name.replace("2-", "")] == oid, name

# A key is made from bytes only. An integer once gave an all-zero key, which accepts forgeries.
for key_type in (fips204.PublicKey, fips204.PrivateKey):
    try:
        key_type(44)  # type: ignore[arg-type]
    except TypeError:
        pass
    else:
        raise AssertionError(f"{key_type} accepts an integer")

# The size constants, and the lengths of keys and signatures, are those of FIPS 204, Table 2.
for kt, table_2 in (
    (fips204.ML_DSA_44, (2560, 1312, 2420)),
    (fips204.ML_DSA_65, (4032, 1952, 3309)),
    (fips204.ML_DSA_87, (4896, 2592, 4627)),
):
    pub, priv = kt.keygen()
    sizes = (kt.PRIVKEY_SIZE, kt.PUBKEY_SIZE, kt.SIG_SIZE)
    lengths = (len(bytes(priv)), len(bytes(pub)), len(priv.sign(b"")))
    assert sizes == lengths == table_2, kt.__name__
    assert len(bytes(fips204.Seed())) == kt.SEED_SIZE == 32, kt.__name__

# A private key whose parts do not agree (here the last byte of t0 is changed) is rejected when it
# signs, and so is an empty digest, with the return codes that CHANGELOG.md gives for 0.6.0.
for kt in (fips204.ML_DSA_44, fips204.ML_DSA_65, fips204.ML_DSA_87):
    (pub, priv) = kt.keygen()
    assert bytes(kt.keygen()[0]) != bytes(pub), f"{kt.__name__}: keygen() repeats a key"
    assert bytes(fips204.Seed()) != bytes(fips204.Seed()), "Seed() repeats a seed"
    for sign in (priv.sign, lambda m: priv.hash_sign(m, "SHA2-256")):
        assert sign(bytes(32)) != sign(bytes(32)), f"{kt.__name__}: a signature repeats"
    raw = bytes(priv)
    altered = fips204.PrivateKey(raw[:-1] + bytes([raw[-1] ^ 1]))
    oid = b"\x06\x03\x2a\x03\x04"
    # These three fail only with a stand-in for the library. They must raise its error, and not
    # return the all-zero keys that keygen() passes in, or a verdict.
    library = dict(pub._ffi)
    for name in ("keygen_from_seed", "verify", "hash_verify"):
        pub._ffi[name] = lambda *args: 4
    for call, code in (
        (kt.keygen, "KEYGEN_ERROR"),
        (lambda: pub.verify(bytes(kt.SIG_SIZE), b""), "KEYGEN_ERROR"),
        (lambda: pub.hash_verify(bytes(kt.SIG_SIZE), b"", oid), "KEYGEN_ERROR"),
        (lambda: altered.sign(b""), "DESERIALIZATION_ERROR"),
        (lambda: altered.hash_sign(b"digest", oid), "DESERIALIZATION_ERROR"),
        (lambda: priv.hash_sign(b"", oid), "SIGN_ERROR"),
        (lambda: priv.hash_sign(b"digest", b""), "SIGN_ERROR"),  # an empty OID
        (lambda: priv.sign(b"", bytes(256)), "SIGN_ERROR"),  # a context over 255 bytes
        (lambda: priv.hash_sign(b"digest", oid, bytes(256)), "SIGN_ERROR"),
    ):
        try:
            call()
        except Exception as e:
            assert code in str(e), f"{kt.__name__}: {e}"
        else:
            raise AssertionError(f"{kt.__name__}: no {code}")
    pub._ffi.update(library)
    assert not pub.hash_verify(priv.hash_sign(b"digest", oid), b"", oid)
    # With an empty OID nothing verifies, not even a signature of the empty message.
    assert not pub.hash_verify(priv.sign(b""), b"", b""), f"{kt.__name__}: an empty OID"
    # The empty message is not the message of one zero byte.
    assert pub.verify(priv.sign(b""), b""), f"{kt.__name__}: the empty message"
    assert not pub.verify(priv.sign(b""), b"\0"), f"{kt.__name__}: zero byte accepted"
    # A signature one byte short or long is invalid (FIPS 204 section 3.6.2). The library is given
    # no length, so only this module can refuse it.
    for check, sig, args in (
        (pub.verify, priv.sign(b"m"), [b"m"]),
        (pub.hash_verify, priv.hash_sign(b"digest", oid), [b"digest", oid]),
    ):
        assert check(sig, *args), f"{check}"
        for wrong in (sig[:-1], sig + b"\0"):
            assert not check(wrong, *args), f"{check}: {len(wrong)} bytes"
    # A context over 255 bytes is refused, not cut to 255 bytes or to its length mod 256.
    for n in (0, 255):  # signatures for the first n bytes
        sig = priv.sign(b"m", bytes(n))
        assert not pub.verify(sig, b"m", bytes(256)), f"{kt.__name__}: {n}"
        sig = priv.hash_sign(b"m", oid, bytes(n))
        assert not pub.hash_verify(sig, b"m", oid, bytes(256)), f"{kt.__name__}: {n}"
    # A seed, and the bytes for hedged signing, have 32 bytes.
    for rnd in (bytes(31), bytes(33)):
        for use in (
            fips204.Seed,
            lambda r: priv.sign(b"m", hedged=r),
            lambda r: priv.hash_sign(b"digest", oid, hedged=r),
        ):
            try:
                use(rnd)
            except ValueError:
                continue
            raise AssertionError(f"{kt.__name__}: a seed of {len(rnd)} bytes")
    # A key one byte short is refused.
    for key in (pub, priv):
        try:
            type(key)(bytes(key)[:-1])
        except Exception:
            continue
        raise AssertionError(f"{key!r}: a key one byte short loads")

ran = [process(t) for t in ["keyGen", "sigVer", "sigGen"]]
assert any(ran), f"no NIST vector files under {VECTORS}"

# A message is signed whole, however long: no NIST message has more than 8192 bytes.
pub, priv = fips204.ML_DSA_44.keygen()
msg = bytes(1 << 24) + b"\1"
sig = priv.sign(msg)
assert pub.verify(sig, msg), "a message of 16 MiB and one byte"
assert not pub.verify(sig, msg[:-1] + b"\0"), "the last byte is not signed"

# The library is given the caller's own message, digest and context. A copy would stay in memory.
msg, dig, ctx = b"message", bytes(32), b"context"
sig, hash_sig = priv.sign(msg, ctx), priv.hash_sign(dig, oid, ctx)
for name, call, given in (
    ("sign", lambda: priv.sign(msg, ctx), msg),
    ("verify", lambda: pub.verify(sig, msg, ctx), msg),
    ("hash_sign", lambda: priv.hash_sign(dig, oid, ctx), dig),
    ("hash_verify", lambda: pub.hash_verify(hash_sig, dig, oid, ctx), dig),
):
    function, args = pub._ffi[name], []
    pub._ffi[name] = lambda *a: args.extend(a) or function(*a)
    call()
    pub._ffi[name] = function
    for data in (given, ctx):
        assert any(a is data for a in args), f"{name}() copies {data!r}"

# It reads no further than those bytes go, whatever length a subclass of bytes gives.
class Long(bytes):
    def __len__(self) -> int:
        return 1 << 40


assert pub.verify(priv.sign(Long(msg), Long(ctx)), msg, ctx), "a false length, sign()"
sig, hash_sig = priv.sign(msg, ctx), priv.hash_sign(Long(dig), Long(oid), Long(ctx))
assert pub.verify(sig, Long(msg), Long(ctx)), "a false length, verify()"
assert pub.hash_verify(hash_sig, dig, oid, ctx), "a false length, hash_sign()"
assert pub.hash_verify(hash_sig, Long(dig), Long(oid), Long(ctx)), "a false length, hash_verify()"

# copy.deepcopy() of a seed makes no copy that nothing zeroes.
seed = fips204.Seed()
assert copy.deepcopy(seed)._seed is seed._seed, "deepcopy() copies a seed"

# A seed or private key zeroes its memory when nothing refers to it any more. Here a bytearray
# lends the memory, so that it can still be read then.
for secret in (fips204.Seed()._seed, priv._privkey):
    memory = bytearray(secret)
    type(secret).from_buffer(memory)
    assert not any(memory), f"{type(secret).__name__} is not zeroed"
