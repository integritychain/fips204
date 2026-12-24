#!/usr/bin/python3
"""Tests for fips204 python module

From the ffi/python/ directory, do:

FIPS204_PYTHON_TESTING_LIBRARY=../../target/debug/libfips204.so PYTHONPATH=. python3 test/nist.py

"""

from __future__ import annotations

import fips204
import gzip
import json
import re
from binascii import a2b_hex, b2a_hex
import logging
import os
import hashlib

from typing import Dict, Union, List, Sequence, TypedDict, Optional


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

# A key is made from bytes only. An integer once gave an all-zero key, which accepts forgeries.
for key_type in (fips204.PublicKey, fips204.PrivateKey):
    try:
        key_type(44)  # type: ignore[arg-type]
    except TypeError:
        pass
    else:
        raise AssertionError(f"{key_type} accepts an integer")

# A private key whose parts do not agree (here the last byte of t0 is changed) is rejected when it
# signs, and so is an empty digest, with the return codes that CHANGELOG.md gives for 0.6.0.
for kt in (fips204.ML_DSA_44, fips204.ML_DSA_65, fips204.ML_DSA_87):
    (pub, priv) = kt.keygen()
    assert bytes(kt.keygen()[0]) != bytes(pub), f"{kt.__name__}: keygen() repeats a key"
    raw = bytes(priv)
    altered = fips204.PrivateKey(raw[:-1] + bytes([raw[-1] ^ 1]))
    oid = b"\x06\x03\x2a\x03\x04"
    for call, code in (
        (lambda: altered.sign(b""), "DESERIALIZATION_ERROR"),
        (lambda: altered.hash_sign(b"digest", oid), "DESERIALIZATION_ERROR"),
        (lambda: priv.hash_sign(b"", oid), "SIGN_ERROR"),
    ):
        try:
            call()
        except Exception as e:
            assert code in str(e), f"{kt.__name__}: {e}"
        else:
            raise AssertionError(f"{kt.__name__}: no {code}")
    assert not pub.hash_verify(priv.hash_sign(b"digest", oid), b"", oid)

ran = [process(t) for t in ["keyGen", "sigVer", "sigGen"]]
assert any(ran), f"no NIST vector files under {VECTORS}"
