# SPDX-License-Identifier: GPL-2.0-only
"""Local HTTP exercise with ephemeral software keys and a synthetic event log."""
import base64
import http.client
import json
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from wsgiref.simple_server import make_server

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import reference as ref
import verifier as v
from reference import sha


def pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def sign(key, data):
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    return b"".join(i.to_bytes(32, "big") for i in utils.decode_dss_signature(der))


def variable(name, value):
    return bytes(16) + struct.pack("<QQ", len(name), len(value)) + name.encode("utf-16-le") + value


def event(index, kind, body):
    return struct.pack("<IIIH", index, kind, 1, 11) + sha(body) + struct.pack("<I", len(body)) + body


def log():
    spec = b"Spec ID Event03\0" + bytes(8) + struct.pack("<IHHB", 1, 11, 32, 0)
    head = struct.pack("<II20sI", 0, 3, bytes(20), len(spec)) + spec
    return (head + event(7, 0x80000001, variable("SecureBoot", b"\x01"))
            + event(4, 0x80000003, b"uki")
            + event(7, 0x800000e0, variable("db", bytes(16) + b"db"))
            + event(9, 6, b"cmdline"))


def ima_fixture(change):
    def field(value):
        return struct.pack("<I", len(value)) + value
    data = b""
    state = bytes(32)
    inventory = []
    for name in ("boot_aggregate", "/lib/modules/test.ko"):
        value = sha(name.encode() + (b"!" if change == b"module" and name.endswith(".ko") else b""))
        inventory.append([name, value.hex()])
        template = field(b"sha256:\0" + value) + field(name.encode() + b"\0")
        data += struct.pack("<I", 10) + sha(template) + field(b"ima-ng") + field(template)
        state = sha(state + sha(template))
    return json.dumps(inventory).encode(), data, state


def pcr_digest(change, ima=False):
    # Independent expected PCRs for the fixture. No call into the verifier.
    def extend(prev, label):
        return sha(prev + sha(label + (b"!" if label == change else b"")))
    zero = bytes(32)
    bank = [zero] * 24
    bank[0] = bytes(31) + b"\x03"
    for name in (b"stage1", b"stage2", b"uboot"):
        bank[0] = extend(bank[0], name)
    bank[4] = extend(zero, b"uki")
    bank[7] = extend(extend(zero, variable("SecureBoot", b"\1")),
                     variable("db", bytes(16) + b"db"))
    bank[9] = extend(zero, b"cmdline")
    if ima:
        return sha(b"".join(bank[:8] + [bank[9], ima_fixture(change)[2], bank[12], bank[14]]))
    return sha(b"".join(bank[:8] + [bank[9], bank[12], bank[14]]))


class ServiceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.ak = ec.generate_private_key(ec.SECP256R1())
        publisher = ec.generate_private_key(ec.SECP256R1())
        self.pub = pem(publisher)
        values = dict(zip(("stage2", "uboot", "db-der", "uki-authenticode"),
                          [sha(n).hex() for n in (b"stage2", b"uboot", b"db", b"uki")]))
        if self._testMethodName == "test_ima":
            inventory = ima_fixture(None)[0]
            values["ima-inventory"] = sha(inventory).hex()
            (root / "inventory.json").write_bytes(inventory)
        self.manifest = {"release": "fixture", "expires": int(time.time())+3600, "values": values}
        policy = {"stage1-coih-sha256": sha(b"stage1").hex(), "pcr1": bytes(32).hex(),
                  "event-log": sha(log()).hex()}
        raw = sign(publisher, ref.signing_input(self.manifest, self.pub))
        self.signed = ref.assemble(self.manifest, self.pub, raw)
        (root / "release.cbor").write_bytes(self.signed)
        (root / "manifest.json").write_text(json.dumps(self.manifest))
        (root / "policy.json").write_text(json.dumps(policy))
        (root / "ak.pem").write_bytes(pem(self.ak))
        (root / "publisher.pem").write_bytes(self.pub)
        self.app = v.Verifier(root)
        self.server = make_server("127.0.0.1", 0, self.app)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def post(self, path, data=b""):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            conn.request("POST", path, data)
            response = conn.getresponse()
            self.assertIn(response.status, (200, 400))
            return json.loads(response.read())
        finally:
            conn.close()

    def bundle(self, change=None, key=None, mask=v.SELECT, suffix=b""):
        nonce = bytes.fromhex(self.post("/challenge")["nonce"])
        if self.app.ima:
            mask = bytes.fromhex("00000001000b03ff5600")
        message = (struct.pack(">IHHH", 0xff544347, 0x8018, 0, 32) + nonce
                   + bytes(25) + mask + b"\0 " + pcr_digest(change, self.app.ima) + suffix)
        raw = sign(key or self.ak, message)
        sig = b"\0\x18\0\x0b\0 " + raw[:32] + b"\0 " + raw[32:]
        obj = {name: base64.b64encode(value).decode()
               for name, value in [("msg", message), ("sig", sig), ("log", log())]}
        if self.app.ima:
            obj["ima"] = base64.b64encode(ima_fixture(change)[1]).decode()
        return json.dumps(dict(obj, nonce=nonce.hex())).encode()

    def test_ima(self):
        self.assertEqual(self.post("/quote", self.bundle())["verdict"], "ACCEPT")
        self.assertEqual(self.post("/quote", self.bundle(b"module"))["verdict"], "REJECT")
        body = json.loads(self.bundle())
        del body["ima"]
        self.assertEqual(self.post("/quote", json.dumps(body))["verdict"], "REJECT")
        body = json.loads(self.bundle(b"module"))
        body["ima"] = base64.b64encode(ima_fixture(None)[1]).decode()
        self.assertEqual(self.post("/quote", json.dumps(body))["verdict"], "REJECT")

    def test_accept_then_replay(self):
        body = self.bundle()
        self.assertEqual(self.post("/quote", body)["verdict"], "ACCEPT")
        self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")

    def test_measured_changes(self):
        for change in (b"stage1", b"stage2", b"uboot", b"uki", b"cmdline"):
            with self.subTest(change=change):
                self.assertEqual(self.post("/quote", self.bundle(change))["verdict"], "REJECT")

    def test_enrolment_and_framing(self):
        key = ec.generate_private_key(ec.SECP256R1())
        for body in (self.bundle(key=key), self.bundle(suffix=b"!"),
                     self.bundle(mask=v.SELECT[:-2]+b"\0\0"), b"{}"):
            self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")

    def test_expiry_and_log(self):
        body = json.loads(self.bundle())
        body["log"] = base64.b64encode(log()[:-1]).decode()
        self.assertEqual(self.post("/quote", json.dumps(body))["verdict"], "REJECT")
        body = self.bundle()
        self.app.expires = 0
        self.assertEqual(self.post("/quote", body)["verdict"], "REJECT")

    def test_references(self):
        for wrong in (self.signed[:-1], b"\x00"+self.signed[1:], self.signed+b"\0"):
            with self.assertRaises((InvalidSignature, ValueError)):
                ref.check(self.manifest, self.pub, wrong)
        self.manifest["values"]["stage2"] = bytes(32).hex()
        with self.assertRaises(InvalidSignature):
            ref.check(self.manifest, self.pub, self.signed)
