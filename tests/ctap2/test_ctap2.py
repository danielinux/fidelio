"""CTAP2 interoperability tests. No HID enumeration or hardware required."""
import ctypes as ct
import os
import struct
from pathlib import Path
import unittest

from cryptography import x509
from fido2.attestation import PackedAttestation
from fido2.ctap import CtapError
from fido2.ctap1 import Ctap1
from fido2.ctap2 import ClientPin, Ctap2, PinProtocolV1, PinProtocolV2
from fido2.hid import CAPABILITY, CTAPHID
from fido2.utils import sha256

RP = "example.test"
MC = ClientPin.PERMISSION.MAKE_CREDENTIAL
GA = ClientPin.PERMISSION.GET_ASSERTION
ERR = CtapError.ERR
KEY = {"type": "public-key", "alg": -7}


class Host:
    capabilities = CAPABILITY.CBOR
    lib = ct.CDLL(str(Path(__file__).with_name("ctap2.so")))
    lib.parse_u2fhid_packet.argtypes = [ct.c_char_p]
    lib.tud_hid_report_complete_cb.argtypes = [ct.c_uint8, ct.c_char_p, ct.c_uint8]
    lib.tud_hid_report_complete_cb.restype = None
    lib.ctap2_reset_state.restype = None
    pending = ct.c_int.in_dll(lib, "test_report_pending")
    frame = (ct.c_ubyte * 64).in_dll(lib, "test_report")
    time = ct.c_uint64.in_dll(lib, "test_time_us")
    touch = ct.c_int.in_dll(lib, "test_touch")

    def call(self, cmd, data, *args, **kwargs):
        # Exercise the firmware's actual 64-byte HID fragmentation in both
        # directions, including the final short frame and status word.
        cid = b"TEST"
        initial = cid + struct.pack(">BH", 0x80 | cmd, len(data))
        self.lib.parse_u2fhid_packet((initial + data[:57]).ljust(64, b"\0"))
        for seq, pos in enumerate(range(57, len(data), 59)):
            part = cid + bytes([seq]) + data[pos:pos + 59]
            self.lib.parse_u2fhid_packet(part.ljust(64, b"\0"))
        assert self.pending.value
        response = bytearray()
        seq = 0
        while self.pending.value:
            frame = bytes(self.frame)
            assert frame[:4] == cid
            if not response:
                assert frame[4] == 0x80 | cmd
                size = int.from_bytes(frame[5:7], "big")
                response.extend(frame[7:])
            else:
                assert frame[4] == seq < 128
                response.extend(frame[5:])
                seq += 1
            self.pending.value = 0
            self.lib.tud_hid_report_complete_cb(0, frame, 64)
        assert len(response) >= size and not any(response[size:])
        return bytes(response[:size])


class Interop(unittest.TestCase):
    def setUp(self):
        Host.time.value = 0
        Host.touch.value = 1
        Host.lib.ctap2_reset_state()
        self.ctap = Ctap2(Host())
        self.pin = os.urandom(8).hex()

    def expect(self, code, fn, *args, **kwargs):
        with self.assertRaises(CtapError) as error:
            fn(*args, **kwargs)
        self.assertEqual(error.exception.code, code)

    def register(self, rp=RP, alg=KEY, rk=False, **kwargs):
        return self.ctap.make_credential(
            sha256(b"registration"), {"id": rp, "name": rp},
            {"id": b"owner", "name": "Owner"}, [alg], options={"rk": rk}, **kwargs
        )

    def assertion(self, cred, rk=False, **kwargs):
        allow = None if rk else [{"id": cred.credential_id, "type": "public-key"}]
        result = self.ctap.get_assertion(RP, sha256(b"login"), allow_list=allow, **kwargs)
        result.verify(sha256(b"login"), cred.public_key)
        return result

    def test_info(self):
        info = self.ctap.info
        self.assertIn("U2F_V2", info.versions)
        self.assertIn("FIDO_2_1", info.versions)
        self.assertEqual([a["alg"] for a in info.algorithms], [-50, -49, -48, -36, -35, -8, -7])
        self.assertNotIn("uv", info.options)
        self.assertIn("FIDO_2_0", info.versions)
        self.assertEqual(info.pin_uv_protocols, [2, 1])
        self.assertEqual(info.max_msg_size, 7609)
        self.assertTrue(info.options["pinUvAuthToken"])
        self.assertEqual(info.transports, ["usb"])
        self.assertEqual(ClientPin(self.ctap).protocol.VERSION, 2)

    def test_attestation_privacy(self):
        keys = set()
        for rp in (RP, "other.test", RP):
            reg = self.register(rp)
            cert = x509.load_der_x509_certificate(reg.att_stmt["x5c"][0])
            keys.add(cert.public_key().public_numbers())
        self.assertEqual(len(keys), 3)

    def test_u2f(self):
        client = Ctap1(Host())
        self.assertEqual(client.get_version(), "U2F_V2")
        keys = set()
        for app in (sha256(b"first"), sha256(b"second")):
            challenge = os.urandom(32)
            reg = client.register(challenge, app)
            reg.verify(app, challenge)
            cert = x509.load_der_x509_certificate(reg.certificate)
            keys.add(cert.public_key().public_numbers())
            challenge = os.urandom(32)
            outcome = client.authenticate(challenge, app, reg.key_handle)
            outcome.verify(app, challenge, reg.public_key)
        self.assertEqual(len(keys), 2)

    def test_packed(self):
        for proto in (None, PinProtocolV1(), PinProtocolV2()):
            Host.lib.ctap2_reset_state()
            if proto:
                client = ClientPin(self.ctap, proto)
                client.set_pin(self.pin)

            def auth(perm, data):
                if not proto:
                    return {}
                token = client.get_pin_token(self.pin, perm, RP)
                return dict(pin_uv_protocol=proto.VERSION,
                            pin_uv_param=proto.authenticate(token, sha256(data)))

            for rk in (False, True):
                for alg in self.ctap.info.algorithms:
                    with self.subTest(alg=alg, rk=rk, protocol=proto):
                        reg = self.register(alg=alg, rk=rk, extensions={"hmac-secret": True},
                                            **auth(MC, b"registration"))
                        cred = reg.auth_data.credential_data
                        self.assertEqual(cred.aaguid, self.ctap.info.aaguid)
                        self.assertEqual(cred.public_key[3], alg["alg"])
                        self.assertEqual(reg.auth_data.is_user_verified(), bool(proto))
                        PackedAttestation().verify(reg.att_stmt, reg.auth_data,
                                                   sha256(b"registration"))
                        result = self.assertion(cred, rk=rk, **auth(GA, b"login"))
                        self.assertEqual(result.auth_data.is_user_verified(), bool(proto))
                        if rk:
                            self.assertEqual(result.user, {"id": b"owner"})

    def test_protocols(self):
        for proto in (PinProtocolV1(), PinProtocolV2()):
            with self.subTest(protocol=proto.VERSION):
                Host.lib.ctap2_reset_state()
                client = ClientPin(self.ctap, proto)
                client.set_pin(self.pin)
                self.assertTrue(self.ctap.get_info().options["clientPin"])
                new = os.urandom(8).hex()
                client.change_pin(self.pin, new)
                self.assertEqual(client.get_pin_retries()[0], 8)
                for scoped in (False, True):
                    def auth(perm, data):
                        args = (perm, RP) if scoped else ()
                        token = client.get_pin_token(new, *args)
                        return dict(pin_uv_protocol=proto.VERSION,
                                    pin_uv_param=proto.authenticate(token, sha256(data)))
                    reg = self.register(rk=scoped, **auth(MC, b"registration"))
                    self.assertTrue(reg.auth_data.is_user_verified())
                    result = self.assertion(reg.auth_data.credential_data, rk=scoped,
                                            **auth(GA, b"login"))
                    self.assertTrue(result.auth_data.is_user_verified())

    def test_scoped_tokens(self):
        client = ClientPin(self.ctap, PinProtocolV2())
        client.set_pin(self.pin)
        self.expect(ERR.PUAT_REQUIRED, self.register, rk=True)
        self.expect(ERR.UNAUTHORIZED_PERMISSION, client.get_pin_token,
                    self.pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        self.expect(ERR.MISSING_PARAMETER, client.get_pin_token, self.pin, MC)
        for perm, rp in ((GA, RP), (MC, "other.test"), (MC, RP)):
            token = client.get_pin_token(self.pin, perm, rp)
            mac = client.protocol.authenticate(token, sha256(b"registration"))
            opts = dict(pin_uv_protocol=2, pin_uv_param=mac)
            if perm != MC or rp != RP:
                self.expect(ERR.PIN_AUTH_INVALID, self.register, **opts)
            else:
                self.expect(ERR.PIN_AUTH_INVALID, self.register, pin_uv_protocol=2,
                            pin_uv_param=mac[:16])
                self.expect(ERR.PIN_AUTH_INVALID, self.register, pin_uv_protocol=2,
                            pin_uv_param=mac[:-1] + bytes([mac[-1] ^ 1]))
                self.register(**opts)
                self.expect(ERR.PIN_AUTH_INVALID, self.register, **opts)
        token = client.get_pin_token(self.pin, MC, RP)
        Host.time.value += 31_000_000
        self.expect(ERR.PIN_AUTH_INVALID, self.register, pin_uv_protocol=2,
                    pin_uv_param=client.protocol.authenticate(token, sha256(b"registration")))

    def test_hmac_secret(self):
        reg = self.register(extensions={"hmac-secret": True})
        self.assertTrue(reg.auth_data.extensions["hmac-secret"])
        salts = os.urandom(64)
        results = []
        for proto in (PinProtocolV1(), PinProtocolV2()):
            for size in (32, 64):
                peer = self.ctap.client_pin(proto.VERSION, ClientPin.CMD.GET_KEY_AGREEMENT)[1]
                key, shared = proto.encapsulate(peer)
                enc = proto.encrypt(shared, salts[:size])
                ext = {1: key, 2: enc, 3: proto.authenticate(shared, enc)}
                if proto.VERSION == 2:
                    ext[4] = 2
                res = self.assertion(reg.auth_data.credential_data,
                                     extensions={"hmac-secret": ext})
                output = proto.decrypt(shared, res.auth_data.extensions["hmac-secret"])
                self.assertEqual(len(output), size)
                results.append(output)
        self.assertEqual(results[:2], results[2:])
        self.assertEqual(results[0], results[1][:32])

    def test_credential_lists(self):
        params = [KEY, {"type": "public-key", "alg": -35}]
        reg = self.ctap.make_credential(sha256(b"register"), {"id": RP},
                                        {"id": b"owner"}, params)
        cred = reg.auth_data.credential_data
        self.assertEqual(cred.public_key[3], KEY["alg"])
        exclude = [{"type": "public-key", "id": cred.credential_id}]
        self.expect(ERR.CREDENTIAL_EXCLUDED, self.register, exclude_list=exclude)
        self.register("other.test", exclude_list=exclude)
        Host.touch.value = 0
        self.expect(ERR.USER_ACTION_TIMEOUT, self.assertion, cred)
        probe = self.assertion(cred, options={"up": False})
        self.assertFalse(probe.auth_data.is_user_present())
        self.assertIsNone(probe.user)

    def test_pin_change_invalidates_token(self):
        client = ClientPin(self.ctap)
        client.set_pin(self.pin)
        token = client.get_pin_token(self.pin, MC, RP)
        client.change_pin(self.pin, os.urandom(8).hex())
        self.expect(ERR.PIN_AUTH_INVALID, self.register, pin_uv_protocol=2,
                    pin_uv_param=client.protocol.authenticate(token, sha256(b"registration")))

    def test_hmac_secret_uv(self):
        reg = self.register(extensions={"hmac-secret": True})
        client = ClientPin(self.ctap)
        client.set_pin(self.pin)
        proto = client.protocol
        salt = os.urandom(32)
        results = []
        for uv in (False, True):
            auth = {}
            if uv:
                token = client.get_pin_token(self.pin, GA, RP)
                auth = dict(pin_uv_protocol=proto.VERSION,
                            pin_uv_param=proto.authenticate(token, sha256(b"login")))
            peer = self.ctap.client_pin(proto.VERSION, ClientPin.CMD.GET_KEY_AGREEMENT)[1]
            key, shared = proto.encapsulate(peer)
            enc = proto.encrypt(shared, salt)
            ext = {1: key, 2: enc, 3: proto.authenticate(shared, enc), 4: proto.VERSION}
            res = self.assertion(reg.auth_data.credential_data,
                                 extensions={"hmac-secret": ext}, **auth)
            results.append(proto.decrypt(shared, res.auth_data.extensions["hmac-secret"]))
        self.assertNotEqual(*results)

    def test_protocol_transition(self):
        old = ClientPin(self.ctap, PinProtocolV1())
        old.set_pin(self.pin)
        current = ClientPin(self.ctap, PinProtocolV2())
        new = os.urandom(8).hex()
        current.change_pin(self.pin, new)
        self.assertEqual(len(old.get_pin_token(new)), 32)
        self.assertEqual(len(current.get_pin_token(new, GA, RP)), 32)

    def test_reset(self):
        cred = self.register(rk=True).auth_data.credential_data
        ClientPin(self.ctap).set_pin(self.pin)
        self.ctap.reset()
        self.assertFalse(self.ctap.get_info().options["clientPin"])
        self.expect(ERR.NO_CREDENTIALS, self.assertion, cred)
        self.expect(ERR.NO_CREDENTIALS, self.assertion, cred, rk=True)

    def test_selection_and_reset_window(self):
        self.ctap.selection()
        Host.touch.value = 0
        self.expect(ERR.USER_ACTION_TIMEOUT, self.ctap.selection)
        Host.touch.value = 1
        Host.time.value = 11_000_000
        self.expect(ERR.NOT_ALLOWED, self.ctap.reset)


if __name__ == "__main__":
    unittest.main()
