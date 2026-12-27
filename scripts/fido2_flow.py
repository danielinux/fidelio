#!/usr/bin/env python3
"""Exercise PIN setup, registration and assertion on a Fidelio test device."""

from getpass import getpass
import os

from fido2.attestation import PackedAttestation
from fido2.ctap2 import ClientPin, Ctap2
from fido2.hid import CtapHidDevice

RP_ID = "example.com"
FIDELIO_AAGUID = bytes.fromhex("f1de1001424242429999aaaabbbbcccc")


def exercise(ctap: Ctap2, pin: str, new_pin: str | None = None):
    client = ClientPin(ctap)
    protocol = client.protocol
    print(f"Negotiated PIN protocol {protocol.VERSION}")
    if not ctap.info.options["clientPin"]:
        print("Press the button to set the PIN.")
        client.set_pin(pin)
        if new_pin:
            client.change_pin(pin, new_pin)
            pin = new_pin

    def authorize(permission, challenge):
        token = client.get_pin_token(pin, permission, RP_ID)
        return {
            "pin_uv_param": protocol.authenticate(token, challenge),
            "pin_uv_protocol": protocol.VERSION,
        }

    challenge = os.urandom(32)
    auth = authorize(ClientPin.PERMISSION.MAKE_CREDENTIAL, challenge)
    print("Press the button to register a credential.")
    registration = ctap.make_credential(
        challenge,
        {"id": RP_ID, "name": "Example"},
        {"id": os.urandom(16), "name": "testuser"},
        [{"type": "public-key", "alg": -7}],
        options={"rk": False},
        **auth,
    )
    data = registration.auth_data
    cred = data.credential_data
    if not cred or not data.is_user_verified() or cred.aaguid != ctap.info.aaguid:
        raise RuntimeError("Unexpected credential or verification state")
    PackedAttestation().verify(registration.att_stmt, data, challenge)

    challenge = os.urandom(32)
    auth = authorize(ClientPin.PERMISSION.GET_ASSERTION, challenge)
    print("Press the button to sign in.")
    result = ctap.get_assertion(
        RP_ID, challenge,
        allow_list=[{"type": "public-key", "id": cred.credential_id}],
        **auth,
    )
    if not result.auth_data.is_user_verified() or not result.auth_data.is_user_present():
        raise RuntimeError("Expected user verification and presence")
    result.verify(challenge, cred.public_key)
    print("Packed attestation and assertion verified.")


def main():
    devices = list(CtapHidDevice.list_devices())
    try:
        if len(devices) != 1:
            raise RuntimeError("Connect just the Fidelio test device.")
        ctap = Ctap2(devices[0])
        if bytes(ctap.info.aaguid) != FIDELIO_AAGUID:
            raise RuntimeError("Expected a Fidelio device.")
        prompt = "Current PIN: " if ctap.info.options["clientPin"] else "Choose test PIN: "
        pin = os.environ.get("FIDO_PIN") or getpass(prompt)
        exercise(ctap, pin, os.environ.get("FIDO_PIN_NEW"))
    finally:
        for device in devices:
            device.close()


if __name__ == "__main__":
    main()
