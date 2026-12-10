#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent reference for tests/modules/test_bt_mse_handshake.cpp.

Derives every fixed byte array of that module from the MSE 1.0 specification
text (https://wiki.vuze.com/w/Message_Stream_Encryption) using only the Python
standard library. It shares no code with Envy/BTCrypto.inl, so a vector that
matches is evidence about the production encoding, not a tautology.

Usage:  python tests/bt_mse_reference_vectors.py
Prints the arrays in the order they appear in the test module.
"""

import hashlib

# "Prime P is a 768 bit safe prime", "Generator G is 2".
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563",
    16,
)
G = 2
KEY_LEN = 96

# Test inputs: SKEY is the torrent info hash; Xa/Xb are 160-bit private keys.
SKEY = bytes(range(0x01, 0x15))
XA = bytes(range(0xA1, 0xB5))
XB = bytes(range(0x51, 0x65))

VC = bytes(8)
CRYPTO_PLAIN = 0x01
CRYPTO_RC4 = 0x02


def sha1(*parts):
    return hashlib.sha1(b"".join(parts)).digest()


class Rc4:
    def __init__(self, key):
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 0xFF
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0
        # "The first 1024 bytes of the RC4 output are discarded."
        self.crypt(bytes(1024))

    def crypt(self, data):
        s, out = self.s, bytearray()
        for byte in data:
            self.i = (self.i + 1) & 0xFF
            self.j = (self.j + s[self.i]) & 0xFF
            s[self.i], s[self.j] = s[self.j], s[self.i]
            out.append(byte ^ s[(s[self.i] + s[self.j]) & 0xFF])
        return bytes(out)


def be(value, size):
    # "The entire handshake is in big-endian."
    return value.to_bytes(size, "big")


def le(value, size):
    return value.to_bytes(size, "little")


YA = be(pow(G, int.from_bytes(XA, "big"), P), KEY_LEN)
YB = be(pow(G, int.from_bytes(XB, "big"), P), KEY_LEN)
S = be(pow(int.from_bytes(YB, "big"), int.from_bytes(XA, "big"), P), KEY_LEN)
assert S == be(pow(int.from_bytes(YA, "big"), int.from_bytes(XB, "big"), P), KEY_LEN)

KEY_A = sha1(b"keyA", S, SKEY)
KEY_B = sha1(b"keyB", S, SKEY)


def initiator_flight(provide_field):
    """Step 3 with empty PadC and IA, plus the next 8 payload keystream bytes."""
    rc4 = Rc4(KEY_A)
    req1 = sha1(b"req1", S)
    req2 = sha1(b"req2", SKEY)
    req3 = sha1(b"req3", S)
    skey_hash = bytes(a ^ b for a, b in zip(req2, req3))
    flight = req1 + skey_hash + rc4.crypt(VC + provide_field + be(0, 2) + be(0, 2))
    return flight, rc4.crypt(bytes(8))


def responder_flight(select_field):
    """Step 4 with empty PadD, plus the next 8 payload keystream bytes."""
    rc4 = Rc4(KEY_B)
    return rc4.crypt(VC + select_field + be(0, 2)), rc4.crypt(bytes(8))


def emit(name, data):
    print(f"const BYTE {name}[{len(data)}] = {{")
    for off in range(0, len(data), 12):
        print("\t" + ", ".join(f"0x{b:02X}" for b in data[off : off + 12]) + ",")
    print("};\n")


def main():
    emit("VEC_SKEY", SKEY)
    emit("VEC_XA", XA)
    emit("VEC_XB", XB)
    emit("VEC_YA", YA)
    emit("VEC_YB", YB)

    flight, stream = initiator_flight(be(CRYPTO_RC4 | CRYPTO_PLAIN, 4))
    emit("VEC_A_FLIGHT_PROVIDE_BOTH", flight)
    emit("VEC_A_STREAM_AFTER_FLIGHT", stream)
    emit("VEC_A_FLIGHT_PROVIDE_PLAIN", initiator_flight(be(CRYPTO_PLAIN, 4))[0])
    emit("VEC_A_FLIGHT_PROVIDE_BOTH_HOST_ORDER", initiator_flight(le(CRYPTO_RC4 | CRYPTO_PLAIN, 4))[0])

    flight, stream = responder_flight(be(CRYPTO_RC4, 4))
    emit("VEC_B_FLIGHT_SELECT_RC4", flight)
    emit("VEC_B_STREAM_AFTER_FLIGHT", stream)
    emit("VEC_B_FLIGHT_SELECT_PLAIN", responder_flight(be(CRYPTO_PLAIN, 4))[0])
    emit("VEC_B_FLIGHT_SELECT_RC4_HOST_ORDER", responder_flight(le(CRYPTO_RC4, 4))[0])


if __name__ == "__main__":
    main()
