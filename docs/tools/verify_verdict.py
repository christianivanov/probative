#!/usr/bin/env python3
"""Verify a Probative verdict without Probative.

Usage:
    python3 verify_verdict.py VERDICT.json [--trust KEY_ID=BASE64_PUBLIC_KEY ...]

It recomputes the canonical JSON (RFC 8785) of the verdict without its
"signature" field and checks the Ed25519 signature (RFC 8032) with the public
key the verdict carries. It uses only the Python standard library: the
Ed25519 code is the reference verification from RFC 8032, section 6.

Exit codes: 0 valid and the key is trusted, 4 valid but the key is not in
--trust, 5 invalid, 2 usage error. See docs/VERIFYING.md.
"""

import base64
import hashlib
import json
import sys

# --- Ed25519 verification, from RFC 8032 section 6 -------------------------

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(a, b):
    x = (a[1] - a[0]) * (b[1] - b[0]) % P
    y = (a[1] + a[0]) * (b[1] + b[0]) % P
    c = 2 * a[3] * b[3] * D % P
    d = 2 * a[2] * b[2] % P
    e, f, g, h = y - x, d - c, d + c, y + x
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, point):
    result = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            result = _add(result, point)
        point = _add(point, point)
        s >>= 1
    return result


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * pow(5, P - 2, P) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _decompress(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def ed25519_verify(public, message, signature):
    """True if `signature` is a valid Ed25519 signature of `message`."""
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % Q
    return _equal(_mul(s, G), _add(r, _mul(h, a)))


# --- JSON Canonicalization Scheme (RFC 8785) ------------------------------


def jcs(value):
    """The canonical JSON of a verdict. Verdicts hold only objects, arrays,
    strings, integers, booleans and null; anything else is refused."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > 2**53:
            raise ValueError("integer out of the range JCS represents exactly")
        return str(value)
    if isinstance(value, str):
        # ECMAScript string serialization: escape only ", \ and controls.
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        # Members sorted by their names as UTF-16 code units.
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(value[k]) for k in keys) + "}"
    raise ValueError("verdicts contain no %s values" % type(value).__name__)


# --- The check -------------------------------------------------------------


def check(verdict, trusted):
    """Returns (valid, trusted, message)."""
    signature = verdict.get("signature") if isinstance(verdict, dict) else None
    if not isinstance(signature, dict) or signature.get("alg") != "ed25519":
        return False, False, "no ed25519 signature"
    try:
        public = base64.b64decode(signature["public_key"], validate=True)
        value = base64.b64decode(signature["value"], validate=True)
    except (KeyError, ValueError):
        return False, False, "malformed public key or signature"
    key_id = hashlib.sha256(public).hexdigest()[:16]
    if signature.get("key_id") != key_id:
        return False, False, "the key id does not match the public key"
    unsigned = {k: v for k, v in verdict.items() if k != "signature"}
    try:
        message = jcs(unsigned).encode("utf-8")
    except ValueError as error:
        return False, False, "cannot canonicalize: %s" % error
    if not ed25519_verify(public, message, value):
        return False, False, "the signature does not match the verdict"
    is_trusted = trusted.get(key_id) == signature["public_key"]
    return True, is_trusted, "valid signature by key %s" % key_id


def main(argv):
    if len(argv) < 2 or argv[1].startswith("-"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    trusted = {}
    rest = argv[2:]
    while rest:
        if rest[0] != "--trust" or len(rest) < 2 or "=" not in rest[1]:
            print("usage: verify_verdict.py VERDICT.json [--trust KEY_ID=BASE64 ...]", file=sys.stderr)
            return 2
        key_id, public = rest[1].split("=", 1)
        trusted[key_id] = public
        rest = rest[2:]
    with open(argv[1], "rb") as f:
        data = f.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        print("INVALID: the file is too large to be a verdict")
        return 5
    try:
        verdict = json.loads(data)
    except ValueError:
        print("INVALID: not JSON")
        return 5
    valid, is_trusted, message = check(verdict, trusted)
    if not valid:
        print("INVALID: " + message)
        return 5
    print(message + (" (trusted)" if is_trusted else " (key not in --trust)"))
    print("outcome: %s" % verdict.get("outcome"))
    return 0 if is_trusted else 4


if __name__ == "__main__":
    sys.exit(main(sys.argv))
