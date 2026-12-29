#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CADVIP update manifest detached ECDSA P-256 signature tool.

Runtime dependencies: Python standard library ONLY.
Signs: ASCII("CADVIP-UPDATE-SIGN-V1\\n" + version_stripped + "\\n" + sha256_lower_hex)
Signature output: IEEE P-1363 (r || s, 64 bytes) as 128 lowercase hex characters.
Key input: UPDATE_SIGN_PRIVATE_KEY env or --key-file (hex of 32B scalar d,
or 104B CNG ECS2 private blob hex, optionally on a `PRIV=<hex>` line).
"""

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile

# secp256r1 / NIST P-256 domain parameters
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC  # P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
G = (GX, GY)

DOMAIN_PREFIX = "CADVIP-UPDATE-SIGN-V1\n"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Built-in update signing public key (72-byte CNG ECCPUBLICBLOB ECS1, hex, uppercase)
UPDATE_PUB = (
    "45435331200000005EE7C759090943AC43AFC509589F6B062E875886F3C6EC0849A79"
    "0ABF54F0C927F447E5C568244611E99C392A4172750DB183801E37B49136FEF9C174873D89D"
)


def _inv_mod(x, m):
    x %= m
    if x == 0:
        raise ZeroDivisionError("inverse of zero")
    try:
        return pow(x, -1, m)
    except TypeError:  # Python < 3.8 fallback
        lm, hm = 1, 0
        low, high = x % m, m
        while low > 1:
            r = high // low
            nm = hm - lm * r
            new = high - low * r
            hm, lm, high, low = lm, nm, low, new
        return lm % m


# ---------------------------------------------------------------------------
# Elliptic curve arithmetic (Jacobian coordinates internally)
# ---------------------------------------------------------------------------

def _is_on_curve(pt):
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def _jdouble(pt):
    X1, Y1, Z1 = pt
    if Z1 == 0 or Y1 == 0:
        return (0, 1, 0)
    Z1Z1 = (Z1 * Z1) % P
    t = (X1 - Z1Z1) % P
    u = (X1 + Z1Z1) % P
    E = (3 * t * u) % P
    Y2 = (Y1 * Y1) % P
    D = (4 * X1 * Y2) % P
    C = (Y2 * Y2) % P
    X3 = (E * E - 2 * D) % P
    Y3 = (E * (D - X3) - 8 * C) % P
    Z3 = (2 * Y1 * Z1) % P
    return (X3, Y3, Z3)


def _jadd_affine(pt, q_affine):
    X1, Y1, Z1 = pt
    if Z1 == 0:
        return (q_affine[0], q_affine[1], 1)
    x2, y2 = q_affine
    Z1Z1 = (Z1 * Z1) % P
    U2 = (x2 * Z1Z1) % P
    S2 = (y2 * Z1 * Z1Z1) % P
    H = (U2 - X1) % P
    r = (S2 - Y1) % P
    if H == 0:
        if r == 0:
            return _jdouble(pt)
        return (0, 1, 0)
    HH = (H * H) % P
    HHH = (H * HH) % P
    V = (X1 * HH) % P
    X3 = (r * r - HHH - 2 * V) % P
    Y3 = (r * (V - X3) - Y1 * HHH) % P
    Z3 = (Z1 * H) % P
    return (X3, Y3, Z3)


def _to_affine(pt):
    X, Y, Z = pt
    if Z == 0:
        return None
    zinv = _inv_mod(Z, P)
    zinv2 = (zinv * zinv) % P
    zinv3 = (zinv2 * zinv) % P
    return ((X * zinv2) % P, (Y * zinv3) % P)


def point_mul(k, pt_affine):
    """Return k * pt_affine as affine (x, y), or None for point at infinity."""
    k = k % N
    if k == 0 or pt_affine is None:
        return None
    result = (0, 1, 0)
    for bit in bin(k)[2:]:
        result = _jdouble(result)
        if bit == "1":
            result = _jadd_affine(result, pt_affine)
    return _to_affine(result)


def point_add_affine(p1, p2):
    """Add two affine points (either may be None for infinity)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * _inv_mod(2 * y1, P) % P
    else:
        lam = (y2 - y1) * _inv_mod(x2 - x1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def public_point_from_d(d):
    if not (1 <= d < N):
        raise ValueError("private scalar d out of range [1, N-1]")
    q = point_mul(d, G)
    if q is None or not _is_on_curve(q):
        raise ValueError("invalid derived public point")
    return q


# ---------------------------------------------------------------------------
# RFC 6979 deterministic nonce (HMAC-SHA256)
# ---------------------------------------------------------------------------

def _int2octets(x):
    return x.to_bytes(32, "big")


def _bits2int(b):
    val = int.from_bytes(b, "big")
    blen = len(b) * 8
    if blen > 256:
        val >>= (blen - 256)
    return val


def _bits2octets(b):
    z1 = _bits2int(b)
    z2 = z1 - N
    if z2 < 0:
        z2 = z1
    return _int2octets(z2)


def rfc6979_k(d, h1_digest):
    """Generator of RFC 6979 §3.2 candidate nonces k in [1, N-1] (HMAC-SHA256)."""
    if not (1 <= d < N):
        raise ValueError("private scalar d out of range")
    x = _int2octets(d)
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + _bits2octets(h1_digest), hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + _bits2octets(h1_digest), hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        T = b""
        while len(T) < 32:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = _bits2int(T)
        if 1 <= k < N:
            yield k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def ecdsa_sign(d, payload_bytes, low_s=True):
    h1 = hashlib.sha256(payload_bytes).digest()
    z = _bits2int(h1)
    for k in rfc6979_k(d, h1):
        rp = point_mul(k, G)
        if rp is None:
            continue
        r = rp[0] % N
        if r == 0:
            continue
        s = (_inv_mod(k, N) * (z + r * d)) % N
        if s == 0:
            continue
        if low_s and s > (N // 2):
            s = N - s
        return r, s
    raise RuntimeError("unreachable: RFC 6979 loop exhausted")


def ecdsa_verify(q_pt, payload_bytes, r, s):
    if not _is_on_curve(q_pt):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    h1 = hashlib.sha256(payload_bytes).digest()
    z = _bits2int(h1)
    w = _inv_mod(s, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    p1 = point_mul(u1, G)
    p2 = point_mul(u2, q_pt)
    rp = point_add_affine(p1, p2)
    if rp is None:
        return False
    return (rp[0] % N) == r


# ---------------------------------------------------------------------------
# Payload & key/blob codecs
# ---------------------------------------------------------------------------

def normalize_version(version):
    v = (version or "").strip()
    if v[:1] in ("v", "V"):
        v = v[1:].strip()
    if not v or "\n" in v or "\r" in v or not v.isascii():
        raise ValueError("invalid version string: %r" % (version,))
    return v


def normalize_sha256(sha256_hex):
    h = (sha256_hex or "").strip().lower()
    if not SHA256_HEX_RE.match(h):
        raise ValueError("sha256 must be 64 lowercase hex characters")
    return h


def build_payload(version, sha256_hex):
    v = normalize_version(version)
    h = normalize_sha256(sha256_hex)
    return (DOMAIN_PREFIX + v + "\n" + h).encode("ascii")


def pubkey_to_ecs1_hex(q_pt):
    x, y = q_pt
    blob = bytes.fromhex("4543533120000000") + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return blob.hex().upper()


def ecs1_hex_to_pubkey(pub_hex):
    s = "".join((pub_hex or "").split())
    b = bytes.fromhex(s)
    if len(b) == 72 and b[:4] == b"ECS1":
        x = int.from_bytes(b[8:40], "big")
        y = int.from_bytes(b[40:72], "big")
    elif len(b) == 65 and b[0] == 4:
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:65], "big")
    elif len(b) == 64:
        x = int.from_bytes(b[:32], "big")
        y = int.from_bytes(b[32:], "big")
    else:
        raise ValueError("unsupported public key blob length: %d bytes" % len(b))
    pt = (x, y)
    if not _is_on_curve(pt):
        raise ValueError("public key point is not on P-256")
    return pt


def privkey_to_ecs2_hex(d):
    qx, qy = public_point_from_d(d)
    blob = (
        bytes.fromhex("4543533220000000")
        + qx.to_bytes(32, "big")
        + qy.to_bytes(32, "big")
        + d.to_bytes(32, "big")
    )
    return blob.hex().upper()


def parse_private_key_text(text):
    raw = text
    for line in raw.splitlines():
        ls = line.strip()
        if ls.upper().startswith("PRIV="):
            raw = ls.split("=", 1)[1]
            break
    cleaned = "".join(raw.split())
    if cleaned.startswith("0x") or cleaned.startswith("0X"):
        cleaned = cleaned[2:]
    if len(cleaned) == 208:
        b = bytes.fromhex(cleaned)
        if b[:4] != b"ECS2":
            raise ValueError("208-hex private blob is not CNG ECS2 (magic != ECS2)")
        d = int.from_bytes(b[72:104], "big")
    elif len(cleaned) == 64:
        d = int(cleaned, 16)
    else:
        raise ValueError("unsupported private key hex length: %d (want 64 or 208)" % len(cleaned))
    if not (1 <= d < N):
        raise ValueError("private scalar d out of range [1, N-1]")
    return d


def load_private_scalar(key_file=None):
    if key_file:
        p = Path(key_file)
        if not p.is_file():
            raise ValueError("private key file not found: %s" % key_file)
        raw_bytes = p.read_bytes()
        if len(raw_bytes) == 104 and raw_bytes[:4] == b"ECS2":
            d = int.from_bytes(raw_bytes[72:104], "big")
            if 1 <= d < N:
                return d
        text = raw_bytes.decode("utf-8-sig")
        return parse_private_key_text(text)
    env_val = os.environ.get("UPDATE_SIGN_PRIVATE_KEY", "")
    if env_val and env_val.strip():
        return parse_private_key_text(env_val)
    raise ValueError("private key not provided: set UPDATE_SIGN_PRIVATE_KEY or pass --key-file")


def sign_payload_hex(d, version, sha256_hex):
    payload = build_payload(version, sha256_hex)
    r, s = ecdsa_sign(d, payload, low_s=True)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def verify_payload_hex(pub_pt, version, sha256_hex, signature_hex):
    try:
        payload = build_payload(version, sha256_hex)
        sh = "".join((signature_hex or "").split())
        if len(sh) != 128 or not re.match(r"^[0-9a-fA-F]{128}$", sh):
            return False
        sb = bytes.fromhex(sh)
        r = int.from_bytes(sb[:32], "big")
        s = int.from_bytes(sb[32:], "big")
        return ecdsa_verify(pub_pt, payload, r, s)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# CLI subcommands
# ---------------------------------------------------------------------------

def cmd_sign(args):
    d = load_private_scalar(args.key_file)
    sig_hex = sign_payload_hex(d, args.version, args.sha256)
    if args.pub_out:
        pub_hex = pubkey_to_ecs1_hex(public_point_from_d(d))
        Path(args.pub_out).write_text(pub_hex + "\n", encoding="utf-8")
    print(sig_hex)
    return 0


def cmd_verify(args):
    pub_hex = args.pub_hex if args.pub_hex else UPDATE_PUB
    try:
        pub_pt = ecs1_hex_to_pubkey(pub_hex)
        ok = verify_payload_hex(pub_pt, args.version, args.sha256, args.signature)
    except Exception:
        ok = False
    if ok:
        print("VALID")
        return 0
    print("INVALID")
    return 1


def sign_manifest_file(manifest_path, key_file=None):
    d = load_private_scalar(key_file)
    path = Path(manifest_path)
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    obj = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(obj, dict):
        raise ValueError("manifest root must be a JSON object")
    if "version" not in obj or "sha256" not in obj:
        raise ValueError("manifest missing version or sha256")
    sig_hex = sign_payload_hex(d, str(obj["version"]), str(obj["sha256"]))
    # Only set `signature`; keep every other key (incl. version/sha256) untouched.
    obj["signature"] = sig_hex
    serialized = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    out_bytes = serialized.encode("utf-8")
    if has_bom:
        out_bytes = b"\xef\xbb\xbf" + out_bytes
    path.write_bytes(out_bytes)
    return sig_hex


def cmd_sign_manifest(args):
    sign_manifest_file(args.manifest, args.key_file)
    print("SIGN_MANIFEST_OK")
    return 0


def cmd_keygen(args):
    d = secrets.randbelow(N - 1) + 1
    q = public_point_from_d(d)
    print("PRIV=" + privkey_to_ecs2_hex(d))
    print("PUB=" + pubkey_to_ecs1_hex(q))
    return 0


def run_self_test():
    # 1. RFC 6979 Appendix A.2.5 test vectors (P-256, SHA-256)
    d_vec = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
    vectors = [
        (
            b"sample",
            "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        ),
        (
            b"test",
            "D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0",
            "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
        ),
    ]
    for msg, k_hex, r_hex, s_hex in vectors:
        h1 = hashlib.sha256(msg).digest()
        k = next(rfc6979_k(d_vec, h1))
        assert "%064X" % k == k_hex, "RFC6979 k mismatch for %r: got %064X" % (msg, k)
        r_raw = point_mul(k, G)[0] % N
        s_raw = (_inv_mod(k, N) * (_bits2int(h1) + r_raw * d_vec)) % N
        assert "%064X" % r_raw == r_hex, "RFC6979 r mismatch for %r" % msg
        assert "%064X" % s_raw == s_hex, "RFC6979 s mismatch for %r" % msg
        r_s, s_s = ecdsa_sign(d_vec, msg, low_s=True)
        assert ecdsa_verify(public_point_from_d(d_vec), msg, r_s, s_s)
    print("[ok] RFC 6979 A.2.5 test vectors")

    # 2. Tamper rejection (version, sha256, signature bit flip) & normalization
    d_test = 0x123456789ABCDEF123456789ABCDEF123456789ABCDEF123456789ABCDEF1234
    q_test = public_point_from_d(d_test)
    ver = "6.8.4"
    sha_h = hashlib.sha256(b"fake installer bytes").hexdigest()
    sig_hex = sign_payload_hex(d_test, ver, sha_h)
    assert len(sig_hex) == 128 and sig_hex == sig_hex.lower()
    assert verify_payload_hex(q_test, ver, sha_h, sig_hex)
    assert not verify_payload_hex(q_test, "6.8.5", sha_h, sig_hex)
    bad_sha = ("0" if sha_h[0] != "0" else "1") + sha_h[1:]
    assert not verify_payload_hex(q_test, ver, bad_sha, sig_hex)
    sb = bytearray.fromhex(sig_hex)
    sb[10] ^= 0x01
    assert not verify_payload_hex(q_test, ver, sha_h, sb.hex())
    assert verify_payload_hex(q_test, "V6.8.4 ", sha_h.upper(), sig_hex)
    print("[ok] tamper detection & normalization")

    # 3. Cross-validate with `cryptography` (test-only optional dependency)
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import (
            decode_dss_signature,
            encode_dss_signature,
        )
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        print("[warn] cryptography not installed; skipped cross-library check")
    else:
        priv = ec.derive_private_key(d_test, ec.SECP256R1())
        pub = priv.public_key()
        payload = build_payload(ver, sha_h)
        crypto_der = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
        cr, cs = decode_dss_signature(crypto_der)
        crypto_p1363_hex = (cr.to_bytes(32, "big") + cs.to_bytes(32, "big")).hex()
        assert verify_payload_hex(q_test, ver, sha_h, crypto_p1363_hex), (
            "cryptography signature rejected by pure-Python verify"
        )
        r_ours, s_ours = ecdsa_sign(d_test, payload)
        our_der = encode_dss_signature(r_ours, s_ours)
        pub.verify(our_der, payload, ec.ECDSA(hashes.SHA256()))
        try:
            pub.verify(our_der, payload + b"x", ec.ECDSA(hashes.SHA256()))
            raise AssertionError("cryptography accepted tampered payload")
        except InvalidSignature:
            pass
        ecs2_hex = privkey_to_ecs2_hex(d_test)
        assert parse_private_key_text(ecs2_hex) == d_test
        assert parse_private_key_text(d_test.to_bytes(32, "big").hex()) == d_test
        assert parse_private_key_text("PRIV=" + ecs2_hex.lower() + "\n") == d_test
        print("[ok] cryptography ECDSA cross-verification both directions")

    # 4. Built-in UPDATE_PUB vs lab/update_sign/update_priv.hex
    repo_root = Path(__file__).resolve().parent.parent
    priv_path = repo_root / "lab" / "update_sign" / "update_priv.hex"
    pub_pt_builtin = ecs1_hex_to_pubkey(UPDATE_PUB)
    assert pubkey_to_ecs1_hex(pub_pt_builtin) == UPDATE_PUB
    d_real = None
    if priv_path.is_file():
        d_real = load_private_scalar(str(priv_path))
        q_real = public_point_from_d(d_real)
        derived_hex = pubkey_to_ecs1_hex(q_real)
        assert derived_hex == UPDATE_PUB, (
            "UPDATE_PUB mismatch with %s: derived=%s" % (priv_path, derived_hex)
        )
        real_sig = sign_payload_hex(d_real, "6.8.4", sha_h)
        assert verify_payload_hex(pub_pt_builtin, "6.8.4", sha_h, real_sig)
        print("[ok] UPDATE_PUB matches %s" % priv_path)
    else:
        print("[warn] %s missing; skipped real-key pubkey match" % priv_path)

    # 5. sign-manifest on a temp copy (never touch repo root version.json)
    root_ver_path = repo_root / "version.json"
    with tempfile.TemporaryDirectory() as td:
        tmp_manifest = Path(td) / "version.json"
        orig_bytes = (
            root_ver_path.read_bytes()
            if root_ver_path.is_file()
            else b'{\n  "version": "6.8.0",\n  "sha256": "' + sha_h.encode("ascii") + b'"\n}\n'
        )
        tmp_manifest.write_bytes(orig_bytes)
        before_obj = json.loads(orig_bytes.decode("utf-8-sig"))
        saved_env = os.environ.get("UPDATE_SIGN_PRIVATE_KEY")
        if d_real is not None:
            os.environ["UPDATE_SIGN_PRIVATE_KEY"] = privkey_to_ecs2_hex(d_real)
        else:
            os.environ["UPDATE_SIGN_PRIVATE_KEY"] = format(d_test, "064x")
        try:
            sign_manifest_file(str(tmp_manifest))
        finally:
            if saved_env is None:
                os.environ.pop("UPDATE_SIGN_PRIVATE_KEY", None)
            else:
                os.environ["UPDATE_SIGN_PRIVATE_KEY"] = saved_env
        new_raw = tmp_manifest.read_bytes()
        assert not new_raw.startswith(b"\xef\xbb\xbf"), "no-BOM file gained BOM"
        after_obj = json.loads(new_raw.decode("utf-8"))
        assert after_obj["version"] == before_obj["version"]
        assert after_obj["sha256"] == before_obj["sha256"]
        assert "signature" in after_obj and len(after_obj["signature"]) == 128
        for k, v in before_obj.items():
            if k != "signature":
                assert after_obj[k] == v, "field %s changed" % k
        expected_pub = pub_pt_builtin if d_real is not None else q_test
        assert verify_payload_hex(
            expected_pub, after_obj["version"], after_obj["sha256"], after_obj["signature"]
        )
        # BOM preservation test (through real sign_manifest_file with key_file)
        bom_manifest = Path(td) / "bom_version.json"
        bom_manifest.write_bytes(b"\xef\xbb\xbf" + orig_bytes)
        key_file_arg = str(priv_path) if priv_path.is_file() else None
        if key_file_arg is None:
            kf = Path(td) / "d.hex"
            kf.write_text(format(d_test, "064x"), encoding="ascii")
            key_file_arg = str(kf)
        sign_manifest_file(str(bom_manifest), key_file_arg)
        assert bom_manifest.read_bytes().startswith(b"\xef\xbb\xbf"), "BOM lost"
    print("[ok] sign-manifest preserves fields, version, sha256 and BOM state")

    print("UPDATE_SIGN_SELF_TEST_PASS")
    print(UPDATE_PUB)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="CADVIP update ECDSA P-256 detached signer")
    parser.add_argument("--self-test", action="store_true", help="run self-test and exit")
    sub = parser.add_subparsers(dest="command")

    p_sign = sub.add_parser("sign", help="sign version + sha256 and print 128-hex signature")
    p_sign.add_argument("--version", required=True)
    p_sign.add_argument("--sha256", required=True)
    p_sign.add_argument("--key-file", default=None)
    p_sign.add_argument("--pub-out", default=None)
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="verify detached signature (VALID/INVALID)")
    p_verify.add_argument("--version", required=True)
    p_verify.add_argument("--sha256", required=True)
    p_verify.add_argument("--signature", required=True)
    p_verify.add_argument("--pub-hex", default=None)
    p_verify.set_defaults(func=cmd_verify)

    p_manifest = sub.add_parser("sign-manifest", help="add/update signature field in version.json")
    p_manifest.add_argument("--manifest", default="version.json")
    p_manifest.add_argument("--key-file", default=None)
    p_manifest.set_defaults(func=cmd_sign_manifest)

    p_keygen = sub.add_parser("keygen", help="generate a new P-256 key pair")
    p_keygen.set_defaults(func=cmd_keygen)

    p_self = sub.add_parser("self-test", help="run self-tests")
    p_self.set_defaults(func=lambda args: run_self_test())

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test or args.command == "self-test":
        return run_self_test()
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return 2
    try:
        return args.func(args)
    except Exception as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
