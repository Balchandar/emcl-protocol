"""Generate language-neutral JOSE test cases for EMCL W30 library qualification.

Reference implementation uses pyca/cryptography primitives directly (no JOSE
library), so cases are independent of every library under test.

Output: cases.json, a list of
  {id, group, kind: jws|jwe, token, detached?, key (JWK), algs, encs, crit,
   expect: accept|reject|either, pt (hex, expected payload/plaintext), note}
"""
import base64, hashlib, json, os, struct, sys, zlib

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WYCHE = sys.argv[1]
OUT = sys.argv[2]

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def ub64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def i2b(i, n=32):
    return i.to_bytes(n, "big")

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF

cases = []

def add(**kw):
    kw.setdefault("algs", None)
    kw.setdefault("encs", None)
    kw.setdefault("crit", [])
    kw.setdefault("note", "")
    cases.append(kw)

# ---------------------------------------------------------------- keys
es_priv = ec.generate_private_key(ec.SECP256R1())
ed_priv = ed25519.Ed25519PrivateKey.generate()
p256_enc = ec.generate_private_key(ec.SECP256R1())
x_enc = x25519.X25519PrivateKey.generate()

def ec_jwk(k, private=False, alg=None):
    pub = k.public_key() if private else k
    nums = pub.public_numbers()
    j = {"kty": "EC", "crv": "P-256", "x": b64u(i2b(nums.x)), "y": b64u(i2b(nums.y))}
    if private:
        j["d"] = b64u(i2b(k.private_numbers().private_value))
    if alg:
        j["alg"] = alg
    return j

def okp_jwk(k, crv, private=False, alg=None):
    pub = k.public_key() if private else k
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    j = {"kty": "OKP", "crv": crv, "x": b64u(raw)}
    if private:
        j["d"] = b64u(k.private_bytes(serialization.Encoding.Raw,
                                      serialization.PrivateFormat.Raw,
                                      serialization.NoEncryption()))
    if alg:
        j["alg"] = alg
    return j

ES_PUB = ec_jwk(es_priv, private=True); ES_PUB.pop("d")
ED_PUB = okp_jwk(ed_priv, "Ed25519", private=True); ED_PUB.pop("d")

# ---------------------------------------------------------------- JWS helpers
def hdr(h):
    if isinstance(h, str):
        return b64u(h.encode())
    return b64u(json.dumps(h, separators=(",", ":")).encode())

def es256_sig(signing_input: bytes, der=False, high_s=False):
    der_sig = es_priv.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    if high_s:
        s = P256_N - s if s < P256_N // 2 else s
    else:
        s = s if s < P256_N // 2 else P256_N - s
    if der:
        return encode_dss_signature(r, s)
    return i2b(r) + i2b(s)

def jws(h, payload: bytes, signer="es", encode_payload=True, **sigkw):
    ph = hdr(h)
    pl = b64u(payload) if encode_payload else payload.decode()
    si = (ph + "." + pl).encode()
    if signer == "es":
        sig = es256_sig(si, **sigkw)
    elif signer == "ed":
        sig = ed_priv.sign(si)
    elif signer == "none":
        sig = b""
    else:  # HMAC with given key bytes
        m = hmac.HMAC(signer, hashes.SHA256()); m.update(si); sig = m.finalize()
    return ph + "." + pl + "." + b64u(sig)

PAY = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
EMCL = {"v": "1.0", "iss": "https://agent.example/client", "tnt": "acme"}
ES = ["ES256"]

# ---------------------------------------------------------------- JWS profile cases
add(id="jws-es256-valid", group="profile-jws", kind="jws", key=ES_PUB, algs=ES,
    token=jws({"alg": "ES256", "typ": "emcl+jws"}, PAY), expect="accept", pt=PAY.hex(),
    note="ES256 baseline (ADR-003 MTI)")
add(id="jws-ed25519-rfc9864", group="profile-jws", kind="jws", key=ED_PUB, algs=["Ed25519"],
    token=jws({"alg": "Ed25519"}, PAY, signer="ed"), expect="accept", pt=PAY.hex(),
    note="RFC 9864 fully-specified Ed25519 identifier (UD-1)")
add(id="jws-eddsa-legacy", group="info", kind="jws", key=ED_PUB, algs=["EdDSA"],
    token=jws({"alg": "EdDSA"}, PAY, signer="ed"), expect="either", pt=PAY.hex(),
    note="Deprecated polymorphic EdDSA identifier; informational")
add(id="jws-alg-none", group="profile-jws", kind="jws", key=ES_PUB, algs=ES,
    token=jws({"alg": "none"}, PAY, signer="none"), expect="reject", pt=PAY.hex(),
    note="alg none must be rejected")
add(id="jws-alg-none-noallowlist", group="profile-jws", kind="jws", key=ES_PUB, algs=None,
    token=jws({"alg": "none"}, PAY, signer="none"), expect="reject", pt=PAY.hex(),
    note="alg none rejected even without an explicit allow-list")
spki = es_priv.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
raw_pt = es_priv.public_key().public_bytes(serialization.Encoding.X962,
                                           serialization.PublicFormat.UncompressedPoint)
add(id="jws-hs256-confusion-pem", group="profile-jws", kind="jws", key=ES_PUB, algs=None,
    token=jws({"alg": "HS256"}, PAY, signer=spki), expect="reject", pt=PAY.hex(),
    note="HS256 with the EC public key PEM as HMAC secret (algorithm confusion)")
add(id="jws-hs256-confusion-raw", group="profile-jws", kind="jws", key=ES_PUB, algs=None,
    token=jws({"alg": "HS256"}, PAY, signer=raw_pt), expect="reject", pt=PAY.hex(),
    note="HS256 with the EC public point bytes as HMAC secret")
add(id="jws-allowlist-blocks-es256", group="profile-jws", kind="jws", key=ES_PUB, algs=["Ed25519"],
    token=jws({"alg": "ES256"}, PAY), expect="reject", pt=PAY.hex(),
    note="Valid ES256 token, but allow-list is [Ed25519]: allow-list must be enforced")
add(id="jws-key-alg-mismatch", group="profile-jws", kind="jws", key=dict(ED_PUB, alg="Ed25519"), algs=None,
    token=jws({"alg": "ES256"}, PAY), expect="reject", pt=PAY.hex(),
    note="ES256 header with an Ed25519 key")
add(id="jws-der-signature", group="profile-jws", kind="jws", key=ES_PUB, algs=ES,
    token=jws({"alg": "ES256"}, PAY, der=True), expect="reject", pt=PAY.hex(),
    note="DER-encoded ECDSA signature instead of R||S")
add(id="jws-high-s", group="info", kind="jws", key=ES_PUB, algs=ES,
    token=jws({"alg": "ES256"}, PAY, high_s=True), expect="either", pt=PAY.hex(),
    note="Malleated high-S ECDSA signature; accepted by most libraries (why rqh hashes the signing input)")
add(id="jws-dup-header-member", group="profile-jws", kind="jws", key=ES_PUB, algs=ES,
    token=jws('{"alg":"none","alg":"ES256"}', PAY), expect="reject", pt=PAY.hex(),
    note="Duplicate member names in protected header (I-JSON, ADR-014)")
# Embedded attacker jwk is covered by Wycheproof JWS tcId 32.

# crit handling (JWS)
crit_h = {"alg": "ES256", "crit": ["emcl"], "emcl": EMCL}
add(id="jws-crit-emcl-default", group="profile-crit", kind="jws", key=ES_PUB, algs=ES, crit=[],
    token=jws(crit_h, PAY), expect="reject", pt=PAY.hex(),
    note="crit [emcl] with a verifier not told about emcl must reject (ADR-009)")
add(id="jws-crit-emcl-understood", group="profile-crit", kind="jws", key=ES_PUB, algs=ES, crit=["emcl"],
    token=jws(crit_h, PAY), expect="accept", pt=PAY.hex(),
    note="crit [emcl] accepted once emcl is declared understood")
add(id="jws-crit-unknown", group="profile-crit", kind="jws", key=ES_PUB, algs=ES, crit=["emcl"],
    token=jws({"alg": "ES256", "crit": ["emcl", "x-unk"], "emcl": EMCL, "x-unk": 1}, PAY),
    expect="reject", pt=PAY.hex(), note="Unknown critical parameter alongside emcl")
add(id="jws-crit-absent-param", group="profile-crit", kind="jws", key=ES_PUB, algs=ES, crit=["emcl"],
    token=jws({"alg": "ES256", "crit": ["emcl"]}, PAY), expect="reject", pt=PAY.hex(),
    note="crit names a parameter that is not present (RFC 7515 4.1.11)")
add(id="jws-crit-empty", group="profile-crit", kind="jws", key=ES_PUB, algs=ES, crit=["emcl"],
    token=jws({"alg": "ES256", "crit": []}, PAY), expect="reject", pt=PAY.hex(),
    note="Empty crit list is forbidden")
add(id="jws-crit-std-param", group="profile-crit", kind="jws", key=ES_PUB, algs=ES, crit=["emcl"],
    token=jws({"alg": "ES256", "crit": ["alg"]}, PAY), expect="reject", pt=PAY.hex(),
    note="crit must not list a registered header parameter")

# RFC 7797
b64f = {"alg": "ES256", "b64": False, "crit": ["b64"]}
add(id="jws-rfc7797-detached", group="profile-rfc7797", kind="jws", key=ES_PUB, algs=ES, crit=["b64"],
    token=(lambda t: t.split(".")[0] + ".." + t.rsplit(".", 1)[1])(jws(b64f, PAY, encode_payload=False)),
    detached=PAY.hex(), expect="accept", pt=PAY.hex(),
    note="RFC 7797 unencoded detached payload (UD-8)")
add(id="jws-rfc7797-attached", group="profile-rfc7797", kind="jws", key=ES_PUB, algs=ES, crit=["b64"],
    token=jws(b64f, b"emcl-unencoded-no-dots", encode_payload=False),
    expect="accept", pt=b"emcl-unencoded-no-dots".hex(),
    note="RFC 7797 unencoded attached payload in compact form (payload without '.')")

# ---------------------------------------------------------------- JWE helpers
def concat_kdf(z: bytes, enc: str, bits=256, apu=b"", apv=b""):
    other = (struct.pack(">I", len(enc)) + enc.encode() + struct.pack(">I", len(apu)) + apu
             + struct.pack(">I", len(apv)) + apv + struct.pack(">I", bits))
    out = b""
    c = 1
    while len(out) * 8 < bits:
        out += hashlib.sha256(struct.pack(">I", c) + z + other).digest()
        c += 1
    return out[: bits // 8]

def jwe_from_z(h, z: bytes, pt: bytes, zip_=False, tamper_tag=False):
    enc = h["enc"]
    bits = {"A128GCM": 128, "A192GCM": 192, "A256GCM": 256}[enc]
    cek = concat_kdf(z, enc, bits)
    ph = hdr(h)
    iv = os.urandom(12)
    data = pt
    if zip_:
        c = zlib.compressobj(wbits=-15); data = c.compress(pt) + c.flush()
    ct = AESGCM(cek).encrypt(iv, data, ph.encode())
    ct, tag = ct[:-16], ct[-16:]
    if tamper_tag:
        tag = bytes([tag[0] ^ 1]) + tag[1:]
    return ".".join([ph, "", b64u(iv), b64u(ct), b64u(tag)])

def p256_epk_and_z(recipient_pub):
    e = ec.generate_private_key(ec.SECP256R1())
    z = e.exchange(ec.ECDH(), recipient_pub)
    return ec_jwk(e, private=True) | {}, z, e

def x_epk_and_z(recipient_pub):
    e = x25519.X25519PrivateKey.generate()
    z = e.exchange(recipient_pub)
    return okp_jwk(e, "X25519", private=True), z

P256_ENC_PRIV = ec_jwk(p256_enc, private=True)
X_ENC_PRIV = okp_jwk(x_enc, "X25519", private=True)

def pub_only(j):
    j = dict(j); j.pop("d", None); return j

DEA = ["ECDH-ES"]; GCM = ["A256GCM"]

epk, z, _ = p256_epk_and_z(p256_enc.public_key())
add(id="jwe-p256-a256gcm", group="profile-jwe", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "epk": pub_only(epk)}, z, PAY),
    expect="accept", pt=PAY.hex(), note="ECDH-ES P-256 + A256GCM baseline (ADR-004 MTI)")
add(id="jwe-p256-tag-tamper", group="profile-jwe", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "epk": pub_only(epk)}, z, PAY, tamper_tag=True),
    expect="reject", pt=PAY.hex(), note="Modified GCM tag")
xepk, xz = x_epk_and_z(x_enc.public_key())
add(id="jwe-x25519-a256gcm", group="profile-jwe", kind="jwe", key=X_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "epk": pub_only(xepk)}, xz, PAY),
    expect="accept", pt=PAY.hex(), note="ECDH-ES X25519 + A256GCM (UD-2)")
add(id="jwe-zip-def", group="profile-jwe", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "zip": "DEF", "epk": pub_only(epk)}, z, PAY, zip_=True),
    expect="reject", pt=PAY.hex(), note="zip DEF must be rejected (ADR-004/015)")
epk2, z2, _ = p256_epk_and_z(p256_enc.public_key())
add(id="jwe-enc-allowlist", group="profile-jwe", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A128GCM", "epk": pub_only(epk2)}, z2, PAY),
    expect="reject", pt=PAY.hex(), note="Valid A128GCM token with enc allow-list [A256GCM]")
add(id="jwe-epk-crv-mismatch", group="profile-jwe", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "epk": pub_only(xepk)}, xz, PAY),
    expect="reject", pt=PAY.hex(), note="X25519 epk sent to a P-256 recipient key")

# Invalid-curve attack on P-256: compute what a non-validating implementation
# using a=-3 formulas (which ignore b) would derive, so a vulnerable library
# decrypts successfully instead of failing for an unrelated reason.
def inv(a): return pow(a, P256_P - 2, P256_P)
def padd(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % P256_P == 0: return None
    if P == Q:
        l = (3 * x1 * x1 - 3) * inv(2 * y1) % P256_P
    else:
        l = (y2 - y1) * inv(x2 - x1) % P256_P
    x3 = (l * l - x1 - x2) % P256_P
    return (x3, (l * (x1 - x3) - y1) % P256_P)
def pmul(k, P):
    R = None
    while k:
        if k & 1: R = padd(R, P)
        P = padd(P, P); k >>= 1
    return R
d_rec = p256_enc.private_numbers().private_value
off = (5, 7)  # not on P-256
Zoff = pmul(d_rec, off)
off_epk = {"kty": "EC", "crv": "P-256", "x": b64u(i2b(off[0])), "y": b64u(i2b(off[1]))}
add(id="jwe-p256-invalid-curve", group="profile-jwe", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "epk": off_epk}, i2b(Zoff[0]) if Zoff else b"\0" * 32, PAY),
    expect="reject", pt=PAY.hex(),
    note="epk not on P-256; ciphertext built so a non-validating library would decrypt it")
# X25519 low-order point: shared secret all zero.
add(id="jwe-x25519-zero-shared", group="profile-jwe", kind="jwe", key=X_ENC_PRIV, algs=DEA, encs=GCM,
    token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM",
                      "epk": {"kty": "OKP", "crv": "X25519", "x": b64u(b"\0" * 32)}}, b"\0" * 32, PAY),
    expect="reject", pt=PAY.hex(), note="Low-order X25519 epk giving an all-zero shared secret")
ecrit = {"alg": "ECDH-ES", "enc": "A256GCM", "epk": pub_only(epk), "crit": ["emcl"], "emcl": EMCL,
         "typ": "emcl-request"}
add(id="jwe-crit-emcl-default", group="profile-crit", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM, crit=[],
    token=jwe_from_z(ecrit, z, PAY), expect="reject", pt=PAY.hex(),
    note="JWE crit [emcl] without emcl understood must reject")
add(id="jwe-crit-emcl-understood", group="profile-crit", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM,
    crit=["emcl"], token=jwe_from_z(ecrit, z, PAY), expect="accept", pt=PAY.hex(),
    note="JWE crit [emcl] accepted once declared understood (EMCL envelope shape)")
add(id="jwe-crit-unknown", group="profile-crit", kind="jwe", key=P256_ENC_PRIV, algs=DEA, encs=GCM, crit=["emcl"],
    token=jwe_from_z(dict(ecrit, crit=["emcl", "x-unk"], **{"x-unk": 1}), z, PAY), expect="reject",
    pt=PAY.hex(), note="JWE unknown critical parameter")

# ---------------------------------------------------------------- Wycheproof JOSE-level
def load(name):
    with open(os.path.join(WYCHE, name)) as f:
        return json.load(f)

jws_w = load("json_web_signature_test.json")
for g in jws_w["testGroups"]:
    if g["comment"] not in ("es256", "SpecialCaseEs256"):
        continue
    for t in g["tests"]:
        add(id=f"wp-jws-{t['tcId']}", group="wycheproof-jws", kind="jws", key=g["public"], algs=ES,
            token=t["jws"], expect="accept" if t["result"] == "valid" else "reject",
            pt=None, note=f"Wycheproof JWS {g['comment']}: {t['comment']}")

jwe_w = load("json_web_encryption_test.json")
for g in jwe_w["testGroups"]:
    priv = g["private"]
    if priv.get("kty") != "EC" or priv.get("crv") != "P-256":
        continue
    for t in g["tests"]:
        h = t["jwe"].split(".")[0]
        try:
            hj = json.loads(ub64(h))
            alg, enc = hj.get("alg"), hj.get("enc")
        except Exception:
            alg, enc = priv.get("alg"), t.get("enc")
        add(id=f"wp-jwe-{t['tcId']}", group="wycheproof-jwe", kind="jwe", key=priv,
            algs=[alg or priv.get("alg")], encs=[enc or t.get("enc")], token=t["jwe"],
            expect="accept" if t["result"] == "valid" else "reject", pt=t.get("pt"),
            note=f"Wycheproof JWE {g['comment']}: {t['comment']}")

# Wycheproof primitive ECDH vectors wrapped as ECDH-ES/A256GCM JWEs
ecdh = load("ecdh_secp256r1_ecpoint_test.json")
for g in ecdh["testGroups"]:
    for t in g["tests"]:
        pub = bytes.fromhex(t["public"])
        if len(pub) != 65 or pub[0] != 4:
            continue  # not representable as a JWK
        x, y = pub[1:33], pub[33:]
        d = int(t["private"], 16)
        if not (0 < d < P256_N):
            continue
        rk = ec.derive_private_key(d, ec.SECP256R1())
        if t["result"] in ("valid", "acceptable") and t["shared"]:
            zz = bytes.fromhex(t["shared"]); exp = "accept" if t["result"] == "valid" else "either"
        else:
            Pt = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
            try:
                R = pmul(d, Pt)
                zz = i2b(R[0]) if R else b"\0" * 32
            except Exception:
                zz = b"\0" * 32
            exp = "reject"
        epk = {"kty": "EC", "crv": "P-256", "x": b64u(x), "y": b64u(y)}
        add(id=f"wp-ecdh-{t['tcId']}", group="wycheproof-ecdh-p256", kind="jwe",
            key=ec_jwk(rk, private=True), algs=DEA, encs=GCM,
            token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM", "epk": epk}, zz, PAY),
            expect=exp, pt=PAY.hex(), note=f"Wycheproof ECDH P-256 {t['comment']} {t['flags']}")

xw = load("x25519_test.json")
for g in xw["testGroups"]:
    for t in g["tests"]:
        priv = bytes.fromhex(t["private"]); pub = bytes.fromhex(t["public"]); zz = bytes.fromhex(t["shared"])
        rk = x25519.X25519PrivateKey.from_private_bytes(priv)
        if zz == b"\0" * 32:
            exp = "reject"  # EMCL requirement (ADR-004)
        elif t["result"] == "valid":
            exp = "accept"
        else:
            exp = "either"
        add(id=f"wp-x25519-{t['tcId']}", group="wycheproof-x25519", kind="jwe",
            key=okp_jwk(rk, "X25519", private=True), algs=DEA, encs=GCM,
            token=jwe_from_z({"alg": "ECDH-ES", "enc": "A256GCM",
                              "epk": {"kty": "OKP", "crv": "X25519", "x": b64u(pub)}}, zz, PAY),
            expect=exp, pt=PAY.hex(), note=f"Wycheproof X25519 {t['comment']} {t['flags']}")

# Produce-side reference keys for interop (harness signs/encrypts, verify.py checks)
ref = {
    "es_priv": ec_jwk(es_priv, private=True),
    "ed_priv": okp_jwk(ed_priv, "Ed25519", private=True),
    "p256_enc_pub": pub_only(P256_ENC_PRIV),
    "x_enc_pub": pub_only(X_ENC_PRIV),
    "p256_enc_priv": P256_ENC_PRIV,
    "x_enc_priv": X_ENC_PRIV,
}
with open(OUT, "w") as f:
    json.dump({"cases": cases, "ref": ref, "payload": PAY.hex()}, f)
from collections import Counter
print(len(cases), Counter(c["group"] for c in cases))
