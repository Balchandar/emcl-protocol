"""Non-normative reference checker for EMCL v1.0 envelopes (spec/EMCL-v1.0.md).

It exists to prove the shared test vectors agree with the spec text. It is not
emcl-core (W17): no key provider, no stores beyond memory, no hardening.

Receiver steps are numbered as in the spec (S1, S2, S4 to S12). Agent-side
response verification steps are A1 to A9. Every failure raises Reject(code, step).
"""
import base64, hashlib, json, re, struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_ENVELOPE = 4 * 1024 * 1024
MAX_HEADER = 8 * 1024
FRESH_SKEW, FRESH_AGE, FRESH_LIFETIME = 30, 120, 300
MAX_INT = 2**53 - 1
MAX_SEQ = 2**31 - 1

SIG_ALGS = {"ES256", "Ed25519"}
CURVES = {"P-256", "X25519"}
MCP_TARGET = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
MCP_PV_KEY = "io.modelcontextprotocol/protocolVersion"

JWS_MEMBERS = {"alg", "kid", "typ"}
JWE_REQUIRED = {"alg", "enc", "kid", "epk", "typ", "crit", "emcl"}
JWE_OPTIONAL = {"apu", "apv"}
CLASSES = {"emcl-request", "emcl-notification", "emcl-response"}

COMMON = {"v", "iss", "skid", "aud", "tnt", "jti", "iat", "exp", "mode", "rpc", "ext", "xcrit"}
REQ_ONLY = {"dst", "rpk", "ath", "prof"}
RESP_ONLY = {"rjti", "rqh", "seq", "fin"}

B64U = re.compile(r"^[A-Za-z0-9_-]*$")
ID_TOKEN = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
KID = re.compile(r"^[\x21-\x7e]{1,256}$")
VERSION = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
EXT_SHORT = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
EXT_DNS = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


class Reject(Exception):
    def __init__(self, code, step, why=""):
        super().__init__(f"{step} {code}: {why}")
        self.code, self.step, self.why = code, step, why


# ---------------------------------------------------------------- encoding

def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def ub64(s, step, what):
    """Strict base64url (spec §2.2): URL-safe alphabet, no padding, canonical."""
    if not isinstance(s, str) or not B64U.fullmatch(s) or len(s) % 4 == 1:
        raise Reject("EMCL_MALFORMED", step, f"{what}: not base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(raw) != s:
        raise Reject("EMCL_MALFORMED", step, f"{what}: non-canonical base64url")
    return raw


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate member " + k)
        d[k] = v
    return d


def _bad_const(c):
    raise ValueError("non-I-JSON constant " + c)


def _check_strings(v):
    if isinstance(v, str):
        v.encode("utf-8")  # raises on lone surrogates
    elif isinstance(v, dict):
        for k, x in v.items():
            _check_strings(k); _check_strings(x)
    elif isinstance(v, list):
        for x in v:
            _check_strings(x)


def ijson(raw, step, what, code="EMCL_MALFORMED"):
    """I-JSON parse (spec §2.3): UTF-8, no BOM, no duplicate names, no lone surrogates."""
    try:
        if raw.startswith(b"\xef\xbb\xbf"):
            raise ValueError("BOM")
        txt = raw.decode("utf-8")
        v = json.loads(txt, object_pairs_hook=_no_dupes, parse_constant=_bad_const)
        _check_strings(v)
        return v
    except (ValueError, UnicodeError) as e:
        raise Reject(code, step, f"{what}: {e}")


def is_int(v, lo=0, hi=MAX_INT):
    return type(v) is int and lo <= v <= hi


def sha256_b64u(b):
    return b64u(hashlib.sha256(b).digest())


def thumbprint(jwk):
    if jwk["kty"] == "EC":
        m = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    else:
        m = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    return sha256_b64u(json.dumps(m, separators=(",", ":"), sort_keys=True).encode())


# ---------------------------------------------------------------- keys

def check_ecdh_jwk(j, step, what, private_ok=False):
    """Structure of an ECDH public JWK (spec §5.4). Returns its curve."""
    if not isinstance(j, dict):
        raise Reject("EMCL_MALFORMED", step, f"{what} not an object")
    crv = j.get("crv")
    if not isinstance(crv, str):
        raise Reject("EMCL_MALFORMED", step, f"{what} curve not a string")
    if crv not in CURVES:
        raise Reject("EMCL_UNSUPPORTED_ALG", step, f"{what} curve")
    if crv == "P-256":
        if set(j) != {"kty", "crv", "x", "y"} or j["kty"] != "EC":
            raise Reject("EMCL_MALFORMED", step, f"{what} members")
        for c in ("x", "y"):
            if len(ub64(j[c], step, f"{what}.{c}")) != 32:
                raise Reject("EMCL_MALFORMED", step, f"{what}.{c} length")
    else:
        if set(j) != {"kty", "crv", "x"} or j["kty"] != "OKP":
            raise Reject("EMCL_MALFORMED", step, f"{what} members")
        if len(ub64(j["x"], step, f"{what}.x")) != 32:
            raise Reject("EMCL_MALFORMED", step, f"{what}.x length")
    return crv


def p256_public(j):
    """Raises ValueError if the point is not on P-256."""
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(base64.urlsafe_b64decode(j["x"] + "="), "big"),
        int.from_bytes(base64.urlsafe_b64decode(j["y"] + "="), "big"),
        ec.SECP256R1()).public_key()


def sig_public(jwk):
    if jwk["kty"] == "EC":
        return p256_public(jwk)
    return ed25519.Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(jwk["x"] + "="))


def verify_sig(alg, jwk, signing_input, sig):
    try:
        if alg == "ES256":
            if len(sig) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            sig_public(jwk).verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        else:
            if len(sig) != 64:
                return False
            sig_public(jwk).verify(sig, signing_input)
        return True
    except (InvalidSignature, ValueError):
        return False


def concat_kdf(z, enc="A256GCM", apu=b"", apv=b""):
    other = (struct.pack(">I", len(enc)) + enc.encode() + struct.pack(">I", len(apu)) + apu
             + struct.pack(">I", len(apv)) + apv + struct.pack(">I", 256))
    return hashlib.sha256(b"\x00\x00\x00\x01" + z + other).digest()


def ecdh(priv_jwk, epk):
    """ECDH with full epk validation (spec §8.3). Raises ValueError on any failure."""
    if epk["crv"] != priv_jwk["crv"]:
        raise ValueError("epk curve differs from recipient key curve")
    if epk["crv"] == "P-256":
        pub = p256_public(epk)
        d = int.from_bytes(base64.urlsafe_b64decode(priv_jwk["d"] + "="), "big")
        z = ec.derive_private_key(d, ec.SECP256R1()).exchange(ec.ECDH(), pub)
    else:
        priv = x25519.X25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(priv_jwk["d"] + "="))
        z = priv.exchange(x25519.X25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(epk["x"] + "=")))
    if z == b"\x00" * len(z):
        raise ValueError("all-zero shared secret")
    return z


# ---------------------------------------------------------------- shared parsing

def parse_envelope(body, sig_allow):
    """S1: envelope and JWS header."""
    S = "S1"
    if len(body) > MAX_ENVELOPE:
        raise Reject("EMCL_MALFORMED", S, "envelope too large")
    env = ijson(body, S, "envelope")
    if not isinstance(env, dict):
        raise Reject("EMCL_MALFORMED", S, "envelope not an object")
    if set(env) != {"protected", "payload", "signature"}:
        if "protected" not in env and ({"params_encrypted", "sig", "keyId"} & set(env)):
            raise Reject("EMCL_UNSUPPORTED_VERSION", S, "v0.1 envelope")
        raise Reject("EMCL_MALFORMED", S, "envelope members")
    for k in ("protected", "payload", "signature"):
        if not isinstance(env[k], str):
            raise Reject("EMCL_MALFORMED", S, k + " not a string")
    if len(env["protected"]) > (MAX_HEADER * 4 + 2) // 3:
        raise Reject("EMCL_MALFORMED", S, "JWS header too large")
    jh_raw = ub64(env["protected"], S, "protected")
    payload = ub64(env["payload"], S, "payload")
    sig = ub64(env["signature"], S, "signature")
    jh = ijson(jh_raw, S, "JWS header")
    if not isinstance(jh, dict) or set(jh) != JWS_MEMBERS or not all(isinstance(jh[k], str) for k in jh):
        raise Reject("EMCL_MALFORMED", S, "JWS header members")
    if jh["typ"] != "emcl+jws":
        raise Reject("EMCL_MALFORMED", S, "JWS typ")
    if not KID.fullmatch(jh["kid"]):
        raise Reject("EMCL_MALFORMED", S, "JWS kid syntax")
    if jh["alg"] not in (SIG_ALGS & set(sig_allow)):
        raise Reject("EMCL_UNSUPPORTED_ALG", S, "JWS alg " + jh["alg"])
    signing_input = (env["protected"] + "." + env["payload"]).encode("ascii")
    return env, jh, payload, sig, signing_input


def parse_jwe(payload, ctx, expect_classes, step):
    """S2 (receiver) / A4 (agent): JWE structure, header profile and emcl object."""
    S = step
    try:
        compact = payload.decode("ascii")
    except UnicodeError:
        raise Reject("EMCL_MALFORMED", S, "payload not ASCII")
    segs = compact.split(".")
    if len(segs) != 5 or segs[1] != "" or not all(segs[i] for i in (0, 2, 3, 4)):
        raise Reject("EMCL_MALFORMED", S, "JWE segments")
    if len(segs[0]) > (MAX_HEADER * 4 + 2) // 3:
        raise Reject("EMCL_MALFORMED", S, "JWE header too large")
    h_raw = ub64(segs[0], S, "JWE header")
    iv = ub64(segs[2], S, "iv"); ct = ub64(segs[3], S, "ciphertext"); tag = ub64(segs[4], S, "tag")
    if len(iv) != 12 or len(tag) != 16:
        raise Reject("EMCL_MALFORMED", S, "iv/tag length")
    h = ijson(h_raw, S, "JWE header")
    if not isinstance(h, dict):
        raise Reject("EMCL_MALFORMED", S, "JWE header not an object")
    # (b) member set, crit
    if not JWE_REQUIRED <= set(h) or not set(h) <= JWE_REQUIRED | JWE_OPTIONAL:
        raise Reject("EMCL_MALFORMED", S, "JWE header members")
    if h["crit"] != ["emcl"]:
        raise Reject("EMCL_MALFORMED", S, "crit")
    for k in ("alg", "enc", "kid", "typ"):
        if not isinstance(h[k], str):
            raise Reject("EMCL_MALFORMED", S, k + " not a string")
    for k in ("apu", "apv"):
        if k in h:
            ub64(h[k], S, k)
    # (c) algorithms
    if h["alg"] != "ECDH-ES" or h["enc"] != "A256GCM":
        raise Reject("EMCL_UNSUPPORTED_ALG", S, f"{h['alg']}/{h['enc']}")
    crv = check_ecdh_jwk(h["epk"], S, "epk")
    if crv not in ctx.get("curves", CURVES):
        raise Reject("EMCL_UNSUPPORTED_ALG", S, "epk curve not supported")
    if not KID.fullmatch(h["kid"]):
        raise Reject("EMCL_MALFORMED", S, "JWE kid syntax")
    # (d) class
    if h["typ"] not in expect_classes:
        raise Reject("EMCL_MALFORMED", S, "typ " + h["typ"])
    # (e) emcl object and version
    e = h["emcl"]
    if not isinstance(e, dict):
        raise Reject("EMCL_MALFORMED", S, "emcl not an object")
    v = e.get("v")
    if not isinstance(v, str) or not VERSION.fullmatch(v):
        raise Reject("EMCL_MALFORMED", S, "v syntax")
    if int(v.split(".")[0]) not in ctx.get("majors", [1]):
        raise Reject("EMCL_UNSUPPORTED_VERSION", S, "v " + v)
    # (f) fields
    check_emcl_fields(h["typ"], e, S)
    # (g) critical extensions
    for name in e.get("xcrit", []):
        if name not in ctx.get("extensions", []):
            raise Reject("EMCL_UNSUPPORTED_EXTENSION", S, name)
    return h, segs, iv, ct, tag


def check_emcl_fields(typ, e, S):
    def bad(why):
        raise Reject("EMCL_MALFORMED", S, why)

    def s(k, rx=None):
        if not isinstance(e.get(k), str) or (rx and not rx.fullmatch(e[k])) or not e[k]:
            bad(k)

    other = RESP_ONLY if typ != "emcl-response" else REQ_ONLY
    for k in other:
        if k in e:
            bad(k + " not allowed for " + typ)
    for k in ("iss", "aud"):
        s(k)
        if len(e[k]) > 2048 or any(ord(c) < 0x20 or ord(c) == 0x7f for c in e[k]):
            bad(k)
    s("skid", KID); s("tnt", ID_TOKEN)
    if not isinstance(e.get("jti"), str) or len(e["jti"]) != 22 or len(ub64(e["jti"], S, "jti")) != 16:
        bad("jti")
    if not is_int(e.get("iat")) or not is_int(e.get("exp")):
        bad("iat/exp")
    if e["exp"] <= e["iat"]:
        bad("exp <= iat")
    if e.get("mode") not in ("gateway", "e2e"):
        bad("mode")
    if "ext" in e and (not isinstance(e["ext"], dict)
                       or not all(EXT_SHORT.fullmatch(n) or EXT_DNS.fullmatch(n) for n in e["ext"])):
        bad("ext")
    if "xcrit" in e:
        x = e["xcrit"]
        if (not isinstance(x, list) or not x or len(set(map(str, x))) != len(x)
                or not all(isinstance(n, str) and n in e.get("ext", {}) for n in x)):
            bad("xcrit")
    rpc = e.get("rpc")
    if not isinstance(rpc, dict):
        bad("rpc")
    if typ == "emcl-response":
        if not isinstance(e.get("rjti"), str) or len(e["rjti"]) != 22 or len(ub64(e["rjti"], S, "rjti")) != 16:
            bad("rjti")
        if not isinstance(e.get("rqh"), str) or len(ub64(e["rqh"], S, "rqh")) != 32:
            bad("rqh")
        if not is_int(e.get("seq"), 0, MAX_SEQ) or type(e.get("fin")) is not bool:
            bad("seq/fin")
        if e["exp"] - e["iat"] > FRESH_LIFETIME:
            bad("response lifetime over 300 s")
        k = rpc.get("k")
        want = {"k", "id", "m"} if k == "notification" else {"k", "id"}
        if k not in ("result", "error", "notification") or set(rpc) != want:
            bad("rpc members")
        if (k == "notification") == e["fin"]:
            bad("fin inconsistent with rpc.k")
        if not valid_id(rpc["id"]) or (k == "notification" and not (isinstance(rpc["m"], str) and rpc["m"])):
            bad("rpc values")
        return
    # request / notification
    is_req = typ == "emcl-request"
    allowed = {"m", "id", "n"} if is_req else {"m", "n"}
    if not set(rpc) <= allowed or "m" not in rpc or (is_req and "id" not in rpc):
        bad("rpc members")
    if not isinstance(rpc["m"], str) or not rpc["m"]:
        bad("rpc.m")
    if is_req and not valid_id(rpc["id"]):
        bad("rpc.id")
    if "n" in rpc and (not isinstance(rpc["n"], str) or not rpc["n"]):
        bad("rpc.n")
    if is_req != ("rpk" in e):
        bad("rpk presence does not match typ")
    if is_req:
        crv = check_ecdh_jwk(e["rpk"], S, "rpk")
        if crv == "P-256":
            try:
                p256_public(e["rpk"])
            except ValueError:
                bad("rpk not on curve")
    if "dst" in e:
        s("dst", ID_TOKEN)
    elif e["mode"] == "e2e":
        bad("dst required in e2e")
    if "ath" in e and (not isinstance(e["ath"], str) or len(ub64(e["ath"], S, "ath")) != 32):
        bad("ath")
    if "prof" in e:
        p = e["prof"]
        if not isinstance(p, dict):
            bad("prof")
        if "mcp" in p and (not isinstance(p["mcp"], dict) or set(p["mcp"]) != {"pv"}
                           or not isinstance(p["mcp"]["pv"], str) or not p["mcp"]["pv"]):
            bad("prof.mcp")


def valid_id(i):
    return (isinstance(i, str)) or is_int(i, -MAX_INT, MAX_INT)


def same_id(a, b):
    return type(a) is type(b) and a == b


def _raw(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decrypt(segs, iv, ct, tag, h, priv_jwk, step):
    try:
        if priv_jwk is None:
            raise ValueError("no key")
        z = ecdh(priv_jwk, h["epk"])
        cek = concat_kdf(z, apu=_raw(h.get("apu", "")), apv=_raw(h.get("apv", "")))
        return AESGCM(cek).decrypt(iv, ct + tag, segs[0].encode("ascii"))
    except Exception as ex:  # every failure is the same error (spec §8.3, §10.2)
        raise Reject("EMCL_DECRYPT_FAILED", step, type(ex).__name__)


def parse_jsonrpc(pt, kind, step, max_len):
    """S11 / A8: one JSON-RPC 2.0 object of the expected kind."""
    if len(pt) > max_len:
        raise Reject("EMCL_MALFORMED", step, "plaintext too large")
    m = ijson(pt, step, "plaintext")
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0":
        raise Reject("EMCL_MALFORMED", step, "not a JSON-RPC 2.0 object")
    if "params" in m and not isinstance(m["params"], (dict, list)):
        raise Reject("EMCL_MALFORMED", step, "params")
    if kind in ("request", "notification"):
        if not isinstance(m.get("method"), str) or "result" in m or "error" in m:
            raise Reject("EMCL_MALFORMED", step, "not a request")
        if (kind == "request") != ("id" in m):
            raise Reject("EMCL_MALFORMED", step, "id presence does not match typ")
        if kind == "request" and not valid_id(m["id"]):
            raise Reject("EMCL_MALFORMED", step, "id")
    else:  # response
        if "method" in m or ("result" in m) == ("error" in m) or "id" not in m:
            raise Reject("EMCL_MALFORMED", step, "not a response")
    return m


# ---------------------------------------------------------------- receiver

def receive(body, ctx, state, token=None, http_headers=None):
    """Request/notification verification, S1-S12. Returns (header, plaintext bytes).

    ctx:   receiver context (see vectors README). state: {"replay": set()}.
    """
    now = ctx["now"]
    role = ctx["role"]  # "gateway" | "tool"
    env, jh, payload, sig, si = parse_envelope(body, ctx["sig_algs"])
    h, segs, iv, ct, tag = parse_jwe(payload, ctx, {"emcl-request", "emcl-notification"}, "S2")
    e = h["emcl"]
    # S3 (token validation) is outside the core; ctx carries its result.
    # S4 context binding
    if e["tnt"] != ctx["tenant"]:
        raise Reject("EMCL_UNAUTHENTICATED", "S4", "tnt")
    if ctx.get("client_id") is not None and e["iss"] != ctx["client_id"]:
        raise Reject("EMCL_UNAUTHENTICATED", "S4", "iss")
    if ctx["check_aud"] and e["aud"] != ctx["aud"]:
        raise Reject("EMCL_WRONG_AUDIENCE", "S4", "aud")
    if jh["kid"] != e["skid"]:
        raise Reject("EMCL_UNAUTHENTICATED", "S4", "kid != skid")
    if ctx["token_profile"] == "bearer":  # HTTP profiles: the receiver saw the token
        if token is None or e.get("ath") != sha256_b64u(token.encode("ascii")):
            raise Reject("EMCL_UNAUTHENTICATED", "S4", "ath")
    elif ctx["token_profile"] == "none" and "ath" in e:  # stdio
        raise Reject("EMCL_UNAUTHENTICATED", "S4", "ath without token")
    # "relayed": a tool behind a gateway; the gateway checked ath
    # S5 key resolution
    key = next((k for k in ctx["sig_keys"] if k["tnt"] == e["tnt"] and k["kid"] == jh["kid"]), None)
    if (key is None or key["owner"] != e["iss"] or key["status"] not in ("active", "retiring")
            or not key["nbf"] <= now < key["exp"] or key["alg"] != jh["alg"]):
        raise Reject("EMCL_KEY_INVALID", "S5", "key")
    # S6 signature
    if not verify_sig(jh["alg"], key["jwk"], si, sig):
        raise Reject("EMCL_UNAUTHENTICATED", "S6", "signature")
    # S7 freshness
    if not (e["iat"] <= now + FRESH_SKEW and now - e["iat"] <= FRESH_AGE and e["exp"] > now
            and e["exp"] - e["iat"] <= min(FRESH_LIFETIME, ctx.get("max_lifetime", FRESH_LIFETIME))):
        raise Reject("EMCL_EXPIRED", "S7", "freshness")
    # S8 replay
    rk = (e["tnt"], e["iss"], e["jti"])
    if rk in state["replay"]:
        raise Reject("EMCL_REPLAY", "S8", "duplicate jti")
    state["replay"].add(rk)
    # S9 mode and routing
    tools = ctx["tools"]
    if role == "gateway":
        if "dst" in e:
            if e["dst"] not in tools:
                raise Reject("EMCL_UNKNOWN_DESTINATION", "S9", "dst")
            pinned = tools[e["dst"]]["mode"]
        elif len(tools) > 1:
            raise Reject("EMCL_UNKNOWN_DESTINATION", "S9", "dst required")
        else:
            pinned = next(iter(tools.values()))["mode"]
        if e["mode"] != pinned:
            raise Reject("EMCL_MODE_MISMATCH", "S9", "mode")
        if pinned == "e2e":
            want_kids = [tools[e["dst"]]["enc_kid"]]
        else:
            want_kids = [k["kid"] for k in ctx["enc_keys"]]
    else:
        if e["mode"] != "e2e":
            raise Reject("EMCL_MODE_MISMATCH", "S9", "tool requires e2e")
        if e["dst"] != ctx["self_id"]:
            raise Reject("EMCL_UNKNOWN_DESTINATION", "S9", "dst is not this tool")
        want_kids = [k["kid"] for k in ctx["enc_keys"]]
    if h["kid"] not in want_kids:
        raise Reject("EMCL_DECRYPT_FAILED", "S9", "JWE kid")
    if role == "gateway" and e["mode"] == "e2e":
        return h, None  # forwarded unchanged; the tool runs S10-S12
    # S10 decrypt
    priv = next((k["jwk"] for k in ctx["enc_keys"] if k["kid"] == h["kid"]), None)
    pt = decrypt(segs, iv, ct, tag, h, priv, "S10")
    # S11 payload
    kind = "request" if h["typ"] == "emcl-request" else "notification"
    m = parse_jsonrpc(pt, kind, "S11", MAX_ENVELOPE)
    # S12 mirror
    rpc = e["rpc"]
    if m["method"] != rpc["m"] or (kind == "request" and not same_id(m["id"], rpc["id"])):
        raise Reject("EMCL_HEADER_MISMATCH", "S12", "method/id")
    if ctx.get("profile") == "mcp":
        target = MCP_TARGET.get(m["method"])
        params = m.get("params") if isinstance(m.get("params"), dict) else {}
        if target is None:
            if "n" in rpc:
                raise Reject("EMCL_HEADER_MISMATCH", "S12", "n for a method without a target")
        elif params.get(target) != rpc.get("n") or not isinstance(params.get(target), str):
            raise Reject("EMCL_HEADER_MISMATCH", "S12", "n")
        pv = e.get("prof", {}).get("mcp", {}).get("pv")
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if pv is None or meta.get(MCP_PV_KEY) != pv:
            raise Reject("EMCL_HEADER_MISMATCH", "S12", "prof.mcp.pv")
        hh = {k.lower(): v for k, v in (http_headers or {}).items()}
        for name, val in (("mcp-protocol-version", pv), ("mcp-method", rpc["m"]), ("mcp-name", rpc.get("n"))):
            if name in hh and hh[name] != val:
                raise Reject("EMCL_HEADER_MISMATCH", "S12", name)
    return h, pt


# ---------------------------------------------------------------- agent

def agent_verify(body, actx, ex):
    """Response verification at the agent, A1-A9. ex is the mutable exchange state."""
    now = actx["now"]
    try:
        env, jh, payload, sig, si = parse_envelope(body, actx["sig_algs"])  # A1
    except Reject as r:
        raise Reject("RESPONSE_REJECTED", "A1", r.why)
    key = next((k for k in actx["responder_keys"] if k["kid"] == jh["kid"]), None)  # A2
    if key is None or key["alg"] != jh["alg"]:
        raise Reject("RESPONSE_REJECTED", "A2", "unknown responder key")
    if not verify_sig(jh["alg"], key["jwk"], si, sig):  # A3
        raise Reject("RESPONSE_REJECTED", "A3", "signature")
    try:
        h, segs, iv, ct, tag = parse_jwe(payload, actx, {"emcl-response"}, "A4")  # A4
    except Reject as r:
        raise Reject("RESPONSE_REJECTED", "A4", r.why)
    e = h["emcl"]
    if (jh["kid"] != e["skid"] or e["iss"] != ex["responder"] or e["aud"] != ex["agent"]
            or e["tnt"] != ex["tnt"] or e["mode"] != ex["mode"]):
        raise Reject("RESPONSE_REJECTED", "A4", "binding")
    if e["rjti"] != ex["jti"] or ex["closed"]:  # A5
        raise Reject("RESPONSE_REJECTED", "A5", "unknown or closed exchange")
    if e["rqh"] != ex["rqh"]:
        raise Reject("RESPONSE_REJECTED", "A5", "rqh")
    if e["seq"] != ex["next_seq"] or e["exp"] <= now:  # A6
        raise Reject("RESPONSE_REJECTED", "A6", "seq/exp")
    if h["kid"] != thumbprint(ex["rpk_priv"]):  # A7
        raise Reject("RESPONSE_REJECTED", "A7", "kid != thumbprint(rpk)")
    try:
        pt = decrypt(segs, iv, ct, tag, h, ex["rpk_priv"], "A7")
    except Reject:
        raise Reject("RESPONSE_REJECTED", "A7", "decrypt")
    rpc = e["rpc"]  # A8
    try:
        m = parse_jsonrpc(pt, "response" if e["fin"] else "notification", "A8", MAX_ENVELOPE)
    except Reject as r:
        raise Reject("RESPONSE_REJECTED", "A8", r.why)
    if not same_id(rpc["id"], ex["id"]):
        raise Reject("RESPONSE_REJECTED", "A8", "rpc.id")
    if e["fin"]:
        if not same_id(m["id"], ex["id"]) or rpc["k"] != ("result" if "result" in m else "error"):
            raise Reject("RESPONSE_REJECTED", "A8", "final response mismatch")
    elif m["method"] != rpc["m"]:
        raise Reject("RESPONSE_REJECTED", "A8", "notification method")
    ex["next_seq"] += 1  # A9
    if e["fin"]:
        ex["closed"] = True
    return h, pt
