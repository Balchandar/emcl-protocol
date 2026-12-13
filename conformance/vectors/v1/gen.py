"""Generate the EMCL v1.0 shared test vectors (vectors.json).

Deterministic: every key is derived from a fixed label, every IV and ephemeral
key from the case id, and ES256 uses RFC 6979 deterministic signing. Running
this twice gives byte-identical output.

All keys here are TEST KEYS, published on purpose. Production implementations
MUST NOT accept them (spec §11, design §9.2.6).

Usage: python3 gen.py [out.json]
"""
import copy, hashlib, json, struct, sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from emcl_ref import b64u, concat_kdf, sha256_b64u, thumbprint

N_P256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def seed(label):
    return hashlib.sha256(b"emcl-v1-test-vector:" + label.encode()).digest()


# ---------------------------------------------------------------- test keys

def p256_key(label):
    d = int.from_bytes(seed(label), "big") % (N_P256 - 1) + 1
    k = ec.derive_private_key(d, ec.SECP256R1())
    n = k.public_key().public_numbers()
    pub = {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32, "big")), "y": b64u(n.y.to_bytes(32, "big"))}
    return k, pub, dict(pub, d=b64u(d.to_bytes(32, "big")))


def x25519_key(label):
    k = x25519.X25519PrivateKey.from_private_bytes(seed(label))
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub = {"kty": "OKP", "crv": "X25519", "x": b64u(raw)}
    return k, pub, dict(pub, d=b64u(seed(label)))


def ed25519_key(label):
    k = ed25519.Ed25519PrivateKey.from_private_bytes(seed(label))
    raw = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub = {"kty": "OKP", "crv": "Ed25519", "x": b64u(raw)}
    return k, pub, dict(pub, d=b64u(seed(label)))


def ecdh_key(label, crv):
    return p256_key(label) if crv == "P-256" else x25519_key(label)


class Signer:
    def __init__(self, label, alg, kid=None):
        self.alg = alg
        self.key, self.pub, self.priv = (p256_key if alg == "ES256" else ed25519_key)(label)
        self.kid = kid or thumbprint_sig(self.pub)

    def sign(self, data):
        if self.alg == "ES256":
            r, s = decode_dss_signature(self.key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return self.key.sign(data)


def thumbprint_sig(jwk):
    if jwk["kty"] == "EC":
        m = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    else:
        m = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    return sha256_b64u(json.dumps(m, separators=(",", ":"), sort_keys=True).encode())


IAT = 1796899200
NOW = IAT + 5
TENANT = "acme-health"
AGENT = "https://agents.acme.example/triage-agent"
OTHER_AGENT = "https://agents.acme.example/billing-agent"
GW_AUD = "https://gw.example.com/t/acme-health/mcp"
TOOL_ID = "ehr-notes"
TOKEN = "vector-access-token-0001"
PV = "2026-07-28"
UNDERSTOOD_EXT = "org.example.vector-understood"

agent_es = Signer("agent-es256", "ES256")
agent_ed = Signer("agent-ed25519", "Ed25519")
agent_revoked = Signer("agent-revoked", "ES256")
agent_pending = Signer("agent-pending", "ES256")
agent_expired = Signer("agent-expired", "ES256")
billing = Signer("billing-agent", "ES256")
globex = Signer("globex-agent", "ES256")
unregistered = Signer("unregistered", "ES256")
gw_sig = Signer("gw-acme-health-sig", "ES256", kid="gw-acme-health-sig-2026-12")
tool_sig = Signer("tool-ehr-notes-sig", "ES256", kid="ehr-notes-sig-2026-12")

_, GW_ENC_P256, GW_ENC_P256_PRIV = p256_key("gw-acme-health-enc-p256")
_, GW_ENC_X, GW_ENC_X_PRIV = x25519_key("gw-acme-health-enc-x25519")
_, TOOL_ENC, TOOL_ENC_PRIV = p256_key("tool-ehr-notes-enc")
_, OLD_ENC, OLD_ENC_PRIV = p256_key("gw-acme-health-enc-retired")
GW_ENC_P256_KID = "gw-acme-health-enc-p256-2026-12"
GW_ENC_X_KID = "gw-acme-health-enc-x25519-2026-12"
TOOL_ENC_KID = "ehr-notes-enc-2026-12"


def reg(s, owner=AGENT, tnt=TENANT, status="active", nbf=IAT - 86400, exp=IAT + 86400 * 30, alg=None):
    return {"tnt": tnt, "kid": s.kid, "owner": owner, "alg": alg or s.alg, "status": status,
            "nbf": nbf, "exp": exp, "jwk": s.pub}


SIG_REGISTRY = [
    reg(agent_es), reg(agent_ed), reg(agent_revoked, status="revoked"), reg(agent_pending, status="pending"),
    reg(agent_expired, exp=IAT - 60), reg(billing, owner=OTHER_AGENT), reg(globex, tnt="globex"),
]
# The alg-mismatch vector (s5-alg-mismatch) sets JWS alg Ed25519 on agent_es's ES256 kid.

TOOLS = {"ehr-vitals": {"mode": "gateway"}, "ehr-labs": {"mode": "gateway"},
         TOOL_ID: {"mode": "e2e", "enc_kid": TOOL_ENC_KID}}

CONTEXTS = {
    "gateway": {
        "description": "Multi-tool gateway for tenant acme-health, MCP Streamable HTTP profile. "
                       "S3 has already validated the bearer token: client_id and tenant come from it.",
        "role": "gateway", "now": NOW, "tenant": TENANT, "client_id": AGENT, "aud": GW_AUD,
        "check_aud": True, "token_profile": "bearer", "profile": "mcp",
        "sig_algs": ["ES256", "Ed25519"], "curves": ["P-256", "X25519"], "majors": [1],
        "extensions": [UNDERSTOOD_EXT], "sig_keys": SIG_REGISTRY, "tools": TOOLS,
        "enc_keys": [{"kid": GW_ENC_P256_KID, "jwk": GW_ENC_P256_PRIV}, {"kid": GW_ENC_X_KID, "jwk": GW_ENC_X_PRIV}],
    },
    "tool": {
        "description": "End-to-end tool ehr-notes behind the gateway. It does not see the token "
                       "(the gateway checked ath) and does not check aud (the gateway did).",
        "role": "tool", "now": NOW, "tenant": TENANT, "client_id": None, "aud": GW_AUD, "self_id": TOOL_ID,
        "check_aud": False, "token_profile": "relayed", "profile": "mcp",
        "sig_algs": ["ES256", "Ed25519"], "curves": ["P-256", "X25519"], "majors": [1],
        "extensions": [UNDERSTOOD_EXT], "sig_keys": SIG_REGISTRY, "tools": {},
        "enc_keys": [{"kid": TOOL_ENC_KID, "jwk": TOOL_ENC_PRIV}],
    },
    "stdio": {
        "description": "stdio server ehr-notes acting as its own EMCL endpoint. No bearer token; "
                       "peer identity and tenant come from local configuration.",
        "role": "tool", "now": NOW, "tenant": TENANT, "client_id": AGENT, "aud": "urn:emcl:stdio:ehr-notes",
        "self_id": TOOL_ID, "check_aud": True, "token_profile": "none", "profile": "mcp",
        "sig_algs": ["ES256", "Ed25519"], "curves": ["P-256", "X25519"], "majors": [1],
        "extensions": [UNDERSTOOD_EXT], "sig_keys": SIG_REGISTRY, "tools": {},
        "enc_keys": [{"kid": TOOL_ENC_KID, "jwk": TOOL_ENC_PRIV}],
    },
}


# ---------------------------------------------------------------- builders

def dumps(o):
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False)


def jwe(case, plaintext, recip_pub, kid, typ, emcl, curve=None, hmod=None, hraw=None, tamper_tag=False,
        epk_override=None):
    """ECDH-ES + A256GCM compact JWE with a deterministic epk and IV."""
    curve = curve or recip_pub["crv"]
    ek, epk_pub, _ = ecdh_key("epk:" + case, curve)
    hdr = {"alg": "ECDH-ES", "enc": "A256GCM", "kid": kid, "epk": epk_pub, "typ": typ, "crit": ["emcl"],
           "emcl": emcl}
    if epk_override is not None:
        hdr["epk"] = epk_override
    if hmod:
        hmod(hdr)
    htxt = dumps(hdr)
    if hraw:
        htxt = hraw(htxt)
    h64 = b64u(htxt.encode())
    iv = seed("iv:" + case)[:12]
    try:
        if recip_pub["crv"] != curve:
            raise ValueError
        if curve == "P-256":
            peer = ec.EllipticCurvePublicNumbers(int.from_bytes(_d(recip_pub["x"]), "big"),
                                                 int.from_bytes(_d(recip_pub["y"]), "big"),
                                                 ec.SECP256R1()).public_key()
            z = ek.exchange(ec.ECDH(), peer)
        else:
            z = ek.exchange(x25519.X25519PublicKey.from_public_bytes(_d(recip_pub["x"])))
        cek = concat_kdf(z, apu=_d(hdr.get("apu", "")), apv=_d(hdr.get("apv", "")))
    except ValueError:
        cek = seed("garbage-cek:" + case)
    out = AESGCM(cek).encrypt(iv, plaintext, h64.encode())
    ct, tag = out[:-16], out[-16:]
    if tamper_tag:
        tag = bytes([tag[0] ^ 1]) + tag[1:]
    return f"{h64}..{b64u(iv)}.{b64u(ct)}.{b64u(tag)}"


def _d(s):
    import base64
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def envelope(signer, compact, jmod=None, jraw=None, emod=None, eraw=None, sign_as=None, alg=None):
    jh = {"alg": alg or signer.alg, "kid": signer.kid, "typ": "emcl+jws"}
    if jmod:
        jmod(jh)
    jtxt = dumps(jh)
    if jraw:
        jtxt = jraw(jtxt)
    p64 = b64u(jtxt.encode())
    pl64 = b64u(compact.encode())
    sig = (sign_as or signer).sign((p64 + "." + pl64).encode())
    env = {"protected": p64, "payload": pl64, "signature": b64u(sig)}
    if emod:
        emod(env)
    txt = dumps(env)
    if eraw:
        txt = eraw(txt)
    return txt


def jti(label):
    return b64u(seed("jti:" + label)[:16])


def mcp_call(id_=42, name="ehr.read_vitals", method="tools/call", pv=PV, extra=None):
    params = {"name": name, "arguments": {"patientRef": "pt-8812"},
              "_meta": {"io.modelcontextprotocol/protocolVersion": pv}}
    if method != "tools/call":
        params = {"_meta": {"io.modelcontextprotocol/protocolVersion": pv}}
    m = {"jsonrpc": "2.0", "id": id_, "method": method, "params": params}
    if extra:
        extra(m)
    return dumps(m).encode()


def req_emcl(case, signer=agent_es, mode="gateway", dst="ehr-vitals", rpk_curve="P-256", **over):
    e = {"v": "1.0", "iss": AGENT, "skid": signer.kid, "aud": GW_AUD, "tnt": TENANT, "jti": jti(case),
         "iat": IAT, "exp": IAT + 120, "mode": mode, "dst": dst,
         "rpc": {"m": "tools/call", "id": 42, "n": "ehr.read_vitals"},
         "rpk": ecdh_key("rpk:" + case, rpk_curve)[1], "ath": sha256_b64u(TOKEN.encode()),
         "prof": {"mcp": {"pv": PV}}}
    e.update(over)
    return {k: v for k, v in e.items() if v is not DELETE}


DELETE = object()

CASES = []


def case(cid, desc, context, steps, inputs=None, spec=None):
    CASES.append({"id": cid, "description": desc, "spec": spec, "context": context,
                  "inputs": inputs if inputs is not None else ({"token": TOKEN} if context == "gateway" else {}),
                  "steps": steps})


def accept(env, pt=None):
    s = {"envelope": env, "expect": {"result": "accept"}}
    if pt is not None:
        s["expect"]["plaintext"] = pt.decode()
    return s


def reject(env, code, step):
    return {"envelope": env, "expect": {"result": "reject", "error": code, "step": step}}


def request(cid, signer=agent_es, emcl=None, pt=None, recip=(GW_ENC_P256, GW_ENC_P256_KID), typ="emcl-request",
            jwe_kw=None, env_kw=None):
    emcl = emcl if emcl is not None else req_emcl(cid, signer)
    pt = pt if pt is not None else mcp_call()
    compact = jwe(cid, pt, recip[0], recip[1], typ, emcl, **(jwe_kw or {}))
    return envelope(signer, compact, **(env_kw or {})), pt


def R(cid, desc, code=None, step=None, context="gateway", spec=None, inputs=None, **kw):
    env, pt = request(cid, **kw)
    case(cid, desc, context, [accept(env, pt) if code is None else reject(env, code, step)], inputs, spec)
    return env, pt


# ================================================================ valid requests

canon_env, canon_pt = R("req-valid-es256-p256", "Canonical MCP tools/call: ES256 signer, P-256 recipient, gateway mode.",
                        spec="§3-§7")
R("req-valid-ed25519-x25519", "Ed25519 signer, X25519 recipient key and X25519 rpk.",
  signer=agent_ed, emcl=req_emcl("req-valid-ed25519-x25519", agent_ed, rpk_curve="X25519"),
  recip=(GW_ENC_X, GW_ENC_X_KID), spec="§9.1")
R("req-valid-string-id", "String JSON-RPC id mirrored as a string.",
  emcl=req_emcl("req-valid-string-id", rpc={"m": "tools/call", "id": "req-7", "n": "ehr.read_vitals"}),
  pt=mcp_call(id_="req-7"), spec="§5.3.11")
R("req-valid-notification", "emcl-notification: no rpc.id, no rpk; MCP notifications/cancelled has no target name.",
  emcl=req_emcl("req-valid-notification", rpc={"m": "notifications/cancelled"}, rpk=DELETE),
  pt=dumps({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": 41, "_meta": {"io.modelcontextprotocol/protocolVersion": PV}}}).encode(),
  typ="emcl-notification", spec="§4.2")
R("req-valid-minor-version", "v 1.7 is accepted by a 1.0 receiver; an unknown non-critical emcl member is ignored.",
  emcl=req_emcl("req-valid-minor-version", v="1.7", future_field={"a": 1}), spec="§5.2 v, §5.1")
R("req-valid-noncritical-ext", "Unknown extension not listed in xcrit is ignored.",
  emcl=req_emcl("req-valid-noncritical-ext", ext={"com.example.trace": {"t": "00-abc"}}), spec="§6")
R("req-valid-critical-understood", "Critical extension that the receiver understands.",
  emcl=req_emcl("req-valid-critical-understood", ext={UNDERSTOOD_EXT: True}, xcrit=[UNDERSTOOD_EXT]), spec="§6")
R("req-valid-apu-apv", "apu and apv present; they feed the Concat KDF.",
  jwe_kw={"hmod": lambda h: h.update(apu=b64u(b"agent"), apv=b64u(b"gateway"))}, spec="§3.2")
R("req-valid-resources-read", "resources/read mirrors params.uri as rpc.n.",
  emcl=req_emcl("req-valid-resources-read", rpc={"m": "resources/read", "id": 43, "n": "ehr://pt-8812/summary"}),
  pt=dumps({"jsonrpc": "2.0", "id": 43, "method": "resources/read",
            "params": {"uri": "ehr://pt-8812/summary", "_meta": {"io.modelcontextprotocol/protocolVersion": PV}}}).encode(),
  spec="§5.3.11")
R("req-valid-http-mirror-headers", "Optional MCP HTTP headers that equal the signed values.",
  inputs={"token": TOKEN, "http_headers": {"MCP-Protocol-Version": PV, "Mcp-Method": "tools/call",
                                           "Mcp-Name": "ehr.read_vitals"}}, spec="§7 S12")

# e2e: gateway forwards without decrypting; tool decrypts
e2e_emcl = req_emcl("req-valid-e2e", mode="e2e", dst=TOOL_ID)
e2e_env, e2e_pt = request("req-valid-e2e", emcl=e2e_emcl, recip=(TOOL_ENC, TOOL_ENC_KID))
case("req-valid-e2e-at-gateway", "End-to-end request at the gateway: S1-S9 pass, payload is not decrypted.",
     "gateway", [{"envelope": e2e_env, "expect": {"result": "accept", "forwarded": True}}], spec="§7.3")
case("req-valid-e2e-at-tool", "The same end-to-end envelope at the tool, which decrypts it.", "tool",
     [accept(e2e_env, e2e_pt)], spec="§7.3")

stdio_emcl = req_emcl("req-valid-stdio", mode="e2e", dst=TOOL_ID, aud="urn:emcl:stdio:ehr-notes", ath=DELETE)
R("req-valid-stdio", "stdio profile: no token, no ath, aud is the server's configured identifier.",
  context="stdio", emcl=stdio_emcl, recip=(TOOL_ENC, TOOL_ENC_KID), spec="§7, design §16.5")

# ================================================================ S1 envelope
G = "gateway"
R("s1-envelope-extra-member", "Unprotected header member present.", "EMCL_MALFORMED", "S1",
  env_kw={"emod": lambda e: e.update(header={"kid": "x"})}, spec="§3.1.1")
R("s1-envelope-duplicate-member", "Duplicate signature member in the envelope.", "EMCL_MALFORMED", "S1",
  env_kw={"eraw": lambda t: t[:-1] + ',"signature":"AAAA"}'}, spec="§2.3")
R("s1-base64url-padding", "Padding on the signature.", "EMCL_MALFORMED", "S1",
  env_kw={"emod": lambda e: e.update(signature=e["signature"] + "==")}, spec="§2.2")
R("s1-base64-std-alphabet", "Standard base64 alphabet (+ and /) in protected.", "EMCL_MALFORMED", "S1",
  env_kw={"emod": lambda e: e.update(protected=e["protected"][:-2] + "+/")}, spec="§2.2")
R("s1-line-break", "Envelope contains a line break inside a value.", "EMCL_MALFORMED", "S1",
  env_kw={"emod": lambda e: e.update(payload=e["payload"][:10] + "\n" + e["payload"][10:])}, spec="§3.1")
R("s1-jws-typ", "JWS typ is JOSE instead of emcl+jws.", "EMCL_MALFORMED", "S1",
  env_kw={"jmod": lambda h: h.update(typ="JOSE")}, spec="§3.3")
R("s1-jws-extra-jwk", "JWS header carries an embedded jwk.", "EMCL_MALFORMED", "S1",
  env_kw={"jmod": lambda h: h.update(jwk=agent_es.pub)}, spec="§3.3")
R("s1-jws-crit", "JWS header carries crit.", "EMCL_MALFORMED", "S1",
  env_kw={"jmod": lambda h: h.update(crit=["emcl"])}, spec="§3.3")
R("s1-jws-duplicate-alg", "Duplicate alg in the JWS header (second value none).", "EMCL_MALFORMED", "S1",
  env_kw={"jraw": lambda t: t[:-1] + ',"alg":"none"}'}, spec="§2.3")
R("s1-jws-alg-none", "alg none.", "EMCL_UNSUPPORTED_ALG", "S1", env_kw={"alg": "none"}, spec="§3.3")
R("s1-jws-alg-hs256", "alg HS256.", "EMCL_UNSUPPORTED_ALG", "S1", env_kw={"alg": "HS256"}, spec="§3.3")
R("s1-jws-alg-eddsa-legacy", "Legacy EdDSA identifier instead of Ed25519.", "EMCL_UNSUPPORTED_ALG", "S1",
  signer=agent_ed, emcl=req_emcl("s1-jws-alg-eddsa-legacy", agent_ed), env_kw={"alg": "EdDSA"}, spec="§3.3")
case("s1-v01-envelope", "A v0.1 message is rejected as an unsupported version.", G,
     [reject(dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params_encrypted": "AAAA",
                    "meta": {"keyId": "k1"}, "sig": "AAAA"}), "EMCL_UNSUPPORTED_VERSION", "S1")], spec="§3.1.6")
case("s1-not-json", "Body is not JSON.", G, [reject("not json", "EMCL_MALFORMED", "S1")], spec="§2.3")

# ================================================================ S2 header
def payload_override(cid, compact_fn, code, step, desc, spec):
    compact = jwe(cid, mcp_call(), GW_ENC_P256, GW_ENC_P256_KID, "emcl-request", req_emcl(cid))
    case(cid, desc, G, [reject(envelope(agent_es, compact_fn(compact)), code, step)], spec=spec)


payload_override("s2-jwe-four-segments", lambda c: c.rsplit(".", 1)[0], "EMCL_MALFORMED", "S2",
                 "JWE compact serialization with four segments.", "§3.2")
payload_override("s2-jwe-encrypted-key", lambda c: c.replace("..", ".AAAA.", 1), "EMCL_MALFORMED", "S2",
                 "Non-empty JWE encrypted key segment.", "§3.2")
payload_override("s2-jwe-short-iv", lambda c: ".".join(
    s if i != 2 else s[:12] for i, s in enumerate(c.split("."))), "EMCL_MALFORMED", "S2",
                 "IV that decodes to 9 bytes.", "§3.2")
R("s2-crit-missing", "crit absent.", "EMCL_MALFORMED", "S2", jwe_kw={"hmod": lambda h: h.pop("crit")}, spec="§3.4")
R("s2-crit-extra", "crit lists an additional name.", "EMCL_MALFORMED", "S2",
  jwe_kw={"hmod": lambda h: h.update(crit=["emcl", "exp"])}, spec="§3.4")
R("s2-crit-empty", "crit is an empty array.", "EMCL_MALFORMED", "S2",
  jwe_kw={"hmod": lambda h: h.update(crit=[])}, spec="§3.4")
R("s2-zip", "zip DEF present.", "EMCL_MALFORMED", "S2", jwe_kw={"hmod": lambda h: h.update(zip="DEF")}, spec="§3.4")
R("s2-jku", "jku present in the JWE header.", "EMCL_MALFORMED", "S2",
  jwe_kw={"hmod": lambda h: h.update(jku="https://attacker.example/jwks")}, spec="§3.4")
R("s2-duplicate-emcl", "Duplicate emcl member in the JWE header.", "EMCL_MALFORMED", "S2",
  jwe_kw={"hraw": lambda t: t[:-1] + ',"emcl":{}}'}, spec="§2.3")
R("s2-enc-a128gcm", "enc A128GCM.", "EMCL_UNSUPPORTED_ALG", "S2",
  jwe_kw={"hmod": lambda h: h.update(enc="A128GCM")}, spec="§3.4")
R("s2-alg-ecdh-es-kw", "alg ECDH-ES+A256KW.", "EMCL_UNSUPPORTED_ALG", "S2",
  jwe_kw={"hmod": lambda h: h.update(alg="ECDH-ES+A256KW")}, spec="§3.4")
R("s2-epk-curve-p384", "epk on P-384.", "EMCL_UNSUPPORTED_ALG", "S2",
  jwe_kw={"hmod": lambda h: h["epk"].update(crv="P-384")}, spec="§3.5")
R("s2-epk-private", "epk includes the private scalar d.", "EMCL_MALFORMED", "S2",
  jwe_kw={"hmod": lambda h: h["epk"].update(d=b64u(b"\x01" * 32))}, spec="§3.5")
R("s2-typ-response", "A response typ sent to a request receiver.", "EMCL_MALFORMED", "S2", typ="emcl-response",
  spec="§4.1")
R("s2-v-syntax", "v is 1 (no minor).", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-v-syntax", v="1"), spec="§5.3.1")
R("s2-v-leading-zero", "v is 01.0.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-v-leading-zero", v="01.0"),
  spec="§5.3.1")
R("s2-v-trailing-newline", "v is \"1.0\\n\"; syntax checks match the whole string.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-v-trailing-newline", v="1.0\n"), spec="§2.5")
R("s2-tnt-trailing-newline", "tnt with a trailing newline.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-tnt-trailing-newline", tnt=TENANT + "\n"), spec="§2.5")
R("s2-epk-crv-array", "epk crv is an array, not a string.", "EMCL_MALFORMED", "S2",
  jwe_kw={"hmod": lambda h: h["epk"].update(crv=[])}, spec="§3.5")
R("s2-v-major-2", "v 2.0 at a 1.x receiver.", "EMCL_UNSUPPORTED_VERSION", "S2",
  emcl=req_emcl("s2-v-major-2", v="2.0"), spec="§5.3.1")
R("s2-missing-tnt", "tnt absent.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-missing-tnt", tnt=DELETE),
  spec="§5.3.5")
R("s2-tnt-syntax", "tnt contains a slash.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-tnt-syntax", tnt="acme/health"),
  spec="§5.3.5")
R("s2-jti-length", "jti of 16 characters.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-jti-length", jti="AAAAAAAAAAAAAAAA"),
  spec="§5.3.6")
R("s2-iat-string", "iat is a string.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-iat-string", iat=str(IAT)),
  spec="§5.3.7")
R("s2-iat-fraction", "iat has a fractional part.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-iat-fraction", iat=IAT + 0.5), spec="§5.3.7")
R("s2-exp-before-iat", "exp equals iat.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-exp-before-iat", exp=IAT),
  spec="§5.3.7")
R("s2-mode-unknown", "mode is direct.", "EMCL_MALFORMED", "S2", emcl=req_emcl("s2-mode-unknown", mode="direct"),
  spec="§5.3.8")
R("s2-e2e-without-dst", "mode e2e without dst.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-e2e-without-dst", mode="e2e", dst=DELETE), spec="§5.3.9")
R("s2-request-without-rpk", "emcl-request without rpk.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-request-without-rpk", rpk=DELETE), spec="§5.3.12")
R("s2-notification-with-rpk", "emcl-notification carrying rpk.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-notification-with-rpk", rpc={"m": "notifications/cancelled"}), typ="emcl-notification",
  spec="§5.3.12")
R("s2-notification-with-id", "emcl-notification with rpc.id.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-notification-with-id", rpk=DELETE), typ="emcl-notification", spec="§5.3.11")
R("s2-rpc-id-null", "rpc.id is null.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-rpc-id-null", rpc={"m": "tools/call", "id": None, "n": "ehr.read_vitals"}), spec="§5.3.11")
R("s2-rpc-extra-member", "rpc has an unknown member.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-rpc-extra-member", rpc={"m": "tools/call", "id": 42, "n": "ehr.read_vitals", "args": {}}),
  spec="§5.3.11")
R("s2-response-field-in-request", "A request carries rqh.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-response-field-in-request", rqh=sha256_b64u(b"x")), spec="§5.1")
R("s2-rpk-private", "rpk includes d.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-rpk-private", rpk=ecdh_key("rpk:s2-rpk-private", "P-256")[2]), spec="§5.3.12")
_bad_rpk = dict(ecdh_key("rpk:s2-rpk-off-curve", "P-256")[1])
_bad_rpk["y"] = b64u((int.from_bytes(_d(_bad_rpk["y"]), "big") ^ 1).to_bytes(32, "big"))
R("s2-rpk-off-curve", "rpk is not a point on P-256.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-rpk-off-curve", rpk=_bad_rpk), spec="§5.3.12")
R("s2-ath-length", "ath decodes to 16 bytes.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-ath-length", ath=b64u(b"\x00" * 16)), spec="§5.3.13")
R("s2-prof-mcp-extra", "prof.mcp has an unknown member.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-prof-mcp-extra", prof={"mcp": {"pv": PV, "x": 1}}), spec="§5.3.14")
R("s2-xcrit-unknown", "xcrit names an extension the receiver does not understand.", "EMCL_UNSUPPORTED_EXTENSION", "S2",
  emcl=req_emcl("s2-xcrit-unknown", ext={"com.example.unknown": 1}, xcrit=["com.example.unknown"]), spec="§6")
R("s2-xcrit-not-in-ext", "xcrit names an extension absent from ext.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-xcrit-not-in-ext", ext={}, xcrit=["com.example.unknown"]), spec="§6")
R("s2-xcrit-empty", "xcrit is an empty array.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-xcrit-empty", ext={"com.example.trace": 1}, xcrit=[]), spec="§6")
R("s2-ext-bad-name", "ext member name is neither a short name nor reverse-DNS.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-ext-bad-name", ext={"Trace!": 1}), spec="§6")
R("s2-header-too-large", "Decoded JWE protected header over 8 KiB.", "EMCL_MALFORMED", "S2",
  emcl=req_emcl("s2-header-too-large", ext={"com.example.pad": "A" * 8300}), spec="§3.1.5")

# ================================================================ S4 binding
R("s4-tnt-mismatch", "tnt differs from the token tenant.", "EMCL_UNAUTHENTICATED", "S4",
  emcl=req_emcl("s4-tnt-mismatch", tnt="globex"), spec="§7 S4")
R("s4-iss-mismatch", "iss differs from the token client_id.", "EMCL_UNAUTHENTICATED", "S4",
  emcl=req_emcl("s4-iss-mismatch", iss=OTHER_AGENT), spec="§7 S4")
R("s4-aud-mismatch", "aud names another tenant's resource.", "EMCL_WRONG_AUDIENCE", "S4",
  emcl=req_emcl("s4-aud-mismatch", aud="https://gw.example.com/t/globex/mcp"), spec="§7 S4")
R("s4-aud-not-normalised", "aud differs only by a trailing slash; comparison is exact.", "EMCL_WRONG_AUDIENCE", "S4",
  emcl=req_emcl("s4-aud-not-normalised", aud=GW_AUD + "/"), spec="§2.4")
R("s4-skid-mismatch", "emcl.skid differs from the JWS kid.", "EMCL_UNAUTHENTICATED", "S4",
  emcl=req_emcl("s4-skid-mismatch", skid=agent_ed.kid), spec="§7 S4")
R("s4-ath-mismatch", "ath is the hash of another token.", "EMCL_UNAUTHENTICATED", "S4",
  emcl=req_emcl("s4-ath-mismatch", ath=sha256_b64u(b"another-token")), spec="§5.3.13")
R("s4-ath-missing", "ath absent although a bearer token was sent.", "EMCL_UNAUTHENTICATED", "S4",
  emcl=req_emcl("s4-ath-missing", ath=DELETE), spec="§5.3.13")
R("s4-stdio-ath-present", "stdio request carrying ath.", "EMCL_UNAUTHENTICATED", "S4", context="stdio",
  emcl=req_emcl("s4-stdio-ath-present", mode="e2e", dst=TOOL_ID, aud="urn:emcl:stdio:ehr-notes"),
  recip=(TOOL_ENC, TOOL_ENC_KID), spec="§5.3.13")

# ================================================================ S5 key
R("s5-unknown-kid", "Signing key not registered.", "EMCL_KEY_INVALID", "S5", signer=unregistered,
  emcl=req_emcl("s5-unknown-kid", unregistered), spec="§7 S5")
R("s5-revoked", "Signing key revoked.", "EMCL_KEY_INVALID", "S5", signer=agent_revoked,
  emcl=req_emcl("s5-revoked", agent_revoked), spec="§7 S5")
R("s5-pending", "Signing key pending.", "EMCL_KEY_INVALID", "S5", signer=agent_pending,
  emcl=req_emcl("s5-pending", agent_pending), spec="§7 S5")
R("s5-expired-key", "Signing key past its validity.", "EMCL_KEY_INVALID", "S5", signer=agent_expired,
  emcl=req_emcl("s5-expired-key", agent_expired), spec="§7 S5")
R("s5-owner-mismatch", "Key registered to another agent in the same tenant.", "EMCL_KEY_INVALID", "S5", signer=billing,
  emcl=req_emcl("s5-owner-mismatch", billing), spec="§7 S5")
R("s5-other-tenant-key", "Key registered only in tenant globex.", "EMCL_KEY_INVALID", "S5", signer=globex,
  emcl=req_emcl("s5-other-tenant-key", globex), spec="§7 S5")
R("s5-alg-mismatch", "ES256 key used with alg Ed25519.", "EMCL_KEY_INVALID", "S5", env_kw={"alg": "Ed25519"},
  spec="§7 S5")

# ================================================================ S6 signature
R("s6-bad-signature", "Signature by another key under the registered kid.", "EMCL_UNAUTHENTICATED", "S6",
  env_kw={"sign_as": unregistered}, spec="§7 S6")
def _flip_payload(p64):
    segs = _d(p64).decode().split(".")
    c = segs[3]
    segs[3] = ("B" if c[0] == "A" else "A") + c[1:]
    return b64u(".".join(segs).encode())


R("s6-payload-changed", "One ciphertext character changed after signing.", "EMCL_UNAUTHENTICATED", "S6",
  env_kw={"emod": lambda e: e.update(payload=_flip_payload(e["payload"]))}, spec="§7 S6")
def _der(e):
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    s = _d(e["signature"])
    return encode_dss_signature(int.from_bytes(s[:32], "big"), int.from_bytes(s[32:], "big"))


R("s6-der-signature", "ES256 signature in DER instead of R||S.", "EMCL_UNAUTHENTICATED", "S6",
  env_kw={"emod": lambda e: e.update(signature=b64u(_der(e)))}, spec="§9.2")

# ================================================================ S7 freshness
R("s7-expired", "exp in the past.", "EMCL_EXPIRED", "S7",
  emcl=req_emcl("s7-expired", iat=NOW - 100, exp=NOW - 1), spec="§7 S7")
R("s7-exp-equals-now", "exp equal to now.", "EMCL_EXPIRED", "S7",
  emcl=req_emcl("s7-exp-equals-now", iat=NOW - 60, exp=NOW), spec="§7 S7")
R("s7-future-iat", "iat 31 s in the future.", "EMCL_EXPIRED", "S7",
  emcl=req_emcl("s7-future-iat", iat=NOW + 31, exp=NOW + 150), spec="§7 S7")
R("s7-future-iat-at-limit", "iat exactly 30 s in the future is accepted.", None, None,
  emcl=req_emcl("s7-future-iat-at-limit", iat=NOW + 30, exp=NOW + 150), spec="§7 S7")
R("s7-too-old", "iat 121 s ago.", "EMCL_EXPIRED", "S7",
  emcl=req_emcl("s7-too-old", iat=NOW - 121, exp=NOW + 100), spec="§7 S7")
R("s7-age-at-limit", "iat exactly 120 s ago is accepted.", None, None,
  emcl=req_emcl("s7-age-at-limit", iat=NOW - 120, exp=NOW + 100), spec="§7 S7")
R("s7-lifetime", "exp - iat is 301 s.", "EMCL_EXPIRED", "S7",
  emcl=req_emcl("s7-lifetime", iat=NOW - 1, exp=NOW + 300), spec="§7 S7")

# ================================================================ S8 replay
case("s8-replay", "The canonical envelope sent twice: second copy is a replay.", G,
     [accept(canon_env, canon_pt), reject(canon_env, "EMCL_REPLAY", "S8")], spec="§7 S8")
_r1, _p1 = request("s8-same-jti-other-agent-a", emcl=req_emcl("s8-same-jti-other-agent-a", jti=jti("shared")))
case("s8-new-jti-not-replay", "Two different envelopes with different jti are both accepted.", G,
     [accept(_r1, _p1), accept(*request("s8-new-jti-not-replay"))], spec="§7 S8")

# ================================================================ S9 routing
R("s9-unknown-dst", "dst not in the tenant's tool registry.", "EMCL_UNKNOWN_DESTINATION", "S9",
  emcl=req_emcl("s9-unknown-dst", dst="ehr-billing"), spec="§7 S9")
R("s9-missing-dst-multi-tool", "No dst at a gateway that fronts several tools.", "EMCL_UNKNOWN_DESTINATION", "S9",
  emcl=req_emcl("s9-missing-dst-multi-tool", dst=DELETE), spec="§5.3.9")
R("s9-mode-mismatch", "mode gateway for a tool pinned to e2e.", "EMCL_MODE_MISMATCH", "S9",
  emcl=req_emcl("s9-mode-mismatch", dst=TOOL_ID), spec="§5.3.8")
R("s9-e2e-to-gateway-tool", "mode e2e for a tool pinned to gateway mode.", "EMCL_MODE_MISMATCH", "S9",
  emcl=req_emcl("s9-e2e-to-gateway-tool", mode="e2e", dst="ehr-vitals"), spec="§5.3.8")
R("s9-jwe-kid-unknown", "JWE kid is a retired encryption key.", "EMCL_DECRYPT_FAILED", "S9",
  recip=(OLD_ENC, "gw-acme-health-enc-2026-10"), spec="§7 S9")
R("s9-e2e-encrypted-to-gateway", "e2e request encrypted to the gateway key instead of the tool's.",
  "EMCL_DECRYPT_FAILED", "S9", emcl=req_emcl("s9-e2e-encrypted-to-gateway", mode="e2e", dst=TOOL_ID), spec="§7 S9")
R("s9-tool-wrong-dst", "Tool receives an e2e envelope addressed to another tool.", "EMCL_UNKNOWN_DESTINATION", "S9",
  context="tool", emcl=req_emcl("s9-tool-wrong-dst", mode="e2e", dst="ehr-labs"), recip=(TOOL_ENC, TOOL_ENC_KID),
  spec="§7.3")

# ================================================================ S10 decryption (all validly signed)
R("s10-tag-tampered", "GCM tag altered before signing.", "EMCL_DECRYPT_FAILED", "S10",
  jwe_kw={"tamper_tag": True}, spec="§7 S10")
_inv = dict(ecdh_key("epk:s10-invalid-curve-epk", "P-256")[1])
_inv["y"] = b64u((int.from_bytes(_d(_inv["y"]), "big") ^ 1).to_bytes(32, "big"))
R("s10-invalid-curve-epk", "epk is not on P-256.", "EMCL_DECRYPT_FAILED", "S10",
  jwe_kw={"epk_override": _inv}, spec="§9.3")
R("s10-x25519-low-order-epk", "X25519 epk with u = 0 (all-zero shared secret).", "EMCL_DECRYPT_FAILED", "S10",
  recip=(GW_ENC_X, GW_ENC_X_KID), jwe_kw={"epk_override": {"kty": "OKP", "crv": "X25519", "x": b64u(bytes(32))}},
  spec="§9.3")
R("s10-epk-curve-mismatch", "X25519 epk for a P-256 recipient key.", "EMCL_DECRYPT_FAILED", "S10",
  jwe_kw={"curve": "X25519"}, spec="§9.3")

# ================================================================ S11 payload
R("s11-batch", "Plaintext is a JSON-RPC batch.", "EMCL_MALFORMED", "S11",
  pt=b"[" + mcp_call() + b"]", spec="§4.3")
R("s11-jsonrpc-1", "jsonrpc is 1.0.", "EMCL_MALFORMED", "S11",
  pt=mcp_call(extra=lambda m: m.update(jsonrpc="1.0")), spec="§4.3")
R("s11-bom", "Plaintext starts with a UTF-8 BOM.", "EMCL_MALFORMED", "S11", pt=b"\xef\xbb\xbf" + mcp_call(),
  spec="§4.3")
R("s11-duplicate-member", "Plaintext has a duplicate method member.", "EMCL_MALFORMED", "S11",
  pt=mcp_call()[:-1] + b',"method":"tools/list"}', spec="§4.3")
R("s11-request-without-id", "emcl-request whose plaintext has no id.", "EMCL_MALFORMED", "S11",
  pt=mcp_call(extra=lambda m: m.pop("id")), spec="§4.3")
R("s11-fractional-id", "Plaintext id 42.5.", "EMCL_MALFORMED", "S11", pt=mcp_call(id_=42.5), spec="§4.3")

# ================================================================ S12 mirror
R("s12-method-mismatch", "Plaintext method differs from rpc.m.", "EMCL_HEADER_MISMATCH", "S12",
  pt=mcp_call(extra=lambda m: m.update(method="tools/list")), spec="§7 S12")
R("s12-id-type-mismatch", "rpc.id 42 but plaintext id \"42\".", "EMCL_HEADER_MISMATCH", "S12", pt=mcp_call(id_="42"),
  spec="§5.3.11")
R("s12-name-mismatch", "params.name differs from rpc.n.", "EMCL_HEADER_MISMATCH", "S12",
  pt=mcp_call(name="ehr.write_orders"), spec="§7 S12")
R("s12-name-missing-in-header", "tools/call without rpc.n.", "EMCL_HEADER_MISMATCH", "S12",
  emcl=req_emcl("s12-name-missing-in-header", rpc={"m": "tools/call", "id": 42}), spec="§5.3.11")
R("s12-pv-mismatch", "prof.mcp.pv differs from the plaintext protocol version.", "EMCL_HEADER_MISMATCH", "S12",
  pt=mcp_call(pv="2025-11-25"), spec="§5.3.14")
R("s12-prof-missing", "MCP profile request without prof.", "EMCL_HEADER_MISMATCH", "S12",
  emcl=req_emcl("s12-prof-missing", prof=DELETE), spec="§5.3.14")
R("s12-http-header-mismatch", "Mcp-Name header differs from rpc.n.", "EMCL_HEADER_MISMATCH", "S12",
  inputs={"token": TOKEN, "http_headers": {"Mcp-Name": "ehr.write_orders"}}, spec="§7 S12")

# ================================================================ responses (agent side)
canon_emcl = json.loads(_d(_d(json.loads(canon_env)["payload"]).decode().split(".")[0]))["emcl"]
CANON_RPK_PRIV = ecdh_key("rpk:req-valid-es256-p256", "P-256")[2]
CANON_RQH = sha256_b64u((json.loads(canon_env)["protected"] + "." + json.loads(canon_env)["payload"]).encode())

E2E_RPK_PRIV = ecdh_key("rpk:req-valid-e2e", "P-256")[2]
E2E_RQH = sha256_b64u((json.loads(e2e_env)["protected"] + "." + json.loads(e2e_env)["payload"]).encode())

CONTEXTS["agent-gateway"] = {
    "description": "The agent that sent req-valid-es256-p256, waiting for the gateway's responses.",
    "role": "agent", "now": NOW + 1, "sig_algs": ["ES256", "Ed25519"], "curves": ["P-256", "X25519"],
    "majors": [1], "extensions": [UNDERSTOOD_EXT],
    "responder_keys": [{"kid": gw_sig.kid, "alg": "ES256", "jwk": gw_sig.pub}],
    "exchange": {"jti": canon_emcl["jti"], "rqh": CANON_RQH, "id": 42, "rpk_priv": CANON_RPK_PRIV,
                 "responder": GW_AUD, "agent": AGENT, "tnt": TENANT, "mode": "gateway",
                 "next_seq": 0, "closed": False},
}
CONTEXTS["agent-e2e"] = {
    "description": "The agent that sent req-valid-e2e, waiting for the tool's responses.",
    "role": "agent", "now": NOW + 1, "sig_algs": ["ES256", "Ed25519"], "curves": ["P-256", "X25519"],
    "majors": [1], "extensions": [UNDERSTOOD_EXT],
    "responder_keys": [{"kid": tool_sig.kid, "alg": "ES256", "jwk": tool_sig.pub}],
    "exchange": {"jti": e2e_emcl["jti"], "rqh": E2E_RQH, "id": 42, "rpk_priv": E2E_RPK_PRIV,
                 "responder": TOOL_ID, "agent": AGENT, "tnt": TENANT, "mode": "e2e",
                 "next_seq": 0, "closed": False},
}

RESULT_PT = dumps({"jsonrpc": "2.0", "id": 42, "result": {"resultType": "complete", "content": [
    {"type": "text", "text": "BP 120/80, HR 72"}], "isError": False}}).encode()
PROGRESS_PT = dumps({"jsonrpc": "2.0", "method": "notifications/progress",
                     "params": {"progressToken": "p1", "progress": 50, "total": 100}}).encode()
FORBIDDEN_PT = dumps({"jsonrpc": "2.0", "id": 42, "error": {"code": -33050, "message": "Forbidden",
                                                              "data": {"emcl": {"code": "EMCL_FORBIDDEN", "v": "1.0"}}}}).encode()


def resp_emcl(cid, seq=0, fin=True, rpc=None, ctxname="agent-gateway", **over):
    ex = CONTEXTS[ctxname]["exchange"]
    e = {"v": "1.0", "iss": ex["responder"], "skid": (gw_sig if ctxname == "agent-gateway" else tool_sig).kid,
         "aud": AGENT, "tnt": TENANT, "jti": jti(cid), "iat": NOW, "exp": NOW + 300, "mode": ex["mode"],
         "rjti": ex["jti"], "rqh": ex["rqh"], "seq": seq, "fin": fin, "rpc": rpc or {"k": "result", "id": 42}}
    for k, v in over.items():
        if v is DELETE:
            e.pop(k, None)
        else:
            e[k] = v
    return e


def response(cid, emcl=None, pt=RESULT_PT, signer=gw_sig, ctxname="agent-gateway", kid=None, jwe_kw=None,
             env_kw=None):
    ex = CONTEXTS[ctxname]["exchange"]
    rpk_pub = {k: v for k, v in ex["rpk_priv"].items() if k != "d"}
    emcl = emcl or resp_emcl(cid, ctxname=ctxname)
    compact = jwe(cid, pt, rpk_pub, kid or thumbprint(rpk_pub), "emcl-response", emcl, **(jwe_kw or {}))
    return envelope(signer, compact, **(env_kw or {}))


def A(cid, desc, step=None, ctxname="agent-gateway", spec=None, **kw):
    env = response(cid, ctxname=ctxname, **kw)
    pt = kw.get("pt", RESULT_PT)
    s = accept(env, pt) if step is None else {"envelope": env, "expect": {"result": "reject", "step": step}}
    case(cid, desc, ctxname, [s], {}, spec)


A("resp-valid-single", "Single final result: seq 0, fin true.", spec="§8")
A("resp-valid-e2e", "End-to-end response signed by the tool.", ctxname="agent-e2e", signer=tool_sig, spec="§8")
A("resp-valid-sealed-error", "Sealed EMCL_FORBIDDEN error (post-authentication).",
  emcl=resp_emcl("resp-valid-sealed-error", rpc={"k": "error", "id": 42}), pt=FORBIDDEN_PT, spec="§10.2")
case("resp-valid-stream", "notifications/progress at seq 0, then the final result at seq 1.", "agent-gateway", [
    accept(response("resp-valid-stream-0", emcl=resp_emcl("resp-valid-stream-0", seq=0, fin=False,
                                                          rpc={"k": "notification", "id": 42,
                                                               "m": "notifications/progress"}), pt=PROGRESS_PT),
           PROGRESS_PT),
    accept(response("resp-valid-stream-1", emcl=resp_emcl("resp-valid-stream-1", seq=1)), RESULT_PT)], {}, "§8.3")
_final = response("resp-after-fin-0")
case("resp-after-fin", "A second final response after the exchange closed.", "agent-gateway", [
    accept(_final, RESULT_PT),
    {"envelope": response("resp-after-fin-1", emcl=resp_emcl("resp-after-fin-1", seq=1)),
     "expect": {"result": "reject", "step": "A5"}}], {}, "§8.3")
case("resp-replayed", "The same final response delivered twice.", "agent-gateway", [
    accept(_final, RESULT_PT), {"envelope": _final, "expect": {"result": "reject", "step": "A5"}}], {}, "§8.3")
A("resp-seq-gap", "First message has seq 1.", "A6", emcl=resp_emcl("resp-seq-gap", seq=1), spec="§8.3")
A("resp-expired", "Response exp in the past.", "A6", emcl=resp_emcl("resp-expired", iat=NOW - 200, exp=NOW - 10),
  spec="§8.3")
A("resp-lifetime", "Response exp - iat is 301 s.", "A4", emcl=resp_emcl("resp-lifetime", exp=NOW + 301), spec="§5.4.6")
A("resp-wrong-rqh", "rqh of a different request.", "A5", emcl=resp_emcl("resp-wrong-rqh", rqh=sha256_b64u(b"other")),
  spec="§8.2")
A("resp-unknown-rjti", "rjti of no outstanding request.", "A5",
  emcl=resp_emcl("resp-unknown-rjti", rjti=jti("nobody")), spec="§8.2")
A("resp-wrong-aud", "aud is another agent.", "A4", emcl=resp_emcl("resp-wrong-aud", aud=OTHER_AGENT), spec="§8.2")
A("resp-wrong-iss", "iss is not the expected responder.", "A4",
  emcl=resp_emcl("resp-wrong-iss", iss="https://gw.example.com/t/globex/mcp"), spec="§8.2")
A("resp-signed-by-agent-key", "Response signed with a key that is not the responder's.", "A2", signer=agent_es,
  emcl=resp_emcl("resp-signed-by-agent-key", skid=agent_es.kid), spec="§8.2")
A("resp-e2e-signed-by-gateway", "e2e response signed by the gateway instead of the tool.", "A2",
  ctxname="agent-e2e", signer=gw_sig, emcl=resp_emcl("resp-e2e-signed-by-gateway", ctxname="agent-e2e",
                                                     skid=gw_sig.kid), spec="§8.2")
A("resp-kid-not-thumbprint", "JWE kid is not the thumbprint of rpk.", "A7", kid="gw-acme-health-enc-p256-2026-12",
  spec="§8.1")
A("resp-id-mismatch", "Final response for JSON-RPC id 43.", "A8",
  pt=dumps({"jsonrpc": "2.0", "id": 43, "result": {}}).encode(),
  emcl=resp_emcl("resp-id-mismatch", rpc={"k": "result", "id": 43}), spec="§8.2")
A("resp-kind-mismatch", "rpc.k result but plaintext is an error.", "A8", pt=FORBIDDEN_PT, spec="§8.2")
A("resp-fin-false-on-response", "rpc.k notification with fin true is malformed.", "A4",
  emcl=resp_emcl("resp-fin-false-on-response", rpc={"k": "notification", "id": 42, "m": "notifications/progress"}),
  spec="§8.1")
A("resp-request-field", "Response carries rpk.", "A4",
  emcl=resp_emcl("resp-request-field", rpk=ecdh_key("x", "P-256")[1]), spec="§5.1")


# ---------------------------------------------------------------- output

def main(out):
    keys = {
        "agent-es256": {"kid": agent_es.kid, "owner": AGENT, "private_jwk": agent_es.priv},
        "agent-ed25519": {"kid": agent_ed.kid, "owner": AGENT, "private_jwk": agent_ed.priv},
        "gateway-signing": {"kid": gw_sig.kid, "private_jwk": gw_sig.priv},
        "tool-signing": {"kid": tool_sig.kid, "private_jwk": tool_sig.priv},
        "gateway-enc-p256": {"kid": GW_ENC_P256_KID, "private_jwk": GW_ENC_P256_PRIV},
        "gateway-enc-x25519": {"kid": GW_ENC_X_KID, "private_jwk": GW_ENC_X_PRIV},
        "tool-enc-p256": {"kid": TOOL_ENC_KID, "private_jwk": TOOL_ENC_PRIV},
    }
    doc = {
        "title": "EMCL v1.0 shared test vectors",
        "spec": "spec/EMCL-v1.0.md",
        "generator": "conformance/vectors/v1/gen.py",
        "warning": "TEST KEYS ONLY. Every private key in this file is public. Never accept them in production.",
        "token": TOKEN,
        "keys": keys,
        "contexts": CONTEXTS,
        "cases": CASES,
    }
    with open(out, "w") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"{len(CASES)} cases -> {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "vectors.json")
