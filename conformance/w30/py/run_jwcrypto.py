import json, sys, warnings
warnings.simplefilter("ignore")
from jwcrypto import jwk, jws, jwe
from jwcrypto.common import JWSEHeaderParameter, json_encode
import jwcrypto

data = json.load(open(sys.argv[1]))
P = JWSEHeaderParameter("EMCL claims", True, True, None)

out = []
for c in data["cases"]:
    r = {"id": c["id"]}
    try:
        key = jwk.JWK(**c["key"])
        reg = {k: P for k in c["crit"] if k != "b64"}
        if c["kind"] == "jws":
            o = jws.JWS(header_registry=reg)
            if c["algs"] is not None:
                o.allowed_algs = c["algs"]
            det = bytes.fromhex(c["detached"]) if c.get("detached") else None
            o.deserialize(c["token"])
            o.verify(key, detached_payload=det)
            got = det if det is not None else o.payload
        else:
            o = jwe.JWE(header_registry=reg)
            if c["algs"] is not None:
                o.allowed_algs = list(c["algs"]) + list(c["encs"] or [])
            o.deserialize(c["token"], key)
            got = o.plaintext
        if c.get("pt") is not None and got != bytes.fromhex(c["pt"]):
            r["result"] = "wrong-payload"
        else:
            r["result"] = "accept"
    except Exception as e:
        r["result"] = "reject"; r["err"] = f"{type(e).__name__}: {e}"[:200]
    out.append(r)

ref = data["ref"]; pay = bytes.fromhex(data["payload"])
emcl = {"v": "1.0", "iss": "https://agent.example/client", "tnt": "acme"}
prod = {}
def tryp(name, fn):
    try: prod[name] = fn()
    except Exception as e: prod[name] = {"error": f"{type(e).__name__}: {e}"[:200]}
def sign(h, key, detached=False):
    o = jws.JWS(pay, header_registry={"emcl": P})
    o.allowed_algs = [h["alg"]]
    o.add_signature(jwk.JWK(**key), None, json_encode(h))
    t = o.serialize(compact=True)
    if detached:
        t = t.split(".")[0] + ".." + t.rsplit(".", 1)[1]
    return t
tryp("jws-es256-crit", lambda: sign({"alg": "ES256", "typ": "emcl+jws", "crit": ["emcl"], "emcl": emcl}, ref["es_priv"]))
tryp("jws-ed25519", lambda: sign({"alg": "Ed25519"}, ref["ed_priv"]))
tryp("jws-rfc7797-detached", lambda: sign({"alg": "ES256", "b64": False, "crit": ["b64"]}, ref["es_priv"], True))
def enc(k):
    o = jwe.JWE(pay, json_encode({"alg": "ECDH-ES", "enc": "A256GCM", "crit": ["emcl"], "emcl": emcl}),
                header_registry={"emcl": P})
    o.allowed_algs = ["ECDH-ES", "A256GCM"]
    o.add_recipient(jwk.JWK(**ref[k]))
    return o.serialize(compact=True)
tryp("jwe-p256", lambda: enc("p256_enc_pub"))
tryp("jwe-x25519", lambda: enc("x_enc_pub"))
json.dump({"library": "jwcrypto", "version": jwcrypto.__version__ if hasattr(jwcrypto, "__version__") else "1.6.3",
           "language": "Python", "results": out, "produced": prod}, open(sys.argv[2], "w"), indent=0)
