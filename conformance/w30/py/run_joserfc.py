import json, sys, traceback, warnings
warnings.simplefilter("ignore")
from joserfc import jws, jwe
from joserfc.jwk import import_key
from joserfc.jws import JWSRegistry
from joserfc.jwe import JWERegistry
from joserfc.registry import HeaderParameter
import joserfc

data = json.load(open(sys.argv[1]))
EMCL_PARAM = HeaderParameter("EMCL claims", lambda v: None)

def registry_jws(c):
    hr = {k: EMCL_PARAM for k in c["crit"] if k != "b64"}
    return JWSRegistry(header_registry=hr, algorithms=c["algs"])

def registry_jwe(c):
    hr = {k: EMCL_PARAM for k in c["crit"]}
    algs = None
    if c["algs"] is not None:
        algs = list(c["algs"]) + list(c["encs"] or [])
    return JWERegistry(header_registry=hr, algorithms=algs)

out = []
for c in data["cases"]:
    r = {"id": c["id"]}
    try:
        key = import_key(c["key"])
        if c["kind"] == "jws":
            det = bytes.fromhex(c["detached"]) if c.get("detached") else None
            obj = jws.deserialize_compact(c["token"], key, registry=registry_jws(c), payload=det)
            got = obj.payload
        else:
            obj = jwe.decrypt_compact(c["token"], key, registry=registry_jwe(c))
            got = obj.plaintext
        if c.get("pt") is not None and got != bytes.fromhex(c["pt"]):
            r["result"] = "wrong-payload"
        else:
            r["result"] = "accept"
    except Exception as e:
        r["result"] = "reject"; r["err"] = f"{type(e).__name__}: {e}"[:200]
    out.append(r)

# produce side
ref = data["ref"]; pay = bytes.fromhex(data["payload"])
prod = {}
def tryp(name, fn):
    try: prod[name] = fn()
    except Exception as e: prod[name] = {"error": f"{type(e).__name__}: {e}"[:200]}
emcl = {"v": "1.0", "iss": "https://agent.example/client", "tnt": "acme"}
tryp("jws-es256-crit", lambda: jws.serialize_compact(
    {"alg": "ES256", "typ": "emcl+jws", "crit": ["emcl"], "emcl": emcl}, pay, import_key(ref["es_priv"]),
    registry=JWSRegistry(header_registry={"emcl": EMCL_PARAM}, algorithms=["ES256"])))
tryp("jws-ed25519", lambda: jws.serialize_compact({"alg": "Ed25519"}, pay, import_key(ref["ed_priv"]),
    registry=JWSRegistry(algorithms=["Ed25519"])))
tryp("jws-rfc7797-detached", lambda: (lambda t: t.split(".")[0] + ".." + t.rsplit(".", 1)[1])(
    jws.serialize_compact({"alg": "ES256", "b64": False, "crit": ["b64"]}, pay, import_key(ref["es_priv"]),
                          registry=JWSRegistry(algorithms=["ES256"]))))
for crv, k in (("p256", "p256_enc_pub"), ("x25519", "x_enc_pub")):
    tryp(f"jwe-{crv}", lambda k=k: jwe.encrypt_compact(
        {"alg": "ECDH-ES", "enc": "A256GCM", "crit": ["emcl"], "emcl": emcl}, pay, import_key(ref[k]),
        registry=JWERegistry(header_registry={"emcl": EMCL_PARAM}, algorithms=["ECDH-ES", "A256GCM"])))
json.dump({"library": "joserfc", "version": joserfc.__version__ if hasattr(joserfc, "__version__") else "1.8.0",
           "language": "Python", "results": out, "produced": prod}, open(sys.argv[2], "w"), indent=0)
