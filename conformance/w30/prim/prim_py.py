import json, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import cryptography
v = json.load(open(sys.argv[1])); res = {}
def run(name, fn):
    r = []
    for t in v[name]:
        try: fn(t); r.append([t["id"], "accept"])
        except Exception: r.append([t["id"], "reject"])
    res[name] = r
def ecd(t):
    sig = bytes.fromhex(t["sig"])
    if len(sig) != 64: raise ValueError
    pub = serialization.load_der_public_key(bytes.fromhex(t["spki"]))
    pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), bytes.fromhex(t["msg"]), ec.ECDSA(hashes.SHA256()))
run("ecdsa", ecd)
run("ed25519", lambda t: ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(t["pub"])).verify(bytes.fromhex(t["sig"]), bytes.fromhex(t["msg"])))
def gcm(t):
    pt = AESGCM(bytes.fromhex(t["key"])).decrypt(bytes.fromhex(t["iv"]), bytes.fromhex(t["ct"] + t["tag"]), bytes.fromhex(t["aad"]))
    assert pt == bytes.fromhex(t["msg"])
run("aesgcm", gcm)
json.dump({"backend": f"pyca/cryptography {cryptography.__version__} (used by joserfc and jwcrypto; ES256 path mirrors their R||S length check + DER transcoding)", "results": res}, open(sys.argv[2], "w"))
