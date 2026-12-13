"""Extract the primitive Wycheproof vectors used by the prim_* runners."""
import json, sys
W = sys.argv[1].rstrip("/") + "/"
out = {"ecdsa": [], "ed25519": [], "aesgcm": []}
for g in json.load(open(W + "ecdsa_secp256r1_sha256_p1363_test.json"))["testGroups"]:
    for t in g["tests"]:
        out["ecdsa"].append({"id": t["tcId"], "spki": g["publicKeyDer"], "msg": t["msg"], "sig": t["sig"], "result": t["result"]})
for g in json.load(open(W + "ed25519_test.json"))["testGroups"]:
    for t in g["tests"]:
        out["ed25519"].append({"id": t["tcId"], "pub": g["publicKey"]["pk"], "msg": t["msg"], "sig": t["sig"], "result": t["result"]})
for g in json.load(open(W + "aes_gcm_test.json"))["testGroups"]:
    if g["keySize"] != 256 or g["ivSize"] != 96 or g["tagSize"] != 128:
        continue
    for t in g["tests"]:
        out["aesgcm"].append({k: t[k] for k in ("key", "iv", "aad", "msg", "ct", "tag", "result")} | {"id": t["tcId"]})
json.dump(out, open(sys.argv[2], "w"))
