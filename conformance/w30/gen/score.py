"""Score library results against cases.json and verify produced tokens with raw pyca."""
import base64, hashlib, json, struct, sys, glob, collections
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def ub64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

data = json.load(open(sys.argv[1]))
cases = {c["id"]: c for c in data["cases"]}
ref = data["ref"]; PAY = bytes.fromhex(data["payload"])

def ec_priv(j):
    return ec.derive_private_key(int.from_bytes(ub64(j["d"]), "big"), ec.SECP256R1())

def verify_jws(tok, detached=None):
    h, p, s = tok.split(".") if detached is None else (tok.split(".")[0], None, tok.split(".")[2])
    hj = json.loads(ub64(h))
    if detached is not None:
        si = (h + ".").encode() + detached; payload = detached
    else:
        si = (h + "." + p).encode(); payload = ub64(p)
    sig = ub64(s)
    if hj["alg"] == "ES256":
        pub = ec_priv(ref["es_priv"]).public_key()
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                   si, ec.ECDSA(hashes.SHA256()))
    elif hj["alg"] == "Ed25519":
        ed25519.Ed25519PrivateKey.from_private_bytes(ub64(ref["ed_priv"]["d"])).public_key().verify(sig, si)
    else:
        raise ValueError("alg " + hj["alg"])
    return hj, payload

def kdf(z, enc="A256GCM", bits=256, apu=b"", apv=b""):
    other = (struct.pack(">I", len(enc)) + enc.encode() + struct.pack(">I", len(apu)) + apu
             + struct.pack(">I", len(apv)) + apv + struct.pack(">I", bits))
    return hashlib.sha256(b"\0\0\0\1" + z + other).digest()

def decrypt_jwe(tok):
    h, ek, iv, ct, tag = tok.split(".")
    hj = json.loads(ub64(h)); epk = hj["epk"]
    assert hj["alg"] == "ECDH-ES" and hj["enc"] == "A256GCM" and ek == ""
    if epk["kty"] == "EC":
        pub = ec.EllipticCurvePublicNumbers(int.from_bytes(ub64(epk["x"]), "big"),
                                            int.from_bytes(ub64(epk["y"]), "big"), ec.SECP256R1()).public_key()
        z = ec_priv(ref["p256_enc_priv"]).exchange(ec.ECDH(), pub)
    else:
        z = x25519.X25519PrivateKey.from_private_bytes(ub64(ref["x_enc_priv"]["d"])).exchange(
            x25519.X25519PublicKey.from_public_bytes(ub64(epk["x"])))
    apu = ub64(hj["apu"]) if "apu" in hj else b""
    apv = ub64(hj["apv"]) if "apv" in hj else b""
    cek = kdf(z, apu=apu, apv=apv)
    return hj, AESGCM(cek).decrypt(ub64(iv), ub64(ct) + ub64(tag), h.encode())

summary = {}
for f in sorted(glob.glob(sys.argv[2] + "/*.json")):
    if f.endswith("summary.json") or "/prim_" in f:
        continue
    d = json.load(open(f))
    per = collections.defaultdict(lambda: [0, 0])
    fails = []
    infos = {}
    for r in d["results"]:
        c = cases[r["id"]]
        ok = r["result"] in ("accept", "reject") if c["expect"] == "either" else r["result"] == c["expect"]
        if c["expect"] == "either":
            infos[r["id"]] = r["result"]
        per[c["group"]][0 if ok else 1] += 1
        if not ok:
            fails.append({"id": r["id"], "expected": c["expect"], "got": r["result"],
                          "err": r.get("err", ""), "note": c["note"]})
    prod = {}
    for name, tok in d.get("produced", {}).items():
        if isinstance(tok, dict):
            prod[name] = "cannot produce: " + tok.get("error", "")
            continue
        try:
            if name.startswith("jws"):
                hj, p = verify_jws(tok, PAY if "detached" in name else None)
            else:
                hj, p = decrypt_jwe(tok)
            prod[name] = "ok" if p == PAY else "payload mismatch"
            if "crit" in name or name.startswith("jwe"):
                if hj.get("crit") != ["emcl"]:
                    prod[name] += " (crit missing)"
        except Exception as e:
            prod[name] = f"reference verify failed: {type(e).__name__}: {e}"[:160]
    summary[d["library"]] = {"language": d["language"], "version": d["version"],
                             "groups": {g: {"pass": v[0], "fail": v[1]} for g, v in sorted(per.items())},
                             "failures": fails, "informational": infos, "produced": prod,
                             "notes": d.get("notes", [])}
json.dump(summary, open(sys.argv[2] + "/summary.json", "w"), indent=1)
for lib, s in summary.items():
    tot_f = sum(g["fail"] for g in s["groups"].values()); tot = tot_f + sum(g["pass"] for g in s["groups"].values())
    print(f"== {lib} {s['version']} ({s['language']}): {tot - tot_f}/{tot} pass")
    for g, v in s["groups"].items():
        if v["fail"]: print(f"   {g}: {v['fail']} fail")
    for x in s["failures"][:25]:
        print(f"   FAIL {x['id']}: expected {x['expected']} got {x['got']} {x['err'][:90]}")
    print("   info:", s["informational"] if len(s["informational"]) < 6 else
          collections.Counter(s["informational"].values()))
    print("   produced:", s["produced"])
