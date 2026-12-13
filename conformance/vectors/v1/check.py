"""Run every vector in vectors.json through the reference checker and compare outcomes.

Usage: python3 check.py [vectors.json]
Exit status 0 only if every step of every case matches its expectation.
"""
import copy, json, sys

from emcl_ref import Reject, agent_verify, receive


def run(path):
    doc = json.load(open(path))
    fails = 0
    for c in doc["cases"]:
        ctx = doc["contexts"][c["context"]]
        state = {"replay": set()}
        ex = copy.deepcopy(ctx.get("exchange"))
        for i, step in enumerate(c["steps"]):
            want = step["expect"]
            body = step["envelope"].encode("utf-8")
            try:
                if ctx["role"] == "agent":
                    _, pt = agent_verify(body, ctx, ex)
                else:
                    _, pt = receive(body, ctx, state, c["inputs"].get("token"), c["inputs"].get("http_headers"))
                got = {"result": "accept"}
                if pt is not None:
                    got["plaintext"] = pt.decode()
                else:
                    got["forwarded"] = True
            except Reject as r:
                got = {"result": "reject", "step": r.step}
                if ctx["role"] != "agent":
                    got["error"] = r.code
                why = r.why
            ok = all(got.get(k) == v for k, v in want.items())
            if not ok:
                fails += 1
                print(f"FAIL {c['id']}[{i}]: want {want} got {got}" + (f" ({why})" if got["result"] == "reject" else ""))
    n = sum(len(c["steps"]) for c in doc["cases"])
    print(f"{len(doc['cases'])} cases, {n} steps, {fails} failures")
    return fails


if __name__ == "__main__":
    sys.exit(1 if run(sys.argv[1] if len(sys.argv) > 1 else "vectors.json") else 0)
