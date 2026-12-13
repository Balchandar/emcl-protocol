"""Score the primitive-level harness outputs and compare with results/primitives-summary.json.

Each out/prim_*.json is matched to its baseline entry by the backend's first word
(Go, OpenJDK, Node, pyca), since the rest of the name carries runtime versions that
differ between machines. Fails (exit 1) when a backend or primitive is missing, a
primitive ran a different number of vectors, or a vector that matched Wycheproof in
the baseline now mismatches. Wycheproof "acceptable" vectors are not scored.

Usage: check_primitives.py VECTORS_JSON BASELINE_SUMMARY OUT_DIR
"""
import glob
import json
import sys

EXPECT = {"valid": "accept", "invalid": "reject"}


def score(vectors, results):
    expected = {v["id"]: v["result"] for v in vectors}
    mismatches, acc_total, acc_accepted = [], 0, 0
    for vid, got in results:
        want = expected[vid]
        if want == "acceptable":
            acc_total += 1
            acc_accepted += got == "accept"
        elif got != EXPECT[want]:
            mismatches.append(vid)
    return {"total": len(results), "mismatches": sorted(mismatches),
            "acceptable_accepted": acc_accepted, "acceptable_total": acc_total}


def main(vectors_path, baseline_path, out_dir):
    vectors = json.load(open(vectors_path))
    base = {name.split()[0]: (name, prims) for name, prims in json.load(open(baseline_path)).items()}
    seen, problems = set(), []
    for f in sorted(glob.glob(out_dir + "/prim_*.json")):
        d = json.load(open(f))
        key = d["backend"].split()[0]
        seen.add(key)
        if key not in base:
            print(f"note: {d['backend']}: not in baseline")
            continue
        name, b_prims = base[key]
        for prim, b in sorted(b_prims.items()):
            if prim not in d["results"]:
                problems.append(f"{key}: primitive {prim} missing")
                continue
            n = score(vectors[prim.split("_")[0]], d["results"][prim])
            print(f"{key} {prim}: {n['total']} vectors, {len(n['mismatches'])} mismatches")
            if n["total"] != b["total"]:
                problems.append(f"{key} {prim}: ran {n['total']} vectors, baseline {b['total']}")
            new = sorted(set(n["mismatches"]) - set(b["mismatches"]))
            if new:
                problems.append(f"{key} {prim}: NEW MISMATCHES {new[:20]}")
    for key in sorted(set(base) - seen):
        problems.append(f"{key}: no output for baseline backend {base[key][0]}")
    for line in problems:
        print("FAIL:", line)
    print(f"{len(problems)} primitive regression(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
