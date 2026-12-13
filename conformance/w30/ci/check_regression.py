"""Compare a fresh W30 run against the committed baseline in results/summary.json.

Fails (exit 1) when a library is missing, a group ran a different number of
cases than the baseline (so skipped vectors cannot hide), a case that passed in
the baseline now fails, or a token the library produced no longer verifies the same way. Cases
that newly pass are reported but do not fail the run: update the baseline and
the qualification report together when that happens.

Usage: check_regression.py BASELINE_SUMMARY NEW_SUMMARY
"""
import json
import sys


def main(baseline_path, new_path):
    base = json.load(open(baseline_path))
    new = json.load(open(new_path))
    problems, notes = [], []
    for lib, b in sorted(base.items()):
        n = new.get(lib)
        if n is None:
            problems.append(f"{lib}: missing from new run")
            continue
        if n["version"] != b["version"]:
            notes.append(f"{lib}: version {b['version']} -> {n['version']}")
        for group, counts in sorted(b["groups"].items()):
            b_total = counts["pass"] + counts["fail"]
            n_counts = n["groups"].get(group, {"pass": 0, "fail": 0})
            n_total = n_counts["pass"] + n_counts["fail"]
            if n_total != b_total:
                problems.append(f"{lib}: group {group} ran {n_total} cases, baseline {b_total}")
        b_fail = {f["id"] for f in b["failures"]}
        n_fail = {f["id"]: f for f in n["failures"]}
        for cid in sorted(set(n_fail) - b_fail):
            f = n_fail[cid]
            problems.append(f"{lib}: NEW FAILURE {cid}: expected {f['expected']} got {f['got']} {f['err'][:90]}")
        for cid in sorted(b_fail - set(n_fail)):
            notes.append(f"{lib}: now passes {cid} (baseline expected a failure)")
        for name, status in sorted(b["produced"].items()):
            got = n["produced"].get(name, "<not produced>")
            if got != status:
                problems.append(f"{lib}: produced {name}: baseline {status!r}, now {got!r}")
    for lib in sorted(set(new) - set(base)):
        notes.append(f"{lib}: not in baseline")
    for line in notes:
        print("note:", line)
    for line in problems:
        print("FAIL:", line)
    print(f"{len(problems)} regression(s) across {len(base)} libraries")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
