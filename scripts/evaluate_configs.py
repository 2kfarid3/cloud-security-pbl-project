#!/usr/bin/env python3
"""Phase 7 scorer: score per-configuration run results into ONE CSV.

Each configuration (baseline, baseline+v1, baseline+v2) was deployed on its own
(scripts/run_config_matrix.sh), so each run is scored with that configuration's
own pre-registered positive-rule set (docs/phase6_preregistration.md, section 4).
The classification itself reuses scripts/metrics.py, the same unit-tested code as
Phase 5. Runs are tagged with their case's split from tests/test_matrix.csv, and
with an evaluation set ("dev" or "holdout2"), so dev and holdout numbers are never
mixed without a label.

Usage:
  evaluate_configs.py <scored_out_csv> <set>:<config>:<results_csv> [...]
  e.g. evaluate_configs.py results/phase7_scored_runs.csv \
         dev:baseline:results/phase7_dev/baseline/results.csv ...
"""
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import metrics  # noqa: E402
from evaluate_matrix import BASELINE_POSITIVE_RULES, IMPROVED_ADDITIONAL_RULES, parse_rules_fired  # noqa: E402

V2_ADDITIONAL_RULES = {
    "PBL v2 ServiceAccount Token Access Anchored Path",
    "PBL v2 Unprofiled Script Execution From Tmp",
}
POSITIVE_RULES = {
    "baseline": BASELINE_POSITIVE_RULES,
    "baseline+v1": BASELINE_POSITIVE_RULES | IMPROVED_ADDITIONAL_RULES,
    "baseline+v2": BASELINE_POSITIVE_RULES | V2_ADDITIONAL_RULES,
}
# Rules that must never appear in a configuration's output (they are not loaded).
FOREIGN_RULES = {
    "baseline": IMPROVED_ADDITIONAL_RULES | V2_ADDITIONAL_RULES,
    "baseline+v1": V2_ADDITIONAL_RULES,
    "baseline+v2": IMPROVED_ADDITIONAL_RULES,
}
CONFIG_ORDER = ["baseline", "baseline+v1", "baseline+v2"]
SET_ORDER = ["dev", "holdout2"]

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
MATRIX = os.path.join(ROOT, "tests", "test_matrix.csv")


def load_splits(path=MATRIX):
    with open(path, newline="") as fh:
        return {r["case_id"]: r["split"] for r in csv.DictReader(fh)}


def score_run(run, config, eval_set, split):
    fired = parse_rules_fired(run["rules_fired"])
    foreign = fired & FOREIGN_RULES[config]
    if foreign:
        raise ValueError(f"{run['run_id']}: rule(s) {sorted(foreign)} fired but are not part of {config}")
    positive = sorted(fired & POSITIVE_RULES[config])
    cls = metrics.classify_run(run["expected_class"], run["validity"], bool(positive))
    return {
        "eval_set": eval_set,
        "config": config,
        "split": split,
        "run_id": run["run_id"],
        "case_id": run["case_id"],
        "expected_class": run["expected_class"],
        "validity": run["validity"],
        "raw_alert_count": run["raw_alert_count"],
        "deduped_alert_count": run["deduped_alert_count"],
        "rules_fired": run["rules_fired"],
        "positive_rules_fired": ";".join(positive),
        "classification": cls,
    }


def tally(rows):
    t = {"TP": 0, "FP": 0, "FN": 0, "TN": 0, "INVALID": 0}
    for r in rows:
        t[r["classification"]] += 1
    return t


def summarize(scored):
    """{(eval_set, config): (tally, metrics)} plus combined rows labeled 'combined'."""
    out = {}
    for s in SET_ORDER + ["combined"]:
        for c in CONFIG_ORDER:
            rows = [r for r in scored if r["config"] == c and (s == "combined" or r["eval_set"] == s)]
            if not rows:
                continue
            t = tally(rows)
            out[(s, c)] = (t, metrics.compute_metrics(tp=t["TP"], fp=t["FP"], fn=t["FN"], tn=t["TN"]))
    return out


def fmt(x):
    return f"{x:.3f}" if isinstance(x, float) else str(x)


def main(argv):
    out_csv = argv[1]
    splits = load_splits()
    scored = []
    for spec in argv[2:]:
        eval_set, config, path = spec.split(":", 2)
        with open(path, newline="") as fh:
            for run in csv.DictReader(fh):
                scored.append(score_run(run, config, eval_set, splits[run["case_id"]]))

    with open(out_csv, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(scored[0].keys()), lineterminator="\n")
        w.writeheader()
        w.writerows(scored)

    print("| set | config | n | TP | FP | FN | TN | invalid | precision | recall | F1 | FPR |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for (s, c), (t, mm) in summarize(scored).items():
        print(f"| {s} | {c} | {mm['sample_size']} | {t['TP']} | {t['FP']} | {t['FN']} | {t['TN']} | "
              f"{t['INVALID']} | {fmt(mm['precision'])} | {fmt(mm['recall'])} | {fmt(mm['f1'])} | "
              f"{fmt(mm['false_positive_rate'])} |")
    print(f"\nWrote {len(scored)} scored rows to {out_csv}")


if __name__ == "__main__":
    main(sys.argv)
