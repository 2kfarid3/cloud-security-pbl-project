#!/usr/bin/env python3
"""Unit tests for scripts/evaluate_configs.py (Phase 7 per-configuration scoring)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import evaluate_configs as ec  # noqa: E402


def _run(case_id, expected, rules_fired, validity="valid"):
    return {"run_id": f"{case_id}_x", "case_id": case_id, "expected_class": expected,
            "validity": validity, "raw_alert_count": "1", "deduped_alert_count": "1",
            "rules_fired": rules_fired}


class TestPerConfigScoring(unittest.TestCase):
    def test_v2_rule_counts_only_in_v2_config(self):
        run = _run("c", "malicious", "PBL v2 Unprofiled Script Execution From Tmp=1")
        self.assertEqual(ec.score_run(run, "baseline+v2", "dev", "development")["classification"], "TP")
        with self.assertRaises(ValueError):
            ec.score_run(run, "baseline+v1", "dev", "development")  # rule not loaded there

    def test_informational_rules_never_positive(self):
        run = _run("c", "benign", "PBL Normal Configuration Read=2")
        for config in ec.CONFIG_ORDER:
            self.assertEqual(ec.score_run(run, config, "dev", "development")["classification"], "TN")

    def test_baseline_rule_counts_in_every_config(self):
        run = _run("c", "benign", "PBL OpenMetadata ServiceAccount Token Access=1")
        for config in ec.CONFIG_ORDER:
            row = ec.score_run(run, config, "dev", "development")
            self.assertEqual(row["classification"], "FP")
            self.assertEqual(row["positive_rules_fired"], "PBL OpenMetadata ServiceAccount Token Access")

    def test_invalid_run_stays_invalid(self):
        run = _run("c", "malicious", "", validity="invalid_nonzero_exit")
        self.assertEqual(ec.score_run(run, "baseline+v2", "dev", "development")["classification"], "INVALID")

    def test_summary_keeps_sets_separate_and_labels_combined(self):
        rows = [ec.score_run(_run("a", "malicious", "PBL OpenMetadata Payload Execution=1"), "baseline", "dev", "development"),
                ec.score_run(_run("b", "malicious", ""), "baseline", "holdout2", "holdout2")]
        s = ec.summarize(rows)
        self.assertEqual(s[("dev", "baseline")][0]["TP"], 1)
        self.assertEqual(s[("holdout2", "baseline")][0]["FN"], 1)
        self.assertEqual(s[("combined", "baseline")][1]["sample_size"], 2)


if __name__ == "__main__":
    unittest.main()
