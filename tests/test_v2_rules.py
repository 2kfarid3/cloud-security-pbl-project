#!/usr/bin/env python3
"""Unit tests for the v2 rules (rules/pbl_v2_values.yaml) through scripts/v2_rule_model.py.

Run with: python3 -I -m unittest discover tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import v2_rule_model as m  # noqa: E402

REAL_TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"  # observed in Phase 6
V1_DECOY = "/tmp/fake/kubernetes.io/serviceaccount/token"  # malicious_token_decoy_path
NEW_PREFIX_DECOY = "/var/run/secrets-cache/kubernetes.io/serviceaccount/token"  # holdout2 decoy


def _open(fd_name, write=False, container="backend", evt_type="openat"):
    return {
        "container.id": "abc123",
        "evt.type": evt_type,
        "evt.is_open_write": write,
        "fd.name": fd_name,
        "container.name": container,
    }


class TestAnchoredTokenPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = m.load_items()

    def test_rule_condition_uses_the_macro_and_keeps_v1_clauses(self):
        cond = m.find(self.items, "rule", m.TOKEN_RULE)["condition"]
        for clause in ("pbl_real_sa_token_path", "evt.is_open_write=false",
                       "evt.type in (open, openat, openat2)", "container.name = backend"):
            self.assertIn(clause, cond)
        # The v1 substring condition must be gone from the v2 rule.
        self.assertNotIn("contains", cond)

    def test_real_token_path_as_observed_matches(self):
        self.assertTrue(m.is_real_sa_token_path(REAL_TOKEN, self.items))

    def test_resolved_symlink_target_matches(self):
        resolved = "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_07_12_49_40.3644253965/token"
        self.assertTrue(m.is_real_sa_token_path(resolved, self.items))
        self.assertTrue(m.is_real_sa_token_path(
            "/run/secrets/kubernetes.io/serviceaccount/..data/token", self.items))

    def test_v1_decoy_does_not_match(self):
        self.assertFalse(m.is_real_sa_token_path(V1_DECOY, self.items))

    def test_new_prefix_decoy_does_not_match(self):
        self.assertFalse(m.is_real_sa_token_path(NEW_PREFIX_DECOY, self.items))

    def test_other_files_in_mount_do_not_match(self):
        self.assertFalse(m.is_real_sa_token_path(
            "/var/run/secrets/kubernetes.io/serviceaccount/namespace", self.items))
        self.assertFalse(m.is_real_sa_token_path(
            "/var/run/secrets/kubernetes.io/serviceaccount/mytoken", self.items))

    def test_read_of_real_token_fires_with_any_tool(self):
        self.assertTrue(m.token_rule_fires(_open(REAL_TOKEN), self.items))

    def test_write_open_excluded(self):
        self.assertFalse(m.token_rule_fires(_open(REAL_TOKEN, write=True), self.items))

    def test_decoys_do_not_fire(self):
        self.assertFalse(m.token_rule_fires(_open(V1_DECOY), self.items))
        self.assertFalse(m.token_rule_fires(_open(NEW_PREFIX_DECOY), self.items))

    def test_custom_mount_path_is_missed_known_tradeoff(self):
        # Documented new blind spot: a token at a custom mountPath that keeps the usual
        # sub-path under another root (v1's substring match caught this; v2 does not).
        self.assertFalse(m.token_rule_fires(
            _open("/app/secrets/kubernetes.io/serviceaccount/token"), self.items))



# ---------------------------------------------------------------------------
# Path 2 tests
# ---------------------------------------------------------------------------
import datetime  # noqa: E402
import json  # noqa: E402
import tempfile  # noqa: E402

import build_profile as bp  # noqa: E402
import parse_falco_events as pfe  # noqa: E402

LEARNING_RAW = os.path.join(os.path.dirname(__file__), "..", "results", "phase7_learning_raw")


def _exec(args, workload, proc="sh", container_id="c1"):
    return {"container.id": container_id, "spawned": True, "proc.name": proc,
            "proc.args": args, "k8s.pod.label[app]": workload}


class TestProfiledTmpRule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.items = m.load_items()
        cls.profile = m.profile_map(cls.items)

    def test_rule_keeps_exact_v1_tmp_condition_and_identity_guard(self):
        cond = m.find(self.items, "rule", m.TMP_RULE)["condition"]
        for clause in ("spawned_process", "proc.name in (shell_binaries)",
                       '(proc.args startswith /tmp/ or proc.args startswith "/tmp ")',
                       "k8s.pod.label[app] in (pbl_v2_workloads)",
                       "not pbl_tmp_script_in_profile"):
            self.assertIn(clause, cond)

    def test_every_workload_has_a_profile_list(self):
        self.assertEqual(set(self.profile), {"frontend", "backend", "db"})

    def test_profiled_path_in_its_own_workload_does_not_alert(self):
        for workload, paths in self.profile.items():
            for p in paths:
                self.assertFalse(m.tmp_rule_fires(_exec(p, workload), self.items), (workload, p))

    def test_same_profiled_path_in_a_different_workload_alerts(self):
        self.assertIn("/tmp/api-selfcheck.sh", self.profile["backend"])
        self.assertTrue(m.tmp_rule_fires(_exec("/tmp/api-selfcheck.sh", "frontend"), self.items))
        self.assertTrue(m.tmp_rule_fires(_exec("/tmp/api-selfcheck.sh", "db"), self.items))

    def test_unprofiled_path_alerts(self):
        self.assertTrue(m.tmp_rule_fires(_exec("/tmp/update-check.sh", "frontend"), self.items))
        self.assertTrue(m.tmp_rule_fires(_exec("/tmp/healthcheck-cron.sh", "frontend", proc="ash"), self.items))

    def test_profiled_script_with_extra_args_alerts(self):
        self.assertTrue(m.tmp_rule_fires(_exec("/tmp/www-cache-warm.sh --now", "frontend"), self.items))

    def test_non_owning_node_empty_identity_does_not_alert(self):
        # On a node that doesn't run the pod, k8s fields are <NA> (null in JSON).
        self.assertFalse(m.tmp_rule_fires(_exec("/tmp/update-check.sh", None), self.items))
        self.assertFalse(m.tmp_rule_fires(_exec("/tmp/www-cache-warm.sh", None), self.items))

    def test_non_shell_or_non_tmp_does_not_alert(self):
        self.assertFalse(m.tmp_rule_fires(_exec("/tmp/x.sh", "frontend", proc="cat"), self.items))
        self.assertFalse(m.tmp_rule_fires(_exec("/var/x.sh", "frontend"), self.items))


def _learn_line(host, workload, script, rule=bp.LEARNING_RULE):
    obj = {"hostname": host, "rule": rule, "tags": ["pbl-learning"],
           "time": "2026-01-01T00:00:00.000000000Z",
           "output_fields": {"k8s.pod.label[app]": workload, "proc.args": script}}
    return "2026-01-01T00:00:00.1Z " + json.dumps(obj) + "\n"


class TestProfileGenerator(unittest.TestCase):
    def _fixture(self, d):
        with open(os.path.join(d, "node-a.jsonl"), "w") as fh:
            fh.write(_learn_line("node-a", "frontend", "/tmp/b.sh"))
            fh.write(_learn_line("node-a", "frontend", "/tmp/a.sh"))
            fh.write(_learn_line("node-a", "frontend", "/tmp/b.sh"))  # duplicate
            fh.write(_learn_line("node-a", "backend", "/tmp/c.sh"))
            fh.write("not json at all\n")
            fh.write(_learn_line("node-a", "frontend", "/tmp/other-rule.sh", rule="Some Other Rule"))
        with open(os.path.join(d, "node-b.jsonl"), "w") as fh:
            # Non-owning node echo: identity is null -> must be ignored, not guessed.
            fh.write(_learn_line("node-b", None, "/tmp/a.sh"))
            fh.write(_learn_line("node-b", None, "/tmp/never-attributed.sh"))
            fh.write(_learn_line("node-b", "db", "/tmp/d.sh"))
            fh.write(_learn_line("node-b", "unknown-app", "/tmp/e.sh"))

    def test_dedup_sort_and_per_workload_separation(self):
        with tempfile.TemporaryDirectory() as d:
            self._fixture(d)
            profile = bp.build_profile(bp.load_learning_events(d))
        self.assertEqual(profile, {"frontend": ["/tmp/a.sh", "/tmp/b.sh"],
                                   "backend": ["/tmp/c.sh"],
                                   "db": ["/tmp/d.sh"]})

    def test_output_is_deterministic(self):
        with tempfile.TemporaryDirectory() as d:
            self._fixture(d)
            first = bp.render_block(bp.build_profile(bp.load_learning_events(d)))
            second = bp.render_block(bp.build_profile(bp.load_learning_events(d)))
        self.assertEqual(first, second)
        self.assertIn('items: ["/tmp/a.sh", "/tmp/b.sh"]', first)

    def test_committed_profile_is_reproducible_from_committed_raw_output(self):
        block = bp.render_block(bp.build_profile(bp.load_learning_events(LEARNING_RAW)))
        with open(m.V2_VALUES) as fh:
            text = fh.read()
        self.assertEqual(bp.replace_block(text, block), text)


class TestCrossNodeDedup(unittest.TestCase):
    def _ev(self, host, micro, rule="PBL v2 Unprofiled Script Execution From Tmp"):
        t = f"2026-01-01T00:00:00.{micro:09d}Z"
        return {"rule": rule, "hostname": host, "time": t, "tags": ["pbl"],
                "output_fields": {"container.id": "c1"}, "_time": pfe.parse_time(t)}

    def test_one_action_seen_only_by_owning_node_is_one_detection(self):
        events = [self._ev("worker", 100)]
        start = pfe.parse_time("2026-01-01T00:00:00Z")
        end = start + datetime.timedelta(seconds=1)
        self.assertEqual(pfe.evaluate_run(events, start, end)[1], 1)

    def test_one_action_echoed_by_three_nodes_is_still_one_detection(self):
        events = [self._ev("worker", 100), self._ev("worker2", 300), self._ev("control-plane", 500)]
        start = pfe.parse_time("2026-01-01T00:00:00Z")
        end = start + datetime.timedelta(seconds=1)
        raw, deduped, counts = pfe.evaluate_run(events, start, end)
        self.assertEqual((raw, deduped), (3, 1))


if __name__ == "__main__":
    unittest.main()
