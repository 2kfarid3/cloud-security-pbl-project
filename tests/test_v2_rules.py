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
        # Documented new blind spot: a token mounted at a custom mountPath.
        self.assertFalse(m.token_rule_fires(_open("/etc/sa/token"), self.items))


if __name__ == "__main__":
    unittest.main()
