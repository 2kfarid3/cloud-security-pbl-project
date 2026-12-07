# Phase 7: Scored Evaluation (baseline vs baseline+v1 vs baseline+v2)

Each configuration was deployed on its own (`scripts/deploy_falco_config.sh`). `scripts/verify_rule_freeze.sh` checked the frozen hashes, locally and in all 3 Falco pods, before and after every configuration's runs, and all checks passed. Runner: `scripts/run_config_matrix.sh`. Scoring: `scripts/evaluate_configs.py` (reuses the unit-tested `scripts/metrics.py`), with each configuration's own positive-rule set, pre-registered in `docs/phase6_preregistration.md`. One scored CSV holds everything: `results/phase7_scored_runs.csv` (162 rows, column `eval_set` = `dev` or `holdout2`). Charts: `results/charts/phase7_*.png`, made by `scripts/make_charts_v2.py` from that CSV.

- **Dev set:** 13 cases (11 `development` + 2 `development_posthoc`) x 3 reps x 3 configurations = 117 runs, all valid. Committed in `a43bf9f` before any holdout2 run.
- **Holdout2 set:** 5 cases x 3 reps x 3 configurations = 45 runs, all valid. Run once, after v2 was frozen (`53461da`) and the dev results were committed. Results committed in `e163c66`.
- Every case gave the same outcome in all 3 repetitions, in every configuration.

## Metrics: dev set (n = 39 runs per configuration)

| Configuration | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| baseline | 12 | 6 | 9 | 12 | 0.667 | 0.571 | 0.615 | 0.333 |
| baseline+v1 | 18 | 12 | 3 | 6 | 0.600 | 0.857 | 0.706 | 0.667 |
| baseline+v2 | 18 | 12 | 3 | 6 | 0.600 | 0.857 | 0.706 | 0.667 |

The `baseline` and `baseline+v1` rows match Phase 5 exactly. Phase 5 scored one deployment as two views; here each configuration was deployed on its own, so the Phase 5 numbers are reproduced with an independent setup.

## Metrics: new holdout2 set (n = 15 runs per configuration)

| Configuration | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| baseline | 0 | 3 | 9 | 3 | 0.000 | 0.000 | 0.000 | 0.500 |
| baseline+v1 | 9 | 6 | 0 | 0 | 0.600 | 1.000 | 0.750 | 1.000 |
| baseline+v2 | 6 | 6 | 3 | 0 | 0.500 | 0.667 | 0.571 | 1.000 |

The holdout2 set is small (3 malicious + 2 benign designs) and was built to probe v2's expected weak spots, so its numbers describe those 5 designs. They are not a general detection rate.

## Metrics: combined, dev + holdout2 (labeled combined; n = 54 runs per configuration)

| Configuration | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| baseline | 12 | 9 | 18 | 15 | 0.571 | 0.400 | 0.471 | 0.375 |
| baseline+v1 | 27 | 18 | 3 | 6 | 0.600 | 0.900 | 0.720 | 0.750 |
| baseline+v2 | 24 | 18 | 6 | 6 | 0.571 | 0.800 | 0.667 | 0.750 |

## Per-case outcomes and rule attribution

"Fired" lists the positive-signal rules that produced the outcome (same in all 3 reps).

### Dev set

| Case | Label | baseline | +v1 | +v2 | What fired under +v2 |
|---|---|---|---|---|---|
| `baseline_normal` | benign | TN | TN | TN | none (only Informational "normal" rules) |
| `baseline_abnormal_1` | malicious | TP | TP | TP | baseline env rule |
| `baseline_abnormal_2` | malicious | TP | TP | TP | baseline token rule + **v2 token rule** |
| `baseline_abnormal_3` | malicious | TP | TP | TP | baseline payload rule + **v2 /tmp rule** |
| `normal_tmp_script_other_name` | benign | TN | FP | FP | v2 /tmp rule |
| `normal_tmp_script_alt_interpreter` | benign | TN | FP | FP | v2 /tmp rule |
| `normal_config_read_other_file` | benign | TN | TN | TN | none |
| `normal_legit_env_diagnostic` | benign | FP | FP | FP | baseline env rule |
| `malicious_payload_other_name` | malicious | FN | TP | TP | v2 /tmp rule |
| `malicious_payload_alt_interpreter` | malicious | TP | TP | TP | baseline payload rule (wrapper coincidence) + v2 /tmp rule |
| `malicious_token_alt_tool` | malicious | FN | TP | TP | v2 token rule |
| `malicious_credential_existence_probe` (post-hoc) | malicious | FN | FN | FN | none |
| `malicious_token_decoy_path` (post-hoc) | benign | FP | FP | FP | **baseline token rule only**. The v2 token rule stayed silent (under +v1, both the baseline and the v1 token rule fired). |

### Holdout2 set

| Case | Label | Predicted (b / v1 / v2) | Measured (b / v1 / v2) | What fired under +v2 |
|---|---|---|---|---|
| `holdout2_token_decoy_alt_prefix` | benign | FP / FP / FP | FP / FP / FP | **baseline token rule only**. The v2 token rule stayed silent. |
| `holdout2_token_real_path_alt_tool` | malicious | FN / TP / TP | FN / TP / TP | v2 token rule (`dd` read of the real token) |
| `holdout2_unprofiled_legit_tmp_script` | benign | TN / FP / FP | TN / FP / FP | v2 /tmp rule |
| `holdout2_profiled_path_reuse` | malicious | FN / TP / FN | FN / TP / FN | nothing (path is in the frontend profile) |
| `holdout2_unprofiled_malicious_tmp` | malicious | FN / TP / TP | FN / TP / TP | v2 /tmp rule (backend) |

All 15 holdout2 predictions (5 cases x 3 configurations) matched. This is not a "too good" result: the predictions were mostly about **where v2 fails**, and v2 scores lower than v1 on this set. The dedup and ground truth were re-checked anyway: labels come from `tests/test_matrix.csv` (committed in `9caac32`), and the per-node event files show the v2 rules fired on the owning node only (next section).

## What changed, concretely

| Case | Change | One-sentence reason |
|---|---|---|
| `malicious_payload_other_name` | FN → TP (v1 and v2) | The `/tmp` rule no longer depends on the filename, and the new name is not in the frontend profile. |
| `malicious_token_alt_tool` | FN → TP (v1 and v2) | The token rules accept any reading tool, and `head` opens the real token path. |
| `holdout2_token_real_path_alt_tool` | FN → TP (v1 and v2) | `dd` opens the real token path, which the anchored prefix still matches. |
| `holdout2_unprofiled_malicious_tmp` | FN → TP (v1 and v2) | A new `/tmp` script name in backend is not in backend's profile, so v2 still alerts. |
| `normal_tmp_script_other_name`, `normal_tmp_script_alt_interpreter` | TN → FP (v1 and v2) | `/tmp/healthcheck-cron.sh` never appeared in the learning runs, so the profile can't allow it. |
| `holdout2_unprofiled_legit_tmp_script` | TN → FP (v1 and v2) | The same reason: a new legitimate script that the profile has never seen. |
| `holdout2_profiled_path_reuse` | v1 TP → **v2 FN** | The attacker reused an allowed path, and the profile checks the path, not the file content. |
| `malicious_token_decoy_path`, `holdout2_token_decoy_alt_prefix` | stay FP; the v1 token alert is gone in v2 | The v2 anchored rule ignores both decoys, but the frozen baseline `cat` + substring rule still fires on them. |
| `normal_legit_env_diagnostic` | stays FP | Syscalls look the same whether `env` is run for diagnosis or for recon. |
| `malicious_credential_existence_probe` | stays FN | No rule covers a file-existence check without reading the file (intentionally open gap). |

## Cross-node check (live)

Count of positive-rule events per node file under `pbl_events/`:

| Run set | Rule | control-plane | worker | worker2 |
|---|---|---|---|---|
| dev, baseline+v1 | v1 /tmp rule (no k8s field in condition) | 15 | 15 | 15 |
| dev, baseline+v2 | v2 /tmp rule (identity guard) | 0 | 15 | 0 |
| holdout2, baseline+v2 | v2 /tmp rule | 0 | 6 | 0 |
| holdout2, baseline+v2 | v2 token rule | 0 | 3 | 0 |

The v1 rule fires once per node for one action (3 raw events, deduped to 1). The v2 rule fires only on `worker`, the node that runs `frontend` and `backend`. After dedup, one action is one detection in both cases.

## Holdout findings in plain words

1. **Path 1 works at the rule level, but the headline doesn't show it.** The v2 token rule ignored both decoys and still caught the real token with a new tool (`dd`). Both decoy cases are still FP in `baseline+v2`, because the frozen baseline rule (which can't be changed) still fires on a `cat` of a lookalike path. This was predicted before any v2 run (pre-registration note A).
2. **The profile could not allow behavior it has never seen.** The new legitimate script was a false alarm, exactly like under v1.
3. **The path-reuse blind spot is real.** Writing a payload to an allowed path and running it was invisible to v2, but v1 caught it. This is the one place where v2 is measurably worse than v1.
4. **The core Path 2 claim held.** An unknown `/tmp` script in a workload that has a profile still alerted.
5. **The benefit side of Path 2 was not measured by any case.** No pre-registered benign case runs a script that is *in* the profile, so the case where v2 should beat v1 (a known, legitimate `/tmp` script that stays quiet) never appears in the dev or holdout set. This gap in the test design was found only when reading the results. It is reported here, and no case was added afterwards.

## Sample size

The 117 dev and 45 holdout2 runs are 13 + 5 case designs measured 3 times each. The repetitions check that the results repeat (they do, 100%). They add no statistical power, and these numbers are not real-world detection rates.
