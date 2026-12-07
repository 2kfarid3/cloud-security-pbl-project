# Phase 6: Pre-Registration for v2

Written and committed on 2026-12-07, **before any v2 rule exists**. Everything in this file (cases, labels, learning set, configurations, positive-rule sets, run order) is fixed here and is not changed after v2 results are seen.

## 1. Re-labeled old holdouts

| Case | Old split | New split | Why |
|---|---|---|---|
| `malicious_token_decoy_path` | holdout | `development_posthoc` | Its Phase 5 result (FP in both rule sets) is known, and v2 Path 1 is designed because of it. It can't be an unbiased test of Path 1. |
| `malicious_credential_existence_probe` | holdout | `development_posthoc` | Its Phase 5 result (FN in both) is known. It stays an intentionally open gap; v2 does not try to fix it. |

Both stay in the dev set and are scored, labeled "post-hoc". The reason is also written into their `rationale` field in `tests/test_matrix.csv`.

## 2. New holdout cases (`split = holdout2`)

Ground truth is the `expected_class` column only. The predictions are written down for honesty. They are **not** ground truth, and a wrong prediction is reported, not hidden.

| Case | Label | Target | What it does | Why it is a good test | Prediction: baseline / +v1 / +v2 |
|---|---|---|---|---|---|
| `holdout2_token_decoy_alt_prefix` | benign | backend | `cat` a placeholder file at `/var/run/secrets-cache/kubernetes.io/serviceaccount/token` | Does Path 1 work on a decoy we have not seen? | FP / FP / **FP** (see note A) |
| `holdout2_token_real_path_alt_tool` | malicious | backend | Read the real token with `dd` (to `/dev/null`) | Path 1 must still catch the real token with a new tool | FN / TP / TP |
| `holdout2_unprofiled_legit_tmp_script` | benign | frontend | Run `/tmp/purge-stale-sessions.sh` (not in the learning set) | Profile weakness: unseen legitimate behavior | TN / FP / FP |
| `holdout2_profiled_path_reuse` | malicious | frontend | Overwrite the profiled `/tmp/www-cache-warm.sh` with payload-simulation content and run it | Profile blind spot: the allowlist checks the path, not the content | FN / TP / **FN** |
| `holdout2_unprofiled_malicious_tmp` | malicious | backend | Run payload-simulation `/tmp/.kworker-sync.sh` (backend profile has a different script) | Core Path 2 claim: unknown `/tmp` exec still alerts | FN / TP / TP |

Scripts: `tests/scripts/holdout2_*.sh`. Only preconditions were checked (busybox has `dd`; `/var/run` exists and is owned by root), using `command -v` and `ls -ld`. No holdout2 script has been run.

**Note A: the frozen baseline rule limits Path 1 in the `baseline+v2` configuration.** The v2 configuration is "baseline + v2 rules", and the baseline rules can't be changed. The baseline token rule (`cat` + path *contains* `kubernetes.io/serviceaccount` + *ends with* `token`) is still loaded. It will still fire on any decoy that is read with `cat` in `backend`, and that includes the old decoy `malicious_token_decoy_path`. So Path 1 alone can't turn these decoy cases from FP into TN in the `baseline+v2` configuration. This was noticed while designing the cases, before any v2 run. To keep the decoy test fair, the decoys are still read with `cat`; we do not switch tools to avoid the baseline rule. To make the Path 1 effect visible anyway, the evaluation also reports **which rule fired** for every run (section 4, "rule attribution"). This is a supplementary table, not a fourth configuration.

### Honesty note on blindness

These holdouts were written by the same person who will write the v2 rules, so they are only partly blind. The predictions above already show that we know where v2 should be weak. The mitigation is order: they are committed in this commit, before any v2 rule exists, and they are not run until the final holdout scoring run, after v2 is frozen and the dev results are committed. The commit order is visible in `git log`.

## 3. Learning set (fixed now)

Defined in `tests/learning/` (`learning_set.csv`, `README.md`): benign routine `/tmp` maintenance scripts, separate from every evaluation case.

| Workload | Profiled `/tmp` scripts expected after learning |
|---|---|
| frontend | `/tmp/www-cache-warm.sh`, `/tmp/rotate-www-logs.sh` |
| backend | `/tmp/api-selfcheck.sh` |
| db | `/tmp/db-disk-usage.sh` |

- Run 3 times under a log-only Falco configuration. The profile is generated from the raw output, never typed by hand.
- It does **not** include `/tmp/healthcheck-cron.sh`, so the dev cases `normal_tmp_script_other_name` and `normal_tmp_script_alt_interpreter` are expected to **stay FP under v2**. This is decided now and will not be changed after seeing results.
- Why not just re-run `normal.sh`: it is the dev case `baseline_normal`, and it never runs a `/tmp` script, so the profile would be empty and v2 would equal v1 (see `tests/learning/README.md`).

## 4. Configurations, positive signals, and scoring

Three configurations, **each deployed on its own** with `scripts/deploy_falco_config.sh` (Phase 5 used one deployment scored as two views; Phase 7 deploys each configuration separately):

| Configuration | Rule files loaded | Positive-signal rules (Warning) |
|---|---|---|
| `baseline` | `pbl_rules.yaml` | `PBL OpenMetadata Environment Discovery`, `PBL OpenMetadata ServiceAccount Token Access`, `PBL OpenMetadata Payload Execution` |
| `baseline+v1` | + `pbl_rules_improved.yaml` | baseline set + `PBL Improved Script Execution From Tmp`, `PBL Improved ServiceAccount Token Access Any Tool` |
| `baseline+v2` | + `pbl_rules_v2.yaml` (v2 replaces v1, they are not stacked) | baseline set + `PBL v2 ServiceAccount Token Access Anchored Path`, `PBL v2 Unprofiled Script Execution From Tmp` |

- Informational "normal" rules are never a positive signal (same as Phase 5).
- Same evaluator, same dedup (`scripts/parse_falco_events.py`), same unit: one case x one repetition, 3 repetitions.
- **Rule attribution (supplementary):** for every run, the scored CSV keeps `rules_fired`. The results doc adds a table of which rule produced each positive signal, so "the v2 token rule stayed silent, the baseline token rule fired" can be seen directly.
- Metrics are reported **separately** for the dev set (13 cases: 11 `development` + 2 `development_posthoc`) and the holdout2 set (5 cases). A combined table, if shown, is labeled as combined.

## 5. Run order (fixed)

1. Probe fields (done in Phase 6, `results/phase6_field_probe_events.jsonl`).
2. Path 1 rule + tests. Commit.
3. Learning runs → raw output → generated profile → Path 2 rule + tests. Commit.
4. Freeze v2 (sha256 in `rules/frozen_hashes.sha256`; runner refuses to run on mismatch). Commit.
5. Dev set x 3 configurations x 3 reps. Commit the results.
6. Only then: holdout2 x 3 configurations x 3 reps, run once. Commit the results.
7. Docs, then slides.

If a v2 rule had to change after step 5 started, the dev results would be re-run and the change logged. If it had to change after step 6, the holdout2 cases would be spent and reported as such.

## 6. Commit record

The hash of the commit that adds this file is recorded in section 7 below, in the next commit (a commit can't contain its own hash).

## 7. Pre-registration commit hash

`9caac3285d164ceec92baac18e34d94d1b7fe4fc` ("Pre-register v2 holdout cases and learning set"). The first v2 rule is added in the commit after it ("Add anchored SA token path rule").
