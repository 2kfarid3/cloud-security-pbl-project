# Phase 7 Summary (v2)

## What changed
- **Path 1, exact token path:** `PBL v2 ServiceAccount Token Access Anchored Path`. The token path must **start with** the real mount folder (`/var/run/secrets/kubernetes.io/serviceaccount/` or `/run/...`) and end with `/token`, instead of only *containing* `kubernetes.io/serviceaccount`.
- **Path 2, workload profile:** `PBL v2 Unprofiled Script Execution From Tmp`. This is v1's `/tmp` script rule, but it stays quiet when the script path is in the learned profile of the workload (pod label `app`). The profile is generated from dedicated learning runs (`results/phase7_learning_raw/`), never typed by hand.
- **Method:** the old holdouts moved to the dev set, and 5 new holdouts were committed before any v2 rule (`9caac32`). v2 was frozen with sha256, and the runner refuses to run on a hash mismatch. Each configuration was deployed on its own. Dev results were committed before the holdout run.
- **Rules not touched:** baseline and v1 rule text are unchanged (hashes verified before and after the work). No PID-lineage logic and no scoring or correlation logic were added.

## Numbers

| | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Dev: baseline / +v1 / +v2 (n=39 each) | 0.667 / 0.600 / 0.600 | 0.571 / 0.857 / 0.857 | 0.615 / 0.706 / 0.706 | 0.333 / 0.667 / 0.667 |
| Holdout2: baseline / +v1 / +v2 (n=15 each) | 0.000 / 0.600 / 0.500 | 0.000 / 1.000 / 0.667 | 0.000 / 0.750 / 0.571 | 0.500 / 1.000 / 1.000 |

All 162 runs were valid and every case was deterministic. Full tables and per-case results: `results/phase7_evaluation.md`.

## Every v2 FP and FN, in one sentence each
- `normal_tmp_script_other_name` / `normal_tmp_script_alt_interpreter` (FP): their script `/tmp/healthcheck-cron.sh` was never seen in the learning runs, so the profile can't allow it.
- `holdout2_unprofiled_legit_tmp_script` (FP): the same reason, a new legitimate script that the profile has never seen.
- `normal_legit_env_diagnostic` (FP): running `env` for diagnosis and for recon produce the same syscalls, and the frozen baseline rule fires on both.
- `malicious_token_decoy_path` / `holdout2_token_decoy_alt_prefix` (FP): the v2 rule correctly ignores these lookalike paths, but the frozen baseline token rule still fires on a `cat` of any path that contains the token sub-path.
- `holdout2_profiled_path_reuse` (FN): the attacker put a payload at a path that is on the allow list, and the profile checks paths, not content.
- `malicious_credential_existence_probe` (FN): no rule looks at a file-existence check that never reads the file (left open on purpose).

## New limitations
- A profile can't allow legitimate behavior it has never seen.
- A path allowlist can be reused by an attacker (the content is not checked).
- The anchored token match misses a token mounted at a custom `mountPath`.
- The v2 `/tmp` rule only covers pods labeled `app=frontend|backend|db`.
- Inside `baseline+v2`, the frozen baseline token rule hides the Path 1 effect in the headline numbers.
- No pre-registered case measured the *benefit* of Path 2 (a profiled, legitimate script staying quiet).
- Still open: the credential existence-probe gap; `env` diagnostics can't be told apart from recon; n is a determinism check, not a real-world sample.

## Answer to the v2 research question
*Can a per-workload behavior profile win back the false-positive cost of generalization without losing the recall gain, and what new blind spots does it add?* **In this testbed, no, it did not help.** On the dev set v2 scored exactly the same as v1 (FPR 0.667, recall 0.857). Every false positive that v1 added came from a legitimate script the learning runs never saw, and a profile can only quiet behavior it has already seen. On the new holdout set v2 was **worse** than v1 (recall 1.000 → 0.667, F1 0.750 → 0.571, FPR still 1.000). The reason is the predicted blind spot: an attacker who reuses an allowed `/tmp` path is not flagged. The profile did keep its core promise, because an unknown `/tmp` script in a profiled workload still alerted. Path 1 worked at the rule level: the v2 token rule ignored both decoy paths and still caught the real token read with `dd`. But the frozen baseline token rule still fires on the decoys, so the headline false-positive count did not move. Finally, no pre-registered case measured the benefit side of Path 2. A fair test of it needs benign cases that repeat known, profiled behavior, plus a guard against path reuse (for example the "profiled-script tamper" rule, which was left as future work).
