# v2 Learning Set (not evaluation cases)

These scripts are used **only** to build the v2 per-workload `/tmp` script profile (Path 2). They are not test cases and are never scored.

| Workload | Script | `/tmp` scripts it runs |
|---|---|---|
| frontend | `learn_frontend_routine.sh` | `/tmp/www-cache-warm.sh`, `/tmp/rotate-www-logs.sh` |
| backend | `learn_backend_routine.sh` | `/tmp/api-selfcheck.sh` |
| db | `learn_db_routine.sh` | `/tmp/db-disk-usage.sh` |

## Why a separate learning set, and why it is not just `normal.sh`

- The profile must be learned from runs that are **not** evaluation cases. `category1/normal.sh` is the dev case `baseline_normal`, so it is not reused as-is.
- `normal.sh` also never runs a script from `/tmp` (it only reads config files, writes a temp file and runs `curl`). A profile learned from it would be empty, and v2 would behave exactly like v1. That would not test the Path 2 idea at all.
- So the learning set follows the same pattern as `normal.sh` (an operator doing routine work through `kubectl exec`), but adds routine maintenance scripts that live in `/tmp`, one set per workload.

## Separation rules (checked before any v2 run)

- No learning script uses a path that any evaluation case uses. In particular it does **not** include `/tmp/healthcheck-cron.sh` (dev cases `normal_tmp_script_other_name` and `normal_tmp_script_alt_interpreter`) or any `holdout2_*` path.
- One exception is on purpose and is part of the holdout design: `holdout2_profiled_path_reuse` re-uses the learned path `/tmp/www-cache-warm.sh` with **new, malicious content**. The learning set defines that path. The holdout attacks it.
- The learning set was fixed in the Phase 6 pre-registration commit, before any v2 rule existed, and is not changed after v2 results are seen.

## How it is run

`scripts/run_learning_set.sh` deploys the `learning` Falco configuration (`rules/learning_falco_values.yaml`, log-only), runs each script 3 times, and saves the raw Falco output under `results/phase7_learning_raw/`. `scripts/build_profile.py` then turns that raw output into the three profile lists inside `rules/pbl_v2_values.yaml`.
