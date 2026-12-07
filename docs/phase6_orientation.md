# Phase 6 Orientation: What Exists Before v2

Written on 2026-12-07, before any v2 change. It lists the real file paths that later Phase 6/7 steps refer to, and the state checks run before starting.

## Files found

| Role | Path | Notes |
|---|---|---|
| Baseline rules (frozen) | `category1/falco-values.yaml` | Original testbed file. Never edited. |
| Baseline rules (frozen copy) | `rules/baseline_falco_values.yaml` | Byte-for-byte copy of the file above. |
| v1 improved rules (frozen from now on) | `rules/improved_falco_values.yaml` | 2 additive rules. Loaded alongside baseline. |
| Case registry / test matrix | `tests/test_matrix.csv` (+ `tests/README.md`) | Pre-registered ground truth (`expected_class`) and split. |
| Case scripts | `category1/*.sh` (4 baseline replays), `tests/scripts/*.sh` (9 added cases) | |
| Per-case runner | `scripts/run_baseline_case.sh` | Runs one script once, writes one manifest row (start/end/exit/validity). |
| Log collector | `scripts/collect_falco_logs.sh` | One `kubectl logs -f --since-time` per Falco pod, one JSONL file per node. |
| Parser + dedup | `scripts/parse_falco_events.py` | Windows events per run, dedups cross-node echoes by `(rule, container.id)` + 50 ms + different hostname. |
| Metrics | `scripts/metrics.py` | `classify_run`, `compute_metrics`. |
| Scorer | `scripts/evaluate_matrix.py` | Scores "baseline" and "baseline+improved" views by positive-rule sets. |
| Charts | `scripts/make_charts.py` | Builds charts from the scored CSV. |
| Unit tests | `tests/test_evaluator.py` | 14 tests. |
| Hash freeze | `docs/environment.md` ("Phase 4 update") | Hashes recorded in docs only. **No script enforced them before this phase** (see below). |
| Phase 5 results | `results/phase5_*.csv`, `results/phase5_evaluation.md` | 13 cases x 3 reps = 39 runs. |
| Docs | `docs/methodology.md`, `docs/rule_rationale.md`, `docs/report.md`, `docs/environment.md`, `docs/baseline_analysis.md` | |
| Slides | `presentation/category1_falco_detection.pptx` / `.pdf` | 13 slides. |

There was no matrix-level runner script in the repo: Phase 5 called `run_baseline_case.sh` once per case and repetition by hand. Phase 7 adds `scripts/run_config_matrix.sh` for this (see below).

## Checks run before any change

| Check | Result |
|---|---|
| `python3 -I -m unittest discover tests` | 14 tests, all OK |
| `kubectl config current-context` | `kind-pbl-security` |
| Nodes | 3/3 Ready (`control-plane`, `worker`, `worker2`), k8s v1.31.0 |
| Falco pods | 3/3 `2/2 Running`, one per node |
| Workloads | `frontend` (2/2), `backend` (1/1), `db` (1/1), labels `app=frontend/backend/db` |
| `fs.inotify.max_user_instances` | 1024 (runtime fix still in place) |
| Helm release | `falco`, revision 3, chart 9.2.2, app 0.45.2 |
| Helm non-rule values | `tty: true`, `falco.json_output: true`, `falco.rule_matching: all` |

### Hashes (match the values recorded in `docs/environment.md`)

| Item | sha256 |
|---|---|
| `category1/falco-values.yaml` | `60e72ff536f60552d2defb220a99e9ea23da4973bb0e9ff0fc19c48579e65977` |
| `rules/baseline_falco_values.yaml` | `60e72ff536f60552d2defb220a99e9ea23da4973bb0e9ff0fc19c48579e65977` |
| `rules/improved_falco_values.yaml` | `e1c584b9a03efe8e7cfe3dda37c1f0c544b054becd34fb5027e282366f618aba` |
| `/etc/falco/rules.d/pbl_rules.yaml` (in all 3 Falco pods) | `7876a67970d04efa7f524f78529d37486141fad3abeeeec48f3e34b4912c03bf` |
| `/etc/falco/rules.d/pbl_rules_improved.yaml` (in all 3 Falco pods) | `5ffdd97c5b523348b5e65d5cd39e49f3ec3cf672dbac6425d948b638032c3360` |

## Gaps found, and how Phase 6/7 handles them

1. **Freeze was documentation only.** Nothing refused to run when a deployed rule file changed. Phase 7 adds `rules/frozen_hashes.sha256` (local files and deployed rule contents for baseline, v1 and v2) and `scripts/verify_rule_freeze.sh`. The new runner calls it before every configuration and stops if any hash differs.
2. **Helm flags trap.** `install.sh` set `tty`, `json_output` and `rule_matching` with `--set`, which a plain `helm upgrade -f` drops (Phase 4 bug). These are now kept in `rules/helm_base_values.yaml`, and `scripts/deploy_falco_config.sh` always passes it first. It also never uses `--reuse-values`, so a rule file from an older configuration can't stay mounted by accident.
3. **Three configurations, not two views.** Phase 5 deployed baseline+v1 once and scored two views from rule subsets. For Phase 7, each configuration (`baseline`, `baseline+v1`, `baseline+v2`) is deployed on its own, and each run is scored with that configuration's own positive-rule set.

## Field evidence (Phase 6 probe)

A temporary probe rule file (`rules/probe/field_probe_values.yaml`, tagged `pbl-probe`, never scored) was deployed once to check which fields work. The filtered output is kept in `results/phase6_field_probe_events.jsonl`. The findings are in `docs/rule_rationale.md` ("v2: observed field evidence"). In short:

- `fd.name` for a `cat` of the real token = `/var/run/secrets/kubernetes.io/serviceaccount/token`. This is the path as typed, not the resolved symlink target (`..data/token`). It is the same on all 3 nodes.
- `k8s.pod.label[app]` works (`k8s.pod.label.app` does not compile in Falco 0.45.2). It holds `frontend` / `backend` / `db` on the node that runs the pod and `<NA>` on the other two nodes. `container.id` is filled on all nodes.
- `proc.args` for `sh /tmp/x.sh` = `/tmp/x.sh` (the script path alone).
