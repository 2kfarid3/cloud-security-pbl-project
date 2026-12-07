# Rule Rationale

Covers every custom Category 1 Falco rule: what it matches, why that behavior is treated as suspicious (or expectedly benign), what each part of its condition means, its known benign look-alike, and its known bypass/coverage limit. Baseline rules (`category1/falco-values.yaml`, frozen — see `rules/baseline_falco_values.yaml` and its hash in `docs/environment.md`) and improved rules (`rules/improved_falco_values.yaml`) are both covered; the baseline entries restate what Phases 0-2 already found, the improved entries explain the Phase 4 design decisions.

## Baseline rules (unmodified)

### PBL Normal Configuration Read
- **Matches:** `cat` opening `/etc/hostname` or `/www/index.html` inside the `frontend` container.
- **Why labeled normal:** these are exactly the files `normal.sh` reads as routine diagnostics; both are non-sensitive, static, in-image files.
- **Condition parts:** `evt.type in (open, openat, openat2)` — any file-open syscall variant; `proc.name = cat` — specifically the `cat` binary; `fd.name in (...)` — the exact allowlisted paths; `container.name = frontend`.
- **Benign look-alike it does NOT need to distinguish:** none — it only fires on an already-benign allowlist, by design (Informational priority, "this is expected" labeling, not "this is attack-free").
- **Known limit:** allowlist is narrow by construction (confirmed in Phase 3's `normal_config_read_other_file` case: reading `/etc/resolv.conf` produces no alert at all). Absence of this alert must never be read as "suspicious," only as "not on this specific convenience list."

### PBL Normal Temporary File Activity / PBL Normal Curl Health Check
- **Matches:** writes to `/tmp/openmetadata-normal*` (frontend) or to the exact path `/tmp/openmetadata-health-response` (any container).
- **Why labeled normal:** these are the project's own synthetic normal-ops file paths.
- **Known asymmetry (Phase 2 finding):** the Curl Health Check rule has no `container.name` condition, unlike its sibling. Combined with the shared-kernel cross-node visibility described below, a single real event here is independently logged by all 3 Falco pods (raw count 3 for 1 real action) — handled by deduplication in `scripts/parse_falco_events.py`, not a double real event.

### PBL OpenMetadata Environment Discovery
- **Matches:** `env`, or `cat /proc/1/environ`, inside the `backend` container.
- **Why labeled suspicious:** this is literal post-RCE reconnaissance behavior documented in the 2024 OpenMetadata campaign — dumping environment variables is a common way to find embedded credentials/config secrets.
- **Known, confirmed false positive (Phase 3/4, `normal_legit_env_diagnostic`):** a system administrator running `env` for entirely legitimate diagnostic purposes produces the identical syscalls and is therefore flagged identically. This is reported as an accepted limitation, not "fixed" — Falco observes syscalls, not operator intent, and no process-level signal here distinguishes the two without extra context (who issued the command, whether it was interactive, etc.) that this lab's setup does not collect.

### PBL OpenMetadata ServiceAccount Token Access
- **Matches:** `cat` opening a path containing `kubernetes.io/serviceaccount` and ending in `token`, inside `backend`.
- **Why labeled suspicious:** reading the pod's own mounted credential is the concrete Kubernetes-specific credential-access step from the same campaign.
- **Confirmed false negative (Phase 4, `malicious_token_alt_tool`):** any tool other than literally `cat` (e.g. `head`) reads the identical real file with zero alert. Motivated the improved rule below.
- **Known over-match risk (holdout, not yet executed as of this writing):** `fd.name contains ... and fd.name endswith token` is a path-substring match, not an exact path match — `tests/test_matrix.csv`'s held-out `malicious_token_decoy_path` case exists specifically to measure whether a benign file that merely looks like the real path also matches. Not pre-judged here.

### PBL OpenMetadata Payload Execution
- **Matches:** a `sh` process whose arguments contain the literal substring `/tmp/openmetadata-payload.sh`, inside `frontend`.
- **Why labeled suspicious:** write-to-disk-then-execute from a world-writable scratch directory is the local-payload-execution step from the same campaign.
- **Confirmed false negative (Phase 4, `malicious_payload_other_name`):** the identical technique under a different filename is missed entirely.
- **Confirmed partial/coincidental match (Phase 4, `malicious_payload_alt_interpreter`):** swapping the interpreter to `ash` evades the `proc.name = sh` condition on the process that actually runs the payload — but the *outer* `sh -c '...'` wrapper process (from how `kubectl exec` itself invokes the whole block) still contains the path substring in its own command line and still matches. This produces one alert, but it is **not** a real detection of the interpreter swap — see `results/phase4_dev_case_findings.md` for the full reasoning. Treating this as "the rule caught it" would be a methodological error.
- **Known limit:** will also never fire for execution of a /tmp payload that neither matches this filename nor happens to be wrapped in a shell whose own argv restates the path — the realistic general case for an attacker who isn't being run through our specific test harness's invocation style.

## Shared architectural fact behind several of the above

kind's 3 "nodes" are containers on one shared host kernel (confirmed empirically in Phase 2 — see `docs/baseline_analysis.md`, "Cross-node event visibility"). Every Falco pod's `modern_ebpf` probe observes every container's syscalls host-wide; only the Falco pod on the same node as the target container can enrich the event with `container.name`/k8s fields. A rule condition with no such field requirement is therefore independently observed (and alerted) by every Falco pod for one real action. This is not scored as extra true positives — `scripts/parse_falco_events.py`'s `dedup_count` collapses same-container-id events from different hostnames within a short time window before any TP/FP/FN/TN decision is made.

## Improved rules (`rules/improved_falco_values.yaml`, additive, deployed alongside the unmodified baseline)

### PBL Improved Script Execution From Tmp
- **Matches:** any process whose binary is one of Falco's own stock `shell_binaries` macro (`sh`, `bash`, `ash`, `dash`, `ksh`, `csh`, `tcsh`, `zsh`) **and** whose own first argument is a path under `/tmp/` — evaluated on the actually-executing process itself, not an ancestor's command line.
- **Why generalized this way:** fixes both confirmed baseline gaps — a different filename (`malicious_payload_other_name`) and a different interpreter (`malicious_payload_alt_interpreter`) — by keying on "a shell is interpreting a script that lives in `/tmp`," which is what is actually suspicious about the technique, rather than one specific filename+interpreter pair. Keying on the executing process's *own* `proc.args` (not `proc.cmdline` substring matching on a parent) also removes the baseline rule's "coincidental outer-wrapper match" artifact — confirmed in the Phase 4 smoke test (`results/phase4_improved_rules_smoke.md`): this rule's one alert for the `ash` variant is the real `ash` process, not the wrapper.
- **Confirmed, accepted tradeoff (Phase 4 smoke test):** also fires on both of Phase 3's deliberately-designed `hard_normal` /tmp-script cases (`normal_tmp_script_other_name`, `normal_tmp_script_alt_interpreter`) — legitimate scripts placed and executed from `/tmp` are indistinguishable from the attack technique by this syscall pattern alone. This is the core measured instance of the project's research question (narrower rule → false negatives vs. broader rule → false positives), not an oversight.
- **Possible mitigation not implemented here:** an administrative allowlist of known-legitimate `/tmp` script paths/hashes could suppress specific recurring benign cases. Not added, because (a) it would need an operational process for who maintains the allowlist and how entries are approved/expired, which this lab has no stand-in for, and (b) any such allowlist is itself a bypass vector if an attacker can predict or land on an allowlisted path — both the operational basis and the bypass risk would need to be documented per-entry if this were pursued, per the project brief's explicit requirement. Left as a named option for future work rather than implemented speculatively.
- **No `container.name` restriction** (intentionally, to cover both `frontend` and `backend`), so it inherits the same cross-node triplication as `PBL Normal Curl Health Check` — handled by the same deduplication, not a new issue.

### PBL Improved ServiceAccount Token Access Any Tool
- **Matches:** the same file-path condition as the baseline token rule, but on any reading process (`proc.name` unconstrained) instead of only `cat`, and explicitly excludes write-opens (`evt.is_open_write=false`) so it only ever fires on a read of the credential, never on the (irrelevant) directory/file creation events Kubernetes itself generates when mounting the volume.
- **Why generalized this way:** fixes the confirmed `malicious_token_alt_tool` false negative (read via `head`) by removing the single point of evasion (the tool name) while deliberately leaving the file-path condition itself untouched.
- **Inherited, not introduced, limitation:** because the path condition is unchanged from the baseline, this rule inherits the exact same path-substring-matching question the held-out `malicious_token_decoy_path` case is designed to measure. Generalizing the *tool* match was a deliberate, scoped fix; broadening or narrowing the *path* match was deliberately left alone so that holdout case remains a meaningful, unbiased test of the original path logic.

## What Phase 4 did not do, and why

- **No multi-event time correlation.** The project brief explicitly warns against presenting a correlation-based detection as if it were a single Falco condition without implementing and testing the correlation component separately. Nothing here needed multi-event correlation to fix (each confirmed gap was a single-event matching problem), so none was introduced.
- **No ML, scoring model, or anomaly baseline.** Not warranted by the scale or the findings — both confirmed gaps had a direct, explainable single-condition fix.
- **No change to the Environment Discovery rule's false-positive behavior.** Intent cannot be recovered from syscalls alone here; see the baseline entry above. An allowlist could be added in a future iteration with the same operational-basis/bypass-risk documentation requirement noted for the /tmp-execution rule.

## v2 rules (`rules/pbl_v2_values.yaml`, Phase 6/7)

v2 is deployed as **baseline + v2**. The v2 rules replace the v1 improved rules in this configuration; they are not stacked on top of them. Baseline and v1 rule text are frozen and unchanged (hashes in `rules/frozen_hashes.sha256`). v2 adds no process-lineage logic and no scoring or correlation. Each v2 rule is one single-event Falco condition.

### v2: observed field evidence (Phase 6 probe)

A temporary probe rule file (`rules/probe/field_probe_values.yaml`, tag `pbl-probe`, never scored) was deployed once, together with baseline + v1. Filtered output: `results/phase6_field_probe_events.jsonl`.

| What was done | Field | Owning node (worker / worker2) | Other two nodes |
|---|---|---|---|
| `cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null` in backend | `fd.name` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | same value |
| same | `fd.nameraw` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | same value |
| `sh /tmp/pbl-field-probe.sh` in frontend, backend, db | `k8s.pod.label[app]` | `frontend` / `backend` / `db` | `<NA>` (null in JSON) |
| same | `proc.args` | `/tmp/pbl-field-probe.sh` | same value |
| same | `container.id` | filled | filled (same id) |

- The token is a symlink chain (`token -> ..data/token -> ..<timestamp>/token`), but `fd.name` shows the path **as the process opened it**, not the resolved target.
- `k8s.pod.label.app` (dot form) does not compile in Falco 0.45.2 ("unexpected token"). The bracket form `k8s.pod.label[app]` compiles and is filled in, so it is used.

### PBL v2 ServiceAccount Token Access Anchored Path (Path 1)

- **Matches:** the same as `PBL Improved ServiceAccount Token Access Any Tool` (any reading tool, `evt.is_open_write=false`, `container.name = backend`), but the path check is the macro `pbl_real_sa_token_path`: `fd.name` **starts with** `/var/run/secrets/kubernetes.io/serviceaccount/` (or `/run/secrets/kubernetes.io/serviceaccount/`, the same mount through the `/var/run -> /run` link in many images) **and ends with** `/token`.
- **Why substring → anchored prefix:** the v1/baseline condition (`contains kubernetes.io/serviceaccount` and `endswith token`) accepts any path that merely *looks like* the mount. The Phase 5 holdout `malicious_token_decoy_path` (`/tmp/fake/kubernetes.io/serviceaccount/token`) proved this (FP). The real mount always sits at a fixed directory, so the check should be anchored to that directory.
- **Evidence it still matches the real token:** the observed `fd.name` (above) starts with the first prefix and ends with `/token`. The resolved form (`.../serviceaccount/..data/token` or `.../..<timestamp>/token`) also matches, so a tool that opens the resolved path is still caught.
- **Remaining assumption / new blind spot (the trade-off):** the token must be mounted at the default directory. If a pod mounts the token at a **custom `mountPath`** that keeps the usual sub-path under another root (e.g. `/app/secrets/kubernetes.io/serviceaccount/token`), v1 still matched it and v2 no longer does. That is the new blind spot. A custom path without that sub-path at all (e.g. `/etc/sa/token`) was already missed by both v1 and baseline.
- **Limit inside the `baseline+v2` configuration:** the frozen baseline token rule (`cat` + substring) is still loaded. A decoy read with `cat` in backend still fires that baseline rule, so Path 1 can only remove the **v1** part of the decoy false positive. This was written down before any v2 run (`docs/phase6_preregistration.md`, note A). Rule attribution in `results/phase7_evaluation.md` shows which rule fired.

### PBL v2 Unprofiled Script Execution From Tmp (Path 2)

- **Matches:** the exact v1 condition (`spawned_process`, `proc.name in (shell_binaries)`, `proc.args` starts with `/tmp/` or `"/tmp "`), **and** the workload is one of `frontend/backend/db` (`k8s.pod.label[app] in (pbl_v2_workloads)`), **and** the script path is **not** in that workload's learned profile (`not pbl_tmp_script_in_profile`).
- **Workload identity choice:** `k8s.pod.label[app]`, the first option in the brief's order. It was filled in on the owning node for all three workloads in the probe, and the manifests label each workload with `app=`.
- **Script-path comparison:** v1 checks the script path with `proc.args` on the process that actually runs it. v2 compares `proc.args` as a **whole string** with the profile list (`proc.args in (list)`). For `sh /tmp/x.sh`, `proc.args` is exactly `/tmp/x.sh` (probe evidence). If a profiled script is run **with extra arguments**, `proc.args` is no longer equal to the listed path, so it is not treated as profiled and it alerts. That is the safe direction (more alerts, not fewer). Every learning run ran its script with no arguments.
- **Profile:** three generated lists (`pbl_profile_{frontend,backend,db}_tmp_scripts`) between the `BEGIN/END GENERATED PROFILE` markers. They are produced by `scripts/build_profile.py` from the raw learning output in `results/phase7_learning_raw/`, and nobody types them by hand. A unit test regenerates them from the committed raw output and fails if the rule file differs. Learning set design: `tests/learning/README.md`.
- **Cross-node handling:** k8s fields exist only on the node that runs the container. On the other two nodes `k8s.pod.label[app]` is `<NA>`. Without a guard, `pbl_tmp_script_in_profile` would be false there, and a **profiled** script would alert on the two non-owning nodes. The guard `k8s.pod.label[app] in (pbl_v2_workloads)` makes the rule false wherever the identity is missing, so only the owning node can fire. The evaluator dedup (`(rule, container.id)`, 50 ms, different hostnames) still applies on top. Unit tests cover both "only the owning node fires" and "three echoes = one detection".
- **Known weaknesses (pre-registered, measured in the holdout2 set):**
  - A profile can't allow legitimate behavior it has never seen (`holdout2_unprofiled_legit_tmp_script`; also the dev cases `normal_tmp_script_*`, whose `/tmp/healthcheck-cron.sh` is not in the learning set).
  - It is a **path** allowlist. The file's content is not checked, so an attacker who writes a payload to a profiled path is not flagged (`holdout2_profiled_path_reuse`).
  - A pod without one of the three `app` labels is not covered by this rule (v1 covered any container).
- **Future work, not built:** a "profiled-script tamper" rule that alerts when a profiled path is opened for write at runtime would target the path-reuse blind spot. It is out of scope for v2.
