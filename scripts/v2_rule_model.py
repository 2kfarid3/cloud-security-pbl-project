"""A small Python model of the v2 Falco rule conditions, used by the unit tests.

Falco itself can't be called on a hand-made event here, so the tests check this
model instead. To keep the model from drifting away from the real rules, it does
NOT hard-code the important values: it reads the anchored prefixes, the suffix and
(for Path 2) the profile lists straight out of rules/pbl_v2_values.yaml. The tests
also check that the rule condition text still contains each clause the model
assumes. The live dev runs (results/phase7_*) are the real end-to-end check.
"""
import os
import re

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
V2_VALUES = os.path.join(ROOT, "rules", "pbl_v2_values.yaml")
V2_RULES_KEY = "pbl_rules_v2.yaml"

TOKEN_MACRO = "pbl_real_sa_token_path"
TOKEN_RULE = "PBL v2 ServiceAccount Token Access Anchored Path"
OPEN_EVENTS = {"open", "openat", "openat2"}


def load_items(path=V2_VALUES):
    """Return the list of Falco rule/macro/list items in the v2 values file."""
    with open(path) as fh:
        values = yaml.safe_load(fh)
    return yaml.safe_load(values["customRules"][V2_RULES_KEY])


def find(items, kind, name):
    for item in items:
        if item.get(kind) == name:
            return item
    raise KeyError(f"{kind} {name!r} not found")


def token_path_spec(items):
    """(prefixes, suffix) read from the pbl_real_sa_token_path macro text."""
    cond = find(items, "macro", TOKEN_MACRO)["condition"]
    prefixes = re.findall(r"fd\.name startswith (\S+?)(?:\)|\s|$)", cond)
    suffixes = re.findall(r"fd\.name endswith (\S+?)(?:\)|\s|$)", cond)
    if not prefixes or len(suffixes) != 1:
        raise ValueError("unexpected macro shape: " + cond)
    return prefixes, suffixes[0]


def is_real_sa_token_path(fd_name, items):
    prefixes, suffix = token_path_spec(items)
    return any(fd_name.startswith(p) for p in prefixes) and fd_name.endswith(suffix)


def token_rule_fires(event, items):
    """event: dict with evt.type, evt.is_open_write, fd.name, container.name."""
    return (
        bool(event.get("container.id"))
        and event.get("evt.type") in OPEN_EVENTS
        and event.get("evt.is_open_write") is False
        and is_real_sa_token_path(event.get("fd.name") or "", items)
        and event.get("container.name") == "backend"
    )


# ---------------------------------------------------------------------------
# Path 2: workload-profiled /tmp script execution
# ---------------------------------------------------------------------------
TMP_RULE = "PBL v2 Unprofiled Script Execution From Tmp"
PROFILE_MACRO = "pbl_tmp_script_in_profile"
WORKLOADS_LIST = "pbl_v2_workloads"
# Falco's stock shell_binaries list (falco_rules.yaml, Falco 0.45.2); not in this repo.
SHELL_BINARIES = {"ash", "bash", "csh", "ksh", "sh", "tcsh", "zsh", "dash"}


def list_items(items, name):
    return list(find(items, "list", name)["items"])


def profile_map(items):
    """{workload: set(script paths)} as wired by the pbl_tmp_script_in_profile macro."""
    cond = find(items, "macro", PROFILE_MACRO)["condition"]
    pairs = re.findall(r"k8s\.pod\.label\[app\] = (\w+) and proc\.args in \((\w+)\)", cond)
    if not pairs:
        raise ValueError("unexpected macro shape: " + cond)
    return {workload: set(list_items(items, lst)) for workload, lst in pairs}


def tmp_rule_fires(event, items):
    """event: dict with container.id, spawned (bool), proc.name, proc.args,
    k8s.pod.label[app] (None on a non-owning node)."""
    args = event.get("proc.args") or ""
    workload = event.get("k8s.pod.label[app]")
    if not (event.get("container.id") and event.get("spawned")):
        return False
    if event.get("proc.name") not in SHELL_BINARIES:
        return False
    if not (args.startswith("/tmp/") or args.startswith("/tmp ")):
        return False
    if workload not in set(list_items(items, WORKLOADS_LIST)):
        return False
    return args not in profile_map(items).get(workload, set())
