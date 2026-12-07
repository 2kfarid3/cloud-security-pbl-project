#!/usr/bin/env python3
"""Build the v2 per-workload /tmp script profile from raw learning-run Falco output.

Reads every *.jsonl file in the learning raw directory (scripts/run_learning_set.sh),
keeps only "PBL Learning Tmp Script Execution" events whose workload identity
(k8s.pod.label[app]) is filled in, and emits one Falco list per workload: the
sorted, de-duplicated script paths (proc.args) that workload ran.

Events from Falco pods on other nodes carry k8s.pod.label[app] = <NA> (null in the
JSON) because only the owning node can enrich k8s fields (docs/phase6_orientation.md).
They are skipped, never guessed.

The lists are written between the BEGIN/END markers in rules/pbl_v2_values.yaml.
The profile must never be edited by hand: re-run this script instead.

Usage:
  build_profile.py <learning_raw_dir> [--write <v2_values_yaml>] [--check <v2_values_yaml>]
  (no flag: print the generated block to stdout)
"""
import glob
import json
import os
import sys

LEARNING_RULE = "PBL Learning Tmp Script Execution"
IDENTITY_FIELD = "k8s.pod.label[app]"
SCRIPT_FIELD = "proc.args"
WORKLOADS = ("frontend", "backend", "db")

BEGIN = "    # BEGIN GENERATED PROFILE (scripts/build_profile.py; do not hand-edit)"
END = "    # END GENERATED PROFILE"


def load_learning_events(raw_dir):
    events = []
    for path in sorted(glob.glob(os.path.join(raw_dir, "*.jsonl"))):
        with open(path, errors="replace") as fh:
            for line in fh:
                idx = line.find("{")
                if idx == -1:
                    continue
                try:
                    obj = json.loads(line[idx:])
                except json.JSONDecodeError:
                    continue
                if obj.get("rule") == LEARNING_RULE:
                    events.append(obj)
    return events


def build_profile(events):
    """Return {workload: sorted list of unique script paths} for WORKLOADS."""
    profile = {w: set() for w in WORKLOADS}
    for e in events:
        fields = e.get("output_fields", {})
        workload = fields.get(IDENTITY_FIELD)
        script = fields.get(SCRIPT_FIELD)
        if not workload or workload == "<NA>" or not script:
            continue
        if workload not in profile:
            continue  # only the three known workloads have a profile
        profile[workload].add(script)
    return {w: sorted(paths) for w, paths in profile.items()}


def render_block(profile):
    lines = [BEGIN]
    for w in WORKLOADS:
        items = ", ".join(json.dumps(p) for p in profile[w])
        lines.append(f"    - list: pbl_profile_{w}_tmp_scripts")
        lines.append(f"      items: [{items}]")
        lines.append("")
    lines.append(END)
    return "\n".join(lines)


def replace_block(text, block):
    start = text.index(BEGIN)
    end = text.index(END) + len(END)
    return text[:start] + block + text[end:]


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    raw_dir = argv[1]
    block = render_block(build_profile(load_learning_events(raw_dir)))

    if len(argv) == 2:
        print(block)
        return 0

    flag, target = argv[2], argv[3]
    with open(target) as fh:
        text = fh.read()
    new_text = replace_block(text, block)

    if flag == "--write":
        with open(target, "w") as fh:
            fh.write(new_text)
        print(f"profile written to {target}")
        return 0
    if flag == "--check":
        if new_text != text:
            print("PROFILE MISMATCH: the rule file does not match the raw learning output", file=sys.stderr)
            return 1
        print("profile matches raw learning output")
        return 0
    print(f"unknown flag {flag}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
