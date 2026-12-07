#!/usr/bin/env python3
"""Phase 7 charts, built only from the scored CSV (results/phase7_scored_runs.csv),
so the charts, results/phase7_evaluation.md and the slides use the same numbers.

Charts (one per evaluation set, never mixed):
  phase7_metrics_<set>.png    precision / recall / F1 / FPR, baseline vs +v1 vs +v2
  phase7_confusion_<set>.png  TP / FP / FN / TN run counts, same three configurations

Usage: make_charts_v2.py <scored_csv> <out_dir>
"""
import csv
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker as mticker  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate_configs as ec  # noqa: E402

# Categorical palette, fixed order (checked for color-vision-deficiency separation).
COLORS = {"baseline": "#c98b52", "baseline+v1": "#6f8fd0", "baseline+v2": "#3b5ea8"}
LABELS = {"baseline": "Baseline", "baseline+v1": "Baseline + v1", "baseline+v2": "Baseline + v2"}
TEXT = "#2b2b2b"
MUTED = "#6b6b6b"
GRID = "#e4e2dc"
SET_TITLES = {"dev": "Dev set", "holdout2": "New holdout set"}


def style():
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 12,
        "axes.edgecolor": GRID,
        "axes.labelcolor": MUTED,
        "text.color": TEXT,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
    })


def grouped_bars(ax, categories, series, value_fmt):
    """series: list of (config, values); a value of None is drawn as an 'N/A' label."""
    n = len(series)
    width = 0.8 / n
    gap = 0.012  # small surface gap between neighbouring bars
    for i, (config, values) in enumerate(series):
        xs = [x - 0.4 + width * (i + 0.5) for x in range(len(categories))]
        heights = [0 if v is None else v for v in values]
        bars = ax.bar(xs, heights, width - gap, color=COLORS[config], label=LABELS[config], zorder=2)
        for b, v in zip(bars, values):
            text = "N/A" if v is None else value_fmt(v)
            ax.annotate(text, (b.get_x() + b.get_width() / 2, b.get_height()), xytext=(0, 3),
                        textcoords="offset points", ha="center", fontsize=10, color=TEXT)
    ax.set_xticks(range(len(categories)))
    ax.set_xticklabels(categories)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.yaxis.grid(True, color=GRID, zorder=0)
    ax.tick_params(axis="y", length=0)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)


def main():
    scored_csv, out_dir = sys.argv[1], sys.argv[2]
    with open(scored_csv, newline="") as fh:
        rows = list(csv.DictReader(fh))
    summary = ec.summarize(rows)
    style()
    written = []

    for s in ec.SET_ORDER:
        configs = [c for c in ec.CONFIG_ORDER if (s, c) in summary]
        if not configs:
            continue
        n = summary[(s, configs[0])][1]["sample_size"]
        cases = len({r["case_id"] for r in rows if r["eval_set"] == s})

        def num(v):
            return v if isinstance(v, float) else None

        metric_names = ["Precision", "Recall", "F1", "False positive rate"]
        keys = ["precision", "recall", "f1", "false_positive_rate"]
        series = [(c, [num(summary[(s, c)][1][k]) for k in keys]) for c in configs]
        fig, ax = plt.subplots(figsize=(8, 4.6), dpi=200)
        grouped_bars(ax, metric_names, series, lambda v: f"{v:.2f}")
        ax.set_ylim(0, 1.12)
        ax.set_ylabel("Score (0 to 1)")
        ax.set_title(f"{SET_TITLES[s]}: detection metrics per configuration\n"
                     f"n = {n} runs per configuration ({cases} cases x 3 repetitions)",
                     fontsize=12, color=TEXT)
        fig.tight_layout()
        path = os.path.join(out_dir, f"phase7_metrics_{s}.png")
        fig.savefig(path)
        plt.close(fig)
        written.append(path)

        labels = ["TP", "FP", "FN", "TN"]
        series = [(c, [summary[(s, c)][0][k] for k in labels]) for c in configs]
        fig, ax = plt.subplots(figsize=(8, 4.6), dpi=200)
        grouped_bars(ax, labels, series, lambda v: f"{int(v)}")
        ax.yaxis.set_major_locator(mticker.MaxNLocator(integer=True))
        ax.set_ylim(0, max(max(v for _, vals in series for v in vals) * 1.15, 1))
        ax.set_ylabel("Runs")
        ax.set_title(f"{SET_TITLES[s]}: run outcomes per configuration\n"
                     f"n = {n} runs per configuration ({cases} cases x 3 repetitions)",
                     fontsize=12, color=TEXT)
        fig.tight_layout()
        path = os.path.join(out_dir, f"phase7_confusion_{s}.png")
        fig.savefig(path)
        plt.close(fig)
        written.append(path)

    print("\n".join(f"wrote {p}" for p in written))


if __name__ == "__main__":
    main()
