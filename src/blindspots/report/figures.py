"""Figures of docs/RESULTS.md, drawn from results/*.json with plain matplotlib.

Each figure states its takeaway in its title; titles are computed from the numbers, so a
re-run on other data cannot leave a stale claim on a figure.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

CONFIG_ORDER = ["swift", "neo23x0", "ionstorm", "modular", "modular-excl"]
LABEL = {"swift": "SwiftOnSecurity", "neo23x0": "Neo23x0", "ionstorm": "ion-storm",
         "modular": "sysmon-modular\n(balanced)", "modular-excl": "sysmon-modular\n(chỉ loại trừ)"}
LABEL1 = {k: v.replace("\n", " ") for k, v in LABEL.items()}
# static classes, in stacking order: covered, three kinds of partial, three causes of death, unknown
SEGMENTS = [
    ("covered", "Phủ trọn (chứng minh)", "#1f7a5a", ""),
    ("exposed", "Một phần: chỉ do loại trừ", "#a9cbe8", ""),
    ("gap", "Một phần: có khe include", "#5b93c7", ""),
    ("eid", "Một phần: chết ở một số Event ID", "#24527f", ""),
    ("dead-type", "Chết: loại sự kiện không ghi", "#f2b36f", "///"),
    ("dead-include", "Chết: lọt mọi include", "#dd7b35", "///"),
    ("dead-exclude", "Chết: bị loại trừ", "#a8421f", "///"),
    ("unknown", "Chưa quyết định", "#bdbdbd", ""),
]
INK, INK2, GRID = "#1a1a1a", "#5c5c5c", "#e4e4e4"
SIZES = (10, 9, 8)                      # base / legend and notes / ticks, in points (figures are 7.2 in wide)


def style() -> None:
    base, mid, small = SIZES
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": base, "axes.titlesize": base, "axes.labelsize": base,
        "xtick.labelsize": small, "ytick.labelsize": small, "legend.fontsize": mid, "figure.titlesize": base + 1,
        "axes.titlelocation": "left", "axes.titleweight": "regular", "axes.spines.top": False,
        "axes.spines.right": False, "xtick.direction": "out", "ytick.direction": "out", "legend.frameon": False,
        "savefig.dpi": 200, "savefig.bbox": "tight", "savefig.pad_inches": 0.06, "axes.edgecolor": "#444444",
        "text.color": INK, "axes.labelcolor": INK, "xtick.color": "#444444", "ytick.color": "#444444",
        "pdf.fonttype": 42, "hatch.linewidth": 0.6, "hatch.color": "#ffffff",
    })


def load(results: Path) -> dict:
    r = {name: json.loads((results / f"{name}.json").read_text(encoding="utf-8"))
         for name in ("static", "replay", "repair", "meta")}
    with open(results / "verdicts.csv", encoding="utf-8") as fh:
        r["verdicts"] = list(csv.DictReader(fh))
    with open(results / "per_rule_replay.csv", encoding="utf-8") as fh:
        r["per_rule"] = list(csv.DictReader(fh))
    return r


def vn(x: float, nd: int = 1) -> str:
    """A number with a Vietnamese decimal comma."""
    return f"{x:.{nd}f}".replace(".", ",")


def pct_txt(v: float) -> str:
    if v == 0:
        return "0%"
    if v < 0.1:
        return "<0,1%"
    if v >= 99.95 and v < 100:
        return ">99,9%"
    return (f"{v:.0f}" if v >= 10 else vn(v)) + "%"


def segment_counts(st: dict, verdicts: list[dict], name: str) -> dict[str, int]:
    """Rules per segment of SEGMENTS for one configuration (from the verdict flags)."""
    out = dict.fromkeys([s[0] for s in SEGMENTS], 0)
    for row in verdicts:
        flag = row[name]
        if flag == "covered":
            out["covered"] += 1
        elif flag.startswith("partial:"):
            f = flag.split(":")[1].split("+")
            out["eid" if "eid" in f else "gap" if "gap" in f else "exposed"] += 1
        elif flag.startswith("dead:"):
            causes = flag.split(":")[1].split("+")
            if "exclude" in causes:
                out["dead-exclude"] += 1
            elif "include" in causes:
                out["dead-include"] += 1
            else:
                out["dead-type"] += 1
        elif flag in ("unknown", "rule-unsat"):
            out["unknown"] += 1
    return out


def _title(fig, text: str, width: int = 92) -> None:
    import textwrap
    fig.suptitle("\n".join(textwrap.wrap(text, width, break_on_hyphens=False)), x=0.0, ha="left",
                 fontsize=SIZES[0])


def _panel(ax, letter: str, title: str = "") -> None:
    ax.text(-0.01, 1.02, letter, transform=ax.transAxes, fontsize=SIZES[0] + 1, fontweight="bold",
            ha="right", va="bottom")
    if title:
        ax.set_title(title, loc="left", fontsize=SIZES[1], color=INK2, pad=4)


# --------------------------------------------------------------------------------- figure 1: classes
def classes_title(r: dict) -> str:
    n = r["static"]["rules"]
    dead = [r["static"]["configs"][c]["status"].get("dead", 0) for c in CONFIG_ORDER]
    cov = [r["static"]["configs"][c]["status"].get("covered", 0) for c in CONFIG_ORDER]
    return (f"Mỗi cấu hình khiến {min(dead)}–{max(dead)} trong {f'{n:,}'.replace(',', '.')} luật Sigma chắc chắn "
            f"không thể kích hoạt; "
            f"chỉ {min(cov)}–{max(cov)} luật được phủ trọn")


def fig_classes(r: dict, out: Path):
    n = r["static"]["rules"]
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(6.9, 3.5), gridspec_kw={"width_ratios": [1.55, 1], "wspace": 0.08},
                                 layout="constrained")
    y = np.arange(len(CONFIG_ORDER))[::-1]
    counts = {c: segment_counts(r["static"]["configs"][c], r["verdicts"], c) for c in CONFIG_ORDER}
    left = np.zeros(len(CONFIG_ORDER))
    for key, _, color, hatch in SEGMENTS:
        vals = np.array([100 * counts[c][key] / n for c in CONFIG_ORDER])
        ax.barh(y, vals, left=left, color=color, hatch=hatch, edgecolor="white", linewidth=0.6, height=0.68)
        left += vals
    ax.set_yticks(y, [LABEL[c] for c in CONFIG_ORDER])
    ax.set_xlim(0, 100)
    ax.set_xlabel(f"% trong {f'{n:,}'.replace(',', '.')} luật Sigma cho kênh Sysmon")
    ax.tick_params(axis="y", length=0)
    _panel(ax, "a", "Phân loại tĩnh của từng luật")
    # b: dead rules by cause (counts, direct labels)
    dead_keys = [s for s in SEGMENTS if s[0].startswith("dead")]
    left = np.zeros(len(CONFIG_ORDER))
    for key, _, color, hatch in dead_keys:
        vals = np.array([counts[c][key] for c in CONFIG_ORDER], dtype=float)
        bx.barh(y, vals, left=left, color=color, hatch=hatch, edgecolor="white", linewidth=0.6, height=0.68)
        left += vals
    for yy, tot in zip(y, left, strict=True):
        bx.text(tot + max(left) * 0.02, yy, f"{int(tot)}", va="center", fontsize=SIZES[2], color=INK)
    bx.set_yticks(y, [""] * len(y))
    bx.tick_params(axis="y", length=0)
    bx.set_xlim(0, max(left) * 1.18 if max(left) else 1)
    bx.set_xlabel("Số luật chết, theo nguyên nhân")
    _panel(bx, "b", "Luật chết")
    handles = [Patch(facecolor=c, hatch=h, edgecolor="white", label=lab) for _, lab, c, h in SEGMENTS]
    fig.legend(handles=handles, loc="outside lower center", ncols=3, fontsize=SIZES[2], handlelength=1.2,
               columnspacing=1.0)
    _title(fig, classes_title(r))
    fig.savefig(out)
    return fig


# --------------------------------------------------------------------------------- figure 2: replay check
def validation_title(r: dict) -> str:
    bad = sum(len(r["replay"]["configs"][c]["validation"]["dead_rules_with_kept_alerts"]) +
              len(r["replay"]["configs"][c]["validation"]["covered_rules_losing_alerts"]) for c in CONFIG_ORDER)
    ref = r["replay"]["reference"]["rules_firing"]
    verdict = "không luật nào trái với phân loại tĩnh" if bad == 0 else f"{bad} trường hợp trái với phân loại tĩnh"
    return f"Phát lại {ref} luật có cảnh báo trên dữ liệu tấn công: {verdict}"


def fig_validation(r: dict, out: Path):
    classes = [("covered", "Phủ trọn", "#1f7a5a"), ("partial", "Một phần", "#5b93c7"),
               ("dead", "Chết", "#a8421f")]
    fig, (ax, bx) = plt.subplots(1, 2, figsize=(6.8, 3.4), sharey=True,
                                 gridspec_kw={"width_ratios": [1, 1], "wspace": 0.06}, layout="constrained")
    y = np.arange(len(CONFIG_ORDER))[::-1]
    h = 0.25
    for k, (key, lab, color) in enumerate(classes):
        vals, counts = [], []
        for c in CONFIG_ORDER:
            d = r["replay"]["configs"][c]["by_static_status"].get(key)
            vals.append(100 * d["kept"] / d["alerts"] if d and d["alerts"] else np.nan)
            counts.append(d["rules"] if d else 0)
        ys = y + (1 - k) * h
        ax.barh(ys, np.nan_to_num(vals), height=h, color=color, label=lab, edgecolor="white", linewidth=0.5,
                hatch="///" if key == "dead" else "")
        for yy, v, nrules in zip(ys, vals, counts, strict=True):
            if nrules == 0:
                ax.text(1.5, yy, "–", ha="left", va="center", fontsize=SIZES[2], color=INK2)
            elif v == 0:
                ax.plot([0, 1.2], [yy, yy], color=color, lw=2.5, solid_capstyle="butt")
                ax.text(2.5, yy, "0%", ha="left", va="center", fontsize=SIZES[2] - 0.5, color=INK2)
            else:
                ax.text(v + 1.5, yy, pct_txt(v), ha="left", va="center", fontsize=SIZES[2] - 0.5, color=INK2)
    ax.set_yticks(y, [LABEL[c] for c in CONFIG_ORDER], fontsize=SIZES[2])
    ax.tick_params(axis="y", length=0)
    ax.set_xlim(0, 118)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel("% cảnh báo tham chiếu còn giữ")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncols=3, fontsize=SIZES[2], handlelength=1.0,
              columnspacing=0.8)
    _panel(ax, "a", "Theo lớp tĩnh của luật (cộng mọi cảnh báo)")
    # b: partial rules with reference alerts, by how many of their alerts the configuration keeps
    flags = {row["rule_id"]: row for row in r["verdicts"]}
    parts = [("none", "giữ 0%", "#a8421f", "///"), ("some", "giữ một phần", "#a9cbe8", ""),
             ("all", "giữ 100%", "#24527f", "")]
    left = np.zeros(len(CONFIG_ORDER))
    for key, lab, color, hatch in parts:
        vals = []
        for c in CONFIG_ORDER:
            k = 0
            for row in r["per_rule"]:
                if not flags[row["rule_id"]][c].startswith("partial"):
                    continue
                kept, ref = int(row[f"kept:{c}"]), int(row["reference_alerts"])
                k += (kept == 0) if key == "none" else (kept == ref) if key == "all" else (0 < kept < ref)
            vals.append(k)
        vals = np.array(vals, dtype=float)
        bx.barh(y, vals, left=left, color=color, hatch=hatch, edgecolor="white", linewidth=0.6, height=0.66,
                label=lab)
        for yy, v, x0 in zip(y, vals, left, strict=True):
            if v >= 12:
                bx.text(x0 + v / 2, yy, f"{int(v)}", ha="center", va="center", fontsize=SIZES[2] - 0.5,
                        color="white" if key != "some" else INK)
        left += vals
    bx.tick_params(axis="y", length=0, labelleft=False)
    bx.set_xlabel("Số luật một phần có cảnh báo")
    bx.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncols=3, fontsize=SIZES[2], handlelength=1.0,
              columnspacing=0.8)
    _panel(bx, "b", "Luật một phần: mỗi luật giữ bao nhiêu cảnh báo")
    _title(fig, validation_title(r))
    fig.savefig(out)
    return fig


# --------------------------------------------------------------------------------- figure 3: trade-off
def tradeoff_title(r: dict) -> str:
    cs = r["replay"]["configs"]
    best = max(CONFIG_ORDER, key=lambda c: cs[c]["rules_firing_pct"])
    lo = min(CONFIG_ORDER, key=lambda c: cs[c]["events_kept_pct"])
    return (f"Ghi ít nhất ({LABEL1[lo]}: {pct_txt(cs[lo]['events_kept_pct'])} sự kiện) giữ "
            f"{pct_txt(cs[lo]['rules_firing_pct'])} luật có cảnh báo; nhiều nhất là {LABEL1[best]} "
            f"({pct_txt(cs[best]['rules_firing_pct'])})")


LABEL_OFFSET = {"swift": (8, -2, "left"), "neo23x0": (10, -10, "left"), "ionstorm": (8, -7, "left"),
                "modular": (2, 14, "left"), "modular-excl": (-8, -9, "right")}


def fig_tradeoff(r: dict, out: Path):
    cs = r["replay"]["configs"]
    fig, ax = plt.subplots(figsize=(6.9, 3.7), layout="constrained")
    markers = {"swift": "o", "neo23x0": "s", "ionstorm": "D", "modular": "^", "modular-excl": "v"}
    for c in CONFIG_ORDER:
        x0, y0 = cs[c]["events_kept_pct"], cs[c]["rules_firing_pct"]
        ax.scatter([x0], [y0], s=46, marker=markers[c], color="#24527f", zorder=3)
        for variant, color in (("all", "#dd7b35"), ("high", "#1f7a5a")):
            p = cs.get(f"{c}+{variant}")
            if not p:
                continue
            x1, y1 = p["events_kept_pct"], p["rules_firing_pct"]
            if (x1, y1) != (x0, y0):
                ax.annotate("", (x1, y1), (x0, y0), arrowprops={"arrowstyle": "-|>", "color": color, "lw": 1.1,
                                                                "shrinkA": 4, "shrinkB": 2})
            ax.scatter([x1], [y1], s=26, marker=markers[c], facecolor="white", edgecolor=color, lw=1.2, zorder=3)
        dx, dy, ha = LABEL_OFFSET[c]
        ax.annotate(LABEL1[c], (x0, y0), xytext=(dx, dy), textcoords="offset points", fontsize=SIZES[2], color=INK,
                    ha=ha, va="center")
    ax.set_xscale("log")
    ax.set_xlabel("% sự kiện Sysmon của bộ dữ liệu được ghi (thang log)")
    ax.set_ylabel("% luật có cảnh báo còn kích hoạt")
    ax.grid(True, color=GRID, lw=0.6, zorder=0)
    ax.margins(0.08)
    handles = [plt.Line2D([], [], marker="o", ls="", color="#24527f", label="Cấu hình gốc"),
               plt.Line2D([], [], marker="o", ls="", mfc="white", mec="#dd7b35", label="+ bản vá (mọi mức)"),
               plt.Line2D([], [], marker="o", ls="", mfc="white", mec="#1f7a5a", label="+ bản vá (cao, nghiêm trọng)")]
    fig.legend(handles=handles, loc="outside lower center", ncols=3, fontsize=SIZES[2])
    _title(fig, tradeoff_title(r))
    fig.savefig(out)
    return fig


def make_all(results: Path, figdir: Path) -> list:
    style()
    figdir.mkdir(parents=True, exist_ok=True)
    r = load(results)
    return [(figdir / "fig1_classes.png", fig_classes(r, figdir / "fig1_classes.png")),
            (figdir / "fig2_replay.png", fig_validation(r, figdir / "fig2_replay.png")),
            (figdir / "fig3_tradeoff.png", fig_tradeoff(r, figdir / "fig3_tradeoff.png"))]


def build(results, figdir) -> None:
    for _, fig in make_all(Path(results), Path(figdir)):
        plt.close(fig)
