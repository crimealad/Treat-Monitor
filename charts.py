"""Три графика на основе тех же строк, которые записываются в отчёт."""
from collections import Counter

from matplotlib.figure import Figure
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

from analysis import LEVELS


INK = "#152B43"
GREY = "#50657A"
GRID = "#DFE7EE"
COLORS = ["#377FB5", "#208779", "#DB8A29", "#BE4356"]


def canvas(title, subtitle, margin=0.085):
    fig = Figure(figsize=(10, 5.4), dpi=160, facecolor="white")
    fig.text(0.06, 0.865, title, weight="bold", size=21, color=INK)
    fig.text(0.06, 0.79, subtitle, size=11.5, color=GREY)
    ax = fig.add_axes((margin, 0.18, 0.95 - margin, 0.54))
    ax.set_axisbelow(True)
    ax.tick_params(length=0, pad=10, colors=GREY, labelsize=11)
    for spine in ax.spines.values():
        spine.set_visible(False)
    return fig, ax


def number(value):
    return f"{value:g}".replace(".", ",")


def top_ips(threats, path):
    top = threats[:5]
    labels = [row["ip"] for row in top]
    width = max(map(len, labels), default=0)
    margin = max(0.22, 0.04 + 0.0102 * width)
    fig, ax = canvas(
        "IP-адреса с наибольшим риском",
        "Вклад каждого фактора в итоговую оценку по шкале от 0 до 100",
        margin,
    )
    ax.set_xlim(0, 111)
    ax.set_xticks(range(0, 101, 20))
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_yticks(range(len(top)), labels, family="DejaVu Sans Mono",
                  size=10 if width <= 17 else 9, color=INK)
    ax.invert_yaxis()
    series = [
        ("cvss", "CVSS", "#245380"),
        ("vt", "VirusTotal", "#5779BF"),
        ("severity", "Приоритет", "#1B9285"),
        ("alerts", "Срабатывания", "#86CDB6"),
        ("dns", "DNS", "#EDAE4E"),
    ]
    for i, item in enumerate(top):
        left = 0
        for key, _, color in series:
            value = item["points"][key]
            ax.barh(i, value, left=left, color=color, height=0.59)
            left += value
        ax.text(left + 1.6, i, number(item["risk_score"]), color=INK, size=12,
                va="center", weight="bold")
    if not top:
        ax.set_axis_off()
        ax.text(0.5, 0.5, "Нет угроз для отображения", transform=ax.transAxes,
                ha="center", color=GREY, size=14)
    fig.legend(handles=[Patch(color=c, label=label) for _, label, c in series],
               loc="lower center", ncol=5, bbox_to_anchor=(0.5, 0.005),
               labelcolor=INK, frameon=False, fontsize=10.5, handlelength=1.05)
    fig.savefig(path)


def risk_levels(threats, path):
    total = len(threats)
    counts = Counter(t["risk_level"] for t in threats)
    values = [counts[level] for level in LEVELS]
    fig, ax = canvas(
        "Распределение угроз по уровню риска",
        f"Всего IP-адресов с признаками угрозы — {total}. Каждый адрес учтён один раз.",
    )
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_ylim(0, max(1, max(values)) * 1.24)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
    ax.set_xticks(range(4), [name.capitalize() for name in LEVELS], color=INK, size=12)
    ax.bar(range(4), values, color=COLORS, width=0.56)
    for i, count in enumerate(values):
        share = f"{100 * count / total:.1f}".rstrip("0").rstrip(".") if total else "0"
        label = f"{count}  ·  {share.replace('.', ',')} %"
        ax.annotate(label, (i, count), xytext=(0, 7), textcoords="offset points",
                    ha="center", va="bottom", color=INK, size=12, weight="bold")
    fig.text(0.5, 0.04, "Над столбцами указаны число адресов и их доля среди всех угроз.",
             color=GREY, ha="center", size=10.5)
    fig.savefig(path)


def cvss_chart(vulns, threshold, path):
    # Берём по одной оценке на CVE из событий, без списка наблюдения.
    scores = [v["score"] for v in vulns.values() if v["score"] is not None]
    above = sum(score >= threshold for score in scores)
    fig, ax = canvas(
        "Распределение оценок CVSS",
        f"Уникальных CVE с оценкой в журнале — {len(scores)}. "
        f"Из них с оценкой от {number(threshold)} — {above}.",
    )
    ax.set_xlim(-0.15, 10.15)
    ax.set_xticks(range(11))
    ax.set_xlabel("Оценка CVSS", color=GREY, labelpad=10)
    ax.grid(axis="y", color=GRID)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
    if scores:
        ax.hist(scores, bins=range(11), color="#245380", rwidth=0.8)
        ax.axvline(threshold, color="#BE4356", linestyle="--", label="Порог высокого CVSS")
        ax.legend(frameon=False, loc="upper left")
    else:
        ax.set_ylim(0, 1)
        ax.text(5, 0.5, "В журнале нет CVE с известной оценкой", ha="center", color=GREY)
    fig.savefig(path)
