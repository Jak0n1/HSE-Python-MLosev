"""Два графика на основе тех же данных, которые записаны в JSON."""

import textwrap

from advanced.risk import LEVELS

from basic.charts import INK, canvas, save

FACTORS = [("severity", "Приоритет", "#284D83"),
           ("frequency", "Число сигналов", "#148277"),
           ("diversity", "Разные правила", "#E6A138"),
           ("virustotal", "VirusTotal", "#AD4666")]
DATASETS = {"first-org-conf-2015.json": "FIRST 2015", "honeypot-2018.json": "Honeypot 2018"}


def legend(fig):
    fig.legend(loc="lower center", ncol=4, frameon=False, labelcolor=INK,
               bbox_to_anchor=(.5, .015), handlelength=1.1)


def draw_charts(report, output):
    summary = report["summary"]
    rows = report["findings"][:5]
    fig, ax = canvas("IP с наибольшим риском",
                     "Вклад каждого фактора в оценку по шкале от 0 до 100", summary)
    if rows:
        positions = range(len(rows))
        ax.set_yticks(positions, [textwrap.fill(r["ip"], 20) for r in rows],
                      fontfamily="DejaVu Sans Mono", fontsize=10)
        ax.set_ylim(len(rows) - .5, -.5)
        ax.set_xlim(0, 100)
        ax.barh(positions, [100] * len(rows), height=.54, color="#F1F4F8")
        starts = [0] * len(rows)
        for key, label, color in FACTORS:
            widths = [item["points"][key] for item in rows]
            ax.barh(positions, widths, left=starts, color=color, height=.54, label=label)
            for y, width in enumerate(widths):
                if width >= 5:
                    ax.text(starts[y] + width / 2, y, width, ha="center", va="center",
                            color=INK if key == "diversity" else "white", fontsize=9)
                starts[y] += width
        for y, row in enumerate(rows):
            ax.text(102, y, row["risk_score"], color=INK, va="center", weight="bold", size=12)
        legend(fig)
    save(fig, output / "top_ips.png")

    fig, ax = canvas("Распределение IP по уровням риска",
                     f'Адресов с ненулевой оценкой — {summary["threats"]}. Каждый IP учтён один раз.',
                     summary)
    if rows:
        levels = LEVELS[::-1]
        counts = [summary["by_level"][level] for level in levels]
        ax.set_yticks(range(4), [level.capitalize() for level in levels], fontsize=12)
        ax.set_ylim(3.55, -.55)
        ax.set_xlim(0, max(counts) * 1.08)
        findings = report["findings"]
        if {s["file"] for s in report["suricata"]["logs"]} == set(DATASETS) and all(
                len(r["sources"]) == 1 for r in findings):
            # Складывать части можно, только если группы адресов не пересекаются.
            starts = [0] * 4
            for (file, label), color in zip(DATASETS.items(), ("#284D83", "#148277")):
                group = [r["risk_level"] for r in findings if file in r["sources"]]
                widths = [group.count(level) for level in levels]
                ax.barh(range(4), widths, left=starts, height=.55, label=label, color=color)
                for y, width in enumerate(widths):
                    if width > max(counts) * .1:
                        ax.text(starts[y] + width / 2, y, width, ha="center", va="center",
                                color="white", fontsize=11)
                    starts[y] += width
            legend(fig)
        else:
            ax.barh(range(4), counts, height=.55,
                    color=["#B93549", "#CB6327", "#E6A138", "#148277"])
        for y, count in enumerate(counts):
            ax.annotate(str(count), (count, y), xytext=(9, 0), textcoords="offset points",
                        color=INK, va="center", weight="bold", size=13)
    save(fig, output / "risk_levels.png")
