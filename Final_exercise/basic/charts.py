"""График базовой части и общие настройки оформления."""

import textwrap

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

INK = "#162940"
MUTED = "#49617B"
def canvas(title, subtitle, summary):
    fig = plt.figure(figsize=(10, 5), facecolor="white")
    fig.text(.055, .88, title, size=20, weight="bold", color=INK)
    fig.text(.055, .81, subtitle, size=11, color=MUTED)
    ax = fig.add_axes([.27, .16, .64, .56])
    ax.spines[:].set_visible(False)
    ax.tick_params(length=0, pad=10, colors=INK, labelsize=11)
    ax.set_xticks([])
    if summary["status"] == "no_data":
        note = "Нет данных для анализа"
    elif not summary["threats"]:
        note = "По доступным данным угроз не обнаружено"
    else:
        note = None
    if note:
        ax.set_axis_off()
        fig.text(.5, .45, note, ha="center", size=15, color=MUTED)
    return fig, ax


def save(fig, path):
    fig.savefig(path, dpi=160, facecolor="white")
    plt.close(fig)


def draw_alerts(report, output):
    rows = [r for r in report["findings"] if r["alerts"]][:5]
    summary = report["summary"]
    fig, ax = canvas("IP с наибольшим числом срабатываний",
                     "Количество событий alert в журналах Suricata по IP отправителя", summary)
    if rows:
        positions = range(len(rows))
        counts = [row["alerts"] for row in rows]
        labels = [textwrap.fill(row["ip"], 20) for row in rows]
        ax.set_yticks(positions, labels, fontfamily="DejaVu Sans Mono", fontsize=10)
        ax.set_ylim(len(rows) - .5, -.5)
        ax.set_xlim(0, max(counts) * 1.10)
        ax.barh(positions, counts, height=.54, color="#284D83")
        for y, count in enumerate(counts):
            label = f"{count:,}".replace(",", " ")
            ax.annotate(label, (count, y), xytext=(9, 0), textcoords="offset points",
                        color=INK, va="center", weight="bold", size=12)
        fig.text(.055, .065, "Один IP может вызвать несколько разных правил.",
                 size=10, color=MUTED)
    elif summary["threats"]:
        ax.set_axis_off()
        fig.text(.5, .45, "В журнале нет событий alert", ha="center", size=15, color=MUTED)
    save(fig, output / "top_ips.png")
