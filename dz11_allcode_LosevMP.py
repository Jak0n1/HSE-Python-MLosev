# Запуск: python Losev_Matvey_DZ11_logs.py

import argparse
import json
import os
import urllib.parse
import urllib.request
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from openpyxl.chart import BarChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

DEFAULT_FILE = Path(__file__).with_name("botsv1.json")
EVENT_NAMES = {
    4625: "Ошибка входа",
    4672: "Особые привилегии при входе",
    4703: "Изменение привилегий токена",
    4720: "Создание учётной записи",
    4740: "Блокировка учётной записи",
    1102: "Очистка журнала аудита",
}


def load_logs(path):
    with path.open(encoding="utf-8") as file:
        logs = pd.json_normalize(item["result"] for item in json.load(file))

    windows = logs[logs["sourcetype"].str.startswith(
        "WinEventLog:", na=False
    )].copy()
    windows["EventID"] = pd.to_numeric(
        windows["EventCode"], errors="coerce"
    ).astype("Int64")

    dns = logs[logs["EventCode"] == "DNS"].copy()
    dns["QueryName"] = dns["QueryName"].str.strip().str.lower().str.rstrip(".")
    return windows, dns


def dns_reason(domain):
    labels = domain.split(".")
    if "c2" in labels[:-2]:
        return "Метка c2 в поддомене"

    # Длинная смесь букв и цифр может быть машинно созданной меткой
    for label in labels[:-1]:
        digits = sum(char.isdigit() for char in label)
        if len(label) >= 8 and digits >= 3 and any(c.isalpha() for c in label):
            return "Длинная буквенно-цифровая метка"
    return ""


def process_chains(windows):
    # Создание процесса -> изменение привилегий тем же процессом.
    times = windows["_time"].str.replace(" MDT", " -0600", regex=False)
    rows = windows.assign(time=pd.to_datetime(
        times, format="mixed", utc=True, errors="coerce"
    ))
    active = {}
    matches = {}
    ordered = rows.dropna(subset=["time"]).sort_values("time", kind="stable")
    for index, row in ordered.iterrows():
        code = row["EventID"]
        if pd.isna(code) or code not in (4688, 4689, 4703):
            continue
        pid = row["New_Process_ID" if code == 4688 else "Process_ID"]
        host = row["ComputerName"]
        if pd.isna(pid) or pd.isna(host):
            continue
        key = (host.lower(), str(pid).lower())
        if code == 4688:
            active[key] = row["time"]
        elif code == 4689:
            active.pop(key, None)
        elif key in active:
            delay = row["time"] - active[key]
            if pd.Timedelta(0) < delay <= pd.Timedelta(minutes=5):
                matches[index] = "4688 → 4703: изменение привилегий процесса"
                print(f"Цепочка {host}, PID {pid}: {active[key]} → {row['time']}")
    return matches


def vt_flag(domain, api_key):
    url = "https://www.virustotal.com/api/v3/domains/"
    request = urllib.request.Request(
        url + urllib.parse.quote(domain, safe=""), headers={"x-apikey": api_key}
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            attributes = json.load(response)["data"]["attributes"]
            stats = attributes["last_analysis_stats"]
        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"DNS {domain}: отчёт VirusTotal недоступен ({error})")
        return False, "Отчёт недоступен"

    print(f"DNS {domain}: VirusTotal malicious={malicious}, "
          f"suspicious={suspicious}")
    flag = malicious >= 1 or suspicious >= 2
    return flag, f"malicious={malicious}, suspicious={suspicious}"


def plot_top(events, domains, path):
    sns.set_theme(style="whitegrid")
    rows = min(len(events), 10) + min(len(domains), 10)
    fig, axes = plt.subplots(2, 1, figsize=(11, 3 + 0.45 * rows))
    groups = [
        (events, "Подозрительные события Windows · типов", "Количество событий", "#357390"),
        (domains, "Подозрительные DNS-запросы · доменов", "Количество запросов", "#32745d"),
    ]
    for axis, (counts, title, xlabel, color) in zip(axes, groups):
        top = counts.head(10).sort_values()
        shown = str(len(top))
        if len(counts) > len(top):
            shown += f" из {len(counts)}"
        axis.set(title=f"{title}: {shown}", xlabel=xlabel)
        if top.empty:
            axis.text(0.5, 0.5, "Совпадений нет", ha="center",
                      transform=axis.transAxes)
            axis.set_yticks([])
            continue
        bars = axis.barh(top.index, top.values, color=color)
        axis.bar_label(bars, padding=4)
        axis.xaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def add_ranking(sheet, counts, title, row, color):
    top = counts.nlargest(10)
    sheet.cell(row, 1, title)
    sheet.cell(row, 2, "Количество")
    if top.empty:
        sheet.cell(row + 1, 1, "Совпадений нет")
        return
    for offset, (label, count) in enumerate(top.items(), start=1):
        sheet.cell(row + offset, 1, label)
        sheet.cell(row + offset, 2, int(count))

    chart = BarChart()
    chart.type = "bar"
    chart.title = f"{title} ({len(top)})"
    chart.legend = None
    chart.width = 21
    chart.height = 9
    first, last = row + 1, row + len(top)
    values = Reference(sheet, min_col=2, min_row=row, max_row=last)
    chart.add_data(values, titles_from_data=True)
    chart.set_categories(Reference(sheet, min_col=1, min_row=first,
                                   max_row=last))
    chart.y_axis.scaling.orientation = "maxMin"
    chart.series[0].graphicalProperties.solidFill = color
    chart.dLbls = DataLabelList()
    chart.dLbls.showSerName = False
    chart.dLbls.showLegendKey = False
    chart.dLbls.showCatName = False
    chart.y_axis.delete = False
    chart.y_axis.tickLblPos = "low"
    chart.dLbls.showVal = True
    sheet.add_chart(chart, f"D{row}")


def write_workbook(path, windows, dns, summary, event_counts, domain_counts):
    sheets = {"Сводка": summary, "DNS": dns, "Windows": windows}
    header = PatternFill("solid", fgColor="234659")
    highlight = PatternFill("solid", fgColor="FFF1CF")
    with pd.ExcelWriter(path, engine="openpyxl") as writer:
        for name, frame in sheets.items():
            frame.to_excel(writer, sheet_name=name, index=False)
            sheet = writer.sheets[name]
            sheet.freeze_panes = "A2"
            sheet.auto_filter.ref = sheet.dimensions
            for cell in sheet[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = header
            for column, title in enumerate(frame.columns, start=1):
                lengths = frame[title].dropna().astype(str).map(len)
                width = max([len(title), *lengths]) + 4
                sheet.column_dimensions[get_column_letter(column)].width = width
            if "Результат" in frame:
                for number, result in enumerate(frame["Результат"], start=2):
                    if result != "Без срабатывания":
                        for cell in sheet[number]:
                            cell.fill = highlight
        overview = writer.sheets["Сводка"]
        overview.column_dimensions["A"].width = 54
        add_ranking(overview, event_counts, "События Windows", 9, "357390")
        add_ranking(overview, domain_counts, "Домены DNS", 29, "32745D")


def main():
    parser = argparse.ArgumentParser(description="Анализ журналов botsv1")
    parser.add_argument("-f", "--file", type=Path, default=DEFAULT_FILE)
    parser.add_argument("--virustotal", action="store_true",
                        help="Отправить доменные имена в VirusTotal")
    parser.add_argument("--blocklist", type=Path,
                        help="Список фишинговых доменов, по одному на строку")
    args = parser.parse_args()
    api_key = os.getenv("VT_API_KEY") if args.virustotal else None
    if args.virustotal and not api_key:
        parser.error("Для VirusTotal задайте переменную VT_API_KEY")
    windows, dns = load_logs(args.file)
    print(f"Записей WinEventLog: {len(windows)}, DNS: {len(dns)}")

    print("\nПодозрительные события Windows")
    events = windows[windows["EventID"].isin(EVENT_NAMES)]["EventID"]
    event_labels = (events.astype(str) + ": " + events.map(EVENT_NAMES))
    chains = process_chains(windows)
    print(f"Совпадений по цепочке 4688 → 4703: {len(chains)}")
    for index, label in chains.items():
        event_labels.at[index] = label

    event_counts = event_labels.value_counts()
    print(event_counts.head(10).to_string() if len(events) else "Совпадений нет")

    print("\nПодозрительные домены DNS")
    domains = dns["QueryName"].dropna()
    reasons = domains.map(dns_reason)
    reports = {}
    vt_domains = set()
    if api_key:
        for name in domains.unique():
            flagged_by_vt, reports[name] = vt_flag(name, api_key)
            if flagged_by_vt:
                vt_domains.add(name)
    listed = set()
    if args.blocklist:
        try:
            with args.blocklist.open(encoding="utf-8-sig") as file:
                entries = {line.partition("#")[0].strip().lower().rstrip(".")
                           for line in file}
        except (OSError, UnicodeError) as error:
            parser.error(str(error))
        entries.discard("")
        if not entries:
            parser.error("В списке отсутствуют домены")
        listed = set(domains) & entries
        print(f"Точных совпадений уникальных DNS-имён: {len(listed)}")
        for name in sorted(listed):
            print(f"DNS {name}: найден в {args.blocklist.name}")

    flagged = domains[(reasons != "") | domains.isin(vt_domains | listed)]
    for domain in domains[reasons != ""].unique():
        print(f"DNS {domain}: {dns_reason(domain)}")

    domain_counts = flagged.value_counts()
    print(domain_counts.head(10).to_string() if len(flagged) else "Совпадений нет")
    chart = args.file.with_name("botsv1_top10.png")
    plot_top(event_counts, domain_counts, chart)
    windows_table = windows[["_time", "ComputerName", "EventID"]].copy()
    windows_table.columns = ["Время", "Компьютер", "EventID"]
    windows_table["Результат"] = event_labels.reindex(windows.index).fillna(
        "Без срабатывания"
    )
    dns_table = dns[["ClientIP", "QueryName", "QueryType", "ResponseCode"]].copy()
    dns_table.columns = ["Клиент", "Домен", "Тип", "Ответ"]
    dns_table["Признак в имени"] = reasons.replace("", "Нет")
    dns_table["Список доменов"] = "Не проверялся"
    if args.blocklist:
        dns_table["Список доменов"] = dns_table["Домен"].isin(listed).map(
            {True: "Совпадение", False: "Нет совпадения"}
        )
    dns_table["VirusTotal"] = dns_table["Домен"].map(reports).astype("string").fillna(
        "Не проверялся"
    )
    dns_table["Результат"] = "Без срабатывания"
    dns_table.loc[flagged.index, "Результат"] = "Срабатывание"
    summary = pd.DataFrame([
        ("Windows", "Записей в журнале", len(windows)),
        ("Windows", "Выделено событий", len(event_labels)),
        ("Windows", "Цепочек 4688 → 4703", len(chains)),
        ("DNS", "Запросов в журнале", len(dns)),
        ("DNS", "Выделено запросов", len(flagged)),
        ("DNS", "Уникальных доменов со срабатыванием", flagged.nunique()),
    ], columns=["Источник", "Показатель", "Количество"])
    write_workbook(args.file.with_suffix(".xlsx"), windows_table,
                   dns_table, summary, event_counts, domain_counts)


if __name__ == "__main__":
    main()
