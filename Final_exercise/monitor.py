"""Анализ журналов Suricata EVE с проверкой репутации IP."""

import argparse
import json
import logging
import os
from collections import Counter
from pathlib import Path

from dotenv import dotenv_values

from advanced.charts import draw_charts
from advanced.risk import LEVELS, analyze, lookup_order
from basic.analysis import aggregate, detect, normalize_ip, public_ip, read_eve
from basic.charts import draw_alerts
from services import load_reports, lookup, notify_basic, respond

logger = logging.getLogger("threat_monitor")

ROOT = Path(__file__).resolve().parent


def options(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    config = dotenv_values(ROOT / "config.example.env")
    if not config.get("EVE_PATHS"):
        parser.error("Нужен файл config.example.env с путями к журналам")
    bundled = {ROOT / name for name in config["EVE_PATHS"].split(",")}
    config.update(dotenv_values(ROOT / ".env"))
    for name in config:
        if name in os.environ:
            config[name] = os.environ[name]

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--basic", dest="mode", action="store_const", const="basic",
                      help="базовая часть, отчёт и один график")
    mode.add_argument("--advanced", dest="mode", action="store_const", const="advanced",
                      help="блоки А и Б, оценка риска и два графика (по умолчанию)")
    parser.set_defaults(mode="advanced")
    parser.add_argument("--log", type=Path, action="append",
                        help="журнал EVE, можно указать несколько раз вместо встроенных")
    parser.add_argument("--output", type=Path,
                        help="каталог отчёта, графиков и журнала")
    parser.add_argument("--dns-threshold", type=int, default=config["DNS_THRESHOLD"],
                        help="минимальное число DNS-запросов за окно")
    parser.add_argument("--window", type=int, default=config["DNS_WINDOW_SECONDS"],
                        help="длина окна в секундах")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--live", action="store_true", help="проверить публичные IP через API VirusTotal")
    group.add_argument("--live-all", action="store_true",
                       help="проверить все публичные src_ip и dest_ip через VirusTotal с кэшем и паузами")
    group.add_argument("--vt-file", type=Path, help="файл с ответами VirusTotal в JSON")
    parser.add_argument("--ip", action="append", type=normalize_ip, default=[],
                        help="дополнительный IP для --live или --live-all, можно указать несколько раз")
    parser.add_argument("--telegram", action="store_true",
                        help="отправить реальные уведомления в Telegram")
    args = parser.parse_args(argv)
    if args.output is None:
        args.output = ROOT / config["OUTPUT_DIR"] / args.mode
    paths = args.log or [ROOT / name.strip() for name in config["EVE_PATHS"].split(",")]
    args.logs = list(dict.fromkeys(path.resolve() for path in paths))
    args.state_dir = ROOT / config["VT_STATE_DIR"]
    args.snapshot = None
    if not (args.live or args.live_all) and not args.vt_file and set(args.logs) <= bundled:
        args.snapshot = ROOT / config["VT_SNAPSHOT"]
    outputs = {(args.output / name).resolve() for name in
               ("report.json", "monitor.log", "top_ips.png", "risk_levels.png")}
    inputs = args.logs + [path.resolve() for path in (args.vt_file, args.snapshot) if path]
    if outputs.intersection(inputs):
        parser.error("Входной файл совпадает с одним из выходных файлов")
    if args.ip and not (args.live or args.live_all):
        parser.error("--ip требует --live или --live-all")
    try:
        args.thresholds = [int(config["RISK_" + key]) for key in ("MEDIUM", "HIGH", "CRITICAL")]
        args.timeout = int(config["HTTP_TIMEOUT"])
        args.limit = int(config["VT_MAX_REQUESTS"])
        args.minute = int(config["VT_PER_MINUTE"])
        args.day = int(config["VT_PER_DAY"])
        args.cache_hours = int(config["VT_CACHE_HOURS"])
    except (TypeError, ValueError):
        parser.error("Проверьте числовые настройки в .env")
    medium, high, critical = args.thresholds
    if not 0 < medium < high < critical <= 100:
        parser.error("Пороги риска должны возрастать в пределах от 1 до 100")
    if min(args.dns_threshold, args.window, args.timeout, args.limit) < 1:
        parser.error("Размер окна, тайм-аут, лимит и порог DNS должны быть положительными")
    if not (1 <= args.minute <= 4 and 1 <= args.day <= 500 and args.cache_hours > 0):
        parser.error("Допустимо 1–4 запроса в минуту, 1–500 в сутки и положительный срок кэша")
    return args, config


def reputation_for(traffic, sources, args, config, endpoints, progress):
    if args.live or args.live_all:
        ips = args.ip + lookup_order(traffic, sources, args.dns_threshold, args.thresholds)
        if args.live_all:
            ips.extend(sorted(endpoints))
        if not ips:
            logger.warning("Нет адресов для проверки. Можно указать --ip.")
        records = lookup(ips, config["VT_API_KEY"], args.timeout,
                         None if args.live_all else args.limit, state_dir=args.state_dir,
                         per_minute=args.minute, per_day=args.day, cache_hours=args.cache_hours,
                         progress=progress)
        return ("api_all" if args.live_all else "api"), records

    if not args.vt_file and not args.snapshot:
        return "disabled", {}
    records = load_reports(args.vt_file or args.snapshot)
    # Отдельный файл VT можно анализировать и при отсутствии журналов.
    if traffic or args.snapshot:
        records = {ip: count for ip, count in records.items() if ip in traffic}
    return ("file" if args.vt_file else "snapshot"), records


def run(args, config):
    rows, logs = [], []
    endpoints, progress = {}, {}
    names = [path.name for path in args.logs]
    for index, path in enumerate(args.logs, 1):
        events, stats = read_eve(path, endpoints if args.live_all else None)
        if names.count(path.name) > 1:
            stats["file"] = f"{index}-{path.name}"
            for event in events:
                event["source"] = stats["file"]
        rows.extend(events)
        logs.append(stats)
        logger.info("%s: принято %d событий, пропущено %d повреждённых строк",
                    stats["file"], stats["accepted"], stats["invalid"])

    traffic = aggregate(rows, args.window)
    sources = [entry["file"] for entry in logs]
    mode, reputation = reputation_for(traffic, sources, args, config, endpoints, progress)
    if args.live_all:
        for ip in args.ip:
            if public_ip(ip):
                endpoints.setdefault(ip, set()).add("manual")
        missing = set(progress["not_found"])
        progress["checks"] = [
            {"ip": ip, "fields": sorted(fields), "malicious": reputation.get(ip),
             "status": "ok" if ip in reputation else "not_found" if ip in missing else "pending"}
            for ip, fields in sorted(endpoints.items())
        ]
    if args.mode == "basic":
        findings = detect(traffic, reputation, args.dns_threshold)
    else:
        findings = analyze(traffic, reputation, args.dns_threshold, args.thresholds)
    matched = len(traffic.keys() & reputation.keys())
    if not traffic and not reputation:
        status = "no_data"
        logger.warning("Нет данных для оценки риска")
    elif (not traffic or not reputation or any(log["status"] != "ok" for log in logs)
          or (args.live_all and progress["pending"])):
        status = "partial"
        logger.warning("Часть источников недоступна или отключена")
    else:
        status = "ok"

    notify = args.telegram and progress.get("stopped") != "interrupted"
    if args.live_all:
        for item in findings:
            item["ip_fields"] = sorted(endpoints.get(item["ip"], []))
    if args.mode == "advanced":
        for item in findings:
            item["actions"] = respond(item, notify, config["TELEGRAM_BOT_TOKEN"],
                                      config["TELEGRAM_CHAT_ID"], args.timeout)

    report = {
        "mode": args.mode,
        "summary": {
            "status": status, "traffic_ips": len(traffic), "matched_ips": matched,
            "threats": len(findings),
        },
        "suricata": {
            "logs": logs, "accepted": len(rows),
            "alerts": sum(log["alerts"] for log in logs),
            "dns_queries": sum(log["dns_queries"] for log in logs),
            "ignored": sum(log["ignored"] for log in logs),
            "invalid": sum(log["invalid"] for log in logs),
        },
        "virustotal": {"mode": mode, "reports_used": len(reputation),
                       "unchecked_ips": len(traffic) - matched},
        "settings": {"window_seconds": args.window, "dns_threshold": args.dns_threshold},
        "findings": findings,
    }
    if args.mode == "basic":
        report["actions"] = notify_basic(findings, notify, config, args.timeout)
    else:
        counts = Counter(item["risk_level"] for item in findings)
        report["summary"]["by_level"] = {k: counts[k] for k in LEVELS}
        report["settings"]["risk_thresholds"] = dict(zip(LEVELS[1:], args.thresholds))
    if args.live_all:
        report["virustotal"]["batch"] = progress
        print(f'VirusTotal: отчётов — {len(reputation)} из {len(endpoints)}, '
              f'нет в базе — {len(progress["not_found"])}, осталось — {len(progress["pending"])}.')
    path = args.output / "report.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.mode == "basic":
        draw_alerts(report, args.output)
    else:
        draw_charts(report, args.output)
    summary = (f"Suricata: событий — {len(rows)}, IP — {len(traffic)}. "
               f"VirusTotal ({mode}): {matched} из {len(traffic)} IP отправителей. "
               f"Подозрительных адресов — {len(findings)}.")
    logger.info(summary)
    print(summary)
    if args.mode == "advanced":
        for level in reversed(LEVELS):
            print(f"  {level.capitalize():14} {counts[level]:>4}")
    print(f"Отчёт и графики: {args.output}")


def main(argv=None):
    args, config = options(argv)
    try:
        args.output.mkdir(parents=True, exist_ok=True)
        console = logging.StreamHandler()
        console.setLevel(logging.WARNING)
        log = logging.FileHandler(args.output / "monitor.log", encoding="utf-8")
        log.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.setLevel(logging.INFO)
        logger.propagate = False
        logger.addHandler(log)
        logger.addHandler(console)
        try:
            run(args, config)
        finally:
            logger.removeHandler(console)
            logger.removeHandler(log)
            log.close()
    except OSError as error:
        raise SystemExit(f"Не удалось сохранить результат: {error}") from None


if __name__ == "__main__":
    main()
