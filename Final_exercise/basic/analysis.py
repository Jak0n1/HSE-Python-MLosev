"""Чтение Suricata EVE, сводка по отправителям и поиск подозрительной активности."""

import json
import logging
from datetime import datetime, timezone
from ipaddress import ip_address

import pandas as pd

logger = logging.getLogger("threat_monitor")

def normalize_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Ожидался IP-адрес")
    address = ip_address(value)
    # IPv4 и его IPv4-mapped IPv6 запись должны занимать одно место в очереди.
    return str(getattr(address, "ipv4_mapped", None) or address)


def parse_event(raw, endpoints=None):
    event = json.loads(raw.decode("utf-8"))
    kind = event["event_type"]
    severity = sid = None
    if endpoints is not None and isinstance(kind, str):
        # Включаем оба конца соединения и события, не участвующие в расчёте баллов.
        for field in ("src_ip", "dest_ip"):
            try:
                address = normalize_ip(event.get(field))
            except ValueError:
                continue
            if public_ip(address):
                endpoints.setdefault(address, set()).add(field)
    if kind == "dns":
        if event["dns"]["type"] not in ("request", "query"):
            return None
    elif kind == "alert":
        alert = event["alert"]
        if not isinstance(alert, dict):
            raise ValueError("Некорректное поле alert")
        severity, sid = alert.get("severity"), alert.get("signature_id")
        if severity is not None and (type(severity) is not int or severity < 1):
            raise ValueError("Некорректный приоритет")
        if sid is not None and (type(sid) is not int or sid < 0):
            raise ValueError("Некорректный идентификатор правила")
    else:
        return None

    ip = normalize_ip(event["src_ip"])
    stamp = event["timestamp"]
    if not isinstance(stamp, str) or "T" not in stamp:
        raise ValueError("Нет времени события")
    stamp = stamp.replace("Z", "+00:00")
    # Старые версии Python принимают смещение +03:00, а EVE пишет и +0300.
    if len(stamp) >= 5 and stamp[-5] in "+-" and stamp[-4:].isdigit():
        stamp = stamp[:-2] + ":" + stamp[-2:]
    time = datetime.fromisoformat(stamp)
    # У Honeypot нет часового пояса. Сохраняем исходное время для расчёта интервалов.
    if time.tzinfo is not None:
        time = time.astimezone(timezone.utc)
    if not 1678 <= time.year <= 2261:
        raise ValueError("Время вне диапазона pandas")
    return {"ip": ip, "time": time, "kind": kind, "severity": severity, "sid": sid}


def read_eve(path, endpoints=None):
    rows = []
    stats = {"file": path.name, "status": "ok", "accepted": 0, "ignored": 0,
             "invalid": 0, "alerts": 0, "dns_queries": 0, "without_timezone": 0}
    try:
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    row = parse_event(line, endpoints)
                except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
                    stats["invalid"] += 1
                    logger.warning("%s: пропущена повреждённая строка %d", path.name, number)
                    continue
                if row is None:
                    stats["ignored"] += 1
                    continue
                stats["alerts" if row["kind"] == "alert" else "dns_queries"] += 1
                stats["without_timezone"] += int(row["time"].tzinfo is None)
                row["source"] = path.name
                rows.append(row)
        if stats["invalid"]:
            stats["status"] = "partial" if rows else "invalid"
    except OSError as error:
        logger.warning("Suricata: не удалось прочитать %s (%s)", path, error.strerror)
        stats["status"] = "partial" if rows else "unavailable"
    stats["accepted"] = len(rows)
    stats["ips"] = len({row["ip"] for row in rows})
    stats["signatures"] = len({row["sid"] for row in rows if row["sid"] is not None})
    return rows, stats


def dns_peak(queries, seconds):
    # Не смешиваем локальные часы разных журналов с известным временем UTC.
    clocks = {}
    for source, time in zip(queries.source, queries.time):
        key = source if time.tzinfo is None else None
        clocks.setdefault(key, []).append(time)
    peak = 0
    for times in clocks.values():
        series = pd.Series(1, index=pd.DatetimeIndex(times)).sort_index()
        peak = max(peak, int(series.rolling(f"{seconds}s", closed="right").sum().max()))
    return peak


def aggregate(rows, seconds):
    if not rows:
        return {}
    frame = pd.DataFrame(rows)
    result = {}
    for ip, group in frame.groupby("ip"):
        dns = group.loc[group.kind == "dns"]
        priorities = group.severity.dropna()
        result[ip] = {
            "sources": sorted(group.source.unique()),
            "alerts": len(group) - len(dns),
            "min_severity": int(priorities.min()) if not priorities.empty else None,
            "unique_signatures": int(group.sid.nunique()),
            "dns_total": len(dns),
            "dns_peak": dns_peak(dns, seconds),
        }
    return result


def public_ip(ip):
    address = ip_address(ip)
    return address.is_global and not address.is_multicast


def detect(traffic, reputation, dns_threshold):
    """Отобрать IP по одному из трёх признаков, сохранив причину отбора."""
    findings = []
    for ip in sorted(set(traffic) | set(reputation)):
        events = traffic.get(ip, {"sources": [], "alerts": 0, "min_severity": None,
                                  "unique_signatures": 0, "dns_total": 0, "dns_peak": 0})
        malicious = reputation.get(ip)
        burst = events["dns_peak"] >= dns_threshold
        if events["alerts"] or burst or malicious:
            findings.append({"ip": ip, **events, "dns_burst": burst, "vt_malicious": malicious})
    return sorted(findings, key=lambda row: (-row["alerts"], row["ip"]))
