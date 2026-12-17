"""Блок А. Оценка риска и порядок проверки адресов."""

from bisect import bisect_right
from itertools import zip_longest

from basic.analysis import detect, public_ip

LEVELS = ("низкий", "средний", "высокий", "критический")


def score_parts(severity, signals, signatures, malicious):
    # bit_length даёт 1, 2, 3, ... на интервалах 1, 2–3, 4–7, ... и 0 для нуля.
    return {
        "severity": {1: 30, 2: 20, 3: 10}.get(severity, 0),
        "frequency": min(20, 2 * signals.bit_length()),
        "diversity": min(10, signatures),
        "virustotal": 5 * min(malicious or 0, 8),
    }


def classify(points, thresholds):
    return LEVELS[bisect_right(thresholds, points)]


def analyze(traffic, reputation, dns_threshold, thresholds):
    findings = detect(traffic, reputation, dns_threshold)
    for row in findings:
        signals = row["alerts"] + int(row["dns_burst"])
        row["points"] = score_parts(row["min_severity"], signals,
                                    row["unique_signatures"], row["vt_malicious"])
        row["risk_score"] = sum(row["points"].values())
        row["risk_level"] = classify(row["risk_score"], thresholds)
    return sorted(findings, key=lambda row: (-row["risk_score"], -row["alerts"], row["ip"]))


def lookup_order(traffic, sources, dns_threshold, thresholds):
    """Чередуем журналы, чтобы маленький набор тоже попал в ограниченную квоту."""
    ranked = analyze(traffic, {}, dns_threshold, thresholds)
    ranked = [row for row in ranked if public_ip(row["ip"])]
    queues = [[row["ip"] for row in ranked if name in row["sources"]] for name in sources]
    order = [ip for batch in zip_longest(*queues) for ip in batch if ip is not None]
    return list(dict.fromkeys(order + [ip for ip in traffic if public_ip(ip)]))
