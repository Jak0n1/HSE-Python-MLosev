"""Данные VirusTotal и действия при обнаружении угрозы."""

import json
import logging
import sqlite3
from contextlib import closing

import requests

from basic.analysis import normalize_ip, public_ip
from vt_state import cached_reports, cooldown, initialize, save_report, wait_for_slot

logger = logging.getLogger("threat_monitor")


def vt_record(record):
    data = record["data"]
    count = data["attributes"]["last_analysis_stats"]["malicious"]
    if data["type"] != "ip_address" or type(count) is not int or count < 0:
        raise ValueError("Неверный формат отчёта VirusTotal")
    return normalize_ip(data["id"]), count


def load_reports(path):
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(records, dict):
            records = [records]
        if not isinstance(records, list):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        logger.warning("Не удалось прочитать отчёты VirusTotal из %s", path)
        return {}

    results = {}
    for number, record in enumerate(records, 1):
        try:
            ip, count = vt_record(record)
            results[ip] = count
        except (ValueError, KeyError, TypeError):
            logger.warning("Пропущен неверный отчёт VirusTotal №%d", number)
    return results


def lookup(ips, key, timeout, limit, *, state_dir=None, per_minute=4, per_day=500,
           cache_hours=24, progress=None):
    """limit=None включает полный проход с возобновлением из локального кэша."""
    full = limit is None
    targets = list(dict.fromkeys(ip for ip in ips if public_ip(ip)))
    info = progress if progress is not None else {}
    info.update(targets=len(targets), cached=0, requests=0, stopped=None)
    records = {}
    try:
        path = ":memory:"
        if state_dir is not None:
            state_dir.mkdir(parents=True, exist_ok=True)
            path = state_dir / "vt.sqlite3"
        with closing(sqlite3.connect(path)) as db:
            initialize(db)
            if full:
                records.update(cached_reports(db, targets, cache_hours))
                info["cached"] = len(records)
                logger.warning("VirusTotal: публичных IP — %d, из кэша — %d",
                               len(targets), len(records))
            if not key and len(records) < len(targets):
                logger.warning("Нет VT_API_KEY. Онлайн-проверка пропущена.")
                info["stopped"] = "missing_key"
            else:
                for ip in targets:
                    if ip in records:
                        continue
                    if not full and info["requests"] >= limit:
                        info["stopped"] = "request_limit"
                        break
                    check_address(db, ip, key, timeout, per_minute, per_day, full, info, records)
                    if info["stopped"]:
                        break
                    if full and (len(records) % 4 == 0 or len(records) == len(targets)):
                        logger.warning("VirusTotal: обработано %d из %d", len(records), len(targets))
    except KeyboardInterrupt:
        info["stopped"] = "interrupted"
        logger.warning("Проверка прервана. Сохраняю полученные результаты.")
    except (OSError, sqlite3.Error):
        info["stopped"] = "storage_error"
        logger.warning("Нет доступа к локальной базе VirusTotal. Запросы остановлены.")

    info["not_found"] = [ip for ip, value in records.items() if value is None]
    info["pending"] = [ip for ip in targets if ip not in records]
    return {ip: count for ip, count in records.items() if count is not None}


def check_address(db, ip, key, timeout, per_minute, per_day, full, info, records):
    for attempt in range(2 if full else 1):
        wait_for_slot(db, per_minute, per_day)
        info["requests"] += 1
        try:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": key}, timeout=timeout, allow_redirects=False,
            )
            status = response.status_code
            if status == 429:
                cooldown(db, response.headers.get("Retry-After"))
                if full and attempt == 0:
                    logger.warning("VirusTotal: HTTP 429. Повтор после паузы.")
                    continue
            if status in (401, 403, 429):
                info["stopped"] = f"http_{status}"
                logger.warning("VirusTotal: HTTP %d, запросы остановлены", status)
                return
            if status == 404:
                count = None
            elif status == 200:
                received_ip, count = vt_record(response.json())
                if received_ip != ip:
                    raise ValueError
            else:
                logger.warning("VirusTotal: %s, HTTP %d", ip, status)
                if status >= 500:
                    continue
                return
            save_report(db, ip, count)
            records[ip] = count
            return
        except requests.Timeout:
            logger.warning("VirusTotal: истекло время ожидания для %s", ip)
        except requests.RequestException:
            logger.warning("VirusTotal: ошибка запроса для %s", ip)
        except (ValueError, TypeError, KeyError, RecursionError):
            logger.warning("VirusTotal: неожиданный ответ для %s", ip)
            return


def send_telegram(text, token, chat, timeout):
    if not token or not chat:
        logger.warning("Для Telegram нужны TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID")
        return False
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": text}, timeout=timeout, allow_redirects=False,
        )
        if response.status_code == 200 and response.json()["ok"] is True:
            return True
        logger.warning("Telegram не подтвердил отправку (HTTP %d)", response.status_code)
    except (requests.RequestException, ValueError, KeyError, TypeError):
        # В тексте сетевого исключения может оказаться URL с токеном.
        logger.warning("Не удалось отправить уведомление в Telegram")
    return False


def respond(item, telegram, token, chat, timeout):
    level = item["risk_level"]
    text = f'{item["ip"]} — {level} риск ({item["risk_score"]}/100)'
    actions = ["log"]
    if level == "критический":
        text += " [имитация блокировки IP]"
        actions.append("block_simulated")
    if level in ("низкий", "средний"):
        logger.info(text)
        if level == "средний":
            actions.append("console_summary")
        return actions

    logger.warning(text)
    actions.append("console")
    if level in ("высокий", "критический"):
        if telegram:
            sent = send_telegram(text, token, chat, timeout)
            actions.append("telegram_sent" if sent else "telegram_failed")
        else:
            logger.info("Имитация уведомления Telegram: %s", text)
            actions.append("telegram_simulated")
    return actions


def notify_basic(findings, telegram, config, timeout):
    """Одно сводное предупреждение вместо отдельного сообщения для каждого IP."""
    if not findings:
        return []
    top = ", ".join(row["ip"] for row in findings[:5])
    text = f"Подозрительная активность у {len(findings)} IP. Первые адреса в отчёте — {top}."
    logger.warning(text)
    if not telegram:
        logger.info("Имитация уведомления Telegram: %s", text)
        return ["console", "telegram_simulated"]
    sent = send_telegram(text, config["TELEGRAM_BOT_TOKEN"], config["TELEGRAM_CHAT_ID"], timeout)
    return ["console", "telegram_sent" if sent else "telegram_failed"]
