"""Локальная квота VirusTotal и результаты запросов. Ключ в БД не записывается."""

import logging
import sqlite3
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

logger = logging.getLogger("threat_monitor")


def retry_delay(header, now):
    """Retry-After допускает как число секунд, так и дату HTTP."""
    if isinstance(header, str):
        try:
            delay = int(header) if header.isdecimal() else parsedate_to_datetime(header).timestamp() - now
            return max(61, delay)
        except (ValueError, TypeError, OverflowError):
            pass
    return 61


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS attempts (sent REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS cooldown (id INTEGER PRIMARY KEY, until REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS reports (
            ip TEXT PRIMARY KEY, checked REAL NOT NULL, malicious INTEGER
        );
    """)


def cached_reports(db, ips, hours):
    cutoff = time.time() - hours * 3600
    wanted = set(ips)
    rows = db.execute("SELECT ip, malicious FROM reports WHERE checked >= ?", (cutoff,))
    # NULL сохраняется только для HTTP 404. Ошибки сети в кэш не попадают.
    return {ip: count for ip, count in rows if ip in wanted}


def save_report(db, ip, malicious):
    with db:
        db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?, ?)", (ip, time.time(), malicious))


def cooldown(db, header):
    now = time.time()
    until = now + retry_delay(header, now)
    with db:
        db.execute("""INSERT OR REPLACE INTO cooldown VALUES
                      (1, max(?, coalesce((SELECT until FROM cooldown WHERE id=1), 0)))""",
                   (until,))


def reserve(db, per_minute, per_day):
    """Атомарно учитываем попытку до запроса, включая будущие ошибки и тайм-ауты."""
    with db:
        db.execute("BEGIN IMMEDIATE")
        now = time.time()
        midnight = now - now % 86400
        # Храним и хвост предыдущих суток для скользящего минутного лимита.
        db.execute("DELETE FROM attempts WHERE sent < ?", (min(midnight, now - 61),))
        today = db.execute("SELECT count(*) FROM attempts WHERE sent >= ?", (midnight,)).fetchone()[0]
        recent = db.execute("SELECT sent FROM attempts WHERE sent > ? ORDER BY sent",
                            (now - 61,)).fetchall()
        until = db.execute("SELECT coalesce(max(until), 0) FROM cooldown").fetchone()[0]
        if today >= per_day:
            until = max(until, midnight + 86401)
        if len(recent) >= per_minute:
            until = max(until, recent[-per_minute][0] + 61)
        if until > now:
            return until - now
        db.execute("INSERT INTO attempts VALUES (?)", (now,))
        return 0


def wait_for_slot(db, per_minute, per_day):
    while True:
        seconds = reserve(db, per_minute, per_day)
        if not seconds:
            return
        resume = datetime.fromtimestamp(time.time() + seconds, timezone.utc)
        logger.warning("VirusTotal: пауза до %s UTC. Ctrl+C сохранит частичный отчёт.",
                       resume.strftime("%Y-%m-%d %H:%M:%S"))
        time.sleep(seconds)
