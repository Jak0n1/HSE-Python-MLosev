# PoC для CVE-2026-21992 — неавторизованный RCE в Oracle Identity Manager / OWSM

import sys
import urllib.request
import urllib.error

# цель передаётся аргументом, по умолчанию - условный локальный сервер OIM
target = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:14000"
# стандартный базовый путь REST API Oracle Identity Manager
url = target.rstrip("/") + "/identity/Users"

print(f"[*] Цель: {url}")

# шаг 1 - проверка: REST-эндпоинт OIM не должен отвечать без учётных данных
try:
    req = urllib.request.Request(url, method="GET")  # без заголовков авторизации
    resp = urllib.request.urlopen(req, timeout=10)
    print(f"[+] Потенциальная уязвимость обнаружена: {url}")
    print(f"[+] REST-эндпоинт доступен без аутентификации (HTTP {resp.getcode()}).")
    print("[+] Сервер может быть уязвим к CVE-2026-21992 (CVSS 9.8, RCE без аутентификации).")
except urllib.error.HTTPError as e:
    if e.code in (401, 403):
        print(f"[-] Ответ HTTP {e.code}: авторизация на месте, признаков уязвимости нет.")
    elif e.code == 404:
        print(f"[-] Ответ HTTP 404: эндпоинт не найден — OIM может быть не установлен.")
    else:
        print(f"[?] Неожиданный ответ HTTP {e.code} — требуется ручная проверка.")
except Exception as e:
    print(f"[-] Сервер недоступен: {e}")

# шаг 2 - эмуляция атаки: показываем, как формировался бы вредоносный запрос
print()
print("[*] Эмуляция атаки (запрос НЕ отправляется):")
print("POST /identity/... HTTP/1.1")
print("Content-Type: application/json")
print('<тело: специально сформированный JSON/SOAP-пейлоуд для компонента')
print("      REST WebServices (OIM) / Web Services Security (OWSM)>")
print("[+] При успехе атакующий получил бы RCE от учётной записи процесса сервера")
print("    и полный захват Oracle Identity Manager / OWSM.")
