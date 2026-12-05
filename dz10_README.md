# CVE-2026-21992 - PoC: неавторизованный RCE в Oracle Identity Manager / OWSM

Домашнее задание: анализ CVE-уязвимости и минимальный PoC-скрипт, который
эмулирует взаимодействие с уязвимой точкой без нанесения вреда системе.

## Описание уязвимости

**CVE-2026-21992** - критическая уязвимость (CVSS 3.1: **9.8**, вектор
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) в двух продуктах
**Oracle Fusion Middleware**:

- **Oracle Identity Manager (OIM)** - компонент *REST WebServices*;
- **Oracle Web Services Manager (OWSM)** - компонент *Web Services Security*.

Затронутые версии обоих продуктов: **12.2.1.4.0** и **14.1.2.1.0**
(OWSM устанавливается вместе с Oracle Fusion Middleware Infrastructure,
то есть проблема касается практически любого развёрнутого FMW-окружения).

Ключевые характеристики:

- **атака по сети через HTTP**, без аутентификации (PR:N);
- низкая сложность эксплуатации (AC:L), взаимодействие с пользователем
  не требуется (UI:N);
- последствия - удалённое выполнение кода (RCE) и **полный захват**
  Oracle Identity Manager и Oracle Web Services Manager.

Oracle выпустила внеочередное (out-of-band) Security Alert в марте 2026 -
вне регулярного квартального цикла Critical Patch Update, что подчёркивает
высокий риск. Уязвимость нашёл Joydip Malik, bug ID Oracle - 39023318.

Сценарий эксплуатации (по данным Oracle):

1. Атакующий, имеющий сетевой доступ к серверу, отправляет специально
   сформированный HTTP-запрос к REST/SOAP-эндпоинтам компонентов
   OIM REST WebServices или OWSM Web Services Security.
2. Из-за ошибок в обработке запроса в компонентах, доступных без
   аутентификации, происходит выполнение кода на сервере.
3. Атакующий получает контроль над системой управления идентификацией:
   доступ к учётным записям, привилегиям и связанной инфраструктуре.

Точные технические детали эксплуатации Oracle не раскрывает
(стандартная практика для подобных уязвимостей), поэтому в PoC
используется условная уязвимая точка - стандартный базовый путь
REST API Oracle Identity Manager.

## PoC-скрипт

`poc.py` - безопасная эмуляция взаимодействия с уязвимой точкой:

- проверяет, доступен ли REST-эндпоинт OIM (`/identity/Users`)
  по `GET` **без заголовков авторизации** (ответ, отличный от 401/403/404, -
  признак потенциальной проблемы);
- показывает структуру вредоносного `POST`-запроса, но **не отправляет**
  его и ничего не эксплуатирует.

Запуск:

```bash
python3 poc.py http://<целевой-сервер>:<порт>
# пример: python3 poc.py https://oim-server.local:14000
```

Зависимости: только стандартная библиотека Python 3.

## Пример вывода

Потенциально уязвимый сервер:

```
[*] Цель: https://oim-server.local:14000/identity/Users
[+] Потенциальная уязвимость обнаружена: https://oim-server.local:14000/identity/Users
[+] REST-эндпоинт доступен без аутентификации (HTTP 200).
[+] Сервер может быть уязвим к CVE-2026-21992 (CVSS 9.8, RCE без аутентификации).

[*] Эмуляция атаки (запрос НЕ отправляется):
POST /identity/... HTTP/1.1
Content-Type: application/json
<тело: специально сформированный JSON/SOAP-пейлоуд для компонента
      REST WebServices (OIM) / Web Services Security (OWSM)>
[+] При успехе атакующий получил бы RCE от учётной записи процесса сервера
    и полный захват Oracle Identity Manager / OWSM.
```

Защищённый сервер:

```
[-] Ответ HTTP 401: авторизация на месте, признаков уязвимости нет.
```

## Рекомендации по защите

- применить внеочередной патч из Oracle Security Alert CVE-2026-21992
  (Patch Availability Document *Fusion Middleware*, KB878741);
- ограничить сетевой доступ к администраторским и REST/SOAP-эндпоинтам
  OIM/OWSM (файрвол, reverse proxy с аутентификацией);
- проверить логи доступа на подозрительные неавторизованные запросы
  к `/identity/*` и WSM-эндпоинтам;
- если экспозиция эндпоинтов не нужна - закрыть их полностью
  (принцип минимальной поверхности атаки).

## Источники

- [Oracle Security Alert Advisory - CVE-2026-21992](https://www.oracle.com/security-alerts/alert-cve-2026-21992.html)
- [NVD - CVE-2026-21992](https://nvd.nist.gov/vuln/detail/cve-2026-21992)
- [Запись CVE.org](https://www.cve.org/CVERecord?id=CVE-2026-21992)
- [Tenable: Critical Out-of-Band Oracle OIM/OWSM RCE](https://ar.tenable.com/blog/cve-2026-21992-critical-out-of-band-oracle-identity-manager-and-oracle-web-services-manager)
- [BleepingComputer: Oracle pushes emergency fix for Identity Manager RCE flaw](https://www.bleepingcomputer.com/news/security/oracle-pushes-emergency-fix-for-critical-identity-manager-rce-flaw)
- [NCSC New Zealand: CVE-2026-21992 Oracle Security Alert Advisory](https://www.ncsc.govt.nz/alerts/cve-2026-21992/)
- [CSA Singapore: Critical Vulnerability in Oracle Products](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-026/)
