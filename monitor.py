"""Точка входа: python monitor.py [--offline] [--output results]."""
import argparse
from collections import Counter
import json
import logging
from math import isfinite
from pathlib import Path
import sys
import sqlite3
import webbrowser
from datetime import datetime

from analysis import CVE, LEVELS, aggregate, analyze, read_eve
from reports import write_reports
from history import save_history, show_history
from services import get_scores, get_reputation, respond

ROOT = Path(__file__).resolve().parent


def settings(args):
    local = ROOT / "config.json"
    path = args.config or (local if local.is_file() else ROOT / "config.example.json")
    cfg = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(cfg, dict):
        raise ValueError("В конфигурации нужен JSON-объект")
    for name in ("log_file", "output_dir", "snapshot"):
        if not isinstance(cfg[name], str) or not cfg[name].strip():
            raise ValueError(f"Укажите путь в {name}")
        cfg[name] = path.parent / cfg[name]
    for name in ("log_file", "output_dir", "dns_threshold", "window_seconds", "cvss_threshold"):
        if getattr(args, name) is not None:
            cfg[name] = getattr(args, name)

    for name in ("window_seconds", "dns_threshold", "timeout_seconds", "vt_limit"):
        if type(cfg[name]) is not int or cfg[name] <= 0:
            raise ValueError(f"{name} должно быть целым числом больше нуля")
    if cfg["window_seconds"] > 86400 or cfg["timeout_seconds"] > 300:
        raise ValueError("Допустимо окно до суток и тайм-аут до 300 секунд")
    if type(cfg["cvss_threshold"]) not in (int, float) or not 0 <= cfg["cvss_threshold"] <= 10:
        raise ValueError("Порог CVSS должен быть от 0 до 10")
    limits = cfg["risk_thresholds"]
    if (not isinstance(limits, list) or len(limits) != 3
            or not all(type(n) in (float, int) and isfinite(n) for n in limits)
            or not 0 < limits[0] < limits[1] < limits[2] <= 100):
        raise ValueError("Нужны три возрастающих порога риска в пределах (0, 100]")
    if not isinstance(cfg["watchlist"], list) or not all(
        isinstance(c, str) and CVE.fullmatch(c) for c in cfg["watchlist"]
    ):
        raise ValueError("Проверьте формат CVE в watchlist")
    cfg["watchlist"] = [c.upper().replace("_", "-") for c in cfg["watchlist"]]
    for name in ("telegram_bot_token", "telegram_chat_id", "vulners_api_key", "virustotal_api_key"):
        if not isinstance(cfg[name], str):
            raise ValueError(f"{name} должно быть строкой")
    return cfg


def run(cfg, args):
    out = cfg["output_dir"]
    out.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(out / "monitor.log", encoding="utf-8")], force=True,
    )
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(levelname)s | %(message)s"))
    console.setLevel(logging.WARNING)
    logging.getLogger().addHandler(console)
    logging.info("Начало анализа. Без сети: %s", args.offline)
    if args.notify and not (cfg["telegram_bot_token"] and cfg["telegram_chat_id"]):
        logging.warning("Telegram не настроен. Будет использована имитация.")

    frame, stats = read_eve(cfg["log_file"])
    hosts = aggregate(frame, cfg["window_seconds"], args.include_unknown_dns)
    # Дополнительный список и CVE из событий используют один запрос на номер.
    found = {cve for row in hosts for cve in row["cves"]}
    watch = set(cfg["watchlist"])
    scores = get_scores(found | watch, cfg, cfg["snapshot"], args.offline)
    vulns = {c: scores[c] for c in sorted(found)}
    reputation = get_reputation(hosts, cfg, args.vt)
    threats = analyze(hosts, vulns, cfg, reputation)
    for threat in threats:
        threat["actions"] = respond(threat, cfg, args.notify)

    counts = Counter(t["risk_level"] for t in threats)
    summary = {
        "unique_ips": len(hosts), "threats": len(threats),
        "by_risk": {name: counts[name] for name in LEVELS},
        "high_cvss_count": sum(v["high_cvss"] is True for v in vulns.values()),
        "watchlist_high": sum(scores[c]["high_cvss"] is True for c in watch),
        "scores_by_source": dict(Counter(v["source"] for v in vulns.values())),
        "vt_by_source": dict(Counter(v["source"] for v in reputation.values())),
    }
    report = {
        "created": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": summary, "suricata": stats,
        "settings": {k: cfg[k] for k in (
            "window_seconds", "dns_threshold", "cvss_threshold", "risk_thresholds"
        )},
        "offline": args.offline, "include_unknown_dns": args.include_unknown_dns,
        "vulnerabilities": vulns, "watchlist": {c: scores[c] for c in sorted(watch)},
        "threats": threats,
    }
    write_reports(out, report, args.format)
    try:
        save_history(out, report)
    except sqlite3.Error:
        logging.warning("Не удалось сохранить историю SQLite. Отчёт готов.")
    result = (f"Принято событий — {len(frame)}, IP — {len(hosts)}, угроз — {len(threats)}. "
              f"Высокий CVSS в журнале — {summary['high_cvss_count']}, "
              f"в списке наблюдения — {summary['watchlist_high']}.")
    logging.info(result)
    print(result)
    print("   ".join(f"{name.capitalize()} — {counts[name]}" for name in LEVELS))
    print("Папка результатов —", out)


def menu(cfg, args):
    folder = cfg["output_dir"]
    while True:
        print("\nМониторинг угроз  •  " + ("без сети" if args.offline else "Vulners API"))
        print("1. Запустить анализ\n2. Открыть HTML-отчёт\n3. История запусков\n0. Выход")
        choice = input("Выбор > ").strip()
        if choice == "0":
            return
        if choice == "1":
            run(cfg, args)
        elif choice == "2":
            page = folder / "report.html"
            if args.format not in ("html", "all"):
                print("Для просмотра выберите --format all или --format html.")
            elif page.exists():
                print(page.resolve())
                webbrowser.open(page.resolve().as_uri())
            else:
                print("Сначала создайте отчёт в формате html или all.")
        elif choice == "3":
            show_history(folder)
        else:
            print("Введите число от 0 до 3.")


def main():
    parser = argparse.ArgumentParser(description="Анализ событий Suricata и оценок Vulners")
    parser.add_argument("--config", type=Path, help="Файл настроек JSON")
    parser.add_argument("--log", dest="log_file", type=Path, help="Путь к eve.json")
    parser.add_argument("--output", dest="output_dir", type=Path, help="Каталог результатов")
    parser.add_argument("--dns-threshold", type=int, help="Порог числа DNS-запросов")
    parser.add_argument("--window-seconds", type=int, help="Ширина окна подсчёта в секундах")
    parser.add_argument("--cvss-threshold", type=float, help="Порог высокого CVSS")
    parser.add_argument("--format", choices=["all", "json", "csv", "html"], default="all")
    parser.add_argument("--vt", action="store_true", help="Проверять публичные IP в VirusTotal")
    parser.add_argument("--include-unknown-dns", action="store_true",
                        help="Включить DNS без типа в оценку активности")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--menu", action="store_true", help="Интерактивное меню")
    actions.add_argument("--history", action="store_true", help="Показать историю и выйти")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--offline", action="store_true", help="Использовать только локальные данные")
    modes.add_argument("--notify", action="store_true", help="Включить отправку в Telegram")
    args = parser.parse_args()
    if args.offline and args.vt:
        parser.error("--vt требует доступа к сети")
    try:
        cfg = settings(args)
    except (ValueError, KeyError, OSError, TypeError, OverflowError) as exc:
        parser.error(f"Ошибка настроек: {exc}")
    try:
        if args.menu:
            menu(cfg, args)
        elif args.history:
            show_history(cfg["output_dir"])
        else:
            run(cfg, args)
    except (EOFError, KeyboardInterrupt):
        return 0
    except (OSError, sqlite3.Error) as exc:
        print(f"Ошибка при работе с файлами: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
