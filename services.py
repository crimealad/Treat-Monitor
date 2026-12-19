"""Получение CVSS по идентификаторам и безопасная имитация реагирования."""
from ipaddress import ip_address
from pathlib import Path
import json
import logging
from math import isfinite

import requests

VULNERS = "https://vulners.com/api/v3/search/id/"


def valid_score(value):
    if type(value) not in (float, int) or not isfinite(value) or not 0 <= value <= 10:
        raise ValueError("Некорректный CVSS")
    return float(value)


def load_snapshot(path):
    try:
        with path.open(encoding="utf-8") as stream:
            sample = json.load(stream)
        if not isinstance(sample, dict):
            raise ValueError
        return sample
    except (OSError, ValueError, RecursionError):
        logging.warning("Не удалось прочитать файл %s", path.name)
        return {}


def get_scores(cves, config, snapshot_path, offline):
    """Один запрос на уникальный CVE. При общей ошибке экономим квоту API."""
    result = {}
    sample = None
    paused = offline
    headers = {}
    if config["vulners_api_key"]:
        headers["X-Api-Key"] = config["vulners_api_key"]
    for cve in sorted(set(cves)):
        score, source, error = None, "unavailable", None
        if not paused:
            try:
                response = requests.get(
                    VULNERS, params={"id": cve}, headers=headers,
                    timeout=config["timeout_seconds"], allow_redirects=False,
                )
                if response.status_code != 200:
                    code = response.status_code
                    error = "HTTP " + str(code)
                    paused = code in (401, 403, 429) or code >= 500
                else:
                    body = response.json()
                    if body["result"] != "OK":
                        raise ValueError
                    doc = body["data"]["documents"][cve]
                    score = valid_score(doc["cvss"]["score"])
                    source = "vulners_api"
            except requests.Timeout:
                error, paused = "тайм-аут", True
            except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
                error = "некорректный ответ"
            except requests.RequestException:
                error, paused = "ошибка сети", True
        elif not offline:
            error = "запросы остановлены после ошибки API"

        if error:
            logging.warning("Vulners %s: %s", cve, error)
        if score is None:
            if sample is None:
                sample = load_snapshot(snapshot_path)
            try:
                score = valid_score(sample[cve]["score"])
                source = "vulners_snapshot"
            except (KeyError, TypeError, ValueError, OverflowError):
                logging.warning("Оценка %s недоступна", cve)
        result[cve] = {
            "score": score, "source": source, "api_error": error,
            "high_cvss": None if score is None else score >= config["cvss_threshold"],
        }
        logging.info("%s: CVSS %s (%s)", cve, score, source)
    return result


def notify_telegram(message, config):
    # Не пишем URL или текст сетевого исключения в журнал: URL содержит токен.
    url = "https://api.telegram.org/bot" + config["telegram_bot_token"] + "/sendMessage"
    try:
        response = requests.post(
            url, json={"chat_id": config["telegram_chat_id"], "text": message},
            timeout=config["timeout_seconds"], allow_redirects=False,
        )
        if response.status_code == 200 and response.json()["ok"] is True:
            return "telegram_sent"
        logging.warning("Telegram не подтвердил отправку (HTTP %s)", response.status_code)
    except (requests.RequestException, ValueError, KeyError, TypeError):
        logging.warning("Telegram недоступен или вернул некорректный ответ")
    return "telegram_failed"


def respond(threat, config, notify=False):
    level = threat["risk_level"]
    message = f"{threat['ip']} | риск {level} ({threat['risk_score']:g}/100)"
    actions = ["logged"]
    if level == "низкий":
        logging.info(message)
        return actions
    if level == "критический":
        message += " | ИМИТАЦИЯ блокировки IP"
        actions.append("block_simulated")
    logging.warning(message)
    actions.append("console_warning")
    if level in ("высокий", "критический"):
        if notify and config["telegram_bot_token"] and config["telegram_chat_id"]:
            actions.append(notify_telegram(message, config))
        else:
            logging.warning("Уведомление Telegram (имитация): %s", threat["ip"])
            actions.append("telegram_simulated")
    return actions


def get_reputation(hosts, config, use_vt=False):
    """Проверяем только кандидатов из журнала. Учебные адреса не отправляем."""
    data_dir = Path(__file__).resolve().parent / "data"
    demo = config["log_file"].resolve() == (data_dir / "eve.json").resolve()
    sample = load_snapshot(data_dir / "vt_demo.json") if demo else {}
    result = {}
    key = config["virustotal_api_key"]
    if use_vt and not key:
        logging.warning("Нет ключа VirusTotal. Сетевые проверки IP отключены.")
    remaining = config["vt_limit"]
    for row in hosts:
        if not row["alerts"] and row["dns_peak"] < config["dns_threshold"]:
            continue
        ip = row["ip"]
        address = ip_address(ip)
        count = None
        if ip in sample and type(sample[ip]) is int and sample[ip] >= 0:
            source, count = "demo", sample[ip]
        elif not use_vt or not key:
            source = "off"
        elif not address.is_global or address.is_multicast or address.is_reserved:
            source = "non_public"
        elif remaining <= 0:
            source = "paused"
        else:
            remaining -= 1
            source = "unavailable"
            try:
                reply = requests.get(
                    "https://www.virustotal.com/api/v3/ip_addresses/" + ip,
                    headers={"x-apikey": key}, timeout=config["timeout_seconds"],
                    allow_redirects=False,
                )
                if reply.status_code == 200:
                    stats = reply.json()["data"]["attributes"]["last_analysis_stats"]
                    value = stats["malicious"]
                    if type(value) is not int or value < 0:
                        raise ValueError
                    count, source = value, "api"
                else:
                    logging.warning("VirusTotal вернул HTTP %d", reply.status_code)
                    if reply.status_code in (401, 403, 429) or reply.status_code >= 500:
                        remaining = 0
            except requests.RequestException:
                logging.warning("VirusTotal недоступен. Продолжаем локальный анализ.")
                remaining = 0
            except (TypeError, KeyError, ValueError, RecursionError):
                logging.warning("Некорректный ответ VirusTotal")
        result[ip] = {"source": source, "malicious": count}
    return result
