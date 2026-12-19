"""Разбор событий Suricata и подсчёт риска для каждого адреса."""
import json
import logging
import re
from datetime import datetime, timezone
from ipaddress import ip_address

import pandas as pd

LEVELS = ("низкий", "средний", "высокий", "критический")
CVE = re.compile(r"\bCVE[-_]\d{4}[-_]\d{4,}\b", re.I)


def parse_event(row):
    if not isinstance(row, dict):
        raise ValueError
    kind = row["event_type"]
    if kind not in ("alert", "dns"):
        return None
    data = row[kind]
    if not isinstance(data, dict):
        raise ValueError

    # Ответы не считаем второй раз. Записи без направления сохраняем отдельно.
    if kind == "dns":
        direction = str(data.get("type", "")).lower()
        if direction in ("answer", "response"):
            return None
        if direction not in ("query", "request"):
            kind = "dns_unknown"

    # Формат смещения +00:00 подходит и для Python 3.8.
    stamp = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", row["timestamp"])
    when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if when.tzinfo is None or not 1678 <= when.year <= 2261:
        raise ValueError
    ip = row["src_ip"]
    if not isinstance(ip, str) or "%" in ip:
        raise ValueError

    cves = set()
    severity = 0
    if kind == "alert":
        metadata = data.get("metadata") or {}
        if not isinstance(metadata, dict):
            raise ValueError
        text = str(metadata.get("cve", "")) + " " + str(data.get("signature", ""))
        cves = {s.upper().replace("_", "-") for s in CVE.findall(text)}
        if str(data.get("severity")) in ("1", "2", "3"):
            severity = int(data["severity"])
    return str(ip_address(ip)), when.astimezone(timezone.utc), kind, cves, severity


def read_eve(path):
    records = []
    stats = {"status": "ok", "accepted": 0, "ignored": 0, "invalid": 0}
    try:
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    event = parse_event(json.loads(line.decode("utf-8-sig")))
                except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
                    stats["invalid"] += 1
                    logging.warning("Повреждённая строка EVE %d", number)
                    continue
                if event is None:
                    stats["ignored"] += 1
                else:
                    records.append(event)
    except OSError as exc:
        stats["status"] = "read_error"
        logging.warning("Не удалось прочитать журнал %s (%s)", path, exc.strerror)
    if stats["invalid"] and stats["status"] == "ok":
        stats["status"] = "partial" if records else "invalid"
    if not records:
        logging.warning("Нет пригодных событий EVE. Проверяем список наблюдения.")
    stats["accepted"] = len(records)
    frame = pd.DataFrame(records, columns=["ip", "time", "kind", "cves", "severity"])
    for kind in ("alert", "dns", "dns_unknown"):
        stats[kind] = int((frame["kind"] == kind).sum())
    if stats["dns_unknown"]:
        logging.warning("DNS без направления — %d. Учтены отдельно.", stats["dns_unknown"])
    return frame, stats


def aggregate(frame, window_seconds, include_unknown=False):
    """Ищем максимум в любом окне (t − окно, t], даже на границе двух минут."""
    rows = []
    for ip, events in frame.groupby("ip"):
        alerts = events[events["kind"] == "alert"]
        dns = events[events["kind"] == "dns"]
        unknown = events[events["kind"] == "dns_unknown"]
        activity = pd.concat([dns, unknown]) if include_unknown else dns
        peak = 0
        if not activity.empty:
            times = activity.sort_values("time").set_index("time")
            peak = int(times["kind"].rolling(f"{window_seconds}s").count().max())
        # Чем меньше номер severity, тем серьёзнее событие. Ноль означает пропуск.
        known = [s for s in alerts["severity"] if s > 0]
        rows.append({
            "ip": ip, "alerts": len(alerts), "severity": min(known, default=None),
            "dns_total": len(dns), "dns_unknown": len(unknown), "dns_peak": peak,
            "cves": sorted(set().union(*alerts["cves"])),
        })
    return rows


def risk_parts(cvss, alerts, dns_peak, dns_threshold, severity=None, malicious=None):
    """Ограничиваем вклад каждого фактора. Суммарный максимум равен 100."""
    return {
        "cvss": round(3 * (cvss or 0), 2),
        "vt": min(30, 3 * (malicious or 0)),
        "severity": {1: 20, 2: 10, 3: 5}.get(severity, 0),
        "alerts": min(10, 2 * alerts),
        "dns": round(10 * min(1, dns_peak / dns_threshold), 2),
    }


def risk_level(score, thresholds):
    medium, high, critical = thresholds
    if score >= critical:
        return "критический"
    if score >= high:
        return "высокий"
    if score >= medium:
        return "средний"
    return "низкий"


def analyze(rows, vulnerabilities, config, reputation=None):
    threats = []
    for row in rows:
        burst = row["dns_peak"] >= config["dns_threshold"]
        if not row["alerts"] and not burst:
            continue
        scores = []
        missing = []
        for cve in row["cves"]:
            value = vulnerabilities[cve]["score"]
            if value is None:
                missing.append(cve)
            else:
                scores.append(value)
        cvss = max(scores, default=None)
        vt = (reputation or {}).get(row["ip"], {"malicious": None, "source": "off"})
        parts = risk_parts(cvss, row["alerts"], row["dns_peak"], config["dns_threshold"],
                           row.get("severity"), vt["malicious"])
        score = round(sum(parts.values()), 2)
        reasons = []
        if row["alerts"]:
            reasons.append("Срабатывание Suricata")
        if burst:
            reasons.append("Высокая DNS-активность")
        if cvss is not None and cvss >= config["cvss_threshold"]:
            reasons.append("Высокий CVSS")
        if vt["malicious"]:
            reasons.append("Срабатывания VirusTotal" if vt["source"] == "api" else "Учебная оценка VT")
        threats.append({
            **row, "cvss_max": cvss, "missing_cves": missing, "virustotal": vt,
            "reasons": reasons, "points": parts, "risk_score": score,
            "risk_level": risk_level(score, config["risk_thresholds"]),
        })
    return sorted(threats, key=lambda x: (-x["risk_score"], x["ip"]))
