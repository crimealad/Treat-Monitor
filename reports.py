"""Запись результатов. В HTML встраиваем данные и рисунки для просмотра без сети."""
import base64
import csv
import json
from pathlib import Path

from charts import cvss_chart, risk_levels, top_ips


def write_csv(path, threats):
    columns = ["ip", "alerts", "severity", "dns_total", "dns_unknown", "dns_peak",
               "cves", "cvss_max", "vt_malicious", "vt_source", "risk_score",
               "risk_level", "actions"]
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=columns, delimiter=";", extrasaction="ignore")
        writer.writeheader()
        for row in threats:
            vt = row["virustotal"]
            writer.writerow({
                **row, "cves": ", ".join(row["cves"]), "actions": ", ".join(row["actions"]),
                "vt_malicious": vt["malicious"], "vt_source": vt["source"],
            })


def write_reports(folder, report, fmt):
    threats = report["threats"]
    top_ips(threats, folder / "top_ips.png")
    risk_levels(threats, folder / "risk_levels.png")
    cvss_chart(report["vulnerabilities"], report["settings"]["cvss_threshold"],
               folder / "cvss.png")
    text = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)
    if fmt in ("json", "all"):
        (folder / "report.json").write_text(text + "\n", encoding="utf-8")
    if fmt in ("csv", "all"):
        write_csv(folder / "report.csv", threats)
    if fmt in ("html", "all"):
        html = Path(__file__).with_name("panel.html").read_text(encoding="utf-8")
        for name in ("top_ips", "risk_levels", "cvss"):
            image = (folder / (name + ".png")).read_bytes()
            html = html.replace("{{" + name + "}}", base64.b64encode(image).decode("ascii"))
        # Символ < в JSON не должен закрыть тег script.
        html = html.replace("{{report}}", text.replace("<", "\\u003c"))
        (folder / "report.html").write_text(html, encoding="utf-8")
