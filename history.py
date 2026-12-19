"""Локальная история запусков. В таблицу попадает только готовый отчёт."""
import json
import sqlite3
from contextlib import closing


def save_history(folder, report):
    with closing(sqlite3.connect(folder / "history.sqlite3")) as db:
        db.execute("CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, report TEXT)")
        db.execute("INSERT INTO runs (report) VALUES (?)", (json.dumps(report, ensure_ascii=False),))
        db.commit()


def read_history(folder, limit=10):
    path = folder / "history.sqlite3"
    if not path.exists():
        return []
    with closing(sqlite3.connect(path)) as db:
        rows = db.execute("SELECT id, report FROM runs ORDER BY id DESC LIMIT ?", (limit,))
        return [(number, json.loads(text)) for number, text in rows]


def show_history(folder):
    runs = read_history(folder)
    if not runs:
        print("История пока пуста.")
    for number, report in runs:
        print(f"\nЗапуск {number} • {report['created']} • IP с риском — {len(report['threats'])}")
        for item in report["threats"]:
            print(f"  {item['ip']:20} {item['risk_score']:6g}  {item['risk_level']}")
