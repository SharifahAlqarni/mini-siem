import sqlite3
from contextlib import closing
from pathlib import Path

from detector import detect_brute_force
from parser import parse_log

ROOT = Path(__file__).parent.parent
DB_PATH = ROOT / "siem.db"


def save_alerts(alerts, db_path=DB_PATH):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS alerts ("
            "id INTEGER PRIMARY KEY, ip TEXT, start TEXT, end TEXT, "
            "UNIQUE (ip, start, end))"
        )
        for alert in alerts:
            conn.execute(
                "INSERT OR IGNORE INTO alerts (ip, start, end) VALUES (?, ?, ?)",
                (alert["ip"], str(alert["start"]), str(alert["end"])),
            )
        conn.commit()
        return conn.execute("SELECT * FROM alerts").fetchall()


if __name__ == "__main__":
    events = parse_log(ROOT / "sample_logs" / "auth.log")
    for row in save_alerts(detect_brute_force(events)):
        print(row)