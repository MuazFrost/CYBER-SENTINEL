import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).with_name("cyber_sentinel.db")

def connect():
    return sqlite3.connect(DB_PATH)

def init_db():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            details TEXT NOT NULL
        )""")

def save_events(events):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    with connect() as db:
        for event in events:
            exists = db.execute(
                "SELECT 1 FROM alerts WHERE created_at=? AND title=? AND details=? LIMIT 1",
                (now, event["title"], event["details"])
            ).fetchone()
            if not exists:
                db.execute(
                    "INSERT INTO alerts(created_at,severity,title,details) VALUES(?,?,?,?)",
                    (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), event["severity"], event["title"], event["details"])
                )

def load_events(limit=100):
    with connect() as db:
        return db.execute(
            "SELECT created_at,severity,title,details FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()

def clear_events():
    with connect() as db:
        db.execute("DELETE FROM alerts")
