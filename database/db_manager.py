import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

DB = Path(__file__).with_name("history.sqlite")


def connect(path):
    db = sqlite3.connect(path)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS scans(
      id INTEGER PRIMARY KEY, created TEXT, label TEXT, metadata TEXT);
    CREATE TABLE IF NOT EXISTS alerts(
      id TEXT PRIMARY KEY, scan INTEGER REFERENCES scans(id), detail TEXT);
    CREATE INDEX IF NOT EXISTS by_scan ON alerts(scan);
    """)
    return db


def save(label, metadata, alerts, path=DB):
    with closing(connect(path)) as db, db:
        scan = db.execute("INSERT INTO scans(created,label,metadata) VALUES(?,?,?)",
                          (datetime.now(timezone.utc).isoformat(timespec="seconds"), label,
                           json.dumps(metadata))).lastrowid
        db.executemany("INSERT INTO alerts VALUES(?,?,?)",
                       [(a["id"], scan, json.dumps(a)) for a in alerts])
        return scan


def history(path=DB):
    with closing(connect(path)) as db:
        return db.execute("SELECT id,created,label FROM scans ORDER BY id DESC").fetchall()


def load(scan, path=DB):
    with closing(connect(path)) as db:
        meta = db.execute("SELECT metadata FROM scans WHERE id=?", (scan,)).fetchone()
        alerts = db.execute("SELECT detail FROM alerts WHERE scan=? ORDER BY rowid", (scan,))
        return json.loads(meta[0]), [json.loads(item[0]) for item in alerts]
