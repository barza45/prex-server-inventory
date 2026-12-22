"""Almacenamiento normalizado en SQLite (punto 'deseable' del challenge).

Modelo:
    servers  1 ── N  reports  1 ── N  processes
                               1 ── N  sessions

Todas las consultas usan parámetros (?) -> sin riesgo de SQL injection.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS servers (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address  TEXT NOT NULL UNIQUE,
    hostname    TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id       INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    source_ip       TEXT NOT NULL,
    agent_version   TEXT,
    collected_at    TEXT NOT NULL,
    received_at     TEXT NOT NULL,
    os_name         TEXT NOT NULL,
    os_version      TEXT NOT NULL,
    os_kernel       TEXT,
    cpu_model       TEXT NOT NULL,
    cpu_arch        TEXT,
    cpu_physical    INTEGER,
    cpu_logical     INTEGER,
    cpu_freq_mhz    REAL,
    cpu_usage_pct   REAL
);
CREATE INDEX IF NOT EXISTS ix_reports_server ON reports(server_id, received_at);

CREATE TABLE IF NOT EXISTS processes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id   INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    pid         INTEGER NOT NULL,
    ppid        INTEGER,
    name        TEXT NOT NULL,
    username    TEXT,
    status      TEXT,
    memory_rss  INTEGER,
    started_at  TEXT
);
CREATE INDEX IF NOT EXISTS ix_processes_report ON processes(report_id);
CREATE INDEX IF NOT EXISTS ix_processes_name ON processes(name);

CREATE TABLE IF NOT EXISTS sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id   INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    username    TEXT NOT NULL,
    terminal    TEXT,
    host        TEXT,
    started_at  TEXT
);
CREATE INDEX IF NOT EXISTS ix_sessions_report ON sessions(report_id);
"""


@contextmanager
def connect(db_path: Path):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.executescript(SCHEMA)
        conn.execute("PRAGMA journal_mode = WAL")


def save_report(db_path: Path, ip: str, source_ip: str, received_at: str, r: dict) -> int:
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO servers (ip_address, hostname, first_seen, last_seen)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(ip_address) DO UPDATE SET
                   hostname = excluded.hostname, last_seen = excluded.last_seen""",
            (ip, r["hostname"], received_at, received_at),
        )
        server_id = conn.execute(
            "SELECT id FROM servers WHERE ip_address = ?", (ip,)
        ).fetchone()["id"]

        os_, cpu = r["os"], r["processor"]
        cur = conn.execute(
            """INSERT INTO reports (server_id, source_ip, agent_version, collected_at,
                   received_at, os_name, os_version, os_kernel, cpu_model, cpu_arch,
                   cpu_physical, cpu_logical, cpu_freq_mhz, cpu_usage_pct)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (server_id, source_ip, r.get("agent_version"), str(r["collected_at"]),
             received_at, os_["name"], os_["version"], os_.get("kernel"),
             cpu["model"], cpu.get("architecture"), cpu.get("physical_cores"),
             cpu.get("logical_cores"), cpu.get("frequency_mhz"), cpu.get("usage_percent")),
        )
        report_id = cur.lastrowid

        conn.executemany(
            """INSERT INTO processes (report_id, pid, ppid, name, username, status,
                   memory_rss, started_at) VALUES (?,?,?,?,?,?,?,?)""",
            [(report_id, p["pid"], p.get("ppid"), p.get("name", ""), p.get("username"),
              p.get("status"), p.get("memory_rss_bytes"),
              str(p["started_at"]) if p.get("started_at") else None)
             for p in r["processes"]],
        )
        conn.executemany(
            """INSERT INTO sessions (report_id, username, terminal, host, started_at)
               VALUES (?,?,?,?,?)""",
            [(report_id, s["username"], s.get("terminal"), s.get("host"),
              str(s["started_at"]) if s.get("started_at") else None)
             for s in r["sessions"]],
        )
        return report_id


def list_servers(db_path: Path) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute(
            """SELECT s.ip_address, s.hostname, s.first_seen, s.last_seen,
                      COUNT(r.id) AS reports
               FROM servers s LEFT JOIN reports r ON r.server_id = s.id
               GROUP BY s.id ORDER BY s.last_seen DESC"""
        ).fetchall()
        return [dict(row) for row in rows]
