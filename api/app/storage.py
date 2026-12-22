"""Persistencia en archivos JSON: <IP>_<AAAA-MM-DD>.json

Cada archivo contiene la lista de relevamientos recibidos ese día para esa
IP (si el agente corre varias veces en el día no se pierde información).
La escritura es atómica (archivo temporal + os.replace) y protegida por un
lock para que dos requests simultáneos no corrompan el archivo.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from datetime import date
from ipaddress import ip_address
from pathlib import Path

_lock = threading.Lock()
_FILE_RE = re.compile(r"^(?P<ip>[0-9a-fA-F.\-]+)_(?P<date>\d{4}-\d{2}-\d{2})\.json$")


def ip_to_token(ip: str) -> str:
    """Normaliza la IP y la convierte en un nombre de archivo seguro.

    ip_address() garantiza que sea una IP válida (evita path traversal tipo
    '../../etc'). En IPv6 los ':' se reemplazan por '-' porque Windows no
    los admite en nombres de archivo.
    """
    return str(ip_address(ip)).replace(":", "-")


def file_for(data_dir: Path, ip: str, day: date) -> Path:
    return data_dir / f"{ip_to_token(ip)}_{day.isoformat()}.json"


def append_report(data_dir: Path, ip: str, day: date, record: dict) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    path = file_for(data_dir, ip, day)
    with _lock:
        records: list = []
        if path.exists():
            with path.open(encoding="utf-8") as fh:
                records = json.load(fh)
        records.append(record)
        fd, tmp = tempfile.mkstemp(dir=data_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(records, fh, indent=2, ensure_ascii=False, default=str)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    return path


def available_dates(data_dir: Path, ip: str) -> list[str]:
    token = ip_to_token(ip)
    dates = []
    for p in data_dir.glob(f"{token}_*.json"):
        m = _FILE_RE.match(p.name)
        if m and m["ip"] == token:
            dates.append(m["date"])
    return sorted(dates)


def read_reports(data_dir: Path, ip: str, day: date) -> list[dict] | None:
    path = file_for(data_dir, ip, day)
    if not path.exists():
        return None
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)
