#!/usr/bin/env python3
"""
Agente de relevamiento de servidores - Prex InfoSec Challenge.

Recolecta información del sistema operativo donde se ejecuta y la envía
al API de recolección. Funciona en Windows y Linux (y macOS).

Dependencias: psutil (el resto es librería estándar).

Uso:
    python agent.py --api-url http://127.0.0.1:8000 --api-key <clave>
    python agent.py --dry-run            # solo imprime el JSON, no envía
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import platform
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

import psutil

AGENT_VERSION = "1.0.0"
REPORTS_PATH = "/api/v1/reports"

log = logging.getLogger("agent")


# --------------------------------------------------------------------------- #
# Recolección
# --------------------------------------------------------------------------- #
def _cpu_model() -> str:
    """Nombre comercial del procesador, según la plataforma."""
    system = platform.system()
    try:
        if system == "Linux":
            with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.lower().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        elif system == "Windows":
            import winreg  # noqa: PLC0415 - solo existe en Windows

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            )
            value, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            return str(value).strip()
        elif system == "Darwin":
            import subprocess  # noqa: PLC0415

            out = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            if out.stdout.strip():
                return out.stdout.strip()
    except Exception as exc:  # pragma: no cover - depende del host
        log.debug("No se pudo obtener el modelo de CPU: %s", exc)
    return platform.processor() or "unknown"


def collect_processor() -> dict:
    freq = None
    try:
        f = psutil.cpu_freq()
        freq = round(f.current, 2) if f else None
    except Exception:  # pragma: no cover - algunas VMs no lo exponen
        pass
    return {
        "model": _cpu_model(),
        "architecture": platform.machine(),
        "physical_cores": psutil.cpu_count(logical=False),
        "logical_cores": psutil.cpu_count(logical=True),
        "frequency_mhz": freq,
        "usage_percent": psutil.cpu_percent(interval=0.5),
    }


def collect_processes() -> list[dict]:
    """Procesos en ejecución. Los que no se pueden leer por permisos se
    incluyen igual con los campos disponibles (no se descartan)."""
    attrs = ["pid", "ppid", "name", "username", "status", "create_time", "memory_info"]
    procs = []
    for p in psutil.process_iter(attrs=attrs, ad_value=None):
        info = p.info
        mem = info.get("memory_info")
        created = info.get("create_time")
        procs.append({
            "pid": info["pid"],
            "ppid": info.get("ppid"),
            "name": info.get("name") or "",
            "username": info.get("username"),
            "status": info.get("status"),
            "memory_rss_bytes": mem.rss if mem else None,
            "started_at": (
                datetime.fromtimestamp(created, timezone.utc).isoformat()
                if created else None
            ),
        })
    procs.sort(key=lambda x: x["pid"])
    return procs


def collect_sessions() -> list[dict]:
    """Usuarios con sesión abierta (terminal, SSH, RDP/consola)."""
    sessions = []
    for u in psutil.users():
        sessions.append({
            "username": u.name,
            "terminal": u.terminal,
            "host": u.host or None,
            "started_at": datetime.fromtimestamp(u.started, timezone.utc).isoformat(),
        })
    return sessions


def collect_os() -> dict:
    system = platform.system()
    name, version = system, platform.version()
    if system == "Linux":
        try:
            rel = platform.freedesktop_os_release()
            name = rel.get("NAME", system)
            version = rel.get("VERSION", rel.get("VERSION_ID", version))
        except OSError:
            pass
    elif system == "Windows":
        name = f"Windows {platform.release()}"
        edition = getattr(platform, "win32_edition", lambda: None)()
        if edition:
            name = f"{name} {edition}"
    elif system == "Darwin":
        name, version = "macOS", platform.mac_ver()[0]
    return {
        "name": name,
        "version": version,
        "kernel": platform.release(),
        "platform": system,
    }


def _route_ip(host: str, port: int) -> str | None:
    """IP de la interfaz que el SO usaría para llegar a host:port.
    El connect() sobre UDP no envía paquetes, solo resuelve la ruta."""
    try:
        family = socket.getaddrinfo(host, port)[0][0]
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((host, port))
            return s.getsockname()[0]
    except OSError:
        return None


def local_ip(api_url: str) -> str:
    """IP del servidor relevado. Se usa la interfaz que sale hacia el API;
    si el API está en la misma máquina (loopback) se usa la interfaz de la
    ruta por defecto, para que el archivo quede con la IP real del equipo."""
    parsed = urlparse(api_url)
    ip = _route_ip(parsed.hostname or "127.0.0.1", parsed.port or 80)
    if ip is None or ip.startswith("127.") or ip == "::1":
        ip = _route_ip("8.8.8.8", 53) or ip
    if ip is None:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            ip = "127.0.0.1"
    return ip


def build_report(api_url: str) -> dict:
    return {
        "agent_version": AGENT_VERSION,
        "hostname": socket.gethostname(),
        "ip_address": local_ip(api_url),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "os": collect_os(),
        "processor": collect_processor(),
        "sessions": collect_sessions(),
        "processes": collect_processes(),
    }


# --------------------------------------------------------------------------- #
# Envío
# --------------------------------------------------------------------------- #
def send_report(report: dict, api_url: str, api_key: str | None,
                timeout: float = 10, retries: int = 3) -> dict:
    url = api_url.rstrip("/") + REPORTS_PATH
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError("api-url debe usar http:// o https://")
    body = json.dumps(report).encode("utf-8")
    headers = {"Content-Type": "application/json",
               "User-Agent": f"prex-agent/{AGENT_VERSION}"}
    if api_key:
        headers["X-API-Key"] = api_key

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")
            # Errores 4xx no se reintentan: el problema es del request.
            if 400 <= exc.code < 500:
                raise RuntimeError(f"API respondió {exc.code}: {detail}") from exc
            last_err = exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last_err = exc
        wait = 2 ** attempt
        log.warning("Intento %d/%d falló (%s). Reintento en %ds",
                    attempt, retries, last_err, wait)
        time.sleep(wait)
    raise RuntimeError(f"No se pudo enviar el reporte: {last_err}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Agente de relevamiento - Prex")
    ap.add_argument("--api-url", default=os.getenv("PREX_API_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--api-key", default=os.getenv("PREX_API_KEY"),
                    help="También se puede pasar con la variable PREX_API_KEY")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--dry-run", action="store_true",
                    help="Imprime el reporte en pantalla y no lo envía")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    report = build_report(args.api_url)
    log.info("Relevado %s (%s): %s %s, %d procesos, %d sesiones",
             report["hostname"], report["ip_address"], report["os"]["name"],
             report["os"]["version"], len(report["processes"]), len(report["sessions"]))

    if args.dry_run:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    try:
        result = send_report(report, args.api_url, args.api_key, timeout=args.timeout)
    except Exception as exc:
        log.error("%s", exc)
        return 1
    log.info("Reporte almacenado por el API: %s", result.get("file"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
