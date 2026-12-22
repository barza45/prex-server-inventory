"""API de recolección - Prex InfoSec Challenge.

Endpoints:
    POST /api/v1/reports            recibe el relevamiento del agente
    GET  /api/v1/servers/{ip}       consulta la información de una IP
    GET  /api/v1/servers            lista los servidores conocidos (SQLite)
    GET  /health                    healthcheck (sin autenticación)

Documentación interactiva (Swagger): /docs
"""
from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from ipaddress import ip_address

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Security, status
from fastapi.security import APIKeyHeader

from . import db, storage
from .config import Settings, load_settings
from .models import ServerReport, StoredResponse

log = logging.getLogger("uvicorn.error")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        db.init_db(settings.db_path)
        if not settings.api_key:
            log.warning("API_KEY no definida: el API acepta requests sin autenticar")
        yield

    app = FastAPI(
        title="Prex - Relevamiento de Servidores",
        version="1.0.0",
        description="Recibe relevamientos de los agentes y permite consultarlos por IP.",
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------ #
    # Autenticación
    # ------------------------------------------------------------------ #
    def require_api_key(key: str | None = Security(api_key_header)) -> None:
        if not settings.api_key:
            return
        # compare_digest: comparación en tiempo constante (evita timing attacks)
        if not key or not secrets.compare_digest(key, settings.api_key):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API key inválida o ausente")

    def valid_ip(ip: str) -> str:
        try:
            return str(ip_address(ip))
        except ValueError as exc:
            raise HTTPException(422,
                                f"'{ip}' no es una dirección IP válida") from exc

    # ------------------------------------------------------------------ #
    # Endpoints
    # ------------------------------------------------------------------ #
    @app.get("/health", tags=["ops"])
    def health() -> dict:
        return {"status": "ok"}

    @app.post("/api/v1/reports", response_model=StoredResponse,
              status_code=status.HTTP_201_CREATED, tags=["reports"],
              dependencies=[Depends(require_api_key)])
    def receive_report(report: ServerReport, request: Request) -> StoredResponse:
        source_ip = request.client.host if request.client else "0.0.0.0"
        if settings.trust_agent_ip and report.ip_address is not None:
            ip = str(report.ip_address)
        else:
            ip = valid_ip(source_ip)

        now = datetime.now(timezone.utc)
        received_at = now.isoformat()
        record = {
            "received_at": received_at,
            "source_ip": source_ip,
            **report.model_dump(mode="json"),
            "ip_address": ip,
        }
        path = storage.append_report(settings.data_dir, ip, now.date(), record)
        report_id = db.save_report(settings.db_path, ip, source_ip, received_at, record)
        log.info("Reporte de %s (%s) guardado en %s", report.hostname, ip, path.name)
        return StoredResponse(status="stored", ip=ip, file=path.name, report_id=report_id)

    @app.get("/api/v1/servers", tags=["servers"], dependencies=[Depends(require_api_key)])
    def list_servers() -> list[dict]:
        return db.list_servers(settings.db_path)

    @app.get("/api/v1/servers/{ip}", tags=["servers"],
             dependencies=[Depends(require_api_key)])
    def get_server(
        ip: str,
        day: date | None = Query(default=None, alias="date",
                                 description="AAAA-MM-DD. Por defecto, el último día con datos."),
        history: bool = Query(default=False,
                              description="true: devuelve todos los relevamientos del día"),
    ) -> dict:
        ip = valid_ip(ip)
        dates = storage.available_dates(settings.data_dir, ip)
        if not dates:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"No hay información para {ip}")
        target = day or date.fromisoformat(dates[-1])
        reports = storage.read_reports(settings.data_dir, ip, target)
        if not reports:
            raise HTTPException(status.HTTP_404_NOT_FOUND,
                                f"No hay información para {ip} el {target.isoformat()}")
        result = {
            "ip": ip,
            "date": target.isoformat(),
            "file": storage.file_for(settings.data_dir, ip, target).name,
            "available_dates": dates,
            "reports_in_file": len(reports),
        }
        if history:
            result["reports"] = reports
        else:
            result["latest"] = reports[-1]
        return result

    return app


app = create_app()
