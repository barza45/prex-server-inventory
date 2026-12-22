"""Configuración por variables de entorno."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    db_path: Path
    # Si api_key está vacía el API no exige autenticación (solo para pruebas
    # locales). En cualquier despliegue real debe definirse.
    api_key: str
    # True: el nombre del archivo usa la IP que reporta el agente (la IP real
    # del servidor, aunque haya NAT/Docker en el medio).
    # False: se usa la IP de origen de la conexión TCP, que el cliente no
    # puede falsificar a nivel aplicación.
    trust_agent_ip: bool


def load_settings() -> Settings:
    data_dir = Path(os.getenv("DATA_DIR", Path(__file__).resolve().parents[1] / "data"))
    return Settings(
        data_dir=data_dir,
        db_path=Path(os.getenv("DB_PATH", data_dir / "inventory.db")),
        api_key=os.getenv("API_KEY", ""),
        trust_agent_ip=os.getenv("TRUST_AGENT_IP", "true").lower() in ("1", "true", "yes"),
    )
