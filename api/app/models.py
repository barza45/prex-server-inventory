"""Esquemas de entrada/salida. Pydantic valida tipos y tamaños, así el API
rechaza payloads malformados o abusivos antes de tocar disco o DB."""
from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address, IPv6Address

from pydantic import BaseModel, ConfigDict, Field

Str = Field(default=None, max_length=512)


class OSInfo(BaseModel):
    name: str = Field(max_length=256)
    version: str = Field(max_length=512)
    kernel: str | None = Str
    platform: str | None = Str


class ProcessorInfo(BaseModel):
    model: str = Field(max_length=256)
    architecture: str | None = Str
    physical_cores: int | None = Field(default=None, ge=0)
    logical_cores: int | None = Field(default=None, ge=0)
    frequency_mhz: float | None = Field(default=None, ge=0)
    usage_percent: float | None = Field(default=None, ge=0, le=100)


class Session(BaseModel):
    username: str = Field(max_length=256)
    terminal: str | None = Str
    host: str | None = Str
    started_at: datetime | None = None


class Process(BaseModel):
    pid: int = Field(ge=0)
    ppid: int | None = Field(default=None, ge=0)
    name: str = Field(default="", max_length=512)
    username: str | None = Str
    status: str | None = Field(default=None, max_length=64)
    memory_rss_bytes: int | None = Field(default=None, ge=0)
    started_at: datetime | None = None


class ServerReport(BaseModel):
    """Payload que envía el agente."""
    model_config = ConfigDict(extra="ignore")

    agent_version: str | None = Field(default=None, max_length=32)
    hostname: str = Field(max_length=255)
    ip_address: IPv4Address | IPv6Address | None = None
    collected_at: datetime
    os: OSInfo
    processor: ProcessorInfo
    sessions: list[Session] = Field(default_factory=list, max_length=1000)
    processes: list[Process] = Field(default_factory=list, max_length=20000)


class StoredResponse(BaseModel):
    status: str
    ip: str
    file: str
    report_id: int
