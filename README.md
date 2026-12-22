# Prex – Relevamiento de Servidores

Agente multiplataforma (Windows / Linux) que releva información del sistema y API que la recibe, la almacena y permite consultarla por IP.

- **Agente** (`agent/agent.py`): procesador, procesos en ejecución, usuarios con sesión abierta, nombre y versión del sistema operativo.
- **API** (`api/`): FastAPI. Guarda cada relevamiento en `<IP>_<AAAA-MM-DD>.json` y en una base SQLite normalizada.

## Estructura

```
agent/               agente y sus dependencias
api/app/             API (endpoints, modelos, almacenamiento JSON y SQLite)
api/tests/           tests automatizados
docker-compose.yml   despliegue del API
.env.example         variables de entorno de ejemplo
```

## API con Docker

```bash
cp .env.example .env          # editar API_KEY
docker compose up -d --build
docker compose ps             # debe figurar "healthy"
curl http://localhost:8000/health
```

Generar una clave: `python -c "import secrets; print(secrets.token_urlsafe(32))"`

Los datos quedan en `./data`. En un host Linux, el contenedor corre con el usuario 10001 (no root), que necesita permiso de escritura sobre esa carpeta. Antes del primer `up`:

```bash
mkdir -p data && sudo chown 10001 data
```

## API sin Docker

```bash
cd api
python -m venv .venv
source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Linux
API_KEY=mi-clave uvicorn app.main:app --host 0.0.0.0 --port 8000

# Windows (PowerShell)
$env:API_KEY="mi-clave"; uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Agente

```bash
cd agent
pip install -r requirements.txt
python agent.py --dry-run     # muestra el JSON sin enviarlo
python agent.py --api-url http://<IP-del-API>:8000 --api-key mi-clave
```

También acepta las variables `PREX_API_URL` y `PREX_API_KEY`. En Linux conviene usar `sudo` para obtener el usuario de todos los procesos.

## Endpoints

| Método | Ruta | Descripción |
|---|---|---|
| POST | `/api/v1/reports` | Recibe un relevamiento |
| GET | `/api/v1/servers/{ip}` | Consulta por IP (opcionales: `date=AAAA-MM-DD`, `history=true`) |
| GET | `/api/v1/servers` | Lista de servidores conocidos |
| GET | `/health` | Healthcheck, sin autenticación |
| GET | `/docs` | Swagger UI |

Salvo `/health` y `/docs`, todos requieren el header `X-API-Key`:

```bash
curl -H "X-API-Key: mi-clave" http://localhost:8000/api/v1/servers/192.168.1.50
```

## Tests

```bash
pip install -r api/requirements.txt -r agent/requirements.txt pytest httpx
pytest api/tests
```
