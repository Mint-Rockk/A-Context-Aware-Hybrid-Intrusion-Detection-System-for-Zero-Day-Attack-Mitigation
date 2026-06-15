# Vigilix - Context-Aware Hybrid Intrusion Detection System

Vigilix is a full-stack AI-powered intrusion detection platform with:
- Autoencoder anomaly detection
- Random Forest threat verification
- Contextual risk scoring
- Event correlation and alerting
- Cyber-style monitoring dashboard

## Structure

- `frontend/` - React + Vite + Tailwind + Recharts UI
- `backend/` - FastAPI APIs and risk pipeline
- `ml/` - Training and inference scripts
- `docs/` - Product and architecture docs

## Quick Start

1. Backend
   - `cd backend`
   - `python -m venv .venv && source .venv/bin/activate`
   - `pip install -r requirements.txt`
   - `uvicorn app.main:app --reload`

2. Frontend
   - `cd frontend`
   - `npm install`
   - `npm run dev`

3. Tests
   - `cd backend && pytest`
   - `cd ml && pytest`
   - `cd frontend && npm run test:e2e:list`

## Strict PostgreSQL Runtime

- Enable strict mode to prevent SQLite fallback:
   - `STRICT_POSTGRES=true`
- Example backend run with strict Postgres:
   - `DATABASE_URL=postgresql+psycopg2://vigilix:vigilix@localhost:5433/vigilix STRICT_POSTGRES=true MODEL_DIR=/Users/apple/Desktop/Vigilix/ml/models uvicorn app.main:app --app-dir backend --reload`

## API Security

- Optional API key protection is available:
   - Set `API_KEY=<secret>` in backend environment.
   - Send header `x-api-key: <secret>` for `POST /upload` and `POST /analyze`.
- Optional role protection and rate limit controls:
   - `ENFORCE_ROLES=true`
   - `ALLOWED_WRITER_ROLES=admin,analyst`
   - `ALLOWED_READER_ROLES=admin,analyst,viewer`
   - `RATE_LIMIT_PER_MINUTE=120`
- JWT auth flow:
   - Login endpoint: `POST /auth/login`
   - Request body: `{ "username": "admin", "password": "admin123" }`
   - Send `Authorization: Bearer <token>` for protected endpoints.

## Realtime Alerts Feed

- Backend exposes `GET /alerts/stream` as Server-Sent Events (SSE).
- Frontend dashboard and alerts page subscribe and auto-refresh on new alert events.

## Latency Benchmark

- Run local analyze endpoint benchmark:
   - `python backend/scripts/benchmark_analyze.py`

## 🐳 Docker Support

You can run the entire Vigilix stack (Postgres, Backend, Frontend, and Agent) using Docker Compose:

```bash
docker-compose up --build
```

> [!IMPORTANT]
> **Real-time Sniffing in Docker**:
> - **Linux**: Works perfectly with `network_mode: host`.
> - **Windows/macOS**: Due to Docker Desktop's VM architecture, the agent in Docker will only see internal container traffic. For full host network sniffing on Windows, run the agent **natively** (see below).

---

## 📡 Real-Time IDS Agent

The `ids_agent` is a standalone sniffer that feeds live network traffic into the Vigilix risk engine.

### Run Natively (Recommended for Windows/macOS)
1. **Prerequisites**: Install [Npcap](https://npcap.com/) (Windows) or `libpcap` (Linux).
2. **Setup**:
   ```bash
   cd ids_agent
   pip install -r requirements.txt
   ```
3. **Run** (As Administrator/Root):
   ```bash
   python main.py --backend http://localhost:8000
   ```

### Features:
- **Auto-Feature Extraction**: Converts raw packets into 7-feature flow vectors compatible with our ML models.
- **Heartbeats**: Keeps the Dashboard "ACTIVE" indicator alive.
- **Instant Alerts**: High-risk threats trigger immediate notifications on the frontend.

## 🚀 One-Click Launch
For developers, we've provided a central launcher that starts all components simultaneously:
```bash
python start_vigilix.py
```

## API Endpoints

- `POST /auth/login` - Authenticate and get JWT
- `POST /upload` - Upload CSV datasets for analysis
- `POST /analyze` - Analyze a single network flow
- `GET /alerts` - Fetch all recent alerts
- `GET /alerts/stream` - SSE stream for real-time dashboard updates
- `GET /agent/status` - Check which IDS agents are online

## Database

PostgreSQL table schema is in `backend/sql/schema.sql`.
