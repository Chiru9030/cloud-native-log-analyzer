# Cloud-Native Log Analyzer SIEM (`v1.0.0`)

![Python](https://img.shields.io/badge/Python-3.12%2B%20FastAPI-3776AB?style=for-the-badge&logo=python&logoColor=white)
![SIEM](https://img.shields.io/badge/SIEM-Burst%20Correlation%20%2B%20Triage-22D3EE?style=for-the-badge)
![SQLite WAL](https://img.shields.io/badge/SQLite-WAL%20Alert%20Store-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Read--Only-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Hardened%20Manifests-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white)

A cloud-native **SIEM log ingestion & security alert correlator** supporting multi-service webhook log streaming (`POST /api/ingest`, `/api/ingest/batch`), **SQLi / CMDi / XSS / Path Traversal / IAM Privilege Escalation / Segfault** rule detection, **sliding-window credential-stuffing burst correlation**, persistent **SQLite WAL** alert triage (`OPEN -> ACKNOWLEDGED -> RESOLVED`), optional Slack/SIEM outbound alerting, and a CSP-strict SOC dashboard.

## Live Demo & Screenshots

![Cloud-Native SIEM Console Screenshot](docs/screenshot.png)

<details>
<summary>Watch Live Log Ingestion, IAM Escalation Correlation & Incident Ack Walkthrough (GIF)</summary>

![Cloud-Native SIEM Live Demo](docs/demo.gif)

</details>

## Architecture

```mermaid
flowchart LR
  Pod["Kubernetes Pods / App Shippers"] -->|POST /api/ingest + X-API-Key| API["FastAPI + Sliding Rate Limit + CSP"]
  UI["SIEM Triage Workbench (CSP-Strict)"] -->|scrypt / HS256 JWT| API
  CLI["CLI: python main.py evaluate"] --> CORR["SIEM Signature & Brute-Force Burst Correlator"]
  API --> CORR
  CORR --> DB[("SQLite WAL (log_entries + siem_alerts)")]
  CORR -->|CRITICAL Alerts| Hook["Optional Outbound Alert Webhook"]
```

## Quick Start

### 1. Local Setup (Python 3.12+)

```bash
cp .env.example .env
pip install -r requirements.txt
pytest -v

# Start SIEM Console
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Evaluate a log event via CLI
python main.py evaluate "AssumeRole PrivilegeEscalation admin policy"
```

### 2. Docker (`--read-only` Non-Root)

```bash
docker compose up --build -d
```

Or run standalone container using `.env`:

```bash
docker build -t cloud-native-log-analyzer:v1.0.0 .
docker run -d --name siem-analyzer \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /app/data:rw,uid=1000,gid=1000 \
  --env-file .env \
  -p 8000:8000 \
  cloud-native-log-analyzer:v1.0.0
```

### 3. Kubernetes, Render & Ubuntu VM

```bash
kubectl apply -f k8s/
sudo bash deploy/vm/bootstrap.sh
```

Render blueprint included in [`render.yaml`](render.yaml).
