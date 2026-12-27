# SentinelAI v2 — Real-Time WAF, Hybrid ML & Local MITRE RAG SOC Platform

![Python](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-WAF%20Proxy-009688)
![Docker](https://img.shields.io/badge/Docker-5%20Microservices-2496ED)
![Redis](https://img.shields.io/badge/Redis-Streams%20%26%20PubSub-DC382D)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Alert%20History-336791)
![Ollama](https://img.shields.io/badge/Local%20AI-Qwen3.5%3A2b-black)

**SentinelAI v2** is an end-to-end, self-hosted Web Application Firewall (WAF) and Security Operations Center (SOC) platform. It intercepts live HTTP traffic, blocks web attacks in real time, detects behavioral anomalies using Hybrid Machine Learning, and performs private root-cause analysis mapped to **MITRE ATT&CK** using a local LLM (zero external cloud APIs).

---

## System Architecture

```mermaid
flowchart LR
    A[Client / Attacker] -->|HTTP / HTTPS| B[FastAPI Inline WAF Reverse Proxy]
    B -->|Clean Traffic| C[Target Web App]
    B -->|Instant 403 + 300s TTL| D[(Redis Blocklist & Pub/Sub)]
    B -->|Async Traffic Logs| E[(Redis Streams + DLQ)]
    E --> F[Hybrid ML Worker<br/>RandomForest + IsolationForest]
    F -->|Anomalies| D
    F -->|Persist History| G[(PostgreSQL)]
    D -->|Real-Time WebSocket Push| H[Live SOC Dashboard]
    H -->|Analyze with AI| I[Local MITRE ATT&CK RAG<br/>Ollama qwen3.5:2b]
    G --> I
```

---

## Key Features

* **Inline WAF Reverse Proxy (FastAPI):** Inspects incoming queries and bodies with **double URL-decoding** protection to prevent encoding bypasses against SQL Injection, XSS, and Path Traversal. Instant HTTP `403 Forbidden` response with 300s Redis TTL, alert deduplication, and full IPv6 support.
* **Event-Driven Ingestion Pipeline:** Decouples live traffic handling from ML inference using **Redis Streams** and a Dead Letter Queue (DLQ).
* **Hybrid ML Anomaly Detection:** Combines supervised (**RandomForest**) and unsupervised (**IsolationForest**) models over 10-second sliding windows to detect SSH/login brute-force, directory scanning, and DDoS spikes.
* **Local MITRE ATT&CK RAG Engine:** Uses **Ollama (`qwen3.5:2b`)** with PostgreSQL offender history to map attacks to MITRE techniques (e.g., `T1190`, `T1059.007`) and generate ready-to-use `iptables` / `ip6tables` remediation rules without leaking sensitive logs externally.
* **Real-Time SOC Dashboard & Observability:** Live WebSocket threat toast notifications, active firewall blocklist with one-click IP unblocking, and Prometheus `/metrics` telemetry.

---

## Quick Start (Docker Compose)

1. **Clone the repository**
   ```bash
   git clone [https://github.com/atharvbodhe92-lgtm/sentinel-ai.git](https://github.com/atharvbodhe92-lgtm/sentinel-ai.git)
   cd sentinel-ai
   ```

2. **Ensure Ollama is running locally with `qwen3.5:2b`**
   ```bash
   ollama pull qwen3.5:2b
   ```

3. **Launch all 5 microservices**
   ```bash
   docker compose up -d --build
   ```

4. **Access the platform**
   * **SOC Dashboard:** `http://localhost:8000`
   * **Interactive API Docs:** `http://localhost:8000/docs`
   * **Prometheus Metrics:** `http://localhost:8000/metrics`
   * **MITRE RAG Knowledge Base:** `http://localhost:8000/rag/mitre`

5. **Run the Attack Simulator (Optional)**
   ```bash
   python simulator/attack_sim.py
   ```

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & WAF** | Python, FastAPI, Uvicorn, WebSockets, Prometheus |
| **Streaming & Cache** | Redis Streams, Redis Pub/Sub, Redis TTL Blocklist |
| **Machine Learning** | Scikit-learn (RandomForest, IsolationForest), Joblib |
| **AI & Database** | Ollama (`qwen3.5:2b`), MITRE ATT&CK RAG, PostgreSQL |
| **Infrastructure** | Docker, Docker Compose, Cloudflare Tunnels (HTTPS) |

---

*Built with care by **Student Web Solutions**.*
