import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import httpx
import redis.asyncio as redis
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field
from rag import MITRE_KB, build_rag_context

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
POSTGRES_DSN = os.getenv(
    "POSTGRES_DSN", "postgresql://sentinel:sentinel_dev_password@postgres:5432/sentinel_db"
)
STREAM_NAME = os.getenv("STREAM_NAME", "sentinel:logs")
ALERTS_STREAM = "sentinel:alerts"
DLQ_STREAM = "sentinel:dlq"
PUBSUB_CHANNEL = "sentinel:alerts_pub"
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://host.docker.internal:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3.5:2b")
FRONTEND_INDEX = Path("/frontend/index.html")
TARGET_APP_URL = os.getenv("TARGET_APP_URL", "http://target_app:5000")

WAF_PATTERNS = [
    ("SQL_INJECTION", re.compile(r"(\bunion\b.*\bselect\b|'|\bor\b\s+1\s*=\s*1|--|\bdrop\b\s+\btable\b)", re.I)),
    ("PATH_TRAVERSAL", re.compile(r"(\.\./|/etc/passwd|\.env\b)", re.I)),
    ("XSS_ATTEMPT", re.compile(r"(<script|onerror=|javascript:)", re.I)),
]

redis_client: redis.Redis | None = None
waf_blocks_total = 0
ingest_accepted_total = 0


@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client
    redis_client = redis.from_url(REDIS_URL, decode_responses=True)
    await redis_client.ping()
    yield
    await redis_client.aclose()


app = FastAPI(title="SentinelAI Auto-Defense Engine", version="2.0.0", lifespan=lifespan)


class LogEvent(BaseModel):
    source_ip: str = Field(..., examples=["185.220.101.42"])
    service: str = Field(..., examples=["auth-service", "api-gateway", "sshd"])
    endpoint: str = Field(default="/", examples=["/login", "/ssh", "/api/v1/orders"])
    status_code: int = Field(..., ge=100, le=599, examples=[401, 500, 200])
    severity: Literal["INFO", "WARN", "ERROR", "CRITICAL"] = "INFO"
    message: str = Field(..., examples=["Failed password for invalid user root"])


def _check_ollama_status() -> dict:
    url = f"{OLLAMA_URL.rstrip('/')}/api/tags"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=2.5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    models = [m.get("name", "") for m in data.get("models", [])]
    matched = any(m == OLLAMA_MODEL or m.startswith(f"{OLLAMA_MODEL}:") for m in models)
    return {
        "online": True,
        "ollama_url": OLLAMA_URL,
        "model": OLLAMA_MODEL,
        "model_available": matched,
        "available_models": models,
    }


def _call_ollama_generate(prompt: str) -> str:
    url = f"{OLLAMA_URL.rstrip('/')}/api/generate"
    body = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "think": False,
        "options": {"temperature": 0.2, "num_predict": 420},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=90) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    text = (data.get("response") or "").strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    return text or "No analysis text returned by Ollama."


@app.get("/", include_in_schema=False)
async def serve_dashboard():
    if not FRONTEND_INDEX.exists():
        raise HTTPException(status_code=404, detail="Dashboard file /frontend/index.html not mounted")
    return FileResponse(FRONTEND_INDEX)


@app.get("/health")
async def health_check():
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")
    pong = await redis_client.ping()
    stream_len = await redis_client.xlen(STREAM_NAME)
    alerts_len = await redis_client.xlen(ALERTS_STREAM)
    dlq_len = await redis_client.xlen(DLQ_STREAM)
    return {
        "status": "operational",
        "version": "2.0.0",
        "redis_connected": pong,
        "queued_events": stream_len,
        "total_alerts": alerts_len,
        "dlq_events": dlq_len,
    }


@app.get("/rag/mitre")
async def list_mitre_kb():
    return {"techniques_count": len(MITRE_KB), "techniques": MITRE_KB}


@app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics():
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")
    stream_len = await redis_client.xlen(STREAM_NAME)
    alerts_len = await redis_client.xlen(ALERTS_STREAM)
    dlq_len = await redis_client.xlen(DLQ_STREAM)
    blocked_count = 0
    async for _ in redis_client.scan_iter(match="sentinel:blocked:*"):
        blocked_count += 1
    lines = [
        "# HELP sentinel_stream_queued_events Events currently in Redis logs stream",
        "# TYPE sentinel_stream_queued_events gauge",
        f"sentinel_stream_queued_events {stream_len}",
        "# HELP sentinel_alerts_total Total alerts in Redis alerts stream",
        "# TYPE sentinel_alerts_total gauge",
        f"sentinel_alerts_total {alerts_len}",
        "# HELP sentinel_dlq_events Dead letter queue message count",
        "# TYPE sentinel_dlq_events gauge",
        f"sentinel_dlq_events {dlq_len}",
        "# HELP sentinel_blocked_ips_active Active blocked attacker IPs",
        "# TYPE sentinel_blocked_ips_active gauge",
        f"sentinel_blocked_ips_active {blocked_count}",
        "# HELP sentinel_ingest_accepted_total Accepted ingest requests",
        "# TYPE sentinel_ingest_accepted_total counter",
        f"sentinel_ingest_accepted_total {ingest_accepted_total}",
        "# HELP sentinel_waf_blocks_total Requests blocked by gateway/WAF",
        "# TYPE sentinel_waf_blocks_total counter",
        f"sentinel_waf_blocks_total {waf_blocks_total}",
    ]
    return "\n".join(lines) + "\n"


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await websocket.accept()
    if not redis_client:
        await websocket.close(code=1011)
        return
    pubsub = redis_client.pubsub()
    await pubsub.subscribe(PUBSUB_CHANNEL)
    try:
        while True:
            msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if msg and msg.get("type") == "message":
                await websocket.send_text(msg["data"])
            else:
                await asyncio.sleep(0.25)
    except WebSocketDisconnect:
        pass
    finally:
        await pubsub.unsubscribe(PUBSUB_CHANNEL)
        await pubsub.aclose()


@app.get("/ai-status")
async def ai_status():
    try:
        return await asyncio.to_thread(_check_ollama_status)
    except Exception as exc:
        return {
            "online": False,
            "ollama_url": OLLAMA_URL,
            "model": OLLAMA_MODEL,
            "model_available": False,
            "error": str(exc),
        }


@app.post("/ingest", status_code=202)
async def ingest_log(event: LogEvent):
    global waf_blocks_total, ingest_accepted_total
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")

    blocked_data = await redis_client.get(f"sentinel:blocked:{event.source_ip}")
    if blocked_data:
        waf_blocks_total += 1
        raise HTTPException(
            status_code=403,
            detail=f"Blocked by SentinelAI Auto-Defense: IP {event.source_ip}",
        )

    t0 = time.perf_counter()
    payload = event.model_dump()
    payload["ingested_at_ms"] = int(time.time() * 1000)

    event_id = await redis_client.xadd(
        STREAM_NAME,
        {k: str(v) for k, v in payload.items()},
        maxlen=100000,
        approximate=True,
    )
    ingest_accepted_total += 1
    ingest_ms = round((time.perf_counter() - t0) * 1000, 2)

    return {
        "accepted": True,
        "event_id": event_id,
        "ingest_latency_ms": ingest_ms,
    }


@app.get("/blocked-ips")
async def list_blocked_ips():
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")
    blocked = []
    async for key in redis_client.scan_iter(match="sentinel:blocked:*"):
        raw = await redis_client.get(key)
        ttl = await redis_client.ttl(key)
        if raw:
            info = json.loads(raw)
            info["ttl_remaining_sec"] = ttl
            blocked.append(info)
    return {"blocked_count": len(blocked), "blocked_ips": blocked}


@app.get("/alerts")
async def list_recent_alerts(limit: int = 20):
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")
    rows = await redis_client.xrevrange(ALERTS_STREAM, count=limit)
    return {
        "count": len(rows),
        "alerts": [{"alert_id": aid, **fields} for aid, fields in rows],
    }


@app.post("/analyze/{alert_id}")
async def analyze_alert(alert_id: str):
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")

    cache_key = f"sentinel:analysis_v2:{alert_id}"
    cached = await redis_client.get(cache_key)
    if cached:
        data = json.loads(cached)
        data["cached"] = True
        return data

    rows = await redis_client.xrange(ALERTS_STREAM, min=alert_id, max=alert_id, count=1)
    if not rows:
        raise HTTPException(status_code=404, detail="Alert not found")

    _, a = rows[0]
    rag_ctx = await asyncio.to_thread(build_rag_context, a, POSTGRES_DSN)

    prompt = (
        "You are a concise Tier-2 SOC security analyst using MITRE ATT&CK RAG context. "
        "Respond in plain text using exactly these 4 short sections:\n"
        "MITRE ATT&CK: (Primary Technique ID, Name, and Tactic from retrieved context)\n"
        "Severity & History: (Low/Medium/High/Critical + note if IP is a repeat offender)\n"
        "Root Cause: (1-2 crisp sentences)\n"
        "Mitigation & Firewall Rule: (2 short actions + 1 exact iptables/ufw command for the attacker IP)\n\n"
        f"Live Alert:\n"
        f"- Source IP: {a.get('source_ip')}\n"
        f"- Attack Type: {a.get('attack_type')}\n"
        f"- ML/WAF Score: {a.get('anomaly_score')}\n"
        f"- Events in 10s Window: {a.get('event_count')}\n"
        f"- Action Taken: {a.get('action_taken')}\n"
        f"- Sample Log: {a.get('sample_message')}\n\n"
        f"{rag_ctx['formatted_context']}\n"
    )

    t0 = time.perf_counter()
    try:
        analysis = await asyncio.to_thread(_call_ollama_generate, prompt)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Ollama unreachable at {OLLAMA_URL}: {exc}",
        )

    result = {
        "alert_id": alert_id,
        "model": OLLAMA_MODEL,
        "mitre_matches": rag_ctx["mitre_matches"],
        "repeat_offender_count": rag_ctx["repeat_offender_count"],
        "analysis": analysis,
        "latency_sec": round(time.perf_counter() - t0, 2),
        "cached": False,
    }
    await redis_client.setex(cache_key, 3600, json.dumps(result))
    return result


@app.delete("/unblock/{ip}")
async def unblock_ip(ip: str):
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")
    deleted = await redis_client.delete(f"sentinel:blocked:{ip}")
    return {"ip": ip, "unblocked": bool(deleted)}


@app.api_route("/app/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def waf_reverse_proxy(full_path: str, request: Request):
    global waf_blocks_total
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not initialized")

    client_ip = request.headers.get(
        "X-Forwarded-For", request.client.host if request.client else "unknown"
    ).split(",")[0].strip()

    if await redis_client.get(f"sentinel:blocked:{client_ip}"):
        waf_blocks_total += 1
        raise HTTPException(status_code=403, detail=f"Blocked by SentinelAI WAF: IP {client_ip}")

    raw_body = await request.body()
    body_text = raw_body.decode("utf-8", errors="ignore")
    from urllib.parse import unquote_plus
    inspect_target = unquote_plus(unquote_plus(f"/{full_path}?{request.url.query} {body_text}"))

    for attack_type, pattern in WAF_PATTERNS:
        if pattern.search(inspect_target):
            alert_payload = {
                "source_ip": client_ip,
                "attack_type": attack_type,
                "anomaly_score": "-1.0",
                "event_count": "1",
                "action_taken": "WAF_INSTANT_BLOCK_300S",
                "sample_message": f"{request.method} /{full_path}?{request.url.query}",
                "detected_at_ms": str(int(time.time() * 1000)),
            }
            waf_blocks_total += 1
            await redis_client.setex(f"sentinel:blocked:{client_ip}", 300, json.dumps(alert_payload))
            await redis_client.xadd(ALERTS_STREAM, alert_payload, maxlen=1000, approximate=True)
            await redis_client.publish(PUBSUB_CHANNEL, json.dumps(alert_payload))
            raise HTTPException(status_code=403, detail=f"WAF Blocked {attack_type} from {client_ip}")

    target_url = f"{TARGET_APP_URL}/{full_path}"
    if request.url.query:
        target_url += f"?{request.url.query}"

    async with httpx.AsyncClient(timeout=5.0) as client:
        upstream = await client.request(
            method=request.method,
            url=target_url,
            content=raw_body,
            headers={k: v for k, v in request.headers.items() if k.lower() != "host"},
        )

    sev = "INFO" if upstream.status_code < 400 else ("ERROR" if upstream.status_code in (401, 403, 404) else "CRITICAL")
    await redis_client.xadd(
        STREAM_NAME,
        {
            "source_ip": client_ip,
            "service": "waf-proxy",
            "endpoint": f"/{full_path}",
            "status_code": str(upstream.status_code),
            "severity": sev,
            "message": f"{request.method} /{full_path} -> {upstream.status_code}",
            "ingested_at_ms": str(int(time.time() * 1000)),
        },
        maxlen=100000,
        approximate=True,
    )

    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type"),
    )