import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path

import joblib
import numpy as np
import psycopg
import redis
from train_model import MODEL_PATH, train_and_evaluate

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
POSTGRES_DSN = os.getenv(
    "POSTGRES_DSN", "postgresql://sentinel:sentinel_dev_password@postgres:5432/sentinel_db"
)
STREAM_NAME = os.getenv("STREAM_NAME", "sentinel:logs")
ALERTS_STREAM = "sentinel:alerts"
DLQ_STREAM = "sentinel:dlq"
GROUP_NAME = "sentinel_ml_group"
CONSUMER_NAME = "ml_worker_1"
WINDOW_SEC = 10.0
BLOCK_TTL_SEC = 300
MAX_RETRIES = 3

SEVERITY_MAP = {"INFO": 0, "WARN": 1, "ERROR": 2, "CRITICAL": 3}


def init_db() -> psycopg.Connection:
    conn = psycopg.connect(POSTGRES_DSN, autocommit=True)
    with conn.cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id SERIAL PRIMARY KEY,
                created_at TIMESTAMPTZ DEFAULT NOW(),
                source_ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                anomaly_score DOUBLE PRECISION NOT NULL,
                event_count INT NOT NULL,
                action_taken TEXT NOT NULL,
                sample_message TEXT
            );
            """
        )
    return conn


def load_hybrid_model() -> dict:
    if not Path(MODEL_PATH).exists():
        print("[SentinelAI ML Worker] No saved model found — running train_model.py...")
        train_and_evaluate()
    bundle = joblib.load(MODEL_PATH)
    print(f"[SentinelAI ML Worker] Loaded Hybrid ML artifact: {MODEL_PATH}")
    return bundle


def extract_features(window: deque) -> tuple[np.ndarray, int]:
    total = len(window)
    auth_fails = sum(1 for e in window if e["status"] in (401, 403))
    not_founds = sum(1 for e in window if e["status"] == 404)
    flood_errs = sum(1 for e in window if e["status"] in (429, 500, 503))
    error_ratio = (auth_fails + not_founds + flood_errs) / total
    avg_sev = sum(e["sev"] for e in window) / total
    feats = np.array([[total, auth_fails, not_founds, flood_errs, error_ratio, avg_sev]])
    return feats, total


def route_to_dlq(r: redis.Redis, msg_id: str, data: dict, reason: str) -> None:
    r.xadd(
        DLQ_STREAM,
        {
            "original_msg_id": msg_id,
            "reason": reason[:250],
            "payload": json.dumps(data)[:2000],
            "failed_at_ms": str(int(time.time() * 1000)),
        },
        maxlen=5000,
        approximate=True,
    )
    r.xack(STREAM_NAME, GROUP_NAME, msg_id)
    print(f"[DLQ] Routed msg {msg_id} -> {DLQ_STREAM} ({reason})")


def process_message(
    r: redis.Redis,
    db_conn: psycopg.Connection,
    ip_windows: dict[str, deque],
    clf,
    iso,
    labels: list[str],
    msg_id: str,
    data: dict,
) -> None:
    ip = str(data.get("source_ip", "unknown"))
    status = int(data.get("status_code", 200))
    sev = SEVERITY_MAP.get(str(data.get("severity", "INFO")), 0)
    message = str(data.get("message", ""))

    now = time.time()
    win = ip_windows[ip]
    win.append({"ts": now, "status": status, "sev": sev})
    while win and (now - win[0]["ts"]) > WINDOW_SEC:
        win.popleft()

    if len(win) >= 5 and not r.exists(f"sentinel:blocked:{ip}"):
        feats, total = extract_features(win)
        probs = clf.predict_proba(feats)[0]
        pred_idx = int(np.argmax(probs))
        confidence = round(float(probs[pred_idx]), 4)
        iso_pred = int(iso.predict(feats)[0])
        iso_score = round(float(iso.decision_function(feats)[0]), 4)

        attack_type = None
        score_to_log = iso_score

        if pred_idx != 0 and confidence >= 0.70:
            attack_type = labels[pred_idx]
            score_to_log = confidence
        elif iso_pred == -1 and total >= 20:
            attack_type = "ZERO_DAY_ANOMALY"
            score_to_log = iso_score

        if attack_type:
            action = f"HYBRID_ML_BLOCK_{BLOCK_TTL_SEC}S"
            alert_payload = {
                "source_ip": ip,
                "attack_type": attack_type,
                "anomaly_score": str(score_to_log),
                "event_count": str(total),
                "action_taken": action,
                "sample_message": message,
                "detected_at_ms": str(int(time.time() * 1000)),
            }

            r.setex(f"sentinel:blocked:{ip}", BLOCK_TTL_SEC, json.dumps(alert_payload))
            r.xadd(ALERTS_STREAM, alert_payload, maxlen=1000, approximate=True)
            r.publish("sentinel:alerts_pub", json.dumps(alert_payload))

            with db_conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO alerts
                    (source_ip, attack_type, anomaly_score, event_count, action_taken, sample_message)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (ip, attack_type, score_to_log, total, action, message),
                )

            print(
                f"[HYBRID ALERT] {attack_type} | IP={ip} | Score={score_to_log} | "
                f"Events={total} | Action={action}"
            )

    r.xack(STREAM_NAME, GROUP_NAME, msg_id)


def main() -> None:
    bundle = load_hybrid_model()
    clf = bundle["classifier"]
    iso = bundle["isolation_forest"]
    labels = bundle["labels"]

    r = redis.from_url(REDIS_URL, decode_responses=True)
    db_conn = init_db()

    try:
        r.xgroup_create(STREAM_NAME, GROUP_NAME, id="0", mkstream=True)
    except redis.exceptions.ResponseError as err:
        if "BUSYGROUP" not in str(err):
            raise

    ip_windows: dict[str, deque] = defaultdict(deque)
    print(f"[SentinelAI ML Worker] Listening on '{STREAM_NAME}' (DLQ='{DLQ_STREAM}')...")

    while True:
        # 1. Recover stuck/unacked messages from Pending Entries List (PEL)
        try:
            pending = r.xpending_range(STREAM_NAME, GROUP_NAME, min="-", max="+", count=20)
            for item in pending:
                msg_id = item["message_id"]
                delivery_count = int(item["times_delivered"])
                idle_ms = int(item["time_since_delivered"])
                if idle_ms < 10000:
                    continue
                claimed = r.xclaim(STREAM_NAME, GROUP_NAME, CONSUMER_NAME, min_idle_time=10000, message_ids=[msg_id])
                for c_id, c_data in claimed:
                    if delivery_count >= MAX_RETRIES:
                        route_to_dlq(r, c_id, c_data, f"exceeded_max_retries_{MAX_RETRIES}")
                    else:
                        try:
                            process_message(r, db_conn, ip_windows, clf, iso, labels, c_id, c_data)
                        except Exception as exc:
                            print(f"[RETRY WARN] {c_id}: {exc}")
        except Exception as exc:
            print(f"[PEL WARN] {exc}")

        # 2. Consume new stream messages
        resp = r.xreadgroup(GROUP_NAME, CONSUMER_NAME, {STREAM_NAME: ">"}, count=50, block=2000)
        if not resp:
            continue

        for _, messages in resp:
            for msg_id, data in messages:
                try:
                    process_message(r, db_conn, ip_windows, clf, iso, labels, msg_id, data)
                except Exception as exc:
                    route_to_dlq(r, msg_id, data, f"parse_or_exec_error:{exc}")


if __name__ == "__main__":
    main()