import math
import re
from collections import Counter
from typing import Any

import psycopg

MITRE_KB: list[dict[str, str]] = [
    {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": "ssh brute force login failed password 401 unauthorized credential stuffing invalid user sshd",
        "description": "Adversaries repeatedly guess passwords or credentials against SSH or web login endpoints to gain unauthorized access.",
        "firewall_template": "iptables -A INPUT -s {ip} -p tcp --dport 22 -j DROP && ufw deny from {ip}",
    },
    {
        "technique_id": "T1498",
        "name": "Network Denial of Service",
        "tactic": "Impact",
        "keywords": "ddos flood rate limit exceeded 429 500 503 traffic spike request flood checkout botnet",
        "description": "Adversaries exhaust service bandwidth or worker pools using high-volume concurrent requests.",
        "firewall_template": "iptables -A INPUT -s {ip} -j DROP && iptables -A INPUT -p tcp --dport 8000 -m limit --limit 25/sec -j ACCEPT",
    },
    {
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "keywords": "sql injection sqli union select or 1=1 drop table waf search query database exploit",
        "description": "Adversaries exploit input validation flaws like SQL Injection in internet-facing APIs to dump or modify databases.",
        "firewall_template": "iptables -A INPUT -s {ip} -j DROP  # Plus enforce parameterized SQL queries & WAF rules",
    },
    {
        "technique_id": "T1595.003",
        "name": "Active Scanning: Wordlist Scanning",
        "tactic": "Reconnaissance",
        "keywords": "dirb scan directory enumeration 404 not found wordlist scanning recon gobuster hidden paths",
        "description": "Adversaries iteratively probe web endpoints using wordlists to uncover hidden admin panels, backups, or APIs.",
        "firewall_template": "iptables -A INPUT -s {ip} -j DROP  # Plus enable Nginx 404 rate-limiting (limit_req_zone)",
    },
    {
        "technique_id": "T1083",
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "keywords": "path traversal dot dot slash etc passwd env local file inclusion lfi secret config",
        "description": "Adversaries attempt to escape web root directories to read sensitive OS or application configuration files.",
        "firewall_template": "iptables -A INPUT -s {ip} -j DROP  # Plus sanitize/canonicalize file paths & drop root privileges",
    },
    {
        "technique_id": "T1059.007",
        "name": "Command and Scripting Interpreter: JavaScript",
        "tactic": "Execution",
        "keywords": "xss cross site scripting script tag onerror javascript payload browser injection",
        "description": "Adversaries inject malicious JavaScript payloads to hijack user sessions or exfiltrate browser cookies.",
        "firewall_template": "iptables -A INPUT -s {ip} -j DROP  # Plus enforce strict Content-Security-Policy (CSP) headers",
    },
    {
        "technique_id": "T1499",
        "name": "Endpoint Denial of Service (Zero-Day Anomaly)",
        "tactic": "Impact",
        "keywords": "zero day anomaly anomalous spike isolation forest outlier unusual traffic burst",
        "description": "Unclassified abnormal traffic pattern detected by unsupervised IsolationForest scoring.",
        "firewall_template": "iptables -A INPUT -s {ip} -j DROP  # Quarantine IP and inspect full packet/request capture",
    },
]


def _tokenize(text: str) -> Counter[str]:
    tokens = re.findall(r"[a-z0-9]+", text.lower())
    return Counter(tokens)


def _cosine_similarity(vec_a: Counter[str], vec_b: Counter[str]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a.keys()) & set(vec_b.keys())
    dot = sum(vec_a[k] * vec_b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def retrieve_mitre_techniques(alert: dict[str, Any], top_k: int = 2) -> list[dict[str, Any]]:
    query_text = " ".join(
        [
            str(alert.get("attack_type", "")).replace("_", " "),
            str(alert.get("sample_message", "")),
            str(alert.get("action_taken", "")).replace("_", " "),
        ]
    )
    q_vec = _tokenize(query_text)
    source_ip = str(alert.get("source_ip", "0.0.0.0"))

    scored = []
    for entry in MITRE_KB:
        doc_text = f"{entry['technique_id']} {entry['name']} {entry['tactic']} {entry['keywords']} {entry['description']}"
        sim = _cosine_similarity(q_vec, _tokenize(doc_text))
        scored.append(
            {
                "technique_id": entry["technique_id"],
                "name": entry["name"],
                "tactic": entry["tactic"],
                "similarity": round(sim, 4),
                "description": entry["description"],
                "recommended_rule": entry["firewall_template"].format(ip=source_ip),
            }
        )

    scored.sort(key=lambda x: x["similarity"], reverse=True)
    return scored[:top_k]


def fetch_postgres_history(dsn: str, source_ip: str, attack_type: str) -> dict[str, Any]:
    try:
        with psycopg.connect(dsn, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM alerts WHERE source_ip = %s", (source_ip,))
                row = cur.fetchone()
                repeat_count = int(row[0]) if row else 0

                cur.execute(
                    """
                    SELECT source_ip, attack_type, anomaly_score, event_count, action_taken, created_at
                    FROM alerts
                    WHERE source_ip = %s OR attack_type = %s
                    ORDER BY created_at DESC
                    LIMIT 3
                    """,
                    (source_ip, attack_type),
                )
                recent = [
                    {
                        "source_ip": r[0],
                        "attack_type": r[1],
                        "anomaly_score": r[2],
                        "event_count": r[3],
                        "action_taken": r[4],
                        "created_at": r[5].isoformat() if r[5] else "",
                    }
                    for r in cur.fetchall()
                ]
        return {"repeat_offender_count": repeat_count, "past_incidents": recent, "db_status": "ok"}
    except Exception as exc:
        return {"repeat_offender_count": 0, "past_incidents": [], "db_status": f"unavailable: {exc}"}


def build_rag_context(alert: dict[str, Any], postgres_dsn: str) -> dict[str, Any]:
    source_ip = str(alert.get("source_ip", "unknown"))
    attack_type = str(alert.get("attack_type", "UNKNOWN"))

    mitre_matches = retrieve_mitre_techniques(alert, top_k=2)
    history = fetch_postgres_history(postgres_dsn, source_ip, attack_type)

    mitre_lines = "\n".join(
        f"- {m['technique_id']} ({m['name']} | Tactic: {m['tactic']} | Match: {m['similarity']}): "
        f"{m['description']} | Suggested Rule: {m['recommended_rule']}"
        for m in mitre_matches
    )

    if history["past_incidents"]:
        hist_lines = "\n".join(
            f"- {h['created_at']} | IP={h['source_ip']} | {h['attack_type']} | Score={h['anomaly_score']} | Action={h['action_taken']}"
            for h in history["past_incidents"]
        )
    else:
        hist_lines = "- No prior matching incidents found in PostgreSQL."

    formatted = (
        f"Retrieved MITRE ATT&CK Matches:\n{mitre_lines}\n\n"
        f"PostgreSQL Historical Context (Prior Alerts for IP {source_ip}: {history['repeat_offender_count']}):\n"
        f"{hist_lines}"
    )

    return {
        "mitre_matches": mitre_matches,
        "repeat_offender_count": history["repeat_offender_count"],
        "past_incidents": history["past_incidents"],
        "formatted_context": formatted,
    }