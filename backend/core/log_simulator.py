"""
core/log_simulator.py
Simulates real-time cloud log streaming.
Generates realistic CloudTrail-style events and pumps them through
all detection engines before broadcasting via SSE.
"""

import asyncio
import random
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, Any

from core.detection_engine import compute_risk_score
from core.behavioral_engine import behavioral_engine
from core.attack_chain_engine import attack_chain_engine
from core.zero_trust_engine import zero_trust_engine
from core.mitre_engine import mitre_engine

# ---------------------------------------------------------------------------
# Simulation parameters
# ---------------------------------------------------------------------------

USERS = [f"user_{i:03d}" for i in range(1, 21)]

SERVICES = ["S3", "EC2", "IAM", "Lambda", "RDS", "CloudTrail", "KMS", "Secrets Manager", "STS"]

NORMAL_ACTIONS = [
    "list_buckets", "get_object", "put_object", "describe_instances",
    "run_instances", "stop_instances", "invoke_function", "execute_query",
    "get_parameter", "list_roles", "assume_role", "start_session",
]

SUSPICIOUS_ACTIONS = [
    "delete_iam_policy", "attach_admin_role", "create_root_key",
    "export_data", "disable_logging", "modify_security_group",
    "create_presigned_url", "assume_cross_account_role",
    "get_secret_value", "copy_s3_bucket", "create_access_key",
    "schedule_task", "put_user_policy", "decrypt_kms",
]

REGIONS = [
    "us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1",
    "cn-north-1", "ru-central1", "me-south-1",
]

RESOURCE_SENSITIVITIES = ["low", "medium", "high", "critical"]

_ANOMALY_RATE = 0.18   # 18% of logs are suspicious
_EMIT_INTERVAL = 1.5   # seconds between simulated log bursts


# ---------------------------------------------------------------------------
# Log generator
# ---------------------------------------------------------------------------

def _generate_log(force_attack_stage: bool = False) -> Dict[str, Any]:
    is_suspicious = force_attack_stage or random.random() < _ANOMALY_RATE
    user_id = random.choice(USERS)
    now = time.time()
    hour = datetime.fromtimestamp(now, tz=timezone.utc).hour

    # Build base log
    log = {
        "event_id": str(uuid.uuid4()),
        "timestamp": now,
        "user_id": user_id,
        "service": random.choice(SERVICES),
        "action": random.choice(SUSPICIOUS_ACTIONS if is_suspicious else NORMAL_ACTIONS),
        "region": random.choice(REGIONS[:4]) if not is_suspicious
                  else random.choices(REGIONS, weights=[3, 3, 2, 2, 1, 1, 1])[0],
        "hour": hour,
        "bytes_transferred": random.randint(1_000_000, 800_000_000)
                              if is_suspicious else random.randint(0, 50_000_000),
        "request_count": random.randint(50, 500) if is_suspicious else random.randint(1, 50),
        "error_rate": round(random.uniform(0.3, 0.9), 2) if is_suspicious
                      else round(random.uniform(0.0, 0.1), 2),
        "failed_logins": random.randint(5, 20) if is_suspicious and random.random() < 0.4
                         else random.randint(0, 2),
        "privilege_level": random.choice(["high", "root"]) if is_suspicious
                           else random.choice(["low", "medium"]),
        "resource_sensitivity": random.choice(["high", "critical"]) if is_suspicious
                                 else random.choice(["low", "medium"]),
        "geo_anomaly": is_suspicious and random.random() < 0.4,
        "mfa_used": not is_suspicious or random.random() < 0.3,
        "device_managed": not is_suspicious or random.random() < 0.6,
        "vpn_connected": not is_suspicious or random.random() < 0.5,
        "network_type": "public" if is_suspicious and random.random() < 0.5 else "corporate",
        "os_patched": not is_suspicious,
        "endpoint_agent": not is_suspicious,
        "new_device": is_suspicious and random.random() < 0.3,
        "ip_reputation": "malicious" if is_suspicious and random.random() < 0.1 else "clean",
        "source_ip": f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}",
    }

    return log


# ---------------------------------------------------------------------------
# Processing pipeline
# ---------------------------------------------------------------------------

async def process_log(log: Dict[str, Any], state) -> Dict[str, Any]:
    """
    Run a raw log through all detection layers and return an enriched event.
    """
    user_id = log["user_id"]

    # 1. Hybrid risk scoring
    risk_result = compute_risk_score(log)
    log.update(risk_result)

    # 2. Behavioral baseline update + drift detection
    behavioral_engine.update_baseline(user_id, log)
    drift_result = behavioral_engine.compute_drift_score(user_id, log)
    log.update(drift_result)

    # 3. MITRE mapping
    techniques = mitre_engine.map_techniques(
        rule_triggers=risk_result.get("rule_triggers", []),
        drift_signals=drift_result.get("drift_signals", []),
        action=log.get("action", ""),
    )
    log["mitre_techniques"] = [t["id"] for t in techniques]
    log["mitre_details"] = techniques

    # 4. Attack chain detection
    chain = attack_chain_engine.process_event(log)
    log["attack_chain"] = chain["chain_name"] if chain else None
    log["is_attack_chain"] = bool(chain)

    # 5. Zero Trust policy evaluation
    zt = zero_trust_engine.evaluate(
        log=log,
        risk_score=risk_result["risk_score"],
        drift_score=drift_result["behavioral_drift_score"],
        active_attack_chain=bool(chain),
    )
    log["trust_score"] = zt["trust_score"]
    log["zt_decision"] = zt["decision"]
    log["zt_policy_actions"] = zt["policy_actions"]

    # 6. Store in app state
    state.add_log(log)
    state.trust_decisions.append({**zt, "user_id": user_id, "event_id": log["event_id"]})

    if log.get("is_anomaly") or log.get("is_attack_chain"):
        state.add_anomaly(log)
        state.broadcast("anomaly", log)

    if chain:
        state.attack_chains.append(chain)
        state.broadcast("attack_chain", chain)

    state.broadcast("log", {
        "event_id": log["event_id"],
        "user_id": user_id,
        "action": log["action"],
        "risk_score": log["risk_score"],
        "severity": log["severity"],
        "zt_decision": log["zt_decision"],
        "trust_score": log["trust_score"],
        "timestamp": log["timestamp"],
        "is_anomaly": log.get("is_anomaly", False),
        "mitre_techniques": log.get("mitre_techniques", []),
    })

    return log


# ---------------------------------------------------------------------------
# Background simulator task
# ---------------------------------------------------------------------------

async def start_log_simulator(state):
    """
    Continuously generate simulated logs and process them.
    """
    while True:
        try:
            # Emit 1–3 logs per tick
            batch_size = random.randint(1, 3)
            for _ in range(batch_size):
                log = _generate_log()
                await process_log(log, state)
                await asyncio.sleep(0.1)  # small spread within batch

            await asyncio.sleep(_EMIT_INTERVAL)
        except asyncio.CancelledError:
            break
        except Exception as e:
            # Never crash the simulator
            await asyncio.sleep(2)
