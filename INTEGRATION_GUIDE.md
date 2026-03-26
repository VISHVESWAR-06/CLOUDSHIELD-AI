# CloudShield AI — Integration & Architecture Guide

## Project Structure

```
cloudshield/
├── backend/
│   ├── main.py                      # FastAPI app + lifespan (SSE simulator startup)
│   ├── requirements.txt
│   ├── core/
│   │   ├── state.py                 # Shared in-memory state + SSE broadcast
│   │   ├── detection_engine.py      # Hybrid: Isolation Forest + rule scoring → risk_score
│   │   ├── behavioral_engine.py     # Per-user baseline + behavioral_drift_score
│   │   ├── attack_chain_engine.py   # 3 APT chain definitions, 24h window detection
│   │   ├── zero_trust_engine.py     # 6-factor trust_score → ALLOW/MFA/BLOCK
│   │   ├── mitre_engine.py          # 14 MITRE ATT&CK technique mappings
│   │   └── log_simulator.py         # Async background log generator + pipeline
│   └── routers/
│       ├── logs.py                  # GET /api/logs/recent  GET /api/logs/stats
│       ├── anomalies.py             # GET /api/anomalies/
│       ├── users.py                 # GET /api/users/{id}/baseline  /leaderboard/risk
│       ├── attack_chains.py         # GET /api/attack-chains/  /definitions
│       ├── zero_trust.py            # GET /api/zero-trust/decisions  /summary
│       ├── mitre.py                 # GET /api/mitre/techniques  /coverage
│       └── stream.py                # GET /api/stream/events  (SSE)
└── frontend/
    └── dashboard.html               # Single-file SOC dashboard (no build step)
```

---

## Quick Start

### 1. Install dependencies
```bash
cd cloudshield/backend
pip install -r requirements.txt
```

### 2. Start the backend
```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

The log simulator starts automatically and streams ~2 events/second.

### 3. Open the dashboard
```bash
# Option A: serve with Python
cd cloudshield/frontend
python3 -m http.server 3000
# then open http://localhost:3000/dashboard.html

# Option B: open directly
open cloudshield/frontend/dashboard.html
```

---

## AI Detection Architecture

### Hybrid Risk Scoring (0–100)

```
risk_score = ML contribution (0–40) + Rule contribution (0–60)
```

**ML component — Isolation Forest**
- Trained online on a rolling 200-event buffer
- 10-dimensional feature vector per event:
  - bytes_transferred (log-scaled), request_count (log-scaled)
  - error_rate, failed_logins (log-scaled)
  - privilege_level (0–3), resource_sensitivity (0–3)
  - is_rare_action, is_high_risk_region, is_night_hour, geo_anomaly
- decision_function output normalised → [0,1] → ×40

**Rule component — 8 weighted rules**
| Rule | Points |
|---|---|
| Brute force (≥5 failed logins) | 15 |
| Rare privileged action | 12 |
| Large data transfer (>500MB) | 12 |
| High-risk region | 10 |
| Critical resource + high privilege | 10 |
| Off-hours access (00–05 UTC) | 8 |
| Geo anomaly | 8 |
| High error rate (>40%) | 5 |

**Severity thresholds:**
- CRITICAL ≥ 80  |  HIGH ≥ 60  |  MEDIUM ≥ 45  |  LOW < 45
- `is_anomaly = risk_score >= 45`

---

## Behavioral Drift Detection

Each user builds an **exponential moving average baseline** across 10 dimensions.
Drift is computed per event and returns `behavioral_drift_score` (0–100).

**Drift signals detected:**
- `bytes_spike_Nx` — transfer volume N× above baseline
- `request_spike_Nx` — request count spike
- `unusual_hour_HH` — login outside typical hours
- `unusual_region_X` — first access from new region
- `unusual_action_X` — action not in user's profile
- `error_rate_spike_Nx` — error rate spike
- `failed_login_spike_Nx` — brute-force indicator per-user

Requires **20 baseline samples** before drift scoring activates.

---

## Attack Chain Detection (3 chains × 24h window)

### APT-001: Brute Force → Privilege Escalation → Data Exfiltration
- Stage 1 `brute_force`: failed_logins ≥ 5
- Stage 2 `privilege_escalation`: admin role attach / root key creation
- Stage 3 `data_exfiltration`: export_data / >100MB transfer
- MITRE: T1110 → T1078 → T1048

### APT-002: Reconnaissance → Lateral Movement → Credential Dump
- Stage 1 `reconnaissance`: list_buckets, enumerate_permissions, etc.
- Stage 2 `lateral_movement`: assume_role, ssm_run_command, etc.
- Stage 3 `credential_dumping`: get_secret_value, decrypt_kms, etc.
- MITRE: T1595 → T1021 → T1003

### APT-003: Persistence → Command & Control → Data Staged
- Stage 1 `persistence`: create_access_key, schedule_task, etc.
- Stage 2 `command_and_control`: geo_anomaly + invoke_function
- Stage 3 `data_staged`: large put_object / upload_archive
- MITRE: T1053 → T1071 → T1074

---

## Zero Trust Policy Engine

**6 trust factors (total = 100 points):**

| Factor | Max Points | Key Signals |
|---|---|---|
| Identity Assurance | 20 | MFA used, no geo anomaly, known device |
| Behavioral Trust | 20 | Inverse of drift_score |
| Device Compliance | 15 | MDM enrolled, OS patched, endpoint agent |
| Network Posture | 15 | VPN connected, corporate network, safe region |
| Resource Sensitivity | 15 | Penalises critical resource access |
| Threat Intel | 15 | No active chain, low risk_score, clean IP |

**Decision thresholds:**
- trust_score ≥ 65 → **ALLOW**
- trust_score 35–64 → **MFA_REQUIRED** + step-up auth
- trust_score < 35 → **BLOCK** + session termination
- Active attack chain → **BLOCK** (unconditional override)
- risk_score ≥ 90 → **BLOCK** (unconditional override)

---

## MITRE ATT&CK Coverage

14 techniques mapped across 8 tactics:

| ID | Technique | Tactic |
|---|---|---|
| T1110 | Brute Force | Credential Access |
| T1078 | Valid Accounts | Defense Evasion/Persistence |
| T1048 | Exfil over Alt Protocol | Exfiltration |
| T1595 | Active Scanning | Reconnaissance |
| T1021 | Remote Services | Lateral Movement |
| T1003 | OS Credential Dumping | Credential Access |
| T1053 | Scheduled Task/Job | Persistence/Execution |
| T1071 | Application Layer Protocol | C2 |
| T1074 | Data Staged | Collection |
| T1562 | Impair Defenses | Defense Evasion |
| T1136 | Create Account | Persistence |
| T1098 | Account Manipulation | Persistence |
| T1530 | Data from Cloud Storage | Collection |
| T1552 | Unsecured Credentials | Credential Access |

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Service health + counters |
| GET | `/api/logs/recent?limit=50` | Recent log events |
| GET | `/api/logs/stats` | Aggregated statistics |
| GET | `/api/anomalies/?limit=100&severity=CRITICAL` | Filtered anomalies |
| GET | `/api/users/` | All profiled users |
| GET | `/api/users/{id}/baseline` | User behavioral baseline |
| GET | `/api/users/{id}/attack-progress` | Active chain progress |
| GET | `/api/users/leaderboard/risk` | Top 10 riskiest users |
| GET | `/api/attack-chains/` | Confirmed attack chains |
| GET | `/api/attack-chains/definitions` | Chain definitions |
| GET | `/api/zero-trust/decisions?limit=50` | Recent ZT decisions |
| GET | `/api/zero-trust/summary` | Decision counts + avg trust |
| GET | `/api/mitre/techniques` | All MITRE techniques |
| GET | `/api/mitre/coverage` | Hit counts per technique |
| GET | `/api/stream/events` | **SSE stream** (real-time) |

---

## Production Hardening Checklist

### Replace in-memory state
```python
# state.py → swap deques for Redis Streams
import redis.asyncio as redis
r = redis.Redis()
await r.xadd("logs", log_dict)
```

### Add authentication
```python
from fastapi.security import HTTPBearer
security = HTTPBearer()

@router.get("/anomalies/", dependencies=[Depends(security)])
```

### Persistent model storage
```python
import joblib
joblib.dump(_if_model.model, "models/isolation_forest.pkl")
joblib.dump(_if_model.scaler, "models/scaler.pkl")
```

### Real CloudTrail ingestion
```python
# Replace log_simulator.py with:
import boto3
cloudtrail = boto3.client('cloudtrail')
events = cloudtrail.lookup_events(MaxResults=50)
```

### Scale with Kafka
```python
from aiokafka import AIOKafkaConsumer
consumer = AIOKafkaConsumer("cloudtrail-logs", ...)
async for msg in consumer:
    await process_log(json.loads(msg.value), state)
```

---

## Sample Event (fully enriched)

```json
{
  "event_id": "a1b2c3d4...",
  "user_id": "user_007",
  "action": "export_data",
  "region": "cn-north-1",
  "risk_score": 84.5,
  "severity": "CRITICAL",
  "is_anomaly": true,
  "ml_score": 0.8123,
  "rule_score_raw": 50.0,
  "ml_contribution": 32.5,
  "rule_triggers": ["off_hours_access","rare_privileged_action","high_risk_region","large_data_transfer"],
  "behavioral_drift_score": 78.0,
  "drift_level": "HIGH_DRIFT",
  "drift_signals": ["bytes_spike_4.2x","unusual_region_cn-north-1","unusual_hour_03h"],
  "mitre_techniques": ["T1048","T1078","T1110"],
  "trust_score": 18.0,
  "zt_decision": "BLOCK",
  "zt_policy_actions": ["block_request","alert_soc","revoke_session_token"],
  "is_attack_chain": false,
  "attack_chain": null
}
```
