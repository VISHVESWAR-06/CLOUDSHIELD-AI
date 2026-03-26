"""
core/attack_chain_engine.py
Detects multi-stage attack sequences within a 24-hour window.

Supported chains (ordered stages):
  1. Brute Force → Privilege Escalation → Data Exfiltration
  2. Reconnaissance → Lateral Movement → Credential Dumping
  3. Phishing Simulation → Persistence → Command & Control
"""

import time
import uuid
from typing import Dict, Any, List, Optional
from collections import defaultdict

# ---------------------------------------------------------------------------
# Attack chain definitions
# ---------------------------------------------------------------------------

CHAIN_DEFINITIONS = [
    {
        "chain_id": "APT-001",
        "name": "Brute Force → Priv Esc → Exfiltration",
        "stages": ["brute_force", "privilege_escalation", "data_exfiltration"],
        "mitre_techniques": ["T1110", "T1078", "T1048"],
        "severity": "CRITICAL",
    },
    {
        "chain_id": "APT-002",
        "name": "Recon → Lateral Movement → Credential Dump",
        "stages": ["reconnaissance", "lateral_movement", "credential_dumping"],
        "mitre_techniques": ["T1595", "T1021", "T1003"],
        "severity": "HIGH",
    },
    {
        "chain_id": "APT-003",
        "name": "Persistence → C2 → Data Staged",
        "stages": ["persistence", "command_and_control", "data_staged"],
        "mitre_techniques": ["T1053", "T1071", "T1074"],
        "severity": "HIGH",
    },
]

# How each MITRE tactic maps to event signals
STAGE_DETECTORS: Dict[str, callable] = {}


def _register_detector(stage: str):
    def decorator(fn):
        STAGE_DETECTORS[stage] = fn
        return fn
    return decorator


@_register_detector("brute_force")
def _detect_brute_force(log: Dict[str, Any]) -> bool:
    return log.get("failed_logins", 0) >= 5 or "brute_force_indicator" in log.get("rule_triggers", [])


@_register_detector("privilege_escalation")
def _detect_priv_esc(log: Dict[str, Any]) -> bool:
    return log.get("action") in {
        "attach_admin_role", "modify_iam_policy", "assume_cross_account_role",
        "add_user_to_admin_group", "create_root_key"
    } or log.get("privilege_level") in ("high", "root")


@_register_detector("data_exfiltration")
def _detect_exfil(log: Dict[str, Any]) -> bool:
    return (
        log.get("bytes_transferred", 0) > 100_000_000
        or log.get("action") in {"export_data", "create_presigned_url", "copy_s3_bucket"}
    )


@_register_detector("reconnaissance")
def _detect_recon(log: Dict[str, Any]) -> bool:
    return log.get("action") in {
        "list_buckets", "describe_instances", "list_roles",
        "get_account_summary", "list_users", "enumerate_permissions"
    }


@_register_detector("lateral_movement")
def _detect_lateral(log: Dict[str, Any]) -> bool:
    return log.get("action") in {
        "assume_role", "start_session", "ssm_run_command",
        "launch_instance", "connect_peer_vpc"
    }


@_register_detector("credential_dumping")
def _detect_cred_dump(log: Dict[str, Any]) -> bool:
    return log.get("action") in {
        "get_secret_value", "get_parameter", "decrypt_kms",
        "get_password_data", "export_certificate"
    }


@_register_detector("persistence")
def _detect_persistence(log: Dict[str, Any]) -> bool:
    return log.get("action") in {
        "create_access_key", "create_user", "put_user_policy",
        "schedule_task", "create_lambda_function"
    }


@_register_detector("command_and_control")
def _detect_c2(log: Dict[str, Any]) -> bool:
    return (
        log.get("geo_anomaly", False)
        or log.get("action") in {"invoke_function", "execute_command", "run_instances"}
    )


@_register_detector("data_staged")
def _detect_staged(log: Dict[str, Any]) -> bool:
    return log.get("action") in {
        "put_object", "copy_object", "sync_bucket",
        "upload_archive", "create_snapshot"
    } and log.get("bytes_transferred", 0) > 10_000_000


# ---------------------------------------------------------------------------
# Attack Chain Engine
# ---------------------------------------------------------------------------

WINDOW_SECONDS = 24 * 3600  # 24-hour window


class AttackChainEngine:
    def __init__(self):
        # user_id → chain_id → list of completed stage events
        self._progress: Dict[str, Dict[str, List[Dict[str, Any]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.confirmed_chains: List[Dict[str, Any]] = []

    def process_event(self, log: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Evaluate log event against all chain definitions.
        Returns a confirmed chain dict if a chain is completed, else None.
        """
        user_id = log.get("user_id", "unknown")
        now = log.get("timestamp", time.time())

        self._prune_old_events(user_id, now)

        result = None

        for chain_def in CHAIN_DEFINITIONS:
            chain_id = chain_def["chain_id"]
            stages = chain_def["stages"]
            progress = self._progress[user_id][chain_id]

            # Determine which stage to match next
            next_stage_idx = len(progress)
            if next_stage_idx >= len(stages):
                continue  # chain already complete

            next_stage = stages[next_stage_idx]
            detector = STAGE_DETECTORS.get(next_stage)

            if detector and detector(log):
                progress.append({
                    "stage": next_stage,
                    "event_id": log.get("event_id"),
                    "timestamp": now,
                    "action": log.get("action"),
                })

                # Check chain completion
                if len(progress) == len(stages):
                    chain_record = self._build_chain_record(
                        user_id, chain_def, progress
                    )
                    self.confirmed_chains.append(chain_record)
                    # Reset progress for this chain
                    self._progress[user_id][chain_id] = []
                    result = chain_record  # Return the most severe chain completed

        return result

    def _prune_old_events(self, user_id: str, now: float):
        """Remove stages outside the 24-hour window."""
        for chain_id in list(self._progress[user_id].keys()):
            progress = self._progress[user_id][chain_id]
            if progress:
                start_time = progress[0]["timestamp"]
                if now - start_time > WINDOW_SECONDS:
                    self._progress[user_id][chain_id] = []

    def _build_chain_record(
        self,
        user_id: str,
        chain_def: Dict[str, Any],
        progress: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        duration = progress[-1]["timestamp"] - progress[0]["timestamp"]
        return {
            "chain_instance_id": str(uuid.uuid4()),
            "chain_id": chain_def["chain_id"],
            "chain_name": chain_def["name"],
            "user_id": user_id,
            "severity": chain_def["severity"],
            "mitre_techniques": chain_def["mitre_techniques"],
            "stages_completed": [s["stage"] for s in progress],
            "stage_events": progress,
            "duration_seconds": round(duration, 1),
            "detected_at": time.time(),
            "is_attack_chain": True,
        }

    def get_active_progress(self, user_id: str) -> Dict[str, Any]:
        """Return current chain progress for a user."""
        out = {}
        for chain_def in CHAIN_DEFINITIONS:
            chain_id = chain_def["chain_id"]
            progress = self._progress.get(user_id, {}).get(chain_id, [])
            out[chain_id] = {
                "chain_name": chain_def["name"],
                "stages_total": len(chain_def["stages"]),
                "stages_done": len(progress),
                "next_stage": chain_def["stages"][len(progress)] if len(progress) < len(chain_def["stages"]) else "COMPLETE",
                "progress_pct": round(len(progress) / len(chain_def["stages"]) * 100),
                "stage_events": progress,
            }
        return out


attack_chain_engine = AttackChainEngine()
