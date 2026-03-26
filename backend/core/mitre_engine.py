"""
core/mitre_engine.py
Maps detected anomaly signals to MITRE ATT&CK techniques.
Reference: https://attack.mitre.org/
"""

from typing import Dict, Any, List


# ---------------------------------------------------------------------------
# Mapping: signal → list of MITRE technique dicts
# ---------------------------------------------------------------------------

_TECHNIQUE_DB: Dict[str, Dict[str, str]] = {
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
        "description": "Adversaries attempt to gain access by guessing credentials.",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion / Persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "description": "Adversaries use legitimate credentials to maintain access.",
    },
    "T1048": {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1048/",
        "description": "Data exfiltrated over non-standard channels.",
    },
    "T1595": {
        "id": "T1595",
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1595/",
        "description": "Adversaries scan cloud infrastructure for vulnerabilities.",
    },
    "T1021": {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T1021/",
        "description": "Adversaries use legitimate remote services to move laterally.",
    },
    "T1003": {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1003/",
        "description": "Adversaries dump credentials from OS memory.",
    },
    "T1053": {
        "id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "Persistence / Execution",
        "url": "https://attack.mitre.org/techniques/T1053/",
        "description": "Adversaries create scheduled tasks for persistence.",
    },
    "T1071": {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
        "description": "Adversaries communicate using standard application protocols.",
    },
    "T1074": {
        "id": "T1074",
        "name": "Data Staged",
        "tactic": "Collection",
        "url": "https://attack.mitre.org/techniques/T1074/",
        "description": "Adversaries stage collected data prior to exfiltration.",
    },
    "T1562": {
        "id": "T1562",
        "name": "Impair Defenses",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1562/",
        "description": "Adversaries disable security tools and logging.",
    },
    "T1136": {
        "id": "T1136",
        "name": "Create Account",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1136/",
        "description": "Adversaries create accounts to maintain access.",
    },
    "T1098": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1098/",
        "description": "Adversaries manipulate accounts to maintain access.",
    },
    "T1530": {
        "id": "T1530",
        "name": "Data from Cloud Storage",
        "tactic": "Collection",
        "url": "https://attack.mitre.org/techniques/T1530/",
        "description": "Adversaries access data stored in cloud storage objects.",
    },
    "T1552": {
        "id": "T1552",
        "name": "Unsecured Credentials",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1552/",
        "description": "Adversaries search for unsecured credentials in cloud configs.",
    },
}

# ---- Signal → technique IDs ----

_SIGNAL_MAP: Dict[str, List[str]] = {
    "brute_force_indicator":          ["T1110"],
    "rare_privileged_action":         ["T1078", "T1098"],
    "large_data_transfer":            ["T1048", "T1530"],
    "high_risk_region":               ["T1078"],
    "geo_anomaly":                    ["T1078"],
    "critical_resource_high_priv":    ["T1078", "T1098"],
    "off_hours_access":               ["T1078"],
    "high_error_rate":                ["T1110"],
    # Drift signals
    "bytes_spike":                    ["T1048", "T1530"],
    "failed_login_spike":             ["T1110"],
    "unusual_action":                 ["T1078"],
    # Action-level mapping
    "disable_logging":                ["T1562"],
    "create_user":                    ["T1136"],
    "create_access_key":              ["T1136"],
    "export_data":                    ["T1048"],
    "get_secret_value":               ["T1552", "T1003"],
    "get_parameter":                  ["T1552"],
    "schedule_task":                  ["T1053"],
}


class MITREEngine:

    def map_techniques(
        self,
        rule_triggers: List[str],
        drift_signals: List[str],
        action: str = "",
    ) -> List[Dict[str, str]]:
        """
        Returns a deduplicated list of MITRE technique dicts based on
        rule triggers, drift signals, and the raw action.
        """
        technique_ids: set = set()

        for trigger in rule_triggers:
            for tid in _SIGNAL_MAP.get(trigger, []):
                technique_ids.add(tid)

        for sig in drift_signals:
            # Match on prefix (e.g. "bytes_spike_3.2x" → "bytes_spike")
            for key, tids in _SIGNAL_MAP.items():
                if sig.startswith(key):
                    technique_ids.update(tids)

        for key, tids in _SIGNAL_MAP.items():
            if action == key:
                technique_ids.update(tids)

        return [
            _TECHNIQUE_DB[tid]
            for tid in sorted(technique_ids)
            if tid in _TECHNIQUE_DB
        ]

    def get_all_techniques(self) -> List[Dict[str, str]]:
        return list(_TECHNIQUE_DB.values())


mitre_engine = MITREEngine()
