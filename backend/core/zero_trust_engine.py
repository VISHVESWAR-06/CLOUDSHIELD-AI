"""
core/zero_trust_engine.py
Zero Trust policy engine.
Computes trust_score (0–100) and issues ALLOW / MFA_REQUIRED / BLOCK decisions.
"""

import time
from typing import Dict, Any, Tuple, List


# ---------------------------------------------------------------------------
# Trust factor weights (must sum to 100)
# ---------------------------------------------------------------------------

FACTOR_WEIGHTS = {
    "device_compliance":        15,
    "identity_assurance":       20,
    "network_posture":          15,
    "behavioral_trust":         20,   # inverse of drift score
    "resource_sensitivity":     15,   # penalises sensitive resource access
    "threat_intel":             15,   # penalises known-bad signals
}

# ---------------------------------------------------------------------------
# Decision thresholds
# ---------------------------------------------------------------------------

THRESHOLD_ALLOW = 65
THRESHOLD_MFA   = 35   # 35–64 → MFA required


# ---------------------------------------------------------------------------
# Zero Trust Engine
# ---------------------------------------------------------------------------

class ZeroTrustEngine:

    def evaluate(
        self,
        log: Dict[str, Any],
        risk_score: float,
        drift_score: float,
        active_attack_chain: bool = False,
    ) -> Dict[str, Any]:
        """
        Compute trust_score and decide access policy.

        Returns:
            trust_score (0–100), decision, factor_breakdown, policy_actions
        """
        factors, breakdown = self._compute_factors(
            log, risk_score, drift_score, active_attack_chain
        )

        trust_score = round(sum(factors.values()), 1)
        trust_score = max(0.0, min(100.0, trust_score))

        decision, policy_actions, explanation = self._decide(
            trust_score, log, risk_score, active_attack_chain
        )

        return {
            "trust_score": trust_score,
            "decision": decision,
            "factor_breakdown": breakdown,
            "policy_actions": policy_actions,
            "explanation": explanation,
            "evaluated_at": time.time(),
        }

    # ---- Factor computation ----

    def _compute_factors(
        self,
        log: Dict[str, Any],
        risk_score: float,
        drift_score: float,
        active_chain: bool,
    ) -> Tuple[Dict[str, float], Dict[str, Any]]:

        factors: Dict[str, float] = {}
        breakdown: Dict[str, Any] = {}

        # 1. Device compliance (0–15)
        device_score = self._device_compliance(log)
        factors["device_compliance"] = device_score
        breakdown["device_compliance"] = {
            "raw": device_score,
            "weight": FACTOR_WEIGHTS["device_compliance"],
            "note": "MDM enrolled & patched" if device_score > 10 else "Non-compliant device",
        }

        # 2. Identity assurance (0–20)
        identity_score = self._identity_assurance(log)
        factors["identity_assurance"] = identity_score
        breakdown["identity_assurance"] = {
            "raw": identity_score,
            "weight": FACTOR_WEIGHTS["identity_assurance"],
            "note": "MFA verified" if identity_score > 15 else "Weak authentication",
        }

        # 3. Network posture (0–15)
        network_score = self._network_posture(log)
        factors["network_posture"] = network_score
        breakdown["network_posture"] = {
            "raw": network_score,
            "weight": FACTOR_WEIGHTS["network_posture"],
            "note": "Corporate network" if network_score > 10 else "Untrusted network",
        }

        # 4. Behavioral trust (0–20) — inverse of drift
        drift_penalty = (drift_score / 100.0) * 20.0
        behavioral = max(0.0, 20.0 - drift_penalty)
        factors["behavioral_trust"] = behavioral
        breakdown["behavioral_trust"] = {
            "raw": behavioral,
            "weight": FACTOR_WEIGHTS["behavioral_trust"],
            "note": f"Drift score: {drift_score}",
        }

        # 5. Resource sensitivity (0–15) — penalise sensitive resources
        sens_map = {"low": 15, "medium": 10, "high": 5, "critical": 0}
        sens = log.get("resource_sensitivity", "low")
        resource = float(sens_map.get(sens, 15))
        factors["resource_sensitivity"] = resource
        breakdown["resource_sensitivity"] = {
            "raw": resource,
            "weight": FACTOR_WEIGHTS["resource_sensitivity"],
            "note": f"Resource level: {sens}",
        }

        # 6. Threat intel (0–15) — penalise known-bad signals
        threat = self._threat_intel(log, risk_score, active_chain)
        factors["threat_intel"] = threat
        breakdown["threat_intel"] = {
            "raw": threat,
            "weight": FACTOR_WEIGHTS["threat_intel"],
            "note": "No threat signals" if threat > 10 else "Active threat indicators",
        }

        return factors, breakdown

    def _device_compliance(self, log: Dict[str, Any]) -> float:
        score = 15.0
        if not log.get("device_managed", True):
            score -= 8
        if log.get("os_patched") is False:
            score -= 4
        if log.get("endpoint_agent") is False:
            score -= 3
        return max(0.0, score)

    def _identity_assurance(self, log: Dict[str, Any]) -> float:
        score = 20.0
        if not log.get("mfa_used", False):
            score -= 10
        if log.get("geo_anomaly", False):
            score -= 6
        if log.get("new_device", False):
            score -= 4
        return max(0.0, score)

    def _network_posture(self, log: Dict[str, Any]) -> float:
        score = 15.0
        if log.get("vpn_connected") is False:
            score -= 5
        if log.get("network_type") == "public":
            score -= 5
        from core.detection_engine import _HIGH_RISK_REGIONS
        if log.get("region") in _HIGH_RISK_REGIONS:
            score -= 5
        return max(0.0, score)

    def _threat_intel(self, log: Dict[str, Any], risk_score: float, active_chain: bool) -> float:
        score = 15.0
        if active_chain:
            score -= 12
        if risk_score >= 80:
            score -= 8
        elif risk_score >= 60:
            score -= 4
        if log.get("ip_reputation") == "malicious":
            score -= 6
        return max(0.0, score)

    # ---- Decision logic ----

    def _decide(
        self,
        trust_score: float,
        log: Dict[str, Any],
        risk_score: float,
        active_chain: bool,
    ) -> Tuple[str, List[str], str]:

        actions = []
        explanation = []

        # Hard-block conditions
        if active_chain:
            return "BLOCK", ["terminate_session", "revoke_tokens", "alert_soc", "quarantine_user"], \
                   "Active attack chain detected — session terminated."

        if risk_score >= 90:
            return "BLOCK", ["block_request", "alert_soc", "revoke_session_token"], \
                   f"Risk score {risk_score} exceeds critical threshold."

        if log.get("ip_reputation") == "malicious":
            return "BLOCK", ["block_ip", "alert_soc"], "Malicious IP detected."

        # Normal trust-score gating
        if trust_score >= THRESHOLD_ALLOW:
            actions = ["allow_access", "log_event"]
            explanation = [f"Trust score {trust_score} meets ALLOW threshold ({THRESHOLD_ALLOW})."]
            decision = "ALLOW"
        elif trust_score >= THRESHOLD_MFA:
            actions = ["require_mfa", "log_event", "notify_user"]
            explanation = [f"Trust score {trust_score} requires MFA step-up."]
            decision = "MFA_REQUIRED"
        else:
            actions = ["block_request", "alert_soc", "log_event"]
            explanation = [f"Trust score {trust_score} below BLOCK threshold ({THRESHOLD_MFA})."]
            decision = "BLOCK"

        # Additional contextual actions
        if log.get("geo_anomaly", False) and decision != "BLOCK":
            actions.append("notify_user_geo")
            explanation.append("Geo anomaly flagged.")

        if log.get("resource_sensitivity") == "critical" and decision == "ALLOW":
            actions.append("require_justification")
            explanation.append("Critical resource access — justification required.")

        return decision, actions, " ".join(explanation)


zero_trust_engine = ZeroTrustEngine()
