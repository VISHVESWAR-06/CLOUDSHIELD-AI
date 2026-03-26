"""
core/detection_engine.py
Hybrid anomaly detection: Isolation Forest (ML) + Rule-based scoring → risk_score 0-100
"""

import math
import time
import random
from typing import Dict, Any, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ---------------------------------------------------------------------------
# Feature Engineering
# ---------------------------------------------------------------------------

_RARE_ACTIONS = {
    "delete_iam_policy", "attach_admin_role", "create_root_key",
    "export_data", "disable_logging", "modify_security_group",
    "create_presigned_url", "assume_cross_account_role",
}

_HIGH_RISK_REGIONS = {"cn-north-1", "ru-central1", "ap-northeast-3", "me-south-1"}

_NIGHT_HOURS = set(range(0, 6))  # 00:00–05:59 UTC


def extract_features(log: Dict[str, Any]) -> np.ndarray:
    """
    Convert a raw log event into a numeric feature vector.
    Features:
      0  bytes_transferred (log-scaled)
      1  request_count (log-scaled)
      2  error_rate  (0–1)
      3  is_rare_action  (0/1)
      4  is_high_risk_region  (0/1)
      5  is_night_hour  (0/1)
      6  failed_login_count (log-scaled)
      7  privilege_level  (0=low, 1=medium, 2=high, 3=root)
      8  geo_anomaly  (0/1)
      9  resource_sensitivity  (0=low…3=critical)
    """
    hour = log.get("hour", 12)
    priv_map = {"low": 0, "medium": 1, "high": 2, "root": 3}
    sens_map = {"low": 0, "medium": 1, "high": 2, "critical": 3}

    features = np.array([
        math.log1p(log.get("bytes_transferred", 0)),
        math.log1p(log.get("request_count", 1)),
        float(log.get("error_rate", 0.0)),
        float(log.get("action", "") in _RARE_ACTIONS),
        float(log.get("region", "") in _HIGH_RISK_REGIONS),
        float(hour in _NIGHT_HOURS),
        math.log1p(log.get("failed_logins", 0)),
        float(priv_map.get(log.get("privilege_level", "low"), 0)),
        float(log.get("geo_anomaly", False)),
        float(sens_map.get(log.get("resource_sensitivity", "low"), 0)),
    ], dtype=np.float32)

    return features


# ---------------------------------------------------------------------------
# Rule-based scoring  (returns 0–60 additive points)
# ---------------------------------------------------------------------------

def rule_score(log: Dict[str, Any]) -> Tuple[float, list]:
    """Returns (score_0_to_60, [triggered_rule_names])"""
    score = 0.0
    triggered = []

    # R1 – Off-hours access
    if log.get("hour", 12) in _NIGHT_HOURS:
        score += 8
        triggered.append("off_hours_access")

    # R2 – Rare privileged action
    if log.get("action") in _RARE_ACTIONS:
        score += 12
        triggered.append("rare_privileged_action")

    # R3 – High-risk region
    if log.get("region") in _HIGH_RISK_REGIONS:
        score += 10
        triggered.append("high_risk_region")

    # R4 – Excessive failed logins
    if log.get("failed_logins", 0) >= 5:
        score += 15
        triggered.append("brute_force_indicator")

    # R5 – Large data transfer
    if log.get("bytes_transferred", 0) > 500_000_000:  # 500 MB
        score += 12
        triggered.append("large_data_transfer")

    # R6 – Geo anomaly
    if log.get("geo_anomaly", False):
        score += 8
        triggered.append("geo_anomaly")

    # R7 – Root / critical resource with high privileges
    if log.get("privilege_level") in ("high", "root") and \
       log.get("resource_sensitivity") in ("high", "critical"):
        score += 10
        triggered.append("critical_resource_high_priv")

    # R8 – High error rate
    if log.get("error_rate", 0) > 0.4:
        score += 5
        triggered.append("high_error_rate")

    return min(score, 60.0), triggered


# ---------------------------------------------------------------------------
# Isolation Forest wrapper (online warm-start approximation)
# ---------------------------------------------------------------------------

class _IFModel:
    def __init__(self, contamination: float = 0.08, n_estimators: int = 100):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=42,
            n_jobs=-1,
        )
        self.scaler = StandardScaler()
        self._buffer: list = []
        self._buffer_size = 200
        self._trained = False

    def partial_fit(self, feature_vec: np.ndarray):
        self._buffer.append(feature_vec)
        if len(self._buffer) >= self._buffer_size:
            X = np.vstack(self._buffer)
            X_scaled = self.scaler.fit_transform(X)
            self.model.fit(X_scaled)
            self._trained = True
            # Keep last 50 for future refits
            self._buffer = self._buffer[-50:]

    def score(self, feature_vec: np.ndarray) -> float:
        """
        Returns a value in [0, 1] where higher = more anomalous.
        Before enough data is collected, falls back to 0.5.
        """
        if not self._trained:
            return 0.5
        X = feature_vec.reshape(1, -1)
        X_scaled = self.scaler.transform(X)
        # decision_function returns negative values for anomalies
        raw = self.model.decision_function(X_scaled)[0]
        # Normalise: typical range is roughly (-0.5, 0.3)
        normalised = 1.0 - (raw + 0.5) / 0.8
        return float(np.clip(normalised, 0.0, 1.0))


_if_model = _IFModel()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def compute_risk_score(log: Dict[str, Any]) -> Dict[str, Any]:
    """
    Returns enriched dict with:
      risk_score (0–100), is_anomaly, rule_triggers, ml_score, rule_score_raw
    """
    features = extract_features(log)

    # 1. Train / update model
    _if_model.partial_fit(features)

    # 2. ML component (0–40 points)
    ml_raw = _if_model.score(features)   # 0–1
    ml_contribution = ml_raw * 40.0

    # 3. Rule-based component (0–60 points)
    rule_contribution, triggered_rules = rule_score(log)

    # 4. Final risk score
    final = round(ml_contribution + rule_contribution, 1)
    final = min(final, 100.0)

    return {
        "risk_score": final,
        "is_anomaly": final >= 45,
        "ml_score": round(ml_raw, 4),
        "rule_score_raw": round(rule_contribution, 1),
        "ml_contribution": round(ml_contribution, 1),
        "rule_triggers": triggered_rules,
        "severity": _severity(final),
    }


def _severity(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    return "LOW"
