"""
core/behavioral_engine.py
Per-user behavioral baseline + drift detection.
Computes behavioral_drift_score (0–100) by comparing current
activity window against the user's established baseline.
"""

import math
import time
from collections import defaultdict, deque
from typing import Dict, Any, Deque, Optional
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class UserBaseline:
    user_id: str
    avg_bytes: float = 0.0
    avg_requests: float = 0.0
    avg_error_rate: float = 0.0
    typical_hours: Dict[int, float] = field(default_factory=dict)      # hour → frequency
    typical_regions: Dict[str, float] = field(default_factory=dict)    # region → frequency
    typical_actions: Dict[str, float] = field(default_factory=dict)    # action → frequency
    avg_failed_logins: float = 0.0
    sample_count: int = 0
    last_updated: float = field(default_factory=time.time)

    # Rolling buffers for exponential moving average
    _ema_bytes: float = 0.0
    _ema_requests: float = 0.0
    _ema_errors: float = 0.0


_ALPHA = 0.1   # EMA smoothing factor
_MIN_SAMPLES_FOR_DRIFT = 20


# ---------------------------------------------------------------------------
# Baseline Manager
# ---------------------------------------------------------------------------

class BehavioralEngine:
    def __init__(self):
        self.baselines: Dict[str, UserBaseline] = {}

    # ---- Baseline update ----

    def update_baseline(self, user_id: str, log: Dict[str, Any]):
        if user_id not in self.baselines:
            self.baselines[user_id] = UserBaseline(user_id=user_id)

        bl = self.baselines[user_id]
        n = bl.sample_count + 1
        alpha = _ALPHA if n > 20 else 1.0 / n  # use true mean for first 20 samples

        # EMA updates for numeric fields
        bl.avg_bytes    = bl.avg_bytes    + alpha * (log.get("bytes_transferred", 0) - bl.avg_bytes)
        bl.avg_requests = bl.avg_requests + alpha * (log.get("request_count", 1) - bl.avg_requests)
        bl.avg_error_rate = bl.avg_error_rate + alpha * (log.get("error_rate", 0) - bl.avg_error_rate)
        bl.avg_failed_logins = bl.avg_failed_logins + alpha * (
            log.get("failed_logins", 0) - bl.avg_failed_logins
        )

        # Frequency maps
        hour = log.get("hour", 0)
        bl.typical_hours[hour] = bl.typical_hours.get(hour, 0) * (1 - alpha) + alpha

        region = log.get("region", "unknown")
        bl.typical_regions[region] = bl.typical_regions.get(region, 0) * (1 - alpha) + alpha

        action = log.get("action", "unknown")
        bl.typical_actions[action] = bl.typical_actions.get(action, 0) * (1 - alpha) + alpha

        bl.sample_count = n
        bl.last_updated = time.time()

    # ---- Drift detection ----

    def compute_drift_score(self, user_id: str, log: Dict[str, Any]) -> Dict[str, Any]:
        if user_id not in self.baselines:
            return {"behavioral_drift_score": 0.0, "drift_signals": [], "drift_level": "NORMAL"}

        bl = self.baselines[user_id]

        if bl.sample_count < _MIN_SAMPLES_FOR_DRIFT:
            return {
                "behavioral_drift_score": 0.0,
                "drift_signals": ["insufficient_baseline_data"],
                "drift_level": "NORMAL",
            }

        score = 0.0
        signals = []

        # ① Bytes deviation
        byte_drift = _relative_deviation(log.get("bytes_transferred", 0), bl.avg_bytes, scale=1e8)
        if byte_drift > 2.0:
            score += min(byte_drift * 8, 20)
            signals.append(f"bytes_spike_{byte_drift:.1f}x")

        # ② Request count deviation
        req_drift = _relative_deviation(log.get("request_count", 1), bl.avg_requests, scale=50)
        if req_drift > 2.0:
            score += min(req_drift * 5, 15)
            signals.append(f"request_spike_{req_drift:.1f}x")

        # ③ Unusual hour
        hour = log.get("hour", 12)
        hour_freq = bl.typical_hours.get(hour, 0)
        if hour_freq < 0.01:
            score += 15
            signals.append(f"unusual_hour_{hour:02d}h")

        # ④ Unusual region
        region = log.get("region", "unknown")
        region_freq = bl.typical_regions.get(region, 0)
        if region_freq < 0.01:
            score += 15
            signals.append(f"unusual_region_{region}")

        # ⑤ Unusual action
        action = log.get("action", "unknown")
        action_freq = bl.typical_actions.get(action, 0)
        if action_freq < 0.01:
            score += 12
            signals.append(f"unusual_action_{action}")

        # ⑥ Error rate spike
        err_drift = _relative_deviation(log.get("error_rate", 0), bl.avg_error_rate, scale=0.1)
        if err_drift > 3.0:
            score += 10
            signals.append(f"error_rate_spike_{err_drift:.1f}x")

        # ⑦ Failed login spike
        fl_drift = _relative_deviation(log.get("failed_logins", 0), bl.avg_failed_logins, scale=2)
        if fl_drift > 2.0:
            score += 13
            signals.append(f"failed_login_spike_{fl_drift:.1f}x")

        drift_score = round(min(score, 100), 1)

        return {
            "behavioral_drift_score": drift_score,
            "drift_signals": signals,
            "drift_level": _drift_level(drift_score),
            "baseline_samples": bl.sample_count,
        }

    def get_user_summary(self, user_id: str) -> Optional[Dict[str, Any]]:
        bl = self.baselines.get(user_id)
        if not bl:
            return None
        return {
            "user_id": user_id,
            "sample_count": bl.sample_count,
            "avg_bytes": round(bl.avg_bytes, 2),
            "avg_requests": round(bl.avg_requests, 2),
            "avg_error_rate": round(bl.avg_error_rate, 4),
            "avg_failed_logins": round(bl.avg_failed_logins, 2),
            "typical_regions": dict(sorted(
                bl.typical_regions.items(), key=lambda x: -x[1]
            )[:5]),
            "typical_hours": dict(sorted(
                bl.typical_hours.items(), key=lambda x: -x[1]
            )[:5]),
            "last_updated": bl.last_updated,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _relative_deviation(current: float, baseline: float, scale: float = 1.0) -> float:
    """Returns how many 'baseline units' current deviates from baseline."""
    denom = max(baseline, scale * 0.05)
    return abs(current - baseline) / denom


def _drift_level(score: float) -> str:
    if score >= 70:
        return "HIGH_DRIFT"
    if score >= 40:
        return "MODERATE_DRIFT"
    if score >= 15:
        return "LOW_DRIFT"
    return "NORMAL"


behavioral_engine = BehavioralEngine()
