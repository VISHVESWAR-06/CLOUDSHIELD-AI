"""routers/mitre.py"""
from fastapi import APIRouter
from core.state import app_state
from core.mitre_engine import mitre_engine
from collections import Counter

router = APIRouter()


@router.get("/techniques")
def all_techniques():
    return {"techniques": mitre_engine.get_all_techniques()}


@router.get("/coverage")
def technique_coverage():
    """How often each technique appears in recent anomalies."""
    technique_counts: Counter = Counter()
    for anomaly in app_state.anomalies:
        for tid in anomaly.get("mitre_techniques", []):
            technique_counts[tid] += 1

    db = {t["id"]: t for t in mitre_engine.get_all_techniques()}
    coverage = [
        {**db[tid], "hit_count": count}
        for tid, count in technique_counts.most_common()
        if tid in db
    ]
    return {"coverage": coverage}
