"""routers/zero_trust.py"""
from fastapi import APIRouter, Query
from core.state import app_state

router = APIRouter()


@router.get("/decisions")
def trust_decisions(limit: int = Query(50, le=200)):
    decisions = list(app_state.trust_decisions)[-limit:]
    return {"count": len(decisions), "decisions": decisions[::-1]}


@router.get("/summary")
def trust_summary():
    decisions = list(app_state.trust_decisions)
    if not decisions:
        return {}
    counts = {}
    for d in decisions:
        dec = d.get("decision", "UNKNOWN")
        counts[dec] = counts.get(dec, 0) + 1
    avg_trust = sum(d.get("trust_score", 0) for d in decisions) / len(decisions)
    return {
        "total_evaluated": len(decisions),
        "decision_counts": counts,
        "avg_trust_score": round(avg_trust, 2),
    }
