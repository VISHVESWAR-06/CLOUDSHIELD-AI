"""routers/logs.py"""
from fastapi import APIRouter, Query
from core.state import app_state

router = APIRouter()


@router.get("/recent")
def recent_logs(limit: int = Query(50, le=200)):
    logs = list(app_state.recent_logs)[-limit:]
    return {"count": len(logs), "logs": logs[::-1]}


@router.get("/stats")
def log_stats():
    logs = list(app_state.recent_logs)
    if not logs:
        return {"total": 0}

    risk_scores = [l.get("risk_score", 0) for l in logs]
    decisions = {}
    for l in logs:
        d = l.get("zt_decision", "UNKNOWN")
        decisions[d] = decisions.get(d, 0) + 1

    severity_counts = {}
    for l in logs:
        s = l.get("severity", "LOW")
        severity_counts[s] = severity_counts.get(s, 0) + 1

    return {
        "total_logs": app_state.total_logs,
        "total_anomalies": app_state.total_anomalies,
        "avg_risk_score": round(sum(risk_scores) / len(risk_scores), 2),
        "max_risk_score": round(max(risk_scores), 2),
        "zt_decisions": decisions,
        "severity_distribution": severity_counts,
    }
