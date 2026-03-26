"""routers/anomalies.py"""
from fastapi import APIRouter, Query
from core.state import app_state

router = APIRouter()


@router.get("/")
def get_anomalies(limit: int = Query(50, le=200), severity: str = None):
    anomalies = list(app_state.anomalies)
    if severity:
        anomalies = [a for a in anomalies if a.get("severity") == severity.upper()]
    return {"count": len(anomalies), "anomalies": anomalies[::-1][:limit]}
