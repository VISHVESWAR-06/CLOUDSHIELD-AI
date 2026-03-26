"""routers/users.py"""
from fastapi import APIRouter, HTTPException
from core.state import app_state
from core.behavioral_engine import behavioral_engine
from core.attack_chain_engine import attack_chain_engine

router = APIRouter()


@router.get("/")
def list_users():
    return {
        "users": list(behavioral_engine.baselines.keys()),
        "count": len(behavioral_engine.baselines),
    }


@router.get("/{user_id}/baseline")
def user_baseline(user_id: str):
    summary = behavioral_engine.get_user_summary(user_id)
    if not summary:
        raise HTTPException(status_code=404, detail="User not found or insufficient data")
    return summary


@router.get("/{user_id}/attack-progress")
def user_attack_progress(user_id: str):
    progress = attack_chain_engine.get_active_progress(user_id)
    return {"user_id": user_id, "chain_progress": progress}


@router.get("/leaderboard/risk")
def risk_leaderboard():
    """Top 10 highest-risk users based on recent anomalies."""
    from collections import defaultdict
    user_scores: dict = defaultdict(list)
    for anomaly in app_state.anomalies:
        uid = anomaly.get("user_id")
        rs = anomaly.get("risk_score", 0)
        if uid:
            user_scores[uid].append(rs)

    leaderboard = [
        {
            "user_id": uid,
            "anomaly_count": len(scores),
            "avg_risk_score": round(sum(scores) / len(scores), 1),
            "max_risk_score": round(max(scores), 1),
        }
        for uid, scores in user_scores.items()
    ]
    leaderboard.sort(key=lambda x: -x["avg_risk_score"])
    return {"leaderboard": leaderboard[:10]}
