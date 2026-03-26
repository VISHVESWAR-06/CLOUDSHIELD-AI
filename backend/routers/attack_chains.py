"""routers/attack_chains.py"""
from fastapi import APIRouter
from core.state import app_state
from core.attack_chain_engine import attack_chain_engine, CHAIN_DEFINITIONS

router = APIRouter()


@router.get("/")
def get_chains():
    chains = list(app_state.attack_chains)
    return {"count": len(chains), "chains": chains[::-1][:50]}


@router.get("/definitions")
def chain_definitions():
    return {"definitions": CHAIN_DEFINITIONS}
