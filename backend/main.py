"""
CloudShield AI - Production Cloud Security System
FastAPI Backend: main entry point
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import asyncio

from routers import logs, anomalies, users, attack_chains, zero_trust, mitre, stream
from core.log_simulator import start_log_simulator
from core.state import app_state

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: begin background log simulation
    task = asyncio.create_task(start_log_simulator(app_state))
    yield
    task.cancel()

app = FastAPI(
    title="CloudShield AI",
    description="Production-grade cloud security system with AI anomaly detection",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(logs.router,          prefix="/api/logs",          tags=["Logs"])
app.include_router(anomalies.router,     prefix="/api/anomalies",      tags=["Anomalies"])
app.include_router(users.router,         prefix="/api/users",          tags=["Users"])
app.include_router(attack_chains.router, prefix="/api/attack-chains",  tags=["Attack Chains"])
app.include_router(zero_trust.router,    prefix="/api/zero-trust",     tags=["Zero Trust"])
app.include_router(mitre.router,         prefix="/api/mitre",          tags=["MITRE ATT&CK"])
app.include_router(stream.router,        prefix="/api/stream",         tags=["SSE Stream"])

@app.get("/api/health")
def health():
    return {
        "status": "operational",
        "version": "2.0.0",
        "logs_processed": app_state.total_logs,
        "anomalies_detected": app_state.total_anomalies,
    }
