"""
core/state.py — Shared in-memory state for the CloudShield application.
In production, replace with Redis or a proper message broker.
"""

import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Any


@dataclass
class AppState:
    # Rolling window of processed log events (last 1000)
    recent_logs: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=1000))

    # All detected anomalies (last 500)
    anomalies: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=500))

    # Per-user behavioral baselines
    user_baselines: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    # Per-user event history for drift detection (last 200 events per user)
    user_events: Dict[str, Deque] = field(
        default_factory=lambda: defaultdict(lambda: deque(maxlen=200))
    )

    # Attack chain candidates: user → list of staged events
    attack_chain_candidates: Dict[str, List[Dict[str, Any]]] = field(
        default_factory=lambda: defaultdict(list)
    )

    # Confirmed attack chains
    attack_chains: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=200))

    # Zero Trust decision log
    trust_decisions: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=500))

    # SSE subscriber queues
    sse_queues: List[asyncio.Queue] = field(default_factory=list)

    # Counters
    total_logs: int = 0
    total_anomalies: int = 0

    def add_log(self, log: Dict[str, Any]):
        self.recent_logs.append(log)
        self.total_logs += 1

    def add_anomaly(self, anomaly: Dict[str, Any]):
        self.anomalies.append(anomaly)
        self.total_anomalies += 1

    def broadcast(self, event_type: str, data: Dict[str, Any]):
        """Push an SSE event to all connected subscribers."""
        payload = {"type": event_type, "data": data}
        dead = []
        for q in self.sse_queues:
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self.sse_queues.remove(q)


app_state = AppState()
