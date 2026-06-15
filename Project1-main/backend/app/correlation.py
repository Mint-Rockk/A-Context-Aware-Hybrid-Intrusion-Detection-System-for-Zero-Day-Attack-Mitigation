from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from .utils import ensure_tz_compatible


def correlate_risk(
    risks: Iterable[float],
    pattern_weight: float = 0.03,
    frequency: int = 0,
    escalation_factor: float = 0.02,
) -> float:
    risk_list = [r for r in risks]
    if not risk_list:
        return 0.0

    correlated = max(risk_list) + (len(risk_list) * pattern_weight)
    final = correlated + (frequency * escalation_factor)
    return max(0.0, min(1.0, final))


def correlate_events(
    current_risk: float,
    recent_events: list[Any],
    current_port: int,
    current_protocol: str,
) -> float:
    if not recent_events:
        return max(0.0, min(1.0, current_risk))

    now = datetime.now(timezone.utc)
    decayed_risks = []
    for e in recent_events:
        # Pass ts and now together to ensure_tz_compatible to get back tuple
        ts, now_comp = ensure_tz_compatible(e.timestamp, now)
        # Linear decay over 5 minutes (300 seconds)
        age_sec = (now_comp - ts).total_seconds()
        decay = max(0.0, 1.0 - (age_sec / 300.0))
        decayed_risks.append(float(getattr(e, "risk_score", 0.0)) * decay)

    ports = [int(getattr(e, "destination_port", 0)) for e in recent_events]
    protocols = [str(getattr(e, "protocol", "")).upper() for e in recent_events]

    # Weighted base: 70% current risk, 30% max of recent decayed risks
    hist_max = max(decayed_risks) if decayed_risks else 0.0
    base = (current_risk * 0.7) + (hist_max * 0.3)
    
    # Ensure base doesn't drop below current risk if historic risk is low
    base = max(base, current_risk)

    # Reduced bonuses for better sensitivity balance
    frequency_bonus = min(0.1, len(recent_events) * 0.01)
    high_risk_bonus = min(0.1, sum(1 for r in decayed_risks if r >= 0.7) * 0.02)
    port_scan_bonus = min(0.05, len(set(ports + [current_port])) * 0.01)

    protocol_set = set(protocols + [current_protocol.upper()])
    protocol_switch_bonus = 0.03 if len(protocol_set) > 1 else 0.0

    critical_ports = {22, 443, 3389, 445}
    repeated_critical = sum(1 for p in ports if p in critical_ports and p == current_port)
    persistent_critical_bonus = min(0.05, repeated_critical * 0.01)

    final = (
        base
        + frequency_bonus
        + high_risk_bonus
        + port_scan_bonus
        + protocol_switch_bonus
        + persistent_critical_bonus
    )
    return max(0.0, min(1.0, final))



def in_window(ts: datetime, now: datetime, minutes: int = 5) -> bool:
    ts, now = ensure_tz_compatible(ts, now)
    return now - ts <= timedelta(minutes=minutes)
