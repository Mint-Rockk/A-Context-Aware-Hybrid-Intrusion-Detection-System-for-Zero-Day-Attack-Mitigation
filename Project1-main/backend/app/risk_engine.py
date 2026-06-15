from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass
class RiskInput:
    anomaly_score: float
    attack_probability: float
    protocol: str
    port: int
    traffic_spike: bool
    asset_value: float
    flow_bytes_per_s: float = 0.0
    flow_packets_per_s: float = 0.0


def _context_weight(
    protocol: str,
    port: int,
    traffic_spike: bool,
    flow_bytes_per_s: float,
    flow_packets_per_s: float,
) -> float:
    proto = protocol.upper()

    # Base weight: Normal traffic
    weight = 1.0

    # Sensitive Protocol / Critical Service Port escalation
    if port == 22 or proto == "SSH":
        weight = max(weight, 1.2)  # Reduced from 1.5
    elif port in [3306, 5432, 1433, 1521]:  # Database Ports
        weight = max(weight, 1.5)  # Reduced from 1.8
    # Removed escalation for port 80, 443, 8080 (1.0 = no boost)

    # High traffic volume: 1.3
    # If bytes per second > 1MB/s or packets > 1000/s
    if flow_bytes_per_s > 1_048_576 or flow_packets_per_s > 1000:
        weight = max(weight, 1.3)

    if traffic_spike:
        weight = max(weight, 1.3)

    return weight


def calculate_final_risk(inp: RiskInput) -> float:
    # New Formula: Risk = (AnomalyScore * AttackProbability) * ContextWeight * AssetValue
    base_probability = inp.anomaly_score * inp.attack_probability

    context_weight = _context_weight(
        protocol=inp.protocol,
        port=inp.port,
        traffic_spike=inp.traffic_spike,
        flow_bytes_per_s=inp.flow_bytes_per_s,
        flow_packets_per_s=inp.flow_packets_per_s,
    )

    risk = base_probability * context_weight * inp.asset_value

    # Cap at 1.0 for UI display consistency, but the thresholds
    # handle the specific level classification.
    return max(0.0, min(1.0, risk))


def risk_level(risk_score: float) -> str:
    # Updated thresholds: 0-0.3 Low, 0.3-0.6 Medium, >0.6 High
    if risk_score < 0.4:
        return "Low"
    if risk_score < 0.6:
        return "Medium"
    return "High"


def explanation_and_action(level: str) -> tuple[str, str]:
    if level == "High":
        return (
            "High-confidence malicious behavior with contextual escalation.",
            "Isolate host, block indicators, and trigger incident response playbook.",
        )
    if level == "Medium":
        return (
            "Suspicious behavior detected; further triage recommended.",
            "Investigate flow details and monitor related entities closely.",
        )
    return (
        "Low-risk anomaly observed.",
        "Continue monitoring and log event for trend analysis.",
    )
