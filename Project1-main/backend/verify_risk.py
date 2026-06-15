import sys
import os
from datetime import datetime, timedelta, timezone

# Add the project root to sys.path
sys.path.append(r"c:\Users\visha\Downloads\Vigilix-main\Vigilix-main\backend")

from app.risk_engine import RiskInput, calculate_final_risk, risk_level
from app.correlation import correlate_events

class MockEvent:
    def __init__(self, risk_score, timestamp, port=80, protocol="TCP"):
        self.risk_score = risk_score
        self.timestamp = timestamp
        self.destination_port = port
        self.protocol = protocol

def test_scenarios():
    print("Testing Risk Calculation Logic Refinement\n")
    
    # Scene 1: Normal Low-Anomaly Traffic
    inp_low = RiskInput(
        anomaly_score=0.1,
        attack_probability=0.01,
        protocol="TCP",
        port=80,
        traffic_spike=False,
        asset_value=1.0
    )
    risk_low = calculate_final_risk(inp_low)
    print(f"Scenario 1 (Normal): Score={risk_low:.4f}, Level={risk_level(risk_low)}")

    # Scene 2: High Anomaly but not confirmed Attack
    inp_anon = RiskInput(
        anomaly_score=0.8,
        attack_probability=0.2,
        protocol="TCP",
        port=443,
        traffic_spike=False,
        asset_value=1.0
    )
    risk_anon = calculate_final_risk(inp_anon)
    print(f"Scenario 2 (Anonymous/High Anomaly): Score={risk_anon:.4f}, Level={risk_level(risk_anon)}")

    # Scene 3: Confirmed Attack on Critical Port
    inp_attack = RiskInput(
        anomaly_score=0.9,
        attack_probability=0.95,
        protocol="TCP",
        port=22,
        traffic_spike=True,
        asset_value=1.0
    )
    risk_attack = calculate_final_risk(inp_attack)
    print(f"Scenario 3 (Confirmed Attack SSH): Score={risk_attack:.4f}, Level={risk_level(risk_attack)}")

    # Scene 4: Correlation and Decay
    print("\n--- Testing Correlation & Decay ---")
    now = datetime.now(timezone.utc)
    
    # Previous high risk event 4 minutes ago
    old_event = MockEvent(0.85, now - timedelta(minutes=4), port=22)
    
    # Current normal traffic from same IP
    current_normal_risk = 0.1
    
    correlated = correlate_events(
        current_risk=current_normal_risk,
        recent_events=[old_event],
        current_port=80,
        current_protocol="TCP"
    )
    
    print(f"Scenario 4 (Normal flow 4 mins after Attack): Correlated Score={correlated:.4f}, Level={risk_level(correlated)}")
    
    # Recent high risk event 10 seconds ago
    recent_event = MockEvent(0.85, now - timedelta(seconds=10), port=22)
    correlated_recent = correlate_events(
        current_risk=current_normal_risk,
        recent_events=[recent_event],
        current_port=80,
        current_protocol="TCP"
    )
    print(f"Scenario 5 (Normal flow 10s after Attack): Correlated Score={correlated_recent:.4f}, Level={risk_level(correlated_recent)}")

if __name__ == "__main__":
    test_scenarios()
