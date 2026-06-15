from app.risk_engine import RiskInput, calculate_final_risk


def test_risk_tuning_increases_with_critical_context():
    low = calculate_final_risk(
        RiskInput(
            anomaly_score=0.7,
            attack_probability=0.4,
            protocol='UDP',
            port=8080,
            traffic_spike=False,
            asset_value=1.0,
            flow_bytes_per_s=100,
            flow_packets_per_s=10,
        )
    )

    high = calculate_final_risk(
        RiskInput(
            anomaly_score=0.7,
            attack_probability=0.4,
            protocol='TCP',
            port=22,
            traffic_spike=True,
            asset_value=3.0,
            flow_bytes_per_s=200000,
            flow_packets_per_s=2000,
        )
    )

    assert high > low
    assert 0.0 <= low <= 1.0
    assert 0.0 <= high <= 1.0
