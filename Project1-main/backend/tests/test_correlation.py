from types import SimpleNamespace

from app.correlation import correlate_events


def test_correlate_events_escalates_with_multi_signal_patterns():
    recent = [
        SimpleNamespace(risk_score=0.4, destination_port=443, protocol='TCP'),
        SimpleNamespace(risk_score=0.8, destination_port=22, protocol='TCP'),
        SimpleNamespace(risk_score=0.7, destination_port=3389, protocol='UDP'),
        SimpleNamespace(risk_score=0.6, destination_port=445, protocol='TCP'),
    ]

    correlated = correlate_events(
        current_risk=0.5,
        recent_events=recent,
        current_port=22,
        current_protocol='UDP',
    )

    assert correlated >= 0.8
    assert correlated <= 1.0


def test_correlate_events_returns_current_when_no_history():
    correlated = correlate_events(
        current_risk=0.27,
        recent_events=[],
        current_port=80,
        current_protocol='TCP',
    )
    assert correlated == 0.27
