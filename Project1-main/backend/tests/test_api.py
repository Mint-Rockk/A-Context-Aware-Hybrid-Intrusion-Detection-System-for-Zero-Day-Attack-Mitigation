from fastapi.testclient import TestClient
from typing import Optional

from app.config import settings
from app.db import init_db
from app.main import app

init_db()

client = TestClient(app)


def _login_headers(extra: Optional[dict] = None) -> dict:
    login = client.post(
        "/auth/login",
        json={"username": settings.default_admin_user,
              "password": settings.default_admin_password},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    if extra:
        headers.update(extra)
    return headers


def test_analyze_endpoint_returns_required_fields():
    payload = {
        "flow_duration": 123,
        "protocol": "TCP",
        "port": 443,
        "ip_address": "10.0.0.5",
        "asset_value": 2.0,
        "traffic_spike": True,
    }
    response = client.post("/analyze", json=payload, headers=_login_headers())
    assert response.status_code == 200
    data = response.json()
    assert "anomaly_score" in data
    assert "attack_probability" in data
    assert "risk_score" in data
    assert "risk_level" in data


def test_analyze_accepts_full_feature_payload():
    payload = {
        "flow_duration": 200,
        "total_fwd_packets": 1000,
        "total_backward_packets": 500,
        "flow_bytes_per_s": 100000,
        "flow_packets_per_s": 2000,
        "fwd_packet_length_mean": 120,
        "bwd_packet_length_mean": 110,
        "packet_length_mean": 115,
        "packet_length_std": 20,
        "average_packet_size": 118,
        "flow_iat_mean": 0.02,
        "flow_iat_std": 0.01,
        "fwd_iat_mean": 0.02,
        "bwd_iat_mean": 0.03,
        "syn_flag_count": 10,
        "ack_flag_count": 15,
        "psh_flag_count": 5,
        "idle_mean": 0.5,
        "active_mean": 0.1,
        "protocol": "TCP",
        "port": 443,
        "destination_port": 443,
        "ip_address": "10.0.0.6",
        "asset_value": 2.0,
        "traffic_spike": True,
    }
    response = client.post("/analyze", json=payload, headers=_login_headers())
    assert response.status_code == 200
    data = response.json()
    assert data["attack_probability"] >= 0


def test_upload_rejects_bad_csv_type():
    response = client.post(
        "/upload",
        files={"file": ("bad.txt", b"hello", "text/plain")},
        headers=_login_headers(),
    )
    assert response.status_code == 400


def test_alerts_endpoint_returns_list():
    response = client.get("/alerts", headers=_login_headers())
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_upload_rejects_missing_required_columns():
    bad_csv = b"Flow Duration,Destination Port,Label\n10,443,BENIGN\n"
    response = client.post(
        "/upload",
        files={"file": ("bad.csv", bad_csv, "text/csv")},
        headers=_login_headers(),
    )
    assert response.status_code == 400


def test_upload_returns_persisted_path():
    good_csv = (
        b"Flow Duration,Total Fwd Packets,Total Backward Packets,Flow Bytes/s,Flow Packets/s,Fwd Packet Length Mean,Bwd Packet Length Mean,Packet Length Mean,Packet Length Std,Average Packet Size,Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,SYN Flag Count,ACK Flag Count,PSH Flag Count,Idle Mean,Active Mean,Destination Port,Label\n"
        b"100,10,5,1000,10,120,110,115,20,118,0.02,0.01,0.02,0.03,1,2,0,0.5,0.1,443,BENIGN\n"
        b"120,12,6,1300,12,130,100,120,25,125,0.03,0.015,0.02,0.04,0,3,1,0.4,0.2,53,ATTACK\n"
    )
    response = client.post(
        "/upload",
        files={"file": ("good.csv", good_csv, "text/csv")},
        headers=_login_headers(),
    )
    assert response.status_code == 200
    assert "persisted_path" in response.json()


def test_api_key_enforced_when_configured():
    old_key = settings.api_key
    settings.api_key = "test-secret"
    try:
        payload = {
            "flow_duration": 123,
            "protocol": "TCP",
            "port": 443,
            "ip_address": "10.0.0.5",
            "asset_value": 2.0,
            "traffic_spike": True,
        }
        unauthorized = client.post(
            "/analyze", json=payload, headers=_login_headers())
        assert unauthorized.status_code == 401

        headers = _login_headers({"x-api-key": "test-secret"})
        authorized = client.post("/analyze", json=payload, headers=headers)
        assert authorized.status_code == 200
    finally:
        settings.api_key = old_key


def test_end_to_end_upload_analyze_alerts_flow():
    csv_payload = (
        b"Flow Duration,Total Fwd Packets,Total Backward Packets,Flow Bytes/s,Flow Packets/s,Fwd Packet Length Mean,Bwd Packet Length Mean,Packet Length Mean,Packet Length Std,Average Packet Size,Flow IAT Mean,Flow IAT Std,Fwd IAT Mean,Bwd IAT Mean,SYN Flag Count,ACK Flag Count,PSH Flag Count,Idle Mean,Active Mean,Destination Port,Label\n"
        b"140,11,6,1200,11,120,110,115,20,118,0.02,0.01,0.02,0.03,1,2,0,0.5,0.1,443,BENIGN\n"
        b"180,50,30,9800,95,130,100,120,25,125,0.03,0.015,0.02,0.04,0,3,1,0.4,0.2,53,ATTACK\n"
    )

    upload_res = client.post(
        "/upload",
        files={"file": ("flow.csv", csv_payload, "text/csv")},
        headers=_login_headers(),
    )
    assert upload_res.status_code == 200

    analyze_payload = {
        "flow_duration": 180,
        "total_fwd_packets": 50,
        "total_backward_packets": 30,
        "flow_bytes_per_s": 9800,
        "flow_packets_per_s": 95,
        "fwd_packet_length_mean": 130,
        "bwd_packet_length_mean": 100,
        "packet_length_mean": 120,
        "packet_length_std": 25,
        "average_packet_size": 125,
        "flow_iat_mean": 0.03,
        "flow_iat_std": 0.015,
        "fwd_iat_mean": 0.02,
        "bwd_iat_mean": 0.04,
        "syn_flag_count": 0,
        "ack_flag_count": 3,
        "psh_flag_count": 1,
        "idle_mean": 0.4,
        "active_mean": 0.2,
        "protocol": "UDP",
        "port": 53,
        "destination_port": 53,
        "ip_address": "10.2.2.2",
        "asset_value": 2.5,
        "traffic_spike": True,
    }
    analyze_res = client.post(
        "/analyze", json=analyze_payload, headers=_login_headers())
    assert analyze_res.status_code == 200

    alerts_res = client.get("/alerts", headers=_login_headers())
    assert alerts_res.status_code == 200
    assert isinstance(alerts_res.json(), list)
    assert len(alerts_res.json()) >= 1
