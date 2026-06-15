from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class AnalyzeRequest(BaseModel):
    flow_duration: float = Field(ge=0)
    total_fwd_packets: float = Field(default=0.0, ge=0)
    total_backward_packets: float = Field(default=0.0, ge=0)
    flow_bytes_per_s: float = Field(default=0.0, ge=0)
    flow_packets_per_s: float = Field(default=0.0, ge=0)
    fwd_packet_length_mean: float = Field(default=0.0, ge=0)
    bwd_packet_length_mean: float = Field(default=0.0, ge=0)
    packet_length_mean: float = Field(default=0.0, ge=0)
    packet_length_std: float = Field(default=0.0, ge=0)
    average_packet_size: float = Field(default=0.0, ge=0)
    flow_iat_mean: float = Field(default=0.0, ge=0)
    flow_iat_std: float = Field(default=0.0, ge=0)
    fwd_iat_mean: float = Field(default=0.0, ge=0)
    bwd_iat_mean: float = Field(default=0.0, ge=0)
    syn_flag_count: float = Field(default=0.0, ge=0)
    ack_flag_count: float = Field(default=0.0, ge=0)
    psh_flag_count: float = Field(default=0.0, ge=0)
    idle_mean: float = Field(default=0.0, ge=0)
    active_mean: float = Field(default=0.0, ge=0)
    protocol: str
    port: int = Field(ge=0, le=65535)
    destination_port: Optional[int] = Field(default=None, ge=0, le=65535)
    ip_address: str = "0.0.0.0"
    asset_value: float = Field(default=1.0, ge=0.1, le=5.0)
    traffic_spike: bool = False


class AnalyzeResponse(BaseModel):
    anomaly_score: float
    attack_probability: float
    risk_score: float
    risk_level: str
    explanation: str
    suggested_action: str


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str


class CurrentUser(BaseModel):
    username: str
    role: str


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    ip_address: str
    anomaly_score: float
    attack_probability: float
    risk_score: float
    risk_level: str
    protocol: str
    destination_port: int
    explanation: str
    suggested_action: str
