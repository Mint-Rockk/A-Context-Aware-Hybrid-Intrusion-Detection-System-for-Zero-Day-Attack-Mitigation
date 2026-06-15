CREATE TABLE IF NOT EXISTS alerts (
  id SERIAL PRIMARY KEY,
  timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  ip_address VARCHAR(50),
  anomaly_score FLOAT,
  attack_probability FLOAT,
  risk_score FLOAT,
  risk_level VARCHAR(10),
  protocol VARCHAR(20),
  destination_port INT,
  explanation TEXT,
  suggested_action TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id SERIAL PRIMARY KEY,
  timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  ip_address VARCHAR(50),
  route VARCHAR(120),
  action VARCHAR(120),
  status VARCHAR(20),
  role VARCHAR(30),
  details TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  username VARCHAR(60) UNIQUE,
  password_hash VARCHAR(255),
  role VARCHAR(30) DEFAULT 'viewer',
  is_active INT DEFAULT 1
);

CREATE TABLE IF NOT EXISTS api_rate_limits (
  id SERIAL PRIMARY KEY,
  key VARCHAR(160) UNIQUE,
  window_start TIMESTAMP,
  count INT DEFAULT 0
);
