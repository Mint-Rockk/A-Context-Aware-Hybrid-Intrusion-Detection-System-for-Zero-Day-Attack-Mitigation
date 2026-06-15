FROM python:3.12-slim

# Install system dependencies for Scapy
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Sniffing requires high privileges
# In Docker Compose, we'll use network_mode: host and cap_add: NET_ADMIN
CMD ["python", "main.py"]
