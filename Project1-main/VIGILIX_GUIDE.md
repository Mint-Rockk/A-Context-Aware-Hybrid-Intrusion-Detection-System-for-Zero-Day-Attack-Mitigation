# 🛡️ Vigilix Hybrid IDS: Operational Guide

This document provides a comprehensive overview of the Vigilix system and instructions for starting and stopping all services.

---

## 🏗️ System Architecture

Vigilix consists of three main components:
1.  **Backend (Docker)**: A FastAPI service that processes requests and runs the ML Risk Engine.
2.  **Frontend (Docker)**: A React-based dashboard for real-time visualization of threats.
3.  **IDS Agent (Native)**: A high-performance Python sniffer that captures live network traffic and sends it to the backend for analysis.

---

## 🚀 Starting the System

To get everything running correctly without timezone issues:

### 1. Start the Platform (Docker)
Open a terminal in the `Vigilix-main` folder and run:
```powershell
docker-compose up --build
```
*This starts the Database, Backend (ML), and Frontend (UI).*

### 2. Start the IDS Agent (Python)
Open a **new** terminal (Run as Administrator) in the `Vigilix-main` folder and run:
```powershell
# 1. Activate the environment
.venv\Scripts\activate

# 2. Run the agent
python ids_agent/main.py
```
*The agent will now begin sniffing live traffic and sending data to the dashboard.*

---

## 🛑 Stopping the System (Total Shutdown)

To ensure **nothing** runs in the background, follow these steps exactly:

### 1. Stop the IDS Agent
In the terminal where the Python agent is running, press:
**`Ctrl + C`**

### 2. Stop the Docker Platform
In the terminal where Docker is running, press:
**`Ctrl + C`**

### 3. Cleanup "Ghost" Processes
If you suspect something is still running in the background, run this command in PowerShell:
```powershell
# Stop all Docker containers and remove orphaned networks
docker-compose down --remove-orphans

# Force kill any lingering Python processes (safe even if none are found)
Get-Process python -ErrorAction SilentlyContinue | Stop-Process -Force
```

---

## 🕒 Timezone Synchronization
The system is now configured to automatically handle **IST (+05:30)** synchronization. 
*   The **Backend** generates timestamps in UTC (Timezone Aware).
*   The **Frontend** automatically detects your browser's timezone and translates those UTC timestamps to your local time.

---

## 📂 Key File Locations
- **Analysis Logic**: `backend/app/main.py`
- **IDS Sniffer**: `ids_agent/main.py`
- **Flow Logic**: `ids_agent/flow_manager.py`
- **Dashboard**: `frontend/src/pages/DashboardPage.tsx`
