import os
import time
import requests
import threading
import argparse
import sys
from scapy.all import sniff, conf
from dotenv import load_dotenv
from flow_manager import FlowManager

load_dotenv()

# Configuration Defaults
DEFAULT_BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000")
DEFAULT_API_KEY = os.getenv("API_KEY", "")
DEFAULT_USERNAME = os.getenv("AGENT_USERNAME", "admin")
DEFAULT_PASSWORD = os.getenv("AGENT_PASSWORD", "admin123")
DEFAULT_INTERFACE = os.getenv("INTERFACE", None)
DEFAULT_FLOW_TIMEOUT = int(os.getenv("FLOW_TIMEOUT", "15"))
DEFAULT_CLEANUP_INTERVAL = int(os.getenv("CLEANUP_INTERVAL", "30"))
INITIAL_LOGIN_RETRY_DELAY = 5  # seconds
MAX_LOGIN_RETRIES = 3


class IDSAgent:
    def __init__(self, args):
        self.args = args
        self.flow_manager = FlowManager(timeout=args.timeout)
        self.token = None
        self.headers = {}
        self.active = True
        self.packet_count = 0
        self.thread_lock = threading.Lock()

    def login(self, retry_count=0):
        """Login with automatic retry on failure."""
        print(f"[*] Connecting to backend at {self.args.backend}...")
        try:
            resp = requests.post(
                f"{self.args.backend}/auth/login",
                json={"username": self.args.username,
                      "password": self.args.password},
                timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                self.token = data["access_token"]
                self.headers = {
                    "Authorization": f"Bearer {self.token}",
                    "x-api-key": self.args.api_key
                }
                print("[+] Login successful. Agent authenticated.")
                return True
            else:
                print(f"[-] Login failed: {resp.status_code} - {resp.text}")
                return False
        except Exception as e:
            print(f"[-] Error connecting to backend: {e}")
            if retry_count < MAX_LOGIN_RETRIES:
                wait_time = INITIAL_LOGIN_RETRY_DELAY * (retry_count + 1)
                print(
                    f"[*] Retrying login in {wait_time}s (attempt {retry_count + 1}/{MAX_LOGIN_RETRIES})...")
                time.sleep(wait_time)
                return self.login(retry_count + 1)
            return False

    def send_flow_to_backend(self, flow_data):
        """Send flow to backend with error handling and token refresh."""
        try:
            if not self.token:
                if not self.login():
                    print("[-] Cannot send flow: not authenticated")
                    return

            resp = requests.post(
                f"{self.args.backend}/analyze",
                json=flow_data,
                headers=self.headers,
                timeout=5
            )

            if resp.status_code == 401:
                print("[!] Token expired. Re-logging in...")
                if self.login():
                    # Retry with new token
                    try:
                        resp = requests.post(
                            f"{self.args.backend}/analyze",
                            json=flow_data,
                            headers=self.headers,
                            timeout=5
                        )
                    except Exception as e:
                        print(f"[-] Retry failed: {e}")
                        return
                else:
                    print("[-] Re-login failed")
                    return

            if resp.status_code == 200:
                result = resp.json()
                risk = result.get("risk_level", "UNKNOWN")
                score = result.get("risk_score", 0.0)
                if risk in ["High", "Critical"]:
                    print(f"\n[!!! ALERT !!!] HIGH RISK DETECTED!")
                    print(
                        f"Traffic from {flow_data['ip_address']} to Port {flow_data['port']}")
                    print(f"Risk: {risk} (Score: {score:.4f})\n")
                else:
                    print(
                        f"[*] Analyzed flow from {flow_data['ip_address']}. Risk: {risk}")
            else:
                print(f"[-] Analysis failed: {resp.status_code}")
        except requests.exceptions.Timeout:
            print("[-] Request timeout sending flow")
        except requests.exceptions.ConnectionError:
            print("[-] Connection error: backend unreachable")
        except Exception as e:
            print(f"[-] Error sending flow: {e}")

    def cleanup_loop(self):
        """Clean up inactive flows; continues running even on errors."""
        print("[*] Cleanup loop started.")
        while self.active:
            try:
                time.sleep(self.args.interval)
                expired_flows = self.flow_manager.cleanup_inactive()
                if expired_flows:
                    print(
                        f"[*] Sending {len(expired_flows)} expired flows to backend...")
                    for flow in expired_flows:
                        try:
                            self.send_flow_to_backend(flow.get_features())
                        except Exception as e:
                            print(f"[-] Error processing expired flow: {e}")

                # Print brief status with protocol counts
                active = len(self.flow_manager.active_flows)
                tcp = sum(
                    1 for f in self.flow_manager.active_flows.values() if f.protocol == 6)
                udp = sum(
                    1 for f in self.flow_manager.active_flows.values() if f.protocol == 17)
                icmp = sum(
                    1 for f in self.flow_manager.active_flows.values() if f.protocol == 1)
                other = active - tcp - udp - icmp

                status = f"\r[*] Active: {active} (TCP:{tcp} UDP:{udp} ICMP:{icmp} Other:{other}) | Packets: {self.packet_count}"
                sys.stdout.write(status.ljust(80))
                sys.stdout.flush()
            except Exception as e:
                print(f"[-] Error in cleanup loop: {e}")
                # Continue running despite errors
                time.sleep(5)

    def process_packet(self, packet):
        """Process packet with error handling to prevent crashes."""
        try:
            self.packet_count += 1
            self.flow_manager.process_packet(packet)
        except Exception as e:
            # Don't crash on malformed packets; just log and continue
            if self.packet_count % 1000 == 0:  # Log every 1000 packets to avoid spam
                print(f"[-] Error processing packet #{self.packet_count}: {e}")

    def heartbeat_loop(self):
        """Send heartbeats to keep agent status alive; auto-relogin if needed."""
        print("[*] Heartbeat monitoring active.")
        while self.active:
            try:
                if not self.token:
                    print("[*] No token. Attempting login...")
                    self.login()
                    time.sleep(10)
                    continue

                resp = requests.post(
                    f"{self.args.backend}/agent/heartbeat",
                    headers=self.headers,
                    timeout=5
                )

                if resp.status_code == 401:
                    print(
                        "[!] Heartbeat got 401. Token may have expired. Re-logging in...")
                    self.login()
                elif resp.status_code != 200:
                    print(f"[-] Heartbeat failed: {resp.status_code}")

            except requests.exceptions.Timeout:
                print("[-] Heartbeat timeout")
            except requests.exceptions.ConnectionError:
                print("[-] Heartbeat connection error")
            except Exception as e:
                print(f"[-] Heartbeat error: {e}")

            time.sleep(30)

    def start(self):
        """Start agent with retry logic and error resilience."""
        # Initial login with retries
        retries = 0
        while not self.token and retries < MAX_LOGIN_RETRIES:
            if self.login():
                break
            retries += 1

        if not self.token:
            print(
                "[-] Failed to authenticate after retries. Check backend and credentials.")
            return

        # Start cleanup thread (non-daemon so it persists)
        cleanup_thread = threading.Thread(
            target=self.cleanup_loop, daemon=False)
        cleanup_thread.start()

        # Start heartbeat thread (non-daemon so it persists)
        heartbeat_thread = threading.Thread(
            target=self.heartbeat_loop, daemon=False)
        heartbeat_thread.start()

        iface = self.args.interface or conf.iface
        print(f"[*] Starting sniffer on interface: {iface}")
        print("[*] Monitoring network traffic in real-time. Press Ctrl+C to stop.")

        # Main sniffing loop with error handling
        while self.active:
            try:
                sniff(iface=self.args.interface,
                      prn=self.process_packet, store=False, timeout=30)
            except KeyboardInterrupt:
                print("\n[*] Gracefully stopping IDS Agent...")
                self.active = False
                break
            except PermissionError:
                print(
                    "\n[ERROR] Permission denied. Please run as Administrator (Windows) or Root (Linux).")
                self.active = False
                break
            except Exception as e:
                print(f"\n[-] Sniffer error: {e}")
                print("[*] Attempting to restart sniffer in 5 seconds...")
                time.sleep(5)


def main():
    parser = argparse.ArgumentParser(description="Vigilix Real-Time IDS Agent")
    parser.add_argument(
        "--backend", default=DEFAULT_BACKEND_URL, help="Backend API URL")
    parser.add_argument("--api-key", default=DEFAULT_API_KEY,
                        help="API Key for backend")
    parser.add_argument(
        "--username", default=DEFAULT_USERNAME, help="Agent username")
    parser.add_argument(
        "--password", default=DEFAULT_PASSWORD, help="Agent password")
    parser.add_argument("--interface", default=DEFAULT_INTERFACE,
                        help="Network interface to sniff on")
    parser.add_argument("--timeout", type=int, default=DEFAULT_FLOW_TIMEOUT,
                        help="Flow inactivity timeout (seconds)")
    parser.add_argument("--interval", type=int,
                        default=DEFAULT_CLEANUP_INTERVAL, help="Cleanup interval (seconds)")

    args = parser.parse_args()

    agent = IDSAgent(args)
    agent.start()


if __name__ == "__main__":
    main()
