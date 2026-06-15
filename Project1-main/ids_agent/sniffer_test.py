from scapy.all import sniff, IP, TCP, UDP
import sys

def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        src_port = 0
        dst_port = 0
        
        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            
        print(f"[{proto}] {src_ip}:{src_port} -> {dst_ip}:{dst_port}")

def main():
    print("Starting prototype sniffer (10 packets)...")
    try:
        sniff(prn=process_packet, count=10, timeout=10)
        print("Sniffing complete.")
    except PermissionError:
        print("ERROR: Permission Denied. Please run this script with Administrative/Root privileges.")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
