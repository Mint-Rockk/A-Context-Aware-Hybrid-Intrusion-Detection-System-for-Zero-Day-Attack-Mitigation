import math
import time
from scapy.all import IP, TCP, UDP, ICMP


class Flow:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

        self.start_time = time.time()
        self.last_active = self.start_time

        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0

        self.packet_count = 0
        self.packet_len_sum = 0.0
        self.packet_len_sumsq = 0.0
        self.fwd_len_sum = 0.0
        self.bwd_len_sum = 0.0

        self.prev_time = None
        self.iat_sum = 0.0
        self.iat_sumsq = 0.0
        self.iat_count = 0
        self.prev_fwd_time = None
        self.fwd_iat_sum = 0.0
        self.fwd_iat_count = 0
        self.prev_bwd_time = None
        self.bwd_iat_sum = 0.0
        self.bwd_iat_count = 0

        self.syn_count = 0
        self.ack_count = 0
        self.psh_count = 0

        self.idle_sum = 0.0
        self.idle_count = 0
        self.active_sum = 0.0
        self.active_count = 0

    def add_packet(self, packet, direction):
        now = time.time()
        size = len(packet)
        self.last_active = now

        self.packet_count += 1
        self.packet_len_sum += size
        self.packet_len_sumsq += size * size

        if self.prev_time is not None:
            gap = max(0.0, now - self.prev_time)
            self.iat_sum += gap
            self.iat_sumsq += gap * gap
            self.iat_count += 1

            if gap > 1.0:
                self.idle_sum += gap
                self.idle_count += 1
            else:
                self.active_sum += gap
                self.active_count += 1
        self.prev_time = now

        if direction == "fwd":
            self.fwd_packets += 1
            self.fwd_bytes += size
            self.fwd_len_sum += size
            if self.prev_fwd_time is not None:
                fwd_gap = max(0.0, now - self.prev_fwd_time)
                self.fwd_iat_sum += fwd_gap
                self.fwd_iat_count += 1
            self.prev_fwd_time = now
        else:
            self.bwd_packets += 1
            self.bwd_bytes += size
            self.bwd_len_sum += size
            if self.prev_bwd_time is not None:
                bwd_gap = max(0.0, now - self.prev_bwd_time)
                self.bwd_iat_sum += bwd_gap
                self.bwd_iat_count += 1
            self.prev_bwd_time = now

        if TCP in packet:
            flags = packet[TCP].flags
            if "S" in flags:
                self.syn_count += 1
            if "A" in flags:
                self.ack_count += 1
            if "P" in flags:
                self.psh_count += 1

    def get_features(self):
        duration = self.last_active - self.start_time
        if duration <= 0:
            duration = 1e-6  # small number to avoid division by zero

        # Map protocol to string for backend
        proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
        proto_str = proto_map.get(self.protocol, str(self.protocol))

        packet_length_mean = self.packet_len_sum / \
            self.packet_count if self.packet_count else 0.0
        packet_length_var = (
            (self.packet_len_sumsq / self.packet_count) - (packet_length_mean ** 2)
            if self.packet_count
            else 0.0
        )
        packet_length_std = math.sqrt(max(packet_length_var, 0.0))

        fwd_packet_length_mean = self.fwd_len_sum / \
            self.fwd_packets if self.fwd_packets else 0.0
        bwd_packet_length_mean = self.bwd_len_sum / \
            self.bwd_packets if self.bwd_packets else 0.0

        average_packet_size = (
            (self.fwd_bytes + self.bwd_bytes) /
            self.packet_count if self.packet_count else 0.0
        )

        flow_iat_mean = self.iat_sum / self.iat_count if self.iat_count else 0.0
        flow_iat_var = (
            (self.iat_sumsq / self.iat_count) - (flow_iat_mean ** 2)
            if self.iat_count
            else 0.0
        )
        flow_iat_std = math.sqrt(max(flow_iat_var, 0.0))

        fwd_iat_mean = self.fwd_iat_sum / self.fwd_iat_count if self.fwd_iat_count else 0.0
        bwd_iat_mean = self.bwd_iat_sum / self.bwd_iat_count if self.bwd_iat_count else 0.0

        idle_mean = self.idle_sum / self.idle_count if self.idle_count else 0.0
        active_mean = self.active_sum / self.active_count if self.active_count else 0.0

        return {
            "flow_duration": duration,
            "total_fwd_packets": self.fwd_packets,
            "total_backward_packets": self.bwd_packets,
            "flow_bytes_per_s": (self.fwd_bytes + self.bwd_bytes) / duration,
            "flow_packets_per_s": (self.fwd_packets + self.bwd_packets) / duration,
            "fwd_packet_length_mean": fwd_packet_length_mean,
            "bwd_packet_length_mean": bwd_packet_length_mean,
            "packet_length_mean": packet_length_mean,
            "packet_length_std": packet_length_std,
            "average_packet_size": average_packet_size,
            "flow_iat_mean": flow_iat_mean,
            "flow_iat_std": flow_iat_std,
            "fwd_iat_mean": fwd_iat_mean,
            "bwd_iat_mean": bwd_iat_mean,
            "syn_flag_count": self.syn_count,
            "ack_flag_count": self.ack_count,
            "psh_flag_count": self.psh_count,
            "idle_mean": idle_mean,
            "active_mean": active_mean,
            "protocol": proto_str,
            "port": self.dst_port,
            "destination_port": self.dst_port,
            "ip_address": self.src_ip  # Source of the first packet
        }


class FlowManager:
    def __init__(self, timeout=60):
        self.active_flows = {}
        self.timeout = timeout

    def _get_key(self, packet):
        if IP not in packet:
            return None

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
        elif ICMP in packet:
            # ICMP doesn't have ports, use types/codes if needed, but 0 is standard for flows
            src_port = 0
            dst_port = 0
        else:
            # Fallback for other IP protocols
            src_port = 0
            dst_port = 0

        # Standardize bidirectional key
        key1 = (src_ip, dst_ip, src_port, dst_port, proto)
        key2 = (dst_ip, src_ip, dst_port, src_port, proto)

        if key1 in self.active_flows:
            return key1, "fwd"
        elif key2 in self.active_flows:
            return key2, "bwd"
        else:
            return key1, "fwd"

    def process_packet(self, packet):
        result = self._get_key(packet)
        if result is None:
            return None

        key, direction = result
        if key not in self.active_flows:
            src_ip, dst_ip, src_port, dst_port, proto = key
            self.active_flows[key] = Flow(
                src_ip, dst_ip, src_port, dst_port, proto)

        self.active_flows[key].add_packet(packet, direction)
        return key

    def cleanup_inactive(self):
        now = time.time()
        expired = []
        for key, flow in self.active_flows.items():
            if now - flow.last_active > self.timeout:
                expired.append(key)

        results = [self.active_flows.pop(k) for k in expired]
        return results
