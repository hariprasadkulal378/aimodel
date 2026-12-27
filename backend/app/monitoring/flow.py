import time
from dataclasses import dataclass, field
from typing import Dict, Iterable

from scapy.layers.inet import IP, TCP, UDP, ICMP


LIVE_FEATURE_NAMES = [
    "protocol", "packet_size", "source_port", "destination_port",
    "packet_count", "connection_count", "duration", "byte_rate",
    "port_diversity", "syn_count",
]


@dataclass
class Flow:
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int
    destination_port: int
    started_at: float
    last_at: float
    packet_count: int = 0
    bytes_transferred: int = 0
    syn_count: int = 0
    tcp_flags: int = 0
    ports: set = field(default_factory=set)
    packet_sizes: list = field(default_factory=list)

    def add(self, packet, now: float):
        self.packet_count += 1
        size = len(packet)
        self.bytes_transferred += size
        self.packet_sizes.append(size)
        self.last_at = now
        if TCP in packet:
            tcp = packet[TCP]
            self.tcp_flags |= int(tcp.flags)
            if int(tcp.flags) & 0x02:
                self.syn_count += 1

    def to_features(self) -> Dict:
        duration = max(self.last_at - self.started_at, 0.001)
        packet_size = sum(self.packet_sizes) / len(self.packet_sizes) if self.packet_sizes else 0
        protocol_number = {"TCP": 6, "UDP": 17, "ICMP": 1}.get(self.protocol, 0)
        return {
            "protocol": protocol_number,
            "packet_size": round(packet_size, 4),
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "packet_count": self.packet_count,
            "connection_count": max(1, len(self.ports)),
            "duration": round(duration, 4),
            "byte_rate": round(self.bytes_transferred / duration, 4),
            "port_diversity": len(self.ports),
            "syn_count": self.syn_count,
        }


class FlowAggregator:
    def __init__(self, window_seconds: int = 10):
        self.window_seconds = window_seconds
        self.flows: Dict[str, Flow] = {}

    def process(self, packet) -> None:
        if IP not in packet:
            return
        ip = packet[IP]
        source_port = int(packet[TCP].sport) if TCP in packet else int(packet[UDP].sport) if UDP in packet else 0
        destination_port = int(packet[TCP].dport) if TCP in packet else int(packet[UDP].dport) if UDP in packet else 0
        protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else str(ip.proto)
        now = time.time()
        key = f"{ip.src}->{ip.dst}:{source_port}->{destination_port}:{protocol}"
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(ip.src, ip.dst, protocol, source_port, destination_port, now, now)
            self.flows[key] = flow
        flow.ports.add(destination_port)
        flow.add(packet, now)

    def close_expired(self) -> Iterable[Flow]:
        now = time.time()
        expired = [flow for flow in self.flows.values() if now - flow.last_at >= self.window_seconds]
        for flow in expired:
            key = f"{flow.source_ip}->{flow.destination_ip}:{flow.source_port}->{flow.destination_port}:{flow.protocol}"
            self.flows.pop(key, None)
        return expired

    def snapshot(self) -> list:
        return [flow.to_features() for flow in self.flows.values()]
