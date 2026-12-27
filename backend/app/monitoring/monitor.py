import threading
from time import sleep
from typing import Dict

from scapy.all import conf, get_if_list, sniff

from app.monitoring.flow import FlowAggregator


class NetworkMonitor:
    def __init__(self):
        self.running = False
        self.capture_state = "STOPPED"
        self.packet_count = 0
        self.thread = None
        self.selected_interface = None
        self.error = None
        self.aggregator = FlowAggregator(window_seconds=10)

    def interfaces(self):
        try:
            result = []
            for index, iface in enumerate(conf.ifaces.values()):
                result.append({
                    "id": str(index),
                    "name": getattr(iface, "name", str(iface)),
                    "description": getattr(iface, "description", getattr(iface, "name", str(iface))),
                })
            if not result:
                result = [{"id": name, "name": name, "description": name} for name in get_if_list()]
            return result
        except Exception as exc:
            self.error = str(exc)
            return []

    def start(self, interface_name: str | None = None) -> Dict:
        if self.running:
            return self.status()
        self.error = None
        interfaces = self.interfaces()
        if not interfaces:
            self.capture_state = "CAPTURE_UNAVAILABLE"
            self.error = "No usable Scapy interface was detected."
            return self.status()
        selected = interface_name
        if selected:
            selected = next((item["name"] for item in interfaces if item["name"] == selected or item["description"] == selected), selected)
        else:
            selected = interfaces[0]["name"]
        self.selected_interface = selected
        self.packet_count = 0
        self.running = True
        self.capture_state = "REAL_NETWORK_CAPTURE"
        self.thread = threading.Thread(target=self._capture, args=(selected,), daemon=True)
        self.thread.start()
        sleep(0.2)
        if self.capture_state == "REAL_NETWORK_CAPTURE":
            self.capture_state = "REAL_NETWORK_CAPTURE"
        return self.status()

    def stop(self) -> Dict:
        self.running = False
        if self.capture_state == "REAL_NETWORK_CAPTURE":
            self.capture_state = "STOPPED"
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=1)
        return self.status()

    def status(self) -> Dict:
        return {
            "running": self.running,
            "mode": "real_capture" if self.capture_state == "REAL_NETWORK_CAPTURE" else "capture_unavailable" if self.capture_state == "CAPTURE_UNAVAILABLE" else "stopped",
            "capture_state": self.capture_state,
            "packet_count": self.packet_count,
            "active_flows": len(self.aggregator.flows),
            "interface": self.selected_interface,
            "error": self.error,
        }

    def _capture(self, interface_name: str):
        try:
            def capture(packet):
                if not self.running:
                    return
                self.packet_count += 1
                self.aggregator.process(packet)

            sniff(iface=interface_name, prn=capture, store=False, stop_filter=lambda _: not self.running)
        except Exception as exc:
            self.running = False
            self.capture_state = "CAPTURE_UNAVAILABLE"
            self.error = str(exc)
