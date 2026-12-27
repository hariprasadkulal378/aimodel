from dataclasses import dataclass
from typing import Dict


@dataclass
class AgentResult:
    severity: str
    explanation: str
    recommended_action: str
    decision: str


class SecurityAgent:
    def analyze(self, prediction: Dict) -> AgentResult:
        category = prediction["category"]
        confidence = float(prediction["confidence"])
        anomaly = bool(prediction.get("anomaly"))
        score = float(prediction.get("anomaly_score", 0))

        if category == "BENIGN" and confidence >= 0.6:
            return AgentResult("LOW", "Traffic matches the benign local pattern.", "Continue monitoring and preserve the current baseline.", "MONITOR")
        if category == "PORT_SCAN":
            return AgentResult("HIGH", f"A port-scanning pattern was detected with {confidence:.1%} confidence.", "Review source activity and scan logs; investigate repeated connection attempts.", "INVESTIGATE")
        if category == "BRUTE_FORCE":
            return AgentResult("HIGH", f"Repeated authentication-like attempts may indicate brute-force activity ({confidence:.1%}).", "Review authentication logs, account lockouts, and source identity.", "INVESTIGATE")
        if category == "DOS":
            return AgentResult("CRITICAL", f"An abnormal traffic-volume pattern was detected with {confidence:.1%} confidence.", "Investigate traffic volume, rate limits, service health, and upstream protections.", "ESCALATE")
        if anomaly:
            return AgentResult("MEDIUM", f"Traffic was classified as suspicious and the anomaly detector scored it anomalously ({score:.3f}).", "Review the source, destination, protocol, and recent network behavior.", "INVESTIGATE")
        return AgentResult("MEDIUM", f"The model classified traffic as suspicious with {confidence:.1%} confidence.", "Manually review the event and validate it against local baseline activity.", "INVESTIGATE")
