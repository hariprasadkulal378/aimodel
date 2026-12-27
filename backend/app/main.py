import csv
import io
import json
import threading
from datetime import datetime, timezone
from typing import Dict, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func

from app.database.db import Base, engine, SessionLocal
from app.database.models import (
    AgentDecision, CapturedFlow, LiveDetection, ModelTraining,
    MonitoringSession, NetworkEvent, NetworkInterface, ThreatDetection,
)
from app.ml.engine import DetectionEngine
from app.agent.security_agent import SecurityAgent
from app.monitoring.monitor import NetworkMonitor
from app.ml.baseline import LiveBaseline
from app.simulation.simulator import generate_features


Base.metadata.create_all(bind=engine)
app = FastAPI(title="AI Cyber Threat Detection API", version="1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

engine_ml = DetectionEngine()
security_agent = SecurityAgent()
monitor = NetworkMonitor()
monitoring_record = None
live_baseline = LiveBaseline(engine_ml.model_dir)
baseline_collection = {"running": False, "started_at": None, "duration": 0, "rows_collected": 0}


class FeaturePayload(BaseModel):
    protocol: float = Field(ge=0)
    packet_size: float = Field(ge=0)
    source_port: float = Field(ge=0)
    destination_port: float = Field(ge=0)
    packet_count: float = Field(ge=0)
    connection_count: float = Field(ge=0)
    duration: float = Field(ge=0)
    byte_rate: float = Field(ge=0)
    port_diversity: float = Field(ge=0)
    inter_arrival_mean: float = Field(ge=0)
    source: Optional[str] = "API"
    is_simulation: bool = False


class MonitorStartPayload(BaseModel):
    interface: Optional[str] = None


class BaselineStartPayload(BaseModel):
    duration: int = Field(default=60, ge=20, le=3600)


def utc_text(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def process_prediction(payload: FeaturePayload, is_simulation: bool = False):
    prediction = engine_ml.predict(payload.model_dump(exclude={"source", "is_simulation"}))
    agent = security_agent.analyze(prediction)
    db = SessionLocal()
    try:
        network = NetworkEvent(
            source=payload.source or "API",
            protocol=str(payload.protocol),
            packet_size=int(payload.packet_size),
            source_port=int(payload.source_port),
            destination_port=int(payload.destination_port),
            packet_count=int(payload.packet_count),
            connection_count=int(payload.connection_count),
            is_simulation=is_simulation or payload.is_simulation,
            detection_source="SIMULATION" if is_simulation or payload.is_simulation else "DATASET_TEST",
        )
        db.add(network)
        db.flush()
        threat = ThreatDetection(
            source=payload.source or "API",
            category=prediction["category"],
            confidence=prediction["confidence"],
            severity=agent.severity,
            anomaly_score=prediction["anomaly_score"],
            is_simulation=is_simulation or payload.is_simulation,
            features=json.dumps(payload.model_dump(exclude={"source", "is_simulation"})),
            detection_source="SIMULATION" if is_simulation or payload.is_simulation else "DATASET_TEST",
        )
        db.add(threat)
        db.flush()
        decision = AgentDecision(
            threat_id=threat.id,
            category=prediction["category"],
            severity=agent.severity,
            explanation=agent.explanation,
            recommended_action=agent.recommended_action,
            decision=agent.decision,
        )
        db.add(decision)
        db.commit()
        db.refresh(threat)
        return {
            "threat_id": threat.id,
            "category": prediction["category"],
            "confidence": prediction["confidence"],
            "anomaly": prediction["anomaly"],
            "anomaly_score": prediction["anomaly_score"],
            "severity": agent.severity,
            "explanation": agent.explanation,
            "recommended_action": agent.recommended_action,
            "decision": agent.decision,
            "timestamp": utc_text(threat.timestamp),
            "is_simulation": is_simulation or payload.is_simulation,
        }
    finally:
        db.close()


@app.get("/api/health")
def health():
    return {"status": "healthy", "models_loaded": engine_ml.classifier is not None}


@app.get("/api/dashboard/stats")
def dashboard_stats():
    db = SessionLocal()
    try:
        packets = db.query(func.coalesce(func.sum(NetworkEvent.packet_count), 0)).scalar()
        if monitor.capture_state == "REAL_NETWORK_CAPTURE":
            packets = monitor.packet_count
        normal = db.query(func.count(ThreatDetection.id)).filter(ThreatDetection.category == "BENIGN").scalar()
        suspicious = db.query(func.count(ThreatDetection.id)).filter(ThreatDetection.category != "BENIGN").scalar()
        critical = db.query(func.count(ThreatDetection.id)).filter(ThreatDetection.severity == "CRITICAL").scalar()
        threats = db.query(func.count(ThreatDetection.id)).scalar()
        recent = db.query(ThreatDetection).order_by(ThreatDetection.timestamp.desc()).limit(8).all()
        return {
            "monitoring": monitor.status(),
            "total_packets": int(packets),
            "normal_traffic": int(normal),
            "suspicious_traffic": int(suspicious),
            "total_threats": int(threats),
            "critical_alerts": int(critical),
            "recent_threats": [
                {
                    "id": item.id,
                    "category": item.category,
                    "confidence": item.confidence,
                    "severity": item.severity,
                    "timestamp": utc_text(item.timestamp),
                    "source": item.source,
                    "is_simulation": item.is_simulation,
                    "detection_source": getattr(item, "detection_source", "DATASET_TEST"),
                } for item in recent
            ],
        }
    finally:
        db.close()


@app.get("/api/monitoring/status")
def monitoring_status():
    return monitor.status()


@app.get("/api/monitoring/interfaces")
def monitoring_interfaces():
    items = monitor.interfaces()
    db = SessionLocal()
    try:
        db.query(NetworkInterface).delete()
        for item in items:
            db.add(NetworkInterface(name=item["name"], description=item["description"], available=True))
        db.commit()
    finally:
        db.close()
    return {"interfaces": items, "capture_error": monitor.error}


@app.post("/api/monitoring/start")
def monitoring_start(payload: MonitorStartPayload | None = None):
    global monitoring_record
    status = monitor.start(payload.interface if payload else None)
    db = SessionLocal()
    try:
        monitoring_record = MonitoringSession(
            mode=status["mode"],
            is_running=status["running"],
            interface_name=status["interface"],
            error=status["error"],
            capture_state=status["capture_state"],
        )
        db.add(monitoring_record)
        db.commit()
    finally:
        db.close()
    return status


@app.post("/api/monitoring/stop")
def monitoring_stop():
    status = monitor.stop()
    db = SessionLocal()
    try:
        active = db.query(MonitoringSession).filter(MonitoringSession.is_running.is_(True)).order_by(MonitoringSession.id.desc()).first()
        if active:
            active.is_running = False
            active.stopped_at = datetime.now(timezone.utc)
            active.packet_count = status["packet_count"]
            active.capture_state = status["capture_state"]
            active.error = status["error"]
            db.commit()
    finally:
        db.close()
    return status


@app.get("/api/monitoring/flows")
def monitoring_flows(limit: int = 100):
    active = monitor.aggregator.snapshot()
    db = SessionLocal()
    try:
        stored = db.query(CapturedFlow).order_by(CapturedFlow.timestamp.desc()).limit(limit).all()
        return {
            "active_flow_count": len(active),
            "active_flows": active,
            "captured_flows": [{
                "id": item.id,
                "timestamp": utc_text(item.timestamp),
                "source_ip": item.source_ip,
                "destination_ip": item.destination_ip,
                "protocol": item.protocol,
                "source_port": item.source_port,
                "destination_port": item.destination_port,
                "packet_count": item.packet_count,
                "bytes_transferred": item.bytes_transferred,
                "duration": item.duration,
                "packets_per_second": item.packets_per_second,
                "syn_count": item.syn_count,
                "detection_source": item.detection_source,
            } for item in stored],
        }
    finally:
        db.close()


def analyze_live_flow(flow):
    features = flow.to_features()
    baseline = live_baseline.predict(features)
    indicators = []
    category = "BENIGN"
    severity = "LOW"
    if flow.destination_port and flow.source_port:
        if len(flow.ports) >= 10:
            indicators.append("Flow targets 10 or more destination ports")
    if flow.syn_count >= 20:
        indicators.append("High SYN packet count")
    if features["byte_rate"] > 200000:
        indicators.append("Abnormally high byte rate")
    if flow.packet_count >= 500:
        indicators.append("High packet volume")
    if baseline["ready"] and baseline["anomaly"]:
        indicators.append("Isolation Forest baseline anomaly")
        category = "SUSPICIOUS_TRAFFIC"
        severity = "MEDIUM"
    if len(flow.ports) >= 20 or flow.syn_count >= 50:
        category = "PORT_SCAN" if len(flow.ports) >= 20 else "SUSPICIOUS_TRAFFIC"
        severity = "HIGH"
    if features["byte_rate"] > 500000 or flow.packet_count >= 2000:
        category = "DOS"
        severity = "CRITICAL"
    if indicators:
        explanation = "Confirmed observations: " + "; ".join(indicators) + ". This is a possible anomaly, not a confirmed attack."
    else:
        explanation = "No configured statistical indicator or trained baseline anomaly was observed in this flow."
    return features, baseline, category, severity, explanation, indicators


@app.get("/api/detection/live")
def detection_live():
    if not monitor.running or monitor.capture_state != "REAL_NETWORK_CAPTURE":
        return {
            "detection_source": "LIVE_CAPTURE",
            "capture_state": monitor.capture_state,
            "message": "Live capture is not running.",
            "detections": [],
        }
    expired = list(monitor.aggregator.close_expired())
    detections = []
    db = SessionLocal()
    try:
        for flow in expired:
            features, baseline, category, severity, explanation, indicators = analyze_live_flow(flow)
            packet_count = flow.packet_count
            duration = max(flow.last_at - flow.started_at, 0.001)
            stored_flow = CapturedFlow(
                source_ip=flow.source_ip,
                destination_ip=flow.destination_ip,
                protocol=flow.protocol,
                source_port=flow.source_port,
                destination_port=flow.destination_port,
                packet_count=packet_count,
                bytes_transferred=flow.bytes_transferred,
                duration=round(duration, 4),
                packets_per_second=round(packet_count / duration, 4),
                syn_count=flow.syn_count,
                tcp_flags=flow.tcp_flags,
                features=json.dumps(features),
                detection_source="LIVE_CAPTURE",
            )
            db.add(stored_flow)
            db.flush()
            if category != "BENIGN":
                score = baseline["anomaly_score"]
                live = LiveDetection(
                    flow_id=stored_flow.id,
                    category=category,
                    anomaly_score=score,
                    severity=severity,
                    explanation=explanation,
                    indicators=json.dumps(indicators),
                    detection_source="LIVE_CAPTURE",
                )
                db.add(live)
                db.flush()
                threat = ThreatDetection(
                    source=f"{flow.source_ip}->{flow.destination_ip}",
                    category=category,
                    confidence=0.0,
                    severity=severity,
                    anomaly_score=score,
                    is_simulation=False,
                    features=json.dumps(features),
                    detection_source="LIVE_CAPTURE",
                )
                db.add(threat)
                db.flush()
                db.add(AgentDecision(
                    threat_id=threat.id,
                    category=category,
                    severity=severity,
                    explanation=explanation,
                    recommended_action="Investigate the source and destination flow; review service and authentication logs.",
                    decision="INVESTIGATE",
                ))
                detections.append({
                    "flow_id": stored_flow.id,
                    "category": category,
                    "severity": severity,
                    "anomaly_score": score,
                    "explanation": explanation,
                    "indicators": indicators,
                    "source_ip": flow.source_ip,
                    "destination_ip": flow.destination_ip,
                    "detection_source": "LIVE_CAPTURE",
                })
        db.commit()
    finally:
        db.close()
    return {
        "detection_source": "LIVE_CAPTURE",
        "capture_state": monitor.capture_state,
        "detections": detections,
    }


@app.get("/api/detection/history")
def detection_history(limit: int = 100):
    db = SessionLocal()
    try:
        items = db.query(LiveDetection).order_by(LiveDetection.timestamp.desc()).limit(limit).all()
        return [{
            "id": item.id,
            "timestamp": utc_text(item.timestamp),
            "flow_id": item.flow_id,
            "category": item.category,
            "anomaly_score": item.anomaly_score,
            "severity": item.severity,
            "explanation": item.explanation,
            "indicators": json.loads(item.indicators),
            "detection_source": item.detection_source,
        } for item in items]
    finally:
        db.close()


@app.post("/api/model/baseline/start")
def baseline_start(payload: BaselineStartPayload):
    if not monitor.running or monitor.capture_state != "REAL_NETWORK_CAPTURE":
        raise HTTPException(status_code=409, detail="Baseline training requires live packet capture. No simulated rows are used.")
    if baseline_collection["running"]:
        return {"status": "COLLECTING", "baseline_status": live_baseline.status}

    baseline_collection.update({"running": True, "started_at": datetime.now(timezone.utc), "duration": payload.duration, "rows_collected": 0})

    def collect():
        import time
        end = time.time() + payload.duration
        rows = []
        while time.time() < end:
            rows.extend(monitor.aggregator.snapshot())
            baseline_collection["rows_collected"] = len(rows)
            time.sleep(2)
        try:
            result = live_baseline.train(rows)
            db = SessionLocal()
            try:
                db.add(ModelTraining(model_name="Isolation Forest", training_source="LIVE_CAPTURE_BASELINE", status="READY", metrics=json.dumps(result)))
                db.commit()
            finally:
                db.close()
        except Exception as exc:
            live_baseline.status = {"status": "INSUFFICIENT_REAL_DATA", "baseline_rows": len(rows), "error": str(exc), "model": "Isolation Forest"}
        finally:
            baseline_collection["running"] = False

    threading.Thread(target=collect, daemon=True).start()
    return {"status": "COLLECTING", "duration": payload.duration}


@app.get("/api/model/baseline/status")
def baseline_status():
    return {
        **live_baseline.status,
        "collection": baseline_collection,
        "captured_rows_available": len(monitor.aggregator.snapshot()),
    }


@app.post("/api/detection/predict")
def detection_predict(payload: FeaturePayload):
    return process_prediction(payload)


def run_simulation(kind: str):
    features = generate_features(kind)
    payload = FeaturePayload(**features, source="Local safe simulation", is_simulation=True)
    return process_prediction(payload, is_simulation=True)


@app.post("/api/simulation/normal")
def simulate_normal():
    return run_simulation("normal")


@app.post("/api/simulation/port-scan")
def simulate_port_scan():
    return run_simulation("port_scan")


@app.post("/api/simulation/brute-force")
def simulate_brute_force():
    return run_simulation("brute_force")


@app.post("/api/simulation/dos")
def simulate_dos():
    return run_simulation("dos")


@app.post("/api/simulation/unusual-traffic")
def simulate_unusual():
    return run_simulation("unusual")


@app.get("/api/threats")
def threats(limit: int = 100):
    db = SessionLocal()
    try:
        items = db.query(ThreatDetection).order_by(ThreatDetection.timestamp.desc()).limit(limit).all()
        return [
            {
                "id": item.id,
                "timestamp": utc_text(item.timestamp),
                "source": item.source,
                "category": item.category,
                "confidence": item.confidence,
                "severity": item.severity,
                "anomaly_score": item.anomaly_score,
                "is_simulation": item.is_simulation,
                "detection_source": getattr(item, "detection_source", "DATASET_TEST"),
            } for item in items
        ]
    finally:
        db.close()


@app.get("/api/threats/{threat_id}")
def threat_detail(threat_id: int):
    db = SessionLocal()
    try:
        item = db.query(ThreatDetection).filter(ThreatDetection.id == threat_id).first()
        if not item:
            raise HTTPException(status_code=404, detail="Threat not found")
        decision = db.query(AgentDecision).filter(AgentDecision.threat_id == threat_id).order_by(AgentDecision.id.desc()).first()
        return {
            "id": item.id,
            "timestamp": utc_text(item.timestamp),
            "source": item.source,
            "category": item.category,
            "confidence": item.confidence,
            "severity": item.severity,
            "anomaly_score": item.anomaly_score,
            "is_simulation": item.is_simulation,
            "detection_source": getattr(item, "detection_source", "DATASET_TEST"),
            "features": json.loads(item.features),
            "agent": None if not decision else {
                "decision": decision.decision,
                "explanation": decision.explanation,
                "recommended_action": decision.recommended_action,
            },
        }
    finally:
        db.close()


@app.get("/api/agent/activity")
def agent_activity(limit: int = 100):
    db = SessionLocal()
    try:
        items = db.query(AgentDecision).order_by(AgentDecision.timestamp.desc()).limit(limit).all()
        return [
            {
                "id": item.id,
                "timestamp": utc_text(item.timestamp),
                "threat_id": item.threat_id,
                "category": item.category,
                "severity": item.severity,
                "explanation": item.explanation,
                "recommended_action": item.recommended_action,
                "decision": item.decision,
            } for item in items
        ]
    finally:
        db.close()


@app.get("/api/reports")
def report_csv():
    db = SessionLocal()
    try:
        items = db.query(ThreatDetection).order_by(ThreatDetection.timestamp.desc()).all()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "timestamp", "source", "category", "confidence", "severity", "anomaly_score", "detection_source", "is_simulation"])
        for item in items:
            writer.writerow([item.id, utc_text(item.timestamp), item.source, item.category, item.confidence, item.severity, item.anomaly_score, getattr(item, "detection_source", "DATASET_TEST"), item.is_simulation])
        response = StreamingResponse(iter([output.getvalue()]), media_type="text/csv")
        response.headers["Content-Disposition"] = "attachment; filename=cyber-threat-report.csv"
        return response
    finally:
        db.close()


@app.get("/api/model/metrics")
def model_metrics():
    metrics = engine_ml.metrics or {"status": "not_trained"}
    return {
        **metrics,
        "baseline": live_baseline.status,
        "live_feature_schema": ["protocol", "packet_size", "source_port", "destination_port", "packet_count", "connection_count", "duration", "byte_rate", "port_diversity", "syn_count"],
        "dataset_pipeline": "Synthetic local model" if not metrics.get("dataset_type") or metrics.get("dataset_type") == "local_synthetic" else metrics.get("dataset_type"),
    }
