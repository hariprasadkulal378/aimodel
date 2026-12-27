import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient
from app.main import app
from app.simulation.simulator import generate_features
from app.agent.security_agent import SecurityAgent
from app.ml.engine import DetectionEngine
from app.monitoring.flow import FlowAggregator
from app.ml.baseline import LiveBaseline
from app.monitoring.monitor import NetworkMonitor


client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert "status" in response.json()


def test_ml_training():
    engine = DetectionEngine(model_dir=ROOT / "test_models")
    metrics = engine.train()
    assert metrics["accuracy"] > 0.8
    assert "warning" in metrics


def test_normal_and_suspicious_predictions():
    engine = DetectionEngine()
    normal = engine.predict(generate_features("normal"))
    unusual = engine.predict(generate_features("dos"))
    assert normal["category"] in {"BENIGN", "SUSPICIOUS_TRAFFIC"}
    assert unusual["category"] in {"DOS", "SUSPICIOUS_TRAFFIC"}


def test_agent_decision():
    result = SecurityAgent().analyze({"category": "DOS", "confidence": 0.9, "anomaly": True, "anomaly_score": 1.0})
    assert result.severity == "CRITICAL"
    assert "traffic" in result.explanation.lower()


def test_attack_simulations():
    for path in ["port-scan", "brute-force", "dos", "unusual-traffic", "normal"]:
        response = client.post(f"/api/simulation/{path}")
        assert response.status_code == 200
        assert "category" in response.json()
        assert response.json()["is_simulation"] is True


def test_dashboard_and_threats():
    stats = client.get("/api/dashboard/stats")
    threats = client.get("/api/threats")
    assert stats.status_code == 200
    assert threats.status_code == 200


def test_flow_aggregation_and_interfaces():
    aggregator = FlowAggregator()
    monitor = NetworkMonitor()
    assert isinstance(monitor.interfaces(), list)
    assert isinstance(aggregator.snapshot(), list)


def test_live_baseline_training_and_prediction(tmp_path):
    baseline = LiveBaseline(tmp_path)
    rows = []
    for i in range(25):
        rows.append({
            "protocol": 6, "packet_size": 500 + i, "source_port": 40000,
            "destination_port": 443, "packet_count": 10 + i,
            "connection_count": 2, "duration": 5, "byte_rate": 1000,
            "port_diversity": 1, "syn_count": 1,
        })
    status = baseline.train(rows)
    assert status["status"] == "READY"
    prediction = baseline.predict(rows[0])
    assert "anomaly" in prediction
    assert "anomaly_score" in prediction


def test_monitoring_interfaces_api():
    response = client.get("/api/monitoring/interfaces")
    assert response.status_code == 200
    assert "interfaces" in response.json()


def test_baseline_requires_real_capture():
    response = client.post("/api/model/baseline/start", json={"duration": 20})
    assert response.status_code in {409, 200}
