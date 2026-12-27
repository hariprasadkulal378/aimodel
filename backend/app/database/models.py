from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from app.database.db import Base


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    source = Column(String, default="simulation")
    destination = Column(String, default="localhost")
    protocol = Column(String, default="TCP")
    packet_size = Column(Integer, default=0)
    source_port = Column(Integer, default=0)
    destination_port = Column(Integer, default=0)
    packet_count = Column(Integer, default=1)
    connection_count = Column(Integer, default=1)
    is_simulation = Column(Boolean, default=False)
    detection_source = Column(String, default="DATASET_TEST")


class ThreatDetection(Base):
    __tablename__ = "threat_detections"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    source = Column(String, default="unknown")
    category = Column(String, nullable=False)
    confidence = Column(Float, nullable=False)
    severity = Column(String, nullable=False)
    anomaly_score = Column(Float, default=0.0)
    is_simulation = Column(Boolean, default=False)
    features = Column(Text, default="{}")
    detection_source = Column(String, default="DATASET_TEST")


class AgentDecision(Base):
    __tablename__ = "agent_decisions"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    threat_id = Column(Integer)
    category = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    explanation = Column(Text, nullable=False)
    recommended_action = Column(Text, nullable=False)
    decision = Column(String, nullable=False)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id = Column(Integer, primary_key=True)
    started_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    stopped_at = Column(DateTime)
    is_running = Column(Boolean, default=True)
    mode = Column(String, default="simulation")
    packet_count = Column(Integer, default=0)
    interface_name = Column(String)
    error = Column(Text)
    capture_state = Column(String, default="STOPPED")


class NetworkInterface(Base):
    __tablename__ = "network_interfaces"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    name = Column(String, nullable=False)
    description = Column(String, default="")
    available = Column(Boolean, default=True)


class CapturedFlow(Base):
    __tablename__ = "captured_flows"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    source_ip = Column(String, default="")
    destination_ip = Column(String, default="")
    protocol = Column(String, default="")
    source_port = Column(Integer, default=0)
    destination_port = Column(Integer, default=0)
    packet_count = Column(Integer, default=0)
    bytes_transferred = Column(Integer, default=0)
    duration = Column(Float, default=0)
    packets_per_second = Column(Float, default=0)
    syn_count = Column(Integer, default=0)
    tcp_flags = Column(Integer, default=0)
    features = Column(Text, default="{}")
    detection_source = Column(String, default="LIVE_CAPTURE")


class LiveDetection(Base):
    __tablename__ = "live_detections"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    flow_id = Column(Integer)
    category = Column(String, nullable=False)
    anomaly_score = Column(Float, nullable=False)
    severity = Column(String, nullable=False)
    explanation = Column(Text, nullable=False)
    indicators = Column(Text, default="[]")
    detection_source = Column(String, default="LIVE_CAPTURE")


class ModelTraining(Base):
    __tablename__ = "model_training"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    model_name = Column(String, nullable=False)
    training_source = Column(String, nullable=False)
    status = Column(String, nullable=False)
    metrics = Column(Text, default="{}")
