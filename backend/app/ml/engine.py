import json
from pathlib import Path
from typing import Dict, Iterable

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from app.core.config import MODEL_DIR


FEATURE_NAMES = [
    "protocol", "packet_size", "source_port", "destination_port",
    "packet_count", "connection_count", "duration", "byte_rate",
    "port_diversity", "inter_arrival_mean",
]


class DetectionEngine:
    def __init__(self, model_dir: Path | None = None):
        self.model_dir = model_dir or MODEL_DIR
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.classifier = None
        self.anomaly = None
        self.scaler = None
        self.metrics = {}
        self.load()

    def load(self):
        try:
            self.classifier = joblib.load(self.model_dir / "random_forest.joblib")
            self.anomaly = joblib.load(self.model_dir / "isolation_forest.joblib")
            self.scaler = joblib.load(self.model_dir / "scaler.joblib")
            metrics_path = self.model_dir / "metrics.json"
            self.metrics = json.loads(metrics_path.read_text()) if metrics_path.exists() else {}
            return True
        except Exception:
            return False

    def train(self, csv_path: str | None = None) -> dict:
        if csv_path and Path(csv_path).exists():
            frame = pd.read_csv(csv_path)
        else:
            root = Path(__file__).resolve().parents[3]
            sys_path = root / "scripts"
            import sys
            sys.path.insert(0, str(sys_path))
            from generate_dataset import generate
            frame = generate(3000)

        X = frame[FEATURE_NAMES].astype(float)
        y = frame["label"].astype(str)
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.25, random_state=42, stratify=y
        )
        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        self.classifier = RandomForestClassifier(
            n_estimators=150, max_depth=14, random_state=42, n_jobs=-1, class_weight="balanced"
        )
        self.classifier.fit(X_train_scaled, y_train)
        self.anomaly = IsolationForest(
            n_estimators=150, contamination=0.08, random_state=42, n_jobs=-1
        )
        self.anomaly.fit(X_train_scaled)

        predictions = self.classifier.predict(X_test_scaled)
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_test, predictions, average="weighted", zero_division=0
        )
        labels = sorted(y.unique())
        cm = confusion_matrix(y_test, predictions, labels=labels)
        self.metrics = {
            "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
            "precision": round(float(precision), 4),
            "recall": round(float(recall), 4),
            "f1": round(float(f1), 4),
            "confusion_matrix": cm.tolist(),
            "labels": labels,
            "training_samples": len(X),
            "dataset_type": "CIC-IDS2017" if csv_path and "cic" in str(csv_path).lower() else "local_synthetic",
            "warning": "Synthetic dataset metrics do not represent real-world cybersecurity performance.",
        }
        joblib.dump(self.classifier, self.model_dir / "random_forest.joblib")
        joblib.dump(self.anomaly, self.model_dir / "isolation_forest.joblib")
        joblib.dump(self.scaler, self.model_dir / "scaler.joblib")
        (self.model_dir / "metrics.json").write_text(json.dumps(self.metrics, indent=2))
        return self.metrics

    def predict(self, features: Dict) -> Dict:
        if self.classifier is None:
            self.train()
        row = pd.DataFrame(
            [[float(features.get(name, 0)) for name in FEATURE_NAMES]],
            columns=FEATURE_NAMES,
        )
        scaled = self.scaler.transform(row)
        probabilities = self.classifier.predict_proba(scaled)[0]
        index = int(np.argmax(probabilities))
        category = str(self.classifier.classes_[index])
        confidence = float(probabilities[index])
        anomaly_result = int(self.anomaly.predict(scaled)[0])
        anomaly_score = float(-self.anomaly.score_samples(scaled)[0])
        return {
            "category": category,
            "confidence": round(confidence, 4),
            "anomaly": anomaly_result == -1,
            "anomaly_score": round(anomaly_score, 4),
        }
