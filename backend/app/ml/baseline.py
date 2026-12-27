import json
from pathlib import Path
from typing import Iterable

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.monitoring.flow import LIVE_FEATURE_NAMES


class LiveBaseline:
    def __init__(self, model_dir: Path):
        self.model_dir = model_dir
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.model = None
        self.scaler = None
        self.status = {"status": "NOT_TRAINED", "baseline_rows": 0, "model": "Isolation Forest"}
        self.load()

    def load(self):
        try:
            self.model = joblib.load(self.model_dir / "live_isolation_forest.joblib")
            self.scaler = joblib.load(self.model_dir / "live_scaler.joblib")
            status_path = self.model_dir / "baseline_status.json"
            if status_path.exists():
                self.status = json.loads(status_path.read_text())
            return True
        except Exception:
            return False

    def train(self, rows: Iterable[dict]) -> dict:
        frame = pd.DataFrame(list(rows))
        if len(frame) < 20:
            raise ValueError("At least 20 real baseline flow records are required.")
        frame = frame[LIVE_FEATURE_NAMES].replace([np.inf, -np.inf], np.nan).fillna(0)
        self.scaler = StandardScaler()
        scaled = self.scaler.fit_transform(frame)
        self.model = IsolationForest(n_estimators=150, contamination=0.08, random_state=42, n_jobs=-1)
        self.model.fit(scaled)
        joblib.dump(self.model, self.model_dir / "live_isolation_forest.joblib")
        joblib.dump(self.scaler, self.model_dir / "live_scaler.joblib")
        self.status = {
            "status": "READY",
            "baseline_rows": len(frame),
            "model": "Isolation Forest",
            "feature_schema": LIVE_FEATURE_NAMES,
        }
        (self.model_dir / "baseline_status.json").write_text(json.dumps(self.status, indent=2))
        return self.status

    def predict(self, features: dict) -> dict:
        if self.model is None or self.scaler is None:
            return {"ready": False, "anomaly": False, "anomaly_score": 0.0}
        frame = pd.DataFrame([[features.get(name, 0) for name in LIVE_FEATURE_NAMES]], columns=LIVE_FEATURE_NAMES)
        scaled = self.scaler.transform(frame)
        raw_score = float(-self.model.score_samples(scaled)[0])
        is_anomaly = int(self.model.predict(scaled)[0]) == -1
        return {"ready": True, "anomaly": is_anomaly, "anomaly_score": round(raw_score, 6)}
