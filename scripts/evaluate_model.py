import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.ml.engine import DetectionEngine


if __name__ == "__main__":
    engine = DetectionEngine()
    print(engine.metrics or {"status": "No metrics available. Run scripts/train_model.py first."})
