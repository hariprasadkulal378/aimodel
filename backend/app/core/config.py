import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[3]
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'cyber_threat.db'}")
MODEL_DIR = Path(os.getenv("MODEL_DIR", str(BASE_DIR / "models")))
MONITOR_INTERFACE = os.getenv("MONITOR_INTERFACE")

