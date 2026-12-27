import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.ml.engine import DetectionEngine


def prepare_cic_csv(input_path: Path) -> Path:
    import pandas as pd
    frame = pd.read_csv(input_path)
    frame.columns = [str(c).strip() for c in frame.columns]
    label_column = next((c for c in frame.columns if c.lower() in ("label", "attack category")), None)
    if label_column is None:
        raise ValueError("CIC-IDS2017 CSV must contain a Label column.")
    mapping = {
        "BENIGN": "BENIGN",
        "PORTSCAN": "PORT_SCAN",
        "PORT SCAN": "PORT_SCAN",
        "DOS": "DOS",
        "DDOS": "DOS",
        "FTP-PATATOR": "BRUTE_FORCE",
        "SSH-PATATOR": "BRUTE_FORCE",
    }
    frame["label"] = frame[label_column].astype(str).str.strip().str.upper().map(
        lambda value: mapping.get(value, "SUSPICIOUS_TRAFFIC")
    )
    source_names = {
        "Protocol": "protocol", "Destination Port": "destination_port",
        "Flow Duration": "duration", "Packet Size Mean": "packet_size",
        "Source Port": "source_port", "Flow Packets/s": "packet_count",
        "Flow IAT Mean": "inter_arrival_mean",
    }
    normalized = pd.DataFrame()
    for output_name in ["protocol", "packet_size", "source_port", "destination_port", "packet_count",
                        "connection_count", "duration", "byte_rate", "port_diversity", "inter_arrival_mean"]:
        original = source_names.get(output_name)
        if original is None:
            original = next((c for c in frame.columns if c.lower().replace(" ", "_") == output_name), None)
        normalized[output_name] = pd.to_numeric(frame[original], errors="coerce").fillna(0) if original in frame.columns else 0
    normalized["label"] = frame["label"]
    prepared = input_path.parent / "prepared_cic_dataset.csv"
    normalized.to_csv(prepared, index=False)
    return prepared


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", help="Optional CIC-IDS2017 or compatible CSV")
    args = parser.parse_args()
    csv_path = None
    if args.csv:
        csv_path = str(prepare_cic_csv(Path(args.csv)))
    metrics = DetectionEngine().train(csv_path)
    print(metrics)
