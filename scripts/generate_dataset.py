from pathlib import Path
import argparse
import numpy as np
import pandas as pd


CATEGORIES = ["BENIGN", "PORT_SCAN", "DOS", "BRUTE_FORCE", "SUSPICIOUS_TRAFFIC"]
FEATURE_NAMES = [
    "protocol", "packet_size", "source_port", "destination_port",
    "packet_count", "connection_count", "duration", "byte_rate",
    "port_diversity", "inter_arrival_mean",
]


def generate(count=3000, seed=42):
    rng = np.random.default_rng(seed)
    rows = []
    labels = []
    per_class = count // len(CATEGORIES)
    for label in CATEGORIES:
        for _ in range(per_class):
            if label == "BENIGN":
                values = [rng.integers(6, 18), rng.normal(700, 180), rng.integers(1024, 65000),
                           rng.choice([80, 443, 22, 53]), rng.normal(12, 5), rng.normal(3, 1),
                           rng.normal(12, 4), rng.normal(60, 20), rng.integers(1, 3), rng.normal(0.9, 0.2)]
            elif label == "PORT_SCAN":
                values = [rng.integers(6, 7), rng.normal(80, 20), rng.integers(1024, 65000),
                           rng.integers(1, 65535), rng.normal(100, 20), rng.normal(80, 15),
                           rng.normal(8, 3), rng.normal(80, 25), rng.integers(40, 120), rng.normal(0.03, 0.01)]
            elif label == "DOS":
                values = [rng.integers(6, 18), rng.normal(140, 40), rng.integers(1024, 65000),
                           rng.choice([80, 443, 8080]), rng.normal(1800, 300), rng.normal(1000, 200),
                           rng.normal(3, 1), rng.normal(4000, 800), rng.integers(1, 5), rng.normal(0.002, 0.001)]
            elif label == "BRUTE_FORCE":
                values = [6, rng.normal(180, 30), rng.integers(1024, 65000),
                           22, rng.normal(350, 70), rng.normal(300, 50),
                           rng.normal(20, 5), rng.normal(300, 70), rng.integers(2, 8), rng.normal(0.06, 0.02)]
            else:
                values = [rng.choice([6, 17]), rng.normal(400, 220), rng.integers(1024, 65000),
                           rng.integers(1, 65535), rng.normal(80, 60), rng.normal(40, 30),
                           rng.normal(18, 10), rng.normal(500, 400), rng.integers(5, 35), rng.normal(0.2, 0.15)]
            values = np.maximum(np.asarray(values, dtype=float), 0)
            rows.append(values)
            labels.append(label)
    frame = pd.DataFrame(rows, columns=FEATURE_NAMES)
    frame["label"] = labels
    return frame


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=3000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", default="datasets/synthetic_cyber_traffic.csv")
    args = parser.parse_args()
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    generate(args.count, args.seed).to_csv(output, index=False)
    print(f"Synthetic dataset written to {output}")

