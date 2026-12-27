import random
from typing import Dict


FEATURE_NAMES = [
    "protocol", "packet_size", "source_port", "destination_port",
    "packet_count", "connection_count", "duration", "byte_rate",
    "port_diversity", "inter_arrival_mean",
]


def generate_features(kind: str) -> Dict:
    rng = random.Random()
    base_source = rng.randint(1024, 65000)
    if kind == "normal":
        values = [rng.choice([6, 17]), rng.randint(500, 1100), base_source, rng.choice([80, 443, 53]), rng.randint(5, 25), rng.randint(1, 5), rng.uniform(5, 20), rng.uniform(40, 120), rng.randint(1, 3), rng.uniform(0.5, 1.2)]
    elif kind == "port_scan":
        values = [6, rng.randint(60, 120), base_source, rng.randint(1, 65535), rng.randint(80, 140), rng.randint(60, 110), rng.uniform(4, 12), rng.uniform(60, 110), rng.randint(40, 120), rng.uniform(0.01, 0.05)]
    elif kind == "brute_force":
        values = [6, rng.randint(140, 220), base_source, 22, rng.randint(280, 420), rng.randint(240, 350), rng.uniform(15, 25), rng.uniform(230, 380), rng.randint(2, 8), rng.uniform(0.04, 0.09)]
    elif kind == "dos":
        values = [rng.choice([6, 17]), rng.randint(100, 180), base_source, rng.choice([80, 443, 8080]), rng.randint(1500, 2200), rng.randint(800, 1200), rng.uniform(2, 5), rng.uniform(3200, 5000), rng.randint(1, 5), rng.uniform(0.001, 0.004)]
    else:
        values = [rng.choice([6, 17]), rng.randint(100, 700), base_source, rng.randint(1, 65535), rng.randint(30, 140), rng.randint(10, 70), rng.uniform(8, 28), rng.uniform(100, 900), rng.randint(5, 35), rng.uniform(0.05, 0.35)]
    return dict(zip(FEATURE_NAMES, [round(float(v), 4) for v in values]))
