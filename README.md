# AI-Powered Autonomous Cyber Threat Detection and Intelligent Response Agent

A complete college-level cybersecurity demonstration system for detecting suspicious local traffic patterns with a trained Random Forest classifier, Isolation Forest anomaly detector, SQLite-backed incidents, and a local explainable security agent.

## Features
- Synthetic local ML dataset generator and CIC-IDS2017-compatible CSV training hook
- Random Forest classification for BENIGN, PORT_SCAN, DOS, BRUTE_FORCE, and SUSPICIOUS_TRAFFIC
- Isolation Forest anomaly detection
- FastAPI prediction, monitoring, threat, agent, report, and metrics APIs
- Safe local simulations; no external attack traffic
- Scapy passive packet capture with a simulation fallback
- React dark-theme dashboard with Recharts
- CSV incident export

## Synthetic-data notice
The included dataset is synthetic and is intended for immediate demonstrations only. Synthetic accuracy and scores must not be presented as real-world cybersecurity performance.

## Architecture
See [ARCHITECTURE.md](ARCHITECTURE.md).

## Genuine live monitoring

SENTINEL uses Scapy to capture packets from a user-selected Windows interface. Captured IP/TCP/UDP/ICMP metadata is aggregated into 10-second bidirectional flow records. The live feature schema is:

`protocol, packet_size, source_port, destination_port, packet_count, connection_count, duration, byte_rate, port_diversity, syn_count`

Packet payloads are not read or stored. Live flow anomalies are evaluated by a separate Isolation Forest baseline trained only from real captured flows. Statistical indicators also detect repeated destination ports, SYN activity, and abnormal byte volume. Anomaly scores are never shown as classification confidence.

No live capture fallback is used. If Npcap or interface permissions prevent capture, the API reports `CAPTURE_UNAVAILABLE` and a capture error.

## Npcap on Windows

1. Install Npcap from https://npcap.com using WinPcap-compatible API if prompted.
2. Run SENTINEL from an administrator terminal if capture requires elevated permissions.
3. Select an interface in the dashboard.
4. Start monitoring only on networks you own or are authorized to inspect.

The system will not capture packet payloads, passwords, session tokens, or application content.

### CIC-IDS2017

Download a CSV locally and train with:

```bat
python scripts\train_model.py --csv C:\path\to\CIC-IDS2017.csv
```

The script validates label columns and maps supported attack labels. If no dataset is supplied, SENTINEL clearly reports and trains only the local synthetic dataset.

## Requirements
- Windows 11
- Python 3.11 or 3.12 recommended
- Node.js 18+
- Optional: Npcap for real passive packet capture

## Quick setup (Windows)
```bat
scripts\setup.bat
scripts\train.bat
scripts\start.bat
```

Open:
- Dashboard: http://127.0.0.1:5173
- API documentation: http://127.0.0.1:8000/docs

## Manual setup
```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install -r backend\requirements.txt
cd frontend
npm install
npm run build
cd ..
```

## Train models
```bat
python scripts\generate_dataset.py --output datasets\synthetic_cyber_traffic.csv
python scripts\train_model.py
```

To train from a CIC-IDS2017-compatible CSV:
```bat
python scripts\train_model.py --csv C:\path\to\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

## Run backend and frontend
```bat
set PYTHONPATH=%CD%\backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
cd frontend
npm run dev -- --host 127.0.0.1
```

## API
- `GET /api/health`
- `GET /api/dashboard/stats`
- `GET /api/monitoring/status`
- `POST /api/monitoring/start`
- `POST /api/monitoring/stop`
- `POST /api/detection/predict`
- `POST /api/simulation/normal`
- `POST /api/simulation/port-scan`
- `POST /api/simulation/brute-force`
- `POST /api/simulation/dos`
- `POST /api/simulation/unusual-traffic`
- `GET /api/threats`
- `GET /api/threats/{id}`
- `GET /api/agent/activity`
- `GET /api/reports`
- `GET /api/model/metrics`

## Testing
```bat
set PYTHONPATH=%CD%\backend
python -m pytest backend\tests -v
cd frontend
npm run build
```

## Demonstration
1. Start network monitoring.
2. Run simulations from the Attack Simulation page.
3. Inspect actual model category, confidence, severity, and agent recommendation.
4. Open Threat Detection or Incident History.
5. Export the CSV report.
6. Review model metrics on the Reports page.

## Limitations
- Passive capture depends on platform permissions and Npcap availability.
- Monitoring falls back to safe synthetic simulation if capture is unavailable.
- Payload content is not inspected or stored.
- The agent provides recommendations only and never blocks traffic or modifies firewall rules.
- Real CIC-IDS2017 CSV support requires compatible column names and label mapping.
