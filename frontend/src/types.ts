export type Threat = {
  id: number;
  timestamp: string;
  source: string;
  category: string;
  confidence: number;
  severity: string;
  anomaly_score: number;
  is_simulation: boolean;
  detection_source?: "LIVE_CAPTURE" | "SIMULATION" | "DATASET_TEST";
};

export type Stats = {
  monitoring: {
    running: boolean;
    mode: string;
    packet_count: number;
    capture_state?: "STOPPED" | "REAL_NETWORK_CAPTURE" | "CAPTURE_UNAVAILABLE";
    interface?: string;
    active_flows?: number;
    error?: string;
  };
  total_packets: number;
  normal_traffic: number;
  suspicious_traffic: number;
  total_threats: number;
  critical_alerts: number;
  recent_threats: Threat[];
};

export type Prediction = {
  threat_id: number;
  category: string;
  confidence: number;
  anomaly: boolean;
  anomaly_score: number;
  severity: string;
  explanation: string;
  recommended_action: string;
  decision: string;
  timestamp: string;
  is_simulation: boolean;
  detection_source?: "LIVE_CAPTURE" | "SIMULATION" | "DATASET_TEST";
};
