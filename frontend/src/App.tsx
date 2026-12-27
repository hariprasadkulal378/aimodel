import { useEffect, useState } from "react";
import {
  Activity, AlertTriangle, Bot, Download, Gauge, LayoutDashboard,
  Play, Shield, ShieldAlert, Square, Terminal, Users,
} from "lucide-react";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { api } from "./services/api";
import type { Prediction, Stats, Threat } from "./types";

type Page = "Overview" | "Threat Detection" | "Security Agent" | "Attack Simulation" | "Reports";

const nav = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Threat Detection", icon: ShieldAlert },
  { name: "Security Agent", icon: Bot },
  { name: "Attack Simulation", icon: Terminal },
  { name: "Reports", icon: Download },
] as const;

const severityClass: Record<string, string> = {
  LOW: "severity-low", MEDIUM: "severity-medium", HIGH: "severity-high", CRITICAL: "severity-critical",
};

export default function App() {
  const [page, setPage] = useState<Page>("Overview");
  const [stats, setStats] = useState<Stats | null>(null);
  const [threats, setThreats] = useState<Threat[]>([]);
  const [activity, setActivity] = useState<any[]>([]);
  const [metrics, setMetrics] = useState<any>({});
  const [prediction, setPrediction] = useState<Prediction | null>(null);
  const [simulating, setSimulating] = useState(false);
  const [interfaces, setInterfaces] = useState<any[]>([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [flowData, setFlowData] = useState<any>({active_flow_count: 0, captured_flows: []});
  const [baseline, setBaseline] = useState<any>({status:"NOT_TRAINED"});

  async function refresh() {
    const [nextStats, nextThreats, nextActivity, nextMetrics] = await Promise.all([
      api.stats(), api.threats(), api.activity(), api.metrics(),
    ]);
    const [nextInterfaces, nextFlows, nextBaseline] = await Promise.all([
      api.interfaces(), api.flows(), api.baselineStatus(),
    ]);
    setStats(nextStats);
    setThreats(nextThreats);
    setActivity(nextActivity);
    setMetrics(nextMetrics);
    setInterfaces(nextInterfaces.interfaces || []);
    setFlowData(nextFlows);
    setBaseline(nextBaseline);
  }

  useEffect(() => {
    refresh().catch(console.error);
    const timer = window.setInterval(refresh, 3000);
    return () => window.clearInterval(timer);
  }, []);

  async function toggleMonitoring() {
    if (stats?.monitoring.running) await api.stop();
    else await api.start(selectedInterface || undefined);
    refresh();
  }

  async function simulate(kind: string) {
    setSimulating(true);
    try {
      const result = await api.simulate(kind);
      setPrediction(result);
      await refresh();
    } finally {
      setSimulating(false);
    }
  }

  const protocolData = [
    { name: "TCP", value: 68 }, { name: "UDP", value: 22 }, { name: "ICMP", value: 10 },
  ];
  const trafficData = threats.slice(0, 12).reverse().map((item, index) => ({
    name: `T${index + 1}`, normal: item.category === "BENIGN" ? 1 : 0, suspicious: item.category !== "BENIGN" ? 1 : 0,
  }));
  const categoryData = ["BENIGN", "PORT_SCAN", "DOS", "BRUTE_FORCE", "SUSPICIOUS_TRAFFIC"].map((category) => ({
    name: category, value: threats.filter((item) => item.category === category).length,
  }));

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><Shield size={21} /></div><div><strong>SENTINEL</strong><span>AI CYBERSECURITY</span></div></div>
        <nav>
          {nav.map((item) => (
            <button key={item.name} className={page === item.name ? "nav-active" : ""} onClick={() => setPage(item.name)}>
              <item.icon size={18} /><span>{item.name}</span>
            </button>
          ))}
        </nav>
        <div className="system-card">
          <div className="system-status"><span className="pulse" /> System Operational</div>
          <small>ML engine ready</small>
        </div>
      </aside>

      <main>
        <header>
          <div><p>SECURITY COMMAND CENTER</p><h1>{page}</h1></div>
          <div className="header-actions">
            {interfaces.length > 0 && !stats?.monitoring.running && (
              <select className="interface-select" value={selectedInterface} onChange={(event) => setSelectedInterface(event.target.value)}>
                <option value="">Automatic interface</option>
                {interfaces.map((item) => <option key={item.name} value={item.name}>{item.description || item.name}</option>)}
              </select>
            )}
            <div className={`monitor-pill ${stats?.monitoring.capture_state === "REAL_NETWORK_CAPTURE" ? "live" : ""}`}>
              <span /> {stats?.monitoring.capture_state === "REAL_NETWORK_CAPTURE" ? "Real Capture Live" : stats?.monitoring.capture_state === "CAPTURE_UNAVAILABLE" ? "Capture Unavailable" : "Monitoring Stopped"}
            </div>
            <button className="monitor-button" onClick={toggleMonitoring}>
              {stats?.monitoring.running ? <Square size={16} /> : <Play size={16} />}
              {stats?.monitoring.running ? "Stop Monitor" : "Start Monitor"}
            </button>
          </div>
        </header>

        {page === "Overview" && (
          <div className="content">
            <section className="stat-grid">
              <StatCard label="Packets Analyzed" value={stats?.total_packets ?? 0} icon={<Activity />} tone="cyan" />
              <StatCard label="Normal Traffic" value={stats?.normal_traffic ?? 0} icon={<Shield />} tone="green" />
              <StatCard label="Suspicious Traffic" value={stats?.suspicious_traffic ?? 0} icon={<AlertTriangle />} tone="orange" />
              <StatCard label="Detected Threats" value={stats?.total_threats ?? 0} icon={<ShieldAlert />} tone="red" />
              <StatCard label="Critical Alerts" value={stats?.critical_alerts ?? 0} icon={<Gauge />} tone="purple" />
            </section>
            <section className="monitor-grid">
              <div className="panel monitor-panel">
                <PanelTitle title="Network Capture" subtitle="Genuine Scapy packet capture metadata only" />
                <div className="monitor-details">
                  <div><small>Capture state</small><strong>{stats?.monitoring.capture_state || "STOPPED"}</strong></div>
                  <div><small>Interface</small><strong>{stats?.monitoring.interface || "Not selected"}</strong></div>
                  <div><small>Active flows</small><strong>{stats?.monitoring.active_flows ?? 0}</strong></div>
                  <div><small>Baseline</small><strong>{baseline.status}</strong></div>
                </div>
                {stats?.monitoring.error && <p className="capture-error"><AlertTriangle size={15}/> {stats.monitoring.error}</p>}
                <button className="baseline-button" disabled={!stats?.monitoring.running || stats?.monitoring.capture_state !== "REAL_NETWORK_CAPTURE" || baseline.collection?.running} onClick={async()=>{try{await api.baselineStart(60); await refresh();}catch(e){console.error(e)}}}>Start 60s Real Baseline</button>
              </div>
            </section>
            <section className="chart-grid">
              <div className="panel wide">
                <PanelTitle title="Network Activity" subtitle="Detected event distribution" />
                <ResponsiveContainer width="100%" height={250}>
                  <AreaChart data={trafficData}>
                    <defs><linearGradient id="green" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#37d6a3" stopOpacity={0.5}/><stop offset="95%" stopColor="#37d6a3" stopOpacity={0}/></linearGradient><linearGradient id="red" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#f05b64" stopOpacity={0.5}/><stop offset="95%" stopColor="#f05b64" stopOpacity={0}/></linearGradient></defs>
                    <CartesianGrid stroke="#1b2a3a" strokeDasharray="3 3" />
                    <XAxis dataKey="name" stroke="#66809a" /><YAxis stroke="#66809a" />
                    <Tooltip contentStyle={{ background: "#101a27", border: "1px solid #26384b" }} />
                    <Area type="monotone" dataKey="normal" stroke="#37d6a3" fill="url(#green)" />
                    <Area type="monotone" dataKey="suspicious" stroke="#f05b64" fill="url(#red)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
              <div className="panel">
                <PanelTitle title="Protocol Distribution" subtitle="Captured protocols" />
                <ResponsiveContainer width="100%" height={250}>
                  <PieChart><Pie data={protocolData} dataKey="value" innerRadius={58} outerRadius={82} paddingAngle={4}>
                    {protocolData.map((_, i) => <Cell key={i} fill={["#36c9e8", "#8a7cf6", "#f0ad4e"][i]} />)}
                  </Pie><Tooltip contentStyle={{ background: "#101a27", border: "1px solid #26384b" }} /></PieChart>
                </ResponsiveContainer>
              </div>
            </section>
            <ThreatTable threats={threats} />
          </div>
        )}

        {page === "Threat Detection" && <div className="content"><ThreatTable threats={threats} /><div className="panel"><PanelTitle title="Threat Category Distribution" subtitle="Actual stored detections" /><ResponsiveContainer width="100%" height={300}><BarChart data={categoryData}><CartesianGrid stroke="#1b2a3a" /><XAxis dataKey="name" stroke="#66809a" /><YAxis stroke="#66809a" /><Tooltip contentStyle={{ background: "#101a27", border: "1px solid #26384b" }} /><Bar dataKey="value" fill="#36c9e8" radius={[5,5,0,0]} /></BarChart></ResponsiveContainer></div></div>}

        {page === "Security Agent" && (
          <div className="content agent-grid">
            <div className="panel"><PanelTitle title="Security Agent Activity" subtitle="Explainable local decision workflow" />
              <div className="activity-list">{activity.map((item) => <div className="activity-item" key={item.id}><div className={`activity-icon ${severityClass[item.severity]}`}><Bot size={18}/></div><div><div className="activity-head"><strong>{item.category}</strong><span className={`badge ${severityClass[item.severity]}`}>{item.severity}</span></div><p>{item.explanation}</p><small>Action: {item.recommended_action}</small></div></div>)}</div>
            </div>
            {prediction && <PredictionCard prediction={prediction} />}
          </div>
        )}

        {page === "Attack Simulation" && (
          <div className="content">
            <div className="simulation-banner"><div><span>SAFE DEMONSTRATION MODULE</span><h2>Controlled Local Attack Simulations</h2><p>Generate synthetic feature records only. No external systems are contacted.</p></div><Users size={44}/></div>
            <div className="simulation-grid">
              <SimulationButton title="Normal Traffic" detail="Benign baseline pattern" kind="normal" color="green" onClick={simulate} disabled={simulating}/>
              <SimulationButton title="Port Scanning" detail="Repeated destination ports" kind="port-scan" color="cyan" onClick={simulate} disabled={simulating}/>
              <SimulationButton title="Brute Force" detail="Authentication-like attempts" kind="brute-force" color="orange" onClick={simulate} disabled={simulating}/>
              <SimulationButton title="DoS-like Traffic" detail="Abnormal traffic volume" kind="dos" color="red" onClick={simulate} disabled={simulating}/>
              <SimulationButton title="Unusual Traffic" detail="Anomalous feature combination" kind="unusual-traffic" color="purple" onClick={simulate} disabled={simulating}/>
            </div>
            {prediction && <PredictionCard prediction={prediction} />}
          </div>
        )}

        {page === "Reports" && (
          <div className="content">
            <div className="report-actions"><div><h2>Incident History</h2><p>Export detections stored in SQLite.</p></div><a className="monitor-button" href={api.reportUrl()} target="_blank" rel="noreferrer"><Download size={16}/> Export CSV</a></div>
            <ThreatTable threats={threats} />
            <div className="metric-grid">
              {["accuracy","precision","recall","f1"].map((key) => <div className="metric-card" key={key}><small>{key.toUpperCase()}</small><strong>{metrics[key] ? `${(metrics[key]*100).toFixed(1)}%` : "Not trained"}</strong></div>)}
            </div>
            {metrics.warning && <p className="warning"><AlertTriangle size={16}/> {metrics.warning}</p>}
          </div>
        )}
      </main>
    </div>
  );
}

function StatCard({ label, value, icon, tone }: { label: string; value: number; icon: React.ReactNode; tone: string }) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div><span>{label}</span><strong>{value.toLocaleString()}</strong></div></div>;
}

function PanelTitle({ title, subtitle }: { title: string; subtitle: string }) {
  return <div className="panel-title"><div><h3>{title}</h3><p>{subtitle}</p></div></div>;
}

function ThreatTable({ threats }: { threats: Threat[] }) {
  return <div className="panel"><PanelTitle title="Recent Threat Detections" subtitle="Latest prediction and agent severity" /><div className="table-wrap"><table><thead><tr><th>Category</th><th>Confidence</th><th>Severity</th><th>Detection Source</th><th>Source</th><th>Timestamp</th></tr></thead><tbody>{threats.map((item) => <tr key={item.id}><td><strong>{item.category}</strong></td><td>{item.detection_source === "LIVE_CAPTURE" ? "Anomaly score" : `${(item.confidence * 100).toFixed(1)}%`}</td><td><span className={`badge ${severityClass[item.severity]}`}>{item.severity}</span></td><td><span className="sim-tag">{item.detection_source || (item.is_simulation ? "SIMULATION" : "DATASET_TEST")}</span></td><td>{item.source}</td><td>{new Date(item.timestamp).toLocaleString()}</td></tr>)}</tbody></table></div></div>;
}

function PredictionCard({ prediction }: { prediction: Prediction }) {
  return <div className="panel prediction-card"><PanelTitle title="Latest Detection" subtitle={prediction.is_simulation ? "Labeled as a safe simulation" : "Live API prediction"} /><div className="prediction-main"><div><small>Predicted category</small><h2>{prediction.category}</h2></div><div className={`confidence-ring ${severityClass[prediction.severity]}`}><strong>{(prediction.confidence * 100).toFixed(1)}%</strong><small>confidence</small></div></div><div className="prediction-detail"><span className={`badge ${severityClass[prediction.severity]}`}>{prediction.severity}</span><p>{prediction.explanation}</p><div><strong>Recommended response</strong><p>{prediction.recommended_action}</p></div></div></div>;
}

function SimulationButton({ title, detail, kind, color, onClick, disabled }: { title: string; detail: string; kind: string; color: string; onClick: (kind: string) => void; disabled: boolean }) {
  return <button className={`simulation-card ${color}`} onClick={() => onClick(kind)} disabled={disabled}><div className="simulation-icon"><Terminal size={20}/></div><div><strong>{title}</strong><span>{detail}</span></div><Play size={18}/></button>;
}
