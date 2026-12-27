const API = "http://127.0.0.1:8000";

async function request(path: string, options?: RequestInit) {
  const response = await fetch(`${API}${path}`, options);
  if (!response.ok) throw new Error(`API error ${response.status}`);
  return response;
}

export const api = {
  stats: () => request("/api/dashboard/stats").then((r) => r.json()),
  status: () => request("/api/monitoring/status").then((r) => r.json()),
  interfaces: () => request("/api/monitoring/interfaces").then((r) => r.json()),
  flows: () => request("/api/monitoring/flows").then((r) => r.json()),
  liveDetection: () => request("/api/detection/live").then((r) => r.json()),
  start: (interfaceName?: string) => request("/api/monitoring/start", { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({interface: interfaceName}) }).then((r) => r.json()),
  stop: () => request("/api/monitoring/stop", { method: "POST" }).then((r) => r.json()),
  threats: () => request("/api/threats").then((r) => r.json()),
  activity: () => request("/api/agent/activity").then((r) => r.json()),
  metrics: () => request("/api/model/metrics").then((r) => r.json()),
  baselineStart: (duration = 60) => request("/api/model/baseline/start", { method:"POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({duration}) }).then((r) => r.json()),
  baselineStatus: () => request("/api/model/baseline/status").then((r) => r.json()),
  simulate: (kind: string) => request(`/api/simulation/${kind}`, { method: "POST" }).then((r) => r.json()),
  reportUrl: () => `${API}/api/reports`,
};
