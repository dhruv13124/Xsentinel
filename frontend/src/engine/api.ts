const BASE = "/api";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...init?.headers },
    ...init,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || res.statusText);
  }
  return res.json();
}

export const api = {
  health: () => request<{ ok: boolean; models_loaded: boolean }>("/health"),
  metrics: () => request("/metrics"),
  incidents: () => request<{ incidents: unknown[] }>("/incidents"),
  firewall: () => request<{ blocked_ips: unknown[] }>("/firewall"),
  notifications: () => request<{ notifications: unknown[] }>("/notifications"),
  recentFlows: () => request<{ flows: unknown[] }>("/flows/recent"),
  simulateClasses: () => request<{ classes: string[] }>("/simulate/classes"),
  predict: (body: unknown) =>
    request("/predict", { method: "POST", body: JSON.stringify(body) }),
  explain: (features: Record<string, number>) =>
    request("/explain", { method: "POST", body: JSON.stringify({ features }) }),
  simulate: (body: { attack_class?: string; limit?: number }) =>
    request("/simulate", { method: "POST", body: JSON.stringify(body) }),
};
