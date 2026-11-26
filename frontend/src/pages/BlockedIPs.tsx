import { useEffect, useState } from "react";
import { api } from "../engine/api";

interface Blocked {
  id: number;
  ip: string;
  reason: string;
  simulated: number;
  created_at: string;
}

interface FirewallResponse {
  blocked_ips: Blocked[];
}

export default function BlockedIPs() {
  const [items, setItems] = useState<Blocked[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .firewall()
      .then((response) => {
        const data = response as FirewallResponse;
        setItems(data.blocked_ips ?? []);
      })
      .catch(() => {
        setItems([]);
      })
      .finally(() => {
        setLoading(false);
      });
  }, []);

  return (
    <div className="card">
      <h2 style={{ marginTop: 0 }}>
        Simulated Containment
      </h2>

      <p
        style={{
          color: "var(--muted)",
          fontSize: "0.9rem",
        }}
      >
        Displays suspicious source IPs for which XSentinel
        recommended containment. These entries are simulated;
        no real firewall rules are applied.
      </p>

      {loading ? (
        <p style={{ color: "var(--muted)" }}>
          Loading containment records...
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Source IP</th>
              <th>Reason</th>
              <th>Mode</th>
              <th>Created</th>
            </tr>
          </thead>

          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td>{item.ip}</td>

                <td>{item.reason}</td>

                <td>
                  {item.simulated
                    ? "Simulation"
                    : "Recorded"}
                </td>

                <td>{item.created_at}</td>
              </tr>
            ))}

            {items.length === 0 && (
              <tr>
                <td
                  colSpan={4}
                  style={{ color: "var(--muted)" }}
                >
                  No simulated containment records yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      )}
    </div>
  );
}