import { useEffect, useState } from "react";
import { api } from "../engine/api";
import type { Incident } from "../types";

interface IncidentsResponse {
  incidents: Incident[];
}

export default function Incidents() {
  const [items, setItems] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .incidents()
      .then((response) => {
        const data = response as IncidentsResponse;
        setItems(data.incidents ?? []);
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
        Security Incidents
      </h2>

      <p
        style={{
          color: "var(--muted)",
          fontSize: "0.9rem",
        }}
      >
        Malicious flows detected by XSentinel and recorded
        by the incident-response pipeline.
      </p>

      {loading ? (
        <p style={{ color: "var(--muted)" }}>
          Loading incidents...
        </p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Flow</th>
              <th>Attack</th>
              <th>Risk</th>
              <th>Status</th>
              <th>Created</th>
            </tr>
          </thead>

          <tbody>
            {items.map((incident) => (
              <tr key={incident.id}>
                <td>{incident.id}</td>

                <td>
                  {incident.flow_uid !== undefined &&
                  incident.flow_uid !== null
                    ? String(incident.flow_uid).slice(0, 10)
                    : "—"}
                </td>

                <td>
                  {incident.attack_type ?? "—"}
                </td>

                <td>
                  {incident.risk_score !== null &&
                  incident.risk_score !== undefined
                    ? Number(
                        incident.risk_score
                      ).toFixed(1)
                    : "—"}
                </td>

                <td>
                  {incident.status ?? "—"}
                </td>

                <td>
                  {incident.created_at ?? "—"}
                </td>
              </tr>
            ))}

            {items.length === 0 && (
              <tr>
                <td
                  colSpan={6}
                  style={{ color: "var(--muted)" }}
                >
                  No incidents logged yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      )}
    </div>
  );
}