import type { StreamFlow } from "../types";

export default function RiskView({
  flow,
}: {
  flow: StreamFlow | null;
}) {
  if (!flow) {
    return (
      <div className="card">
        <h3 style={{ marginTop: 0 }}>Risk Assessment</h3>

        <p style={{ color: "var(--muted)" }}>
          Malicious risk = 30% Stage-1 confidence + 30% Stage-2
          confidence + 40% attack severity.
        </p>

        <p style={{ color: "var(--muted)", marginBottom: 0 }}>
          Benign flows receive a risk score of 0 (LOW).
        </p>
      </div>
    );
  }

  const score = flow.risk_score ?? 0;
  const level = flow.risk_level ?? "LOW";

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>Risk Assessment</h3>

      <p style={{ fontSize: "2rem", margin: "0.25rem 0" }}>
        {Number(score).toFixed(1)}
        <span
          style={{
            fontSize: "1rem",
            color: "var(--muted)",
          }}
        >
          {" "}
          / 100
        </span>
      </p>

      <p>
        Risk level: <strong>{level}</strong>
      </p>

      {flow.predicted_label === "Benign" ? (
        <p style={{ color: "var(--muted)", marginBottom: 0 }}>
          Benign traffic — Stage 2 is skipped and risk is set to 0.
        </p>
      ) : (
        <p style={{ color: "var(--muted)", marginBottom: 0 }}>
          Risk combines Stage-1 detection confidence, Stage-2 attack
          classification confidence, and attack severity using
          30% / 30% / 40% weights.
        </p>
      )}
    </div>
  );
}