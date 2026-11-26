import type { StreamFlow } from "../types";

export default function DetectionView({
  flow,
}: {
  flow: StreamFlow | null;
}) {
  if (!flow) {
    return (
      <div className="card">
        <h3 style={{ marginTop: 0 }}>Detection</h3>
        <p style={{ color: "var(--muted)" }}>
          Select a flow from the stream.
        </p>
      </div>
    );
  }

  const correct = flow.correct;

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>Detection</h3>

      <p>
        <strong>Flow UID:</strong> {String(flow.flow_uid)}
      </p>

      <p>
        <strong>True label:</strong> {flow.true_label}
      </p>

      <p>
        <strong>Prediction:</strong> {flow.predicted_label || "—"}{" "}
        {correct === true ? (
          <span className="badge ok">Correct</span>
        ) : correct === false ? (
          <span className="badge bad">Misclassified</span>
        ) : (
          <span className="badge">Not evaluated</span>
        )}
      </p>

      <p>
        <strong>Final confidence:</strong>{" "}
        {(flow.confidence * 100).toFixed(2)}%
      </p>
    </div>
  );
}