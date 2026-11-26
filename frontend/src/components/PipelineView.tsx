export default function PipelineView() {
  const steps = [
    "40 selected CICIDS2017 flow features",
    "Stage 1 Random Forest: Benign vs Malicious",
    "Stage 2 Random Forest: Attack-family classification",
    "SHAP / LIME local explainability on demand",
    "Dynamic risk scoring (0–100)",
    "Simulated response and containment recommendation",
  ];

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>XSentinel Runtime Pipeline</h3>

      <ol
        style={{
          margin: 0,
          paddingLeft: "1.1rem",
          color: "var(--muted)",
        }}
      >
        {steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
    </div>
  );
}