interface ShapFeature {
  feature: string;
  value: number;
  shap_value: number;
  abs_shap: number;
  direction: string;
}

interface LimeFeature {
  condition: string;
  weight: number;
}

export interface StageExplanation {
  shap: ShapFeature[];
  lime: LimeFeature[];
}

export interface XAIExplanation {
  stage1?: StageExplanation | null;
  stage2?: StageExplanation | null;
}

interface Props {
  loading: boolean;
  explanation: XAIExplanation | null;
}

export default function ExplanationView({
  loading,
  explanation,
}: Props) {
  if (loading) {
    return (
      <div className="card">
        <h3>Explainability</h3>
        <p>Generating SHAP and LIME explanations...</p>
      </div>
    );
  }

  if (!explanation) {
    return (
      <div className="card">
        <h3>Explainability</h3>
        <p>
          Select a flow to generate local SHAP and LIME
          explanations.
        </p>
      </div>
    );
  }

  const renderStage = (
    title: string,
    stage?: StageExplanation | null
  ) => {
    if (!stage) {
      return null;
    }

    return (
      <div style={{ marginTop: "1rem" }}>
        <h4>{title}</h4>

        <div style={{ marginTop: "0.75rem" }}>
          <strong>SHAP — Top influential features</strong>

          {stage.shap.slice(0, 10).map((item, index) => (
            <div
              key={`${item.feature}-${index}`}
              style={{
                marginTop: "0.5rem",
                padding: "0.5rem",
                borderBottom:
                  "1px solid rgba(255,255,255,0.08)",
              }}
            >
              <div>
                <strong>{item.feature}</strong>
              </div>

              <div>
                Feature value:{" "}
                {Number(item.value).toLocaleString()}
              </div>

              <div>
                SHAP value:{" "}
                {item.shap_value.toFixed(4)}
              </div>

              <div>
                Direction:{" "}
                {item.direction === "supports_prediction"
                  ? "Supports prediction"
                  : item.direction}
              </div>
            </div>
          ))}
        </div>

        <div style={{ marginTop: "1rem" }}>
          <strong>LIME — Local conditions</strong>

          {stage.lime.slice(0, 10).map((item, index) => (
            <div
              key={`${item.condition}-${index}`}
              style={{
                marginTop: "0.5rem",
                padding: "0.5rem",
                borderBottom:
                  "1px solid rgba(255,255,255,0.08)",
              }}
            >
              <div>{item.condition}</div>

              <div>
                Weight: {item.weight.toFixed(4)}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  };

  return (
    <div className="card">
      <h3>Explainability — SHAP & LIME</h3>

      <p>
        Local feature influence for the selected flow.
        These values explain model influence, not causation.
      </p>

      {renderStage(
        "Stage 1 — Benign vs Malicious",
        explanation.stage1
      )}

      {renderStage(
        "Stage 2 — Attack Family",
        explanation.stage2
      )}
    </div>
  );
}