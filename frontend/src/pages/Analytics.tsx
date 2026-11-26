import { useEffect, useState } from "react";
import ModelDiagnostics from "../components/ModelDiagnostics";
import { api } from "../engine/api";

interface Metrics {
  selected?: {
    validation_f1_macro?: number;
    selection_split?: string;
    selection_metric?: string;
  };

  test?: {
    evaluation_type?: string;
    n_test?: number;
    n_features?: number;

    overall?: {
      accuracy?: number;
      precision_macro?: number;
      recall_macro?: number;
      f1_macro?: number;
    };

    stage1_binary?: {
      accuracy?: number;
      precision?: number;
      recall?: number;
      f1?: number;
    };

    stage2_oracle?: {
      n_malicious?: number;
      f1_macro?: number;
    };
  };
}

function percent(value?: number) {
  if (value === undefined || value === null) {
    return "—";
  }

  return `${(value * 100).toFixed(2)}%`;
}

export default function Analytics() {
  const [metrics, setMetrics] =
    useState<Metrics | null>(null);

  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .metrics()
      .then((response) => {
        setMetrics(response as Metrics);
      })
      .catch(() => {
        setMetrics(null);
      })
      .finally(() => {
        setLoading(false);
      });
  }, []);

  const test = metrics?.test;
  const stage1 = test?.stage1_binary;
  const stage2 = test?.stage2_oracle;
  const selected = metrics?.selected;

  return (
    <div
      className="grid"
      style={{ gap: "1rem" }}
    >
      <ModelDiagnostics />

      <div className="card">
        <h2 style={{ marginTop: 0 }}>
          Pipeline Evaluation
        </h2>

        {loading ? (
          <p style={{ color: "var(--muted)" }}>
            Loading evaluation results...
          </p>
        ) : metrics ? (
          <>
            <h3>Model Selection</h3>

            <p>
              Validation Macro F1:{" "}
              <strong>
                {percent(
                  selected?.validation_f1_macro
                )}
              </strong>
            </p>

            <p>
              Selection split:{" "}
              <strong>
                {selected?.selection_split ??
                  "validation"}
              </strong>
            </p>

            <p
              style={{
                color: "var(--muted)",
                fontSize: "0.9rem",
              }}
            >
              The final RF → RF pipeline was selected using
              validation macro F1. The sealed test set was
              not used for model selection.
            </p>

            <hr
              style={{
                opacity: 0.15,
                margin: "1rem 0",
              }}
            />

            <h3>Stage 1 — Binary Detection</h3>

            <p>
              Accuracy:{" "}
              <strong>
                {percent(stage1?.accuracy)}
              </strong>
            </p>

            <p>
              Precision:{" "}
              <strong>
                {percent(stage1?.precision)}
              </strong>
            </p>

            <p>
              Recall:{" "}
              <strong>
                {percent(stage1?.recall)}
              </strong>
            </p>

            <p>
              F1:{" "}
              <strong>
                {percent(stage1?.f1)}
              </strong>
            </p>

            <hr
              style={{
                opacity: 0.15,
                margin: "1rem 0",
              }}
            />

            <h3>
              Stage 2 — Oracle Diagnostic
            </h3>

            <p>
              Malicious test flows:{" "}
              <strong>
                {stage2?.n_malicious?.toLocaleString() ??
                  "—"}
              </strong>
            </p>

            <p>
              Macro F1:{" "}
              <strong>
                {percent(stage2?.f1_macro)}
              </strong>
            </p>

            <p
              style={{
                color: "var(--muted)",
                fontSize: "0.9rem",
              }}
            >
              This Stage-2 score is a diagnostic measured
              on known malicious test flows. It is not the
              final end-to-end XSentinel score.
            </p>

            <hr
              style={{
                opacity: 0.15,
                margin: "1rem 0",
              }}
            />

            <h3>Evaluation Notes</h3>

            <p
              style={{
                color: "var(--muted)",
                fontSize: "0.9rem",
              }}
            >
              The sealed test set contains{" "}
              <strong>
                {test?.n_test?.toLocaleString() ?? "—"}
              </strong>{" "}
              flows evaluated using{" "}
              <strong>{test?.n_features ?? "—"}</strong>{" "}
              selected features.
            </p>

            <p
              style={{
                color: "var(--muted)",
                fontSize: "0.9rem",
              }}
            >
              Some rare CICIDS2017 attack classes contain
              very few test examples, so their individual
              class metrics should be interpreted
              cautiously.
            </p>
          </>
        ) : (
          <p style={{ color: "var(--muted)" }}>
            Evaluation metrics are unavailable.
          </p>
        )}
      </div>
    </div>
  );
}