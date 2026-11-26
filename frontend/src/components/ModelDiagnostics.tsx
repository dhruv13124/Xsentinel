import { useEffect, useState } from "react";
import { api } from "../engine/api";
import type { MetricsPayload } from "../types";

interface OverallMetrics {
  accuracy?: number;
  precision_macro?: number;
  recall_macro?: number;
  f1_macro?: number;
}

interface TestMetrics {
  evaluation_type?: string;
  n_test?: number;
  n_features?: number;
  overall?: OverallMetrics;
}

interface SelectedModels {
  stage1?: string;
  stage2?: string;
  pipeline?: string;
  selection_split?: string;
  selection_metric?: string;
  validation_f1_macro?: number;
}

export default function ModelDiagnostics() {
  const [metrics, setMetrics] =
    useState<MetricsPayload | null>(null);

  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .metrics()
      .then((response) => {
        setMetrics(response as MetricsPayload);
      })
      .catch(() => {
        setMetrics(null);
      })
      .finally(() => {
        setLoading(false);
      });
  }, []);

  const test =
    metrics?.test as TestMetrics | undefined;

  const selected =
    metrics?.selected as SelectedModels | undefined;

  const overall = test?.overall;

  if (loading) {
    return (
      <div className="card">
        <h3 style={{ marginTop: 0 }}>
          Model Diagnostics
        </h3>

        <p style={{ color: "var(--muted)" }}>
          Loading model metrics...
        </p>
      </div>
    );
  }

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>
        Model Diagnostics
      </h3>

      {selected && (
        <>
          <p>
            Stage 1 model:{" "}
            <strong>
              {selected.stage1?.toUpperCase() ?? "—"}
            </strong>
          </p>

          <p>
            Stage 2 model:{" "}
            <strong>
              {selected.stage2?.toUpperCase() ?? "—"}
            </strong>
          </p>

          <p
            style={{
              color: "var(--muted)",
              fontSize: "0.9rem",
            }}
          >
            Model selection performed on the validation
            split using macro F1.
          </p>
        </>
      )}

      {overall ? (
        <>
          <hr
            style={{
              opacity: 0.15,
              margin: "1rem 0",
            }}
          />

          <p>
            <strong>
              End-to-End Sealed Test Performance
            </strong>
          </p>

          <p>
            Accuracy:{" "}
            <strong>
              {((overall.accuracy ?? 0) * 100).toFixed(2)}%
            </strong>
          </p>

          <p>
            Macro Precision:{" "}
            <strong>
              {(
                (overall.precision_macro ?? 0) * 100
              ).toFixed(2)}
              %
            </strong>
          </p>

          <p>
            Macro Recall:{" "}
            <strong>
              {(
                (overall.recall_macro ?? 0) * 100
              ).toFixed(2)}
              %
            </strong>
          </p>

          <p>
            Macro F1:{" "}
            <strong>
              {((overall.f1_macro ?? 0) * 100).toFixed(2)}%
            </strong>
          </p>

          <p>
            Test flows:{" "}
            <strong>
              {test?.n_test?.toLocaleString() ?? "—"}
            </strong>
          </p>

          <p>
            Selected features:{" "}
            <strong>{test?.n_features ?? "—"}</strong>
          </p>

          <p
            style={{
              color: "var(--muted)",
              fontSize: "0.9rem",
            }}
          >
            Final results are measured on the sealed
            CICIDS2017 test split using the complete
            two-stage pipeline.
          </p>
        </>
      ) : (
        <p style={{ color: "var(--muted)" }}>
          Sealed-test metrics are currently unavailable.
        </p>
      )}
    </div>
  );
}