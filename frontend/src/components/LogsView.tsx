interface LogRow {
  flow_uid?: string | number;

  true_label?: string | null;

  // WebSocket/frontend naming
  predicted_label?: string;

  // Database/backend naming
  predicted_class?: string;

  risk_score?: number | null;
}

export default function LogsView({
  flows,
}: {
  flows: LogRow[];
}) {
  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>
        Recent detections log
      </h3>

      {flows.length === 0 ? (
        <p>No stored detections yet.</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>UID</th>
              <th>True</th>
              <th>Pred</th>
              <th>Risk</th>
            </tr>
          </thead>

          <tbody>
            {flows.slice(0, 8).map((flow, index) => {
              const prediction =
                flow.predicted_label ??
                flow.predicted_class ??
                "—";

              return (
                <tr
                  key={
                    flow.flow_uid !== undefined
                      ? String(flow.flow_uid)
                      : index
                  }
                >
                  <td>
                    {flow.flow_uid !== undefined
                      ? String(flow.flow_uid).slice(0, 8)
                      : "—"}
                  </td>

                  <td>
                    {flow.true_label ?? "—"}
                  </td>

                  <td>
                    {prediction}
                  </td>

                  <td>
                    {flow.risk_score !== null &&
                    flow.risk_score !== undefined
                      ? flow.risk_score.toFixed(1)
                      : "—"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}