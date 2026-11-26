import type { StreamFlow } from "../types";

interface Props {
  flows: StreamFlow[];
  onSelect: (f: StreamFlow) => void;
}

function protocolName(protocol?: number | null) {
  if (protocol === 6) return "TCP";
  if (protocol === 17) return "UDP";
  if (protocol === 1) return "ICMP";

  if (protocol === null || protocol === undefined) {
    return "—";
  }

  return String(protocol);
}

function shortIp(ip?: string | null) {
  if (!ip) return "—";
  return ip;
}

export default function LiveTrafficStream({
  flows,
  onSelect,
}: Props) {
  const isLive =
    flows.length > 0 &&
    flows[0].traffic_source === "LIVE_NETWORK";

  return (
    <div className="card">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: "1rem",
          marginBottom: "0.75rem",
        }}
      >
        <h3 style={{ margin: 0 }}>
          {isLive
            ? "Live network traffic"
            : "Traffic stream"}
        </h3>

        {isLive && (
          <span className="badge ok">
            LIVE
          </span>
        )}
      </div>

      <div
        style={{
          maxHeight: 360,
          overflow: "auto",
        }}
      >
        <table>
          <thead>
            {isLive ? (
              <tr>
                <th>UID</th>
                <th>Source</th>
                <th>Destination</th>
                <th>Proto</th>
                <th>Pred</th>
                <th>Confidence</th>
                <th>Risk</th>
              </tr>
            ) : (
              <tr>
                <th>UID</th>
                <th>True</th>
                <th>Pred</th>
                <th>Risk</th>
                <th>Status</th>
              </tr>
            )}
          </thead>

          <tbody>
            {flows.map((flow) => {
              const confidence =
                typeof flow.confidence === "number"
                  ? `${(flow.confidence * 100).toFixed(2)}%`
                  : "—";

              const risk =
                flow.risk_score !== null &&
                flow.risk_score !== undefined
                  ? Number(flow.risk_score).toFixed(1)
                  : "—";

              return (
                <tr
                  key={String(flow.flow_uid)}
                  style={{
                    cursor: "pointer",
                  }}
                  onClick={() => onSelect(flow)}
                >
                  <td>
                    {String(flow.flow_uid).slice(0, 8)}
                  </td>

                  {isLive ? (
                    <>
                      <td>
                        <div>
                          {shortIp(flow.meta?.src_ip)}
                        </div>

                        {flow.meta?.src_port !== null &&
                          flow.meta?.src_port !== undefined && (
                            <small
                              style={{
                                color: "var(--muted)",
                              }}
                            >
                              :{flow.meta.src_port}
                            </small>
                          )}
                      </td>

                      <td>
                        <div>
                          {shortIp(flow.meta?.dst_ip)}
                        </div>

                        {flow.meta?.dst_port !== null &&
                          flow.meta?.dst_port !== undefined && (
                            <small
                              style={{
                                color: "var(--muted)",
                              }}
                            >
                              :{flow.meta.dst_port}
                            </small>
                          )}
                      </td>

                      <td>
                        {protocolName(
                          flow.meta?.protocol
                        )}
                      </td>

                      <td>
                        <span
                          className={
                            flow.predicted_label === "Benign"
                              ? "badge ok"
                              : "badge bad"
                          }
                        >
                          {flow.predicted_label || "—"}
                        </span>
                      </td>

                      <td>{confidence}</td>

                      <td>{risk}</td>
                    </>
                  ) : (
                    <>
                      <td>
                        {flow.true_label ?? "—"}
                      </td>

                      <td>
                        {flow.predicted_label || "—"}
                      </td>

                      <td>{risk}</td>

                      <td>
                        {flow.correct === null ||
                        flow.correct === undefined ? (
                          "—"
                        ) : flow.correct ? (
                          <span className="badge ok">
                            Correct
                          </span>
                        ) : (
                          <span className="badge bad">
                            Misclassified
                          </span>
                        )}
                      </td>
                    </>
                  )}
                </tr>
              );
            })}

            {!flows.length && (
              <tr>
                <td
                  colSpan={7}
                  style={{
                    color: "var(--muted)",
                  }}
                >
                  Start held-out replay or live monitoring
                  to populate traffic.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}