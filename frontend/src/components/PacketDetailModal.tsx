import type { ReactNode } from "react";
import type { StreamFlow } from "../types";

interface Props {
  flow: StreamFlow | null;
  onClose: () => void;
}


// =========================================================
// Formatting helpers
// =========================================================

function protocolName(protocol?: number | null) {
  if (protocol === 6) return "TCP";
  if (protocol === 17) return "UDP";
  if (protocol === 1) return "ICMP";

  if (protocol === null || protocol === undefined) {
    return "—";
  }

  return String(protocol);
}


function formatPercent(value?: number | null) {
  if (value === null || value === undefined) {
    return "—";
  }

  return `${(value * 100).toFixed(2)}%`;
}


function formatDuration(value?: number | null) {
  if (value === null || value === undefined) {
    return "—";
  }

  if (value < 1) {
    return `${(value * 1000).toFixed(2)} ms`;
  }

  return `${value.toFixed(3)} s`;
}


function formatDate(value?: string | null) {
  if (!value) {
    return "—";
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleString();
}


function valueOrDash(
  value: string | number | null | undefined
) {
  if (value === null || value === undefined) {
    return "—";
  }

  return String(value);
}


function yesNo(
  value: boolean | null | undefined
) {
  if (value === null || value === undefined) {
    return "—";
  }

  return value ? "YES" : "NO";
}


function onOff(
  value: boolean | null | undefined
) {
  if (value === null || value === undefined) {
    return "—";
  }

  return value ? "ON" : "OFF";
}


// =========================================================
// Main component
// =========================================================

export default function PacketDetailModal({
  flow,
  onClose,
}: Props) {
  if (!flow) return null;

  const meta = flow.meta;

  const containment = flow.containment;

  const firewallPlan =
    containment?.firewall_plan;

  const simulatedBlock =
    containment?.simulated_block;

  const isLive =
    flow.traffic_source === "LIVE_NETWORK";

  const isMalicious =
    flow.predicted_label !== "Benign";

  const maliciousProbability =
    flow.p_malicious ??
    flow.stage1?.malicious_confidence;

  // Prefer the live containment object.
  // Fall back to response for replay/older events.
  const containmentRecommended =
    containment?.recommended ??
    flow.response?.containment_recommended;

  const containmentEligible =
    containment?.eligible;

  const firewallExecuted =
    containment?.firewall_executed ??
    firewallPlan?.executed ??
    false;

  const actuallyBlocked =
    containment?.blocked ??
    firewallPlan?.blocked ??
    false;

  const hasFirewallPlan =
    firewallPlan !== null &&
    firewallPlan !== undefined;

  const hasSimulationRecord =
    simulatedBlock !== null &&
    simulatedBlock !== undefined;

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        background: "rgba(0,0,0,0.65)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        zIndex: 50,
        padding: "1rem",
      }}
      onClick={onClose}
    >
      <div
        className="card"
        style={{
          width: "min(820px, 95vw)",
          maxHeight: "88vh",
          overflowY: "auto",
        }}
        onClick={(event) =>
          event.stopPropagation()
        }
      >
        {/* =================================================
            Header
        ================================================= */}

        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            gap: "1rem",
          }}
        >
          <div>
            <h2 style={{ margin: 0 }}>
              Flow Details
            </h2>

            <div
              style={{
                marginTop: "0.4rem",
                color: "var(--muted)",
              }}
            >
              {flow.flow_uid}
            </div>
          </div>

          <span
            className={
              isMalicious
                ? "badge bad"
                : "badge ok"
            }
          >
            {flow.predicted_label}
          </span>
        </div>


        {/* =================================================
            Network endpoints
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          Network
        </h3>

        <DetailGrid>
          <Detail
            label="Source"
            value={`${valueOrDash(
              meta.src_ip
            )}:${valueOrDash(
              meta.src_port
            )}`}
          />

          <Detail
            label="Destination"
            value={`${valueOrDash(
              meta.dst_ip
            )}:${valueOrDash(
              meta.dst_port
            )}`}
          />

          <Detail
            label="Protocol"
            value={protocolName(
              meta.protocol
            )}
          />

          <Detail
            label="Traffic source"
            value={
              isLive
                ? "LIVE NETWORK"
                : flow.traffic_source ??
                  "HELD-OUT REPLAY"
            }
          />
        </DetailGrid>


        {/* =================================================
            Endpoint identity
        ================================================= */}

        {isLive && (
          <>
            <h3
              style={{
                marginTop: "1.5rem",
              }}
            >
              Endpoint Identity
            </h3>

            <DetailGrid>
              <Detail
                label="Connection direction"
                value={
                  containment
                    ?.connection_direction ??
                  "—"
                }
              />

              <Detail
                label="Endpoint resolved"
                value={yesNo(
                  containment
                    ?.endpoint_resolved
                )}
              />

              <Detail
                label="Remote endpoint"
                value={valueOrDash(
                  containment
                    ?.source_ip
                )}
              />

              <Detail
                label="Containment target"
                value={valueOrDash(
                  containment
                    ?.target_ip
                )}
              />
            </DetailGrid>
          </>
        )}


        {/* =================================================
            ML detection
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          ML Detection
        </h3>

        <DetailGrid>
          <Detail
            label="Prediction"
            value={flow.predicted_label}
          />

          <Detail
            label="Prediction confidence"
            value={formatPercent(
              flow.confidence
            )}
          />

          <Detail
            label="Malicious confidence"
            value={formatPercent(
              maliciousProbability
            )}
          />

          <Detail
            label="Attack class confidence"
            value={
              flow.p_class !== null &&
              flow.p_class !== undefined
                ? formatPercent(
                    flow.p_class
                  )
                : "Not applicable"
            }
          />
        </DetailGrid>


        {/* =================================================
            Risk
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          Risk Assessment
        </h3>

        <DetailGrid>
          <Detail
            label="Risk score"
            value={
              flow.risk_score !== null &&
              flow.risk_score !== undefined
                ? flow.risk_score.toFixed(1)
                : "—"
            }
          />

          <Detail
            label="Risk level"
            value={
              flow.risk_level ?? "—"
            }
          />

          <Detail
            label="Attack severity"
            value={
              flow.risk
                ?.attack_severity !==
                undefined
                ? String(
                    flow.risk
                      .attack_severity
                  )
                : "—"
            }
          />

          <Detail
            label="Recommended action"
            value={
              flow.risk
                ?.recommended_action ??
              "—"
            }
          />
        </DetailGrid>


        {/* =================================================
            Flow statistics
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          Flow Statistics
        </h3>

        <DetailGrid>
          <Detail
            label="Forward packets"
            value={valueOrDash(
              meta.forward_packets
            )}
          />

          <Detail
            label="Backward packets"
            value={valueOrDash(
              meta.backward_packets
            )}
          />

          <Detail
            label="Total packets"
            value={valueOrDash(
              meta.total_packets
            )}
          />

          <Detail
            label="Duration"
            value={formatDuration(
              meta.duration_seconds
            )}
          />

          <Detail
            label="Completion reason"
            value={
              meta.completion_reason ??
              "—"
            }
          />

          <Detail
            label="Timestamp"
            value={
              meta.timestamp ?? "—"
            }
          />
        </DetailGrid>


        {/* =================================================
            Response policy
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          Response Policy
        </h3>

        <DetailGrid>
          <Detail
            label="Response mode"
            value={
              flow.response?.mode ??
              containment?.mode ??
              "—"
            }
          />

          <Detail
            label="Priority"
            value={
              flow.response?.priority ??
              "—"
            }
          />

          <Detail
            label="Response action"
            value={
              flow.response?.action ??
              "—"
            }
          />

          <Detail
            label="Containment recommended"
            value={yesNo(
              containmentRecommended
            )}
          />

          <Detail
            label="Response status"
            value={
              flow.response?.status ??
              "—"
            }
          />

          <Detail
            label="Safety eligible"
            value={yesNo(
              containmentEligible
            )}
          />
        </DetailGrid>


        {/* =================================================
            Containment safety
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          Containment Safety
        </h3>

        <DetailGrid>
          <Detail
            label="Safety eligible"
            value={yesNo(
              containment?.eligible
            )}
          />

          <Detail
            label="Connection direction"
            value={
              containment
                ?.connection_direction ??
              "—"
            }
          />

          <Detail
            label="Evaluated remote IP"
            value={valueOrDash(
              containment?.source_ip
            )}
          />

          <Detail
            label="Containment target"
            value={valueOrDash(
              containment?.target_ip
            )}
          />

          <Detail
            label="Network protection"
            value={onOff(
              containment
                ?.network_protection_enabled
            )}
          />

          <Detail
            label="Protected addresses"
            value={valueOrDash(
              containment
                ?.protected_ip_count
            )}
          />
        </DetailGrid>


        {/* Safety explanation */}

        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.9rem",
            border:
              "1px solid var(--border)",
            borderRadius: "10px",
          }}
        >
          <div
            style={{
              fontSize: "0.8rem",
              color: "var(--muted)",
              marginBottom: "0.3rem",
            }}
          >
            Safety decision
          </div>

          <div
            style={{
              fontWeight: 600,
              overflowWrap: "anywhere",
            }}
          >
            {containment?.reason ??
              "No containment safety decision available."}
          </div>
        </div>


        {/* =================================================
            Temporary containment simulation
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          Temporary Containment
        </h3>

        <DetailGrid>
          <Detail
            label="Containment mode"
            value={
              containment?.mode ??
              "—"
            }
          />

          <Detail
            label="Simulation record created"
            value={yesNo(
              containment
                ?.simulated_block_created
            )}
          />

          <Detail
            label="Duplicate request"
            value={yesNo(
              containment
                ?.simulated_block_duplicate
            )}
          />

          <Detail
            label="Simulation status"
            value={
              hasSimulationRecord
                ? simulatedBlock
                    ?.status ?? "—"
                : "No simulated block"
            }
          />

          <Detail
            label="Simulated IP"
            value={
              hasSimulationRecord
                ? valueOrDash(
                    simulatedBlock
                      ?.ip_address
                  )
                : "—"
            }
          />

          <Detail
            label="Simulation expires"
            value={
              hasSimulationRecord
                ? formatDate(
                    simulatedBlock
                      ?.expires_at
                  )
                : "—"
            }
          />
        </DetailGrid>


        {/* =================================================
            PF firewall
        ================================================= */}

        <h3 style={{ marginTop: "1.5rem" }}>
          macOS PF Firewall
        </h3>

        <DetailGrid>
          <Detail
            label="Adapter mode"
            value={
              containment
                ?.firewall_adapter_mode ??
              firewallPlan
                ?.adapter_mode ??
              "—"
            }
          />

          <Detail
            label="Master switch"
            value={onOff(
              containment
                ?.firewall_master_switch ??
              firewallPlan
                ?.master_switch_enabled
            )}
          />

          <Detail
            label="Execution allowed"
            value={yesNo(
              containment
                ?.firewall_execution_allowed ??
              firewallPlan
                ?.execution_allowed
            )}
          />

          <Detail
            label="Planned action"
            value={
              hasFirewallPlan
                ? firewallPlan
                    ?.action ?? "—"
                : "NONE"
            }
          />

          <Detail
            label="PF target"
            value={
              hasFirewallPlan
                ? valueOrDash(
                    firewallPlan
                      ?.target_ip
                  )
                : "—"
            }
          />

          <Detail
            label="PF table"
            value={
              hasFirewallPlan
                ? firewallPlan
                    ?.table_name ?? "—"
                : "—"
            }
          />

          <Detail
            label="PF anchor"
            value={
              hasFirewallPlan
                ? firewallPlan
                    ?.anchor_name ?? "—"
                : "—"
            }
          />

          <Detail
            label="Plan duration"
            value={
              hasFirewallPlan &&
              firewallPlan
                ?.duration_seconds !==
                undefined
                ? `${firewallPlan.duration_seconds} seconds`
                : "—"
            }
          />

          <Detail
            label="Firewall executed"
            value={yesNo(
              firewallExecuted
            )}
          />

          <Detail
            label="Actually blocked"
            value={yesNo(
              actuallyBlocked
            )}
          />
        </DetailGrid>


        {/* PF plan explanation */}

        {firewallPlan?.reason && (
          <div
            style={{
              marginTop: "0.75rem",
              padding: "0.9rem",
              border:
                "1px solid var(--border)",
              borderRadius: "10px",
            }}
          >
            <div
              style={{
                fontSize: "0.8rem",
                color: "var(--muted)",
                marginBottom: "0.3rem",
              }}
            >
              Firewall decision
            </div>

            <div
              style={{
                fontWeight: 600,
                overflowWrap: "anywhere",
              }}
            >
              {firewallPlan.reason}
            </div>
          </div>
        )}


        {/* =================================================
            Explicit enforcement warning
        ================================================= */}

        <div
          style={{
            marginTop: "1rem",
            padding: "0.9rem",
            border:
              "1px solid var(--border)",
            borderRadius: "10px",
            color: "var(--muted)",
            fontSize: "0.88rem",
            lineHeight: 1.5,
          }}
        >
          <strong>
            Enforcement status:
          </strong>{" "}
          XSentinel is currently operating
          in simulation / PF dry-run mode.
          Containment eligibility or a
          generated BLOCK plan does not
          mean that macOS blocked the IP.
          A real firewall block is confirmed
          only when firewall execution and
          blocked status are both true.
        </div>


        {/* =================================================
            Ground truth — replay only
        ================================================= */}

        {!isLive && (
          <>
            <h3
              style={{
                marginTop: "1.5rem",
              }}
            >
              Evaluation
            </h3>

            <DetailGrid>
              <Detail
                label="True label"
                value={
                  flow.true_label ??
                  "—"
                }
              />

              <Detail
                label="Evaluation result"
                value={
                  flow.correct === true
                    ? "Correct"
                    : flow.correct ===
                        false
                      ? "Misclassified"
                      : "—"
                }
              />
            </DetailGrid>
          </>
        )}


        {/* =================================================
            Policy explanation
        ================================================= */}

        {flow.response?.description && (
          <>
            <h3
              style={{
                marginTop: "1.5rem",
              }}
            >
              Policy Explanation
            </h3>

            <div
              style={{
                padding: "0.9rem",
                border:
                  "1px solid var(--border)",
                borderRadius: "10px",
                color: "var(--muted)",
                lineHeight: 1.5,
              }}
            >
              {
                flow.response
                  .description
              }
            </div>
          </>
        )}


        {/* =================================================
            Footer
        ================================================= */}

        <div
          style={{
            marginTop: "1.5rem",
            display: "flex",
            justifyContent: "flex-end",
          }}
        >
          <button
            className="secondary"
            onClick={onClose}
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}


// =========================================================
// Reusable detail grid
// =========================================================

function DetailGrid({
  children,
}: {
  children: ReactNode;
}) {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns:
          "repeat(2, minmax(0, 1fr))",
        gap: "0.75rem",
      }}
    >
      {children}
    </div>
  );
}


// =========================================================
// Reusable detail field
// =========================================================

function Detail({
  label,
  value,
}: {
  label: string;
  value: string;
}) {
  return (
    <div
      style={{
        padding: "0.8rem",
        border:
          "1px solid var(--border)",
        borderRadius: "10px",
      }}
    >
      <div
        style={{
          fontSize: "0.8rem",
          color: "var(--muted)",
          marginBottom: "0.3rem",
        }}
      >
        {label}
      </div>

      <div
        style={{
          fontWeight: 600,
          overflowWrap: "anywhere",
        }}
      >
        {value}
      </div>
    </div>
  );
}