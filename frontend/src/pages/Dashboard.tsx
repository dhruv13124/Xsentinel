import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import AttackSimulator from "../components/AttackSimulator";
import DetectionView from "../components/DetectionView";
import ExplanationView from "../components/ExplanationView";
import type { XAIExplanation } from "../components/ExplanationView";
import LiveTrafficStream from "../components/LiveTrafficStream";
import LogsView from "../components/LogsView";
import ModelDiagnostics from "../components/ModelDiagnostics";
import NotificationPanel from "../components/NotificationPanel";
import PacketDetailModal from "../components/PacketDetailModal";
import PipelineView from "../components/PipelineView";
import RiskView from "../components/RiskView";
import ThreatOverviewCards from "../components/ThreatOverviewCards";

import { api } from "../engine/api";

import {
  connectLiveStream,
  connectStream,
} from "../engine/ws";

import type { StreamFlow } from "../types";

type MonitoringMode =
  | "IDLE"
  | "HELD_OUT_REPLAY"
  | "LIVE_NETWORK";

export default function Dashboard() {
  const [flows, setFlows] = useState<StreamFlow[]>([]);

  const [selected, setSelected] =
    useState<StreamFlow | null>(null);

  const [modalFlow, setModalFlow] =
    useState<StreamFlow | null>(null);

  const [mode, setMode] =
    useState<MonitoringMode>("IDLE");

  const [liveStatus, setLiveStatus] =
    useState("Stopped");

  const [explainLoading, setExplainLoading] =
    useState(false);

  const [explanation, setExplanation] =
    useState<XAIExplanation | null>(null);

  const [dbFlows, setDbFlows] =
    useState<Record<string, unknown>[]>([]);

  const wsRef = useRef<WebSocket | null>(null);


  // ---------------------------------------------------------
  // Load recent stored detections
  // ---------------------------------------------------------

  const refreshLogs = useCallback(() => {
    api
      .recentFlows()
      .then((response) => {
        setDbFlows(
          response.flows as Record<string, unknown>[]
        );
      })
      .catch(() => {
        setDbFlows([]);
      });
  }, []);

  useEffect(() => {
    refreshLogs();
  }, [refreshLogs]);


  // ---------------------------------------------------------
  // Close WebSocket when dashboard unmounts
  // ---------------------------------------------------------

  useEffect(() => {
    return () => {
      wsRef.current?.close();
    };
  }, []);


  // ---------------------------------------------------------
  // Generate / load explanation
  //
  // LIVE:
  // explanation is already supplied by backend.
  //
  // HELD-OUT REPLAY / ATTACK SIMULATOR:
  // request SHAP/LIME explanation from /explain.
  // ---------------------------------------------------------

  useEffect(() => {
    if (!selected) {
      setExplanation(null);
      setExplainLoading(false);
      return;
    }

    const isLive =
      selected.traffic_source === "LIVE_NETWORK";

    if (isLive) {
      setExplainLoading(false);

      setExplanation(
        (selected.explanation ??
          null) as XAIExplanation | null
      );

      return;
    }

    setExplainLoading(true);
    setExplanation(null);

    api
      .explain(selected.features ?? {})
      .then((response) => {
        const data = response as {
          explanation?: XAIExplanation;
        };

        setExplanation(
          data.explanation ?? null
        );
      })
      .catch((error) => {
        console.error(
          "Failed to generate explanation:",
          error
        );

        setExplanation(null);
      })
      .finally(() => {
        setExplainLoading(false);
      });
  }, [selected]);


  // ---------------------------------------------------------
  // Dashboard statistics
  // ---------------------------------------------------------

  const stats = useMemo(() => {
    const total = flows.length;

    const malicious = flows.filter(
      (flow) =>
        flow.predicted_label !== "Benign"
    ).length;

    const misclassified = flows.filter(
      (flow) =>
        flow.correct === false
    ).length;

    const scoredFlows = flows.filter(
      (flow) =>
        flow.risk_score !== null &&
        flow.risk_score !== undefined
    );

    const avgRisk =
      scoredFlows.length > 0
        ? scoredFlows.reduce(
            (sum, flow) =>
              sum + (flow.risk_score ?? 0),
            0
          ) / scoredFlows.length
        : 0;

    return {
      total,
      malicious,
      misclassified,
      avgRisk,
    };
  }, [flows]);


  // ---------------------------------------------------------
  // Reset dashboard display
  // ---------------------------------------------------------

  function resetDisplay() {
    setFlows([]);
    setSelected(null);
    setModalFlow(null);
    setExplanation(null);
  }


  // ---------------------------------------------------------
  // Handle Attack Simulator result
  // ---------------------------------------------------------

  function handleSimulatedFlow(
    result?: Record<string, unknown>
  ) {
    if (!result) {
      refreshLogs();
      return;
    }

    // Stop currently displayed WebSocket stream.
    wsRef.current?.close();
    wsRef.current = null;


    // -------------------------------------------------------
    // Extract nested objects
    // -------------------------------------------------------

    const detection =
      (result.detection ?? {}) as Record<
        string,
        unknown
      >;

    const rawMeta =
      (result.meta ?? {}) as Record<
        string,
        unknown
      >;

    const risk =
      (detection.risk ?? {}) as NonNullable<
        StreamFlow["risk"]
      >;

    const response =
      (detection.response ?? {}) as NonNullable<
        StreamFlow["response"]
      >;


    // -------------------------------------------------------
    // Prediction
    // -------------------------------------------------------

    const predictedLabel =
      String(
        detection.predicted_class ??
          result.predicted_label ??
          "Unknown"
      );

    const trueLabel =
      result.true_label !== null &&
      result.true_label !== undefined
        ? String(result.true_label)
        : null;


    // -------------------------------------------------------
    // Confidence
    // -------------------------------------------------------

    const pMalicious =
      typeof detection.p_malicious === "number"
        ? detection.p_malicious
        : undefined;

    const pClass =
      typeof detection.p_class === "number"
        ? detection.p_class
        : null;

    const confidence =
      typeof detection.confidence === "number"
        ? detection.confidence
        : predictedLabel === "Benign"
          ? 1 - (pMalicious ?? 0)
          : (pClass ?? pMalicious ?? 0);


    // -------------------------------------------------------
    // Risk
    // -------------------------------------------------------

    const riskScore =
      typeof detection.risk_score === "number"
        ? detection.risk_score
        : null;

    const riskLevel =
      typeof detection.risk_level === "string"
        ? detection.risk_level
        : null;

    const correct =
      typeof detection.correct === "boolean"
        ? detection.correct
        : null;


    // -------------------------------------------------------
    // Metadata
    // -------------------------------------------------------

    const protocol =
      typeof rawMeta.protocol === "number"
        ? rawMeta.protocol
        : 0;

    const srcPort =
      typeof rawMeta.src_port === "number"
        ? rawMeta.src_port
        : 0;

    const dstPort =
      typeof rawMeta.dst_port === "number"
        ? rawMeta.dst_port
        : 0;


    // -------------------------------------------------------
    // FIX: validate flow_uid before assigning to FlowMeta
    // -------------------------------------------------------

    const metaFlowUid =
      typeof result.flow_uid === "string" ||
      typeof result.flow_uid === "number"
        ? result.flow_uid
        : typeof rawMeta.flow_uid === "string" ||
            typeof rawMeta.flow_uid === "number"
          ? rawMeta.flow_uid
          : undefined;


    // -------------------------------------------------------
    // FIX: validate flow_id_orig
    // -------------------------------------------------------

    const metaFlowIdOrig =
      typeof rawMeta.flow_id_orig === "string" ||
      typeof rawMeta.flow_id_orig === "number"
        ? rawMeta.flow_id_orig
        : null;


    // -------------------------------------------------------
    // Construct metadata
    // -------------------------------------------------------

    const meta = {
      flow_uid: metaFlowUid,

      flow_id_orig: metaFlowIdOrig,

      src_ip:
        typeof rawMeta.src_ip === "string"
          ? rawMeta.src_ip
          : null,

      dst_ip:
        typeof rawMeta.dst_ip === "string"
          ? rawMeta.dst_ip
          : null,

      src_port: srcPort,

      dst_port: dstPort,

      protocol: protocol,

      timestamp:
        typeof rawMeta.timestamp === "string"
          ? rawMeta.timestamp
          : "",
    };


    // -------------------------------------------------------
    // Main flow UID
    // -------------------------------------------------------

    const flowUid =
      typeof result.flow_uid === "string" ||
      typeof result.flow_uid === "number"
        ? result.flow_uid
        : `sim-${Date.now()}`;


    // -------------------------------------------------------
    // Features
    // -------------------------------------------------------

    const features =
      (result.features ?? {}) as Record<
        string,
        number
      >;


    // -------------------------------------------------------
    // Convert simulator result into StreamFlow
    // -------------------------------------------------------

    const simulatedFlow: StreamFlow = {
      type: "flow",

      traffic_source: "HELD_OUT_REPLAY",

      flow_uid: flowUid,

      true_label: trueLabel,

      predicted_label: predictedLabel,

      correct: correct,

      confidence: confidence,

      p_malicious: pMalicious,

      p_class: pClass,


      // -----------------------------------------------------
      // Stage 1
      // -----------------------------------------------------

      stage1: {
        label:
          predictedLabel === "Benign"
            ? "Benign"
            : "Malicious",

        class_id:
          predictedLabel === "Benign"
            ? 0
            : 1,

        malicious_confidence:
          pMalicious ?? 0,
      },


      // -----------------------------------------------------
      // Stage 2
      // -----------------------------------------------------

      stage2:
        predictedLabel !== "Benign"
          ? {
              label: predictedLabel,

              // /simulate currently does not return the
              // numeric Stage-2 class ID.
              class_id: -1,

              confidence:
                pClass ?? confidence,
            }
          : null,


      // -----------------------------------------------------
      // Risk
      // -----------------------------------------------------

      risk_score: riskScore,

      risk_level: riskLevel,

      risk: risk,


      // -----------------------------------------------------
      // Response
      // -----------------------------------------------------

      response: response,


      // -----------------------------------------------------
      // ML features
      // -----------------------------------------------------

      features: features,


      // -----------------------------------------------------
      // Metadata
      // -----------------------------------------------------

      meta: meta,


      // -----------------------------------------------------
      // Containment
      //
      // Simulator remains simulation-only.
      // -----------------------------------------------------

      containment: {
        mode:
          typeof response.mode === "string"
            ? response.mode
            : "SIMULATION",

        blocking_enabled: false,
      },
    };


    // -------------------------------------------------------
    // Update dashboard
    // -------------------------------------------------------

    setFlows([simulatedFlow]);

    // Automatically select the flow.
    // This triggers SHAP/LIME generation.
    setSelected(simulatedFlow);

    // Do not automatically open modal.
    setModalFlow(null);

    setMode("HELD_OUT_REPLAY");

    setLiveStatus("Stopped");

    refreshLogs();
  }


  // ---------------------------------------------------------
  // Start held-out CICIDS2017 replay
  // ---------------------------------------------------------

  function startReplay() {
    wsRef.current?.close();

    resetDisplay();

    setMode("HELD_OUT_REPLAY");
    setLiveStatus("Stopped");

    wsRef.current = connectStream(
      (flow) => {
        setFlows((previous) =>
          [flow, ...previous].slice(0, 100)
        );
      },

      () => {
        refreshLogs();
      },

      undefined,

      25
    );
  }


  // ---------------------------------------------------------
  // Start genuine live monitoring
  // ---------------------------------------------------------

  async function startLiveMonitoring() {
    wsRef.current?.close();

    resetDisplay();

    setMode("LIVE_NETWORK");
    setLiveStatus("Starting...");

    try {
      const response = await fetch(
        "/api/live/start",
        {
          method: "POST",
        }
      );

      if (!response.ok) {
        throw new Error(
          `Live start failed: HTTP ${response.status}`
        );
      }

      const status = await response.json();

      if (!status.running) {
        throw new Error(
          "Backend did not enter live monitoring mode."
        );
      }

      setLiveStatus("Running");

      wsRef.current = connectLiveStream(
        (flow) => {
          setFlows((previous) =>
            [flow, ...previous].slice(0, 100)
          );
        },

        (statusEvent) => {
          if (statusEvent.running === true) {
            setLiveStatus("Running");
          } else {
            setLiveStatus("Stopped");
          }
        },

        (error) => {
          console.error(
            "Live monitoring error:",
            error
          );

          setLiveStatus("Error");
        }
      );
    } catch (error) {
      console.error(
        "Unable to start live monitoring:",
        error
      );

      setMode("IDLE");
      setLiveStatus("Error");
    }
  }


  // ---------------------------------------------------------
  // Stop monitoring
  // ---------------------------------------------------------

  async function stopMonitoring() {
    wsRef.current?.close();
    wsRef.current = null;

    if (mode === "LIVE_NETWORK") {
      try {
        await fetch(
          "/api/live/stop",
          {
            method: "POST",
          }
        );
      } catch (error) {
        console.error(
          "Unable to stop live monitoring:",
          error
        );
      }
    }

    setMode("IDLE");
    setLiveStatus("Stopped");
  }


  // ---------------------------------------------------------
  // Dashboard UI
  // ---------------------------------------------------------

  return (
    <>
      <ThreatOverviewCards {...stats} />

      <div
        className="grid grid-2"
        style={{ marginTop: "1rem" }}
      >
        {/* LEFT SIDE */}

        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "1rem",
          }}
        >
          {/* Monitoring controls */}

          <div className="card">
            <div
              style={{
                display: "flex",
                gap: "0.5rem",
                flexWrap: "wrap",
                alignItems: "center",
              }}
            >
              <button
                onClick={startReplay}
                disabled={
                  mode === "HELD_OUT_REPLAY"
                }
              >
                Start held-out replay
              </button>

              <button
                onClick={startLiveMonitoring}
                disabled={
                  mode === "LIVE_NETWORK"
                }
              >
                Start live monitoring
              </button>

              <button
                className="secondary"
                onClick={stopMonitoring}
                disabled={mode === "IDLE"}
              >
                Stop
              </button>
            </div>

            <div
              style={{
                marginTop: "0.75rem",
                fontSize: "0.9rem",
                opacity: 0.8,
              }}
            >
              {mode === "IDLE" && (
                <span>
                  Monitoring source: Stopped
                </span>
              )}

              {mode === "HELD_OUT_REPLAY" && (
                <span>
                  Monitoring source:{" "}
                  HELD-OUT CICIDS2017 REPLAY
                </span>
              )}

              {mode === "LIVE_NETWORK" && (
                <span>
                  Monitoring source:{" "}
                  LIVE NETWORK (en0)
                  {" | "}
                  Status: {liveStatus}
                  {" | "}
                  Firewall blocking: OFF
                </span>
              )}
            </div>
          </div>


          {/* Traffic */}

          <LiveTrafficStream
            flows={flows}
            onSelect={(flow) => {
              setSelected(flow);
              setModalFlow(flow);
            }}
          />


          {/* Stored detection history */}

          <LogsView
            flows={
              dbFlows as unknown as StreamFlow[]
            }
          />
        </div>


        {/* RIGHT SIDE */}

        <div
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "1rem",
          }}
        >
          <DetectionView flow={selected} />

          <RiskView flow={selected} />

          <ExplanationView
            loading={explainLoading}
            explanation={explanation}
          />

          <PipelineView />

          <ModelDiagnostics />


          {/* Attack Simulator */}

          <AttackSimulator
            onSimulated={handleSimulatedFlow}
          />


          <NotificationPanel />
        </div>
      </div>


      {/* Flow details modal */}

      <PacketDetailModal
        flow={modalFlow}
        onClose={() => {
          setModalFlow(null);
        }}
      />
    </>
  );
}