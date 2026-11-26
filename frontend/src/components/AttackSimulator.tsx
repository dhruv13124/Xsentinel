import { useEffect, useState } from "react";
import { api } from "../engine/api";

interface Props {
  onSimulated: (
    result?: Record<string, unknown>
  ) => void;
}

interface ClassesResponse {
  classes: string[];
}

interface SimulationResponse {
  simulated: number;
  results: Record<string, unknown>[];
}

export default function AttackSimulator({
  onSimulated,
}: Props) {
  const [classes, setClasses] = useState<string[]>([]);
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  // ---------------------------------------------------------
  // Load available CICIDS2017 classes
  // ---------------------------------------------------------

  useEffect(() => {
    api
      .simulateClasses()
      .then((response) => {
        const data = response as ClassesResponse;

        setClasses(data.classes ?? []);
      })
      .catch((error) => {
        console.error(
          "Failed to load simulation classes:",
          error
        );

        setClasses([]);
      });
  }, []);

  // ---------------------------------------------------------
  // Replay one held-out CICIDS2017 flow
  // ---------------------------------------------------------

  async function run() {
    setBusy(true);
    setMessage("");

    try {
      const response = (await api.simulate({
        attack_class: selected || undefined,

        // One flow is easier to inspect and explain
        // interactively in the dashboard.
        limit: 1,
      })) as SimulationResponse;

      const result =
        response.results?.[0];

      if (!result) {
        setMessage(
          "No held-out flow was returned."
        );

        return;
      }

      setMessage(
        selected
          ? `${selected} held-out flow processed successfully.`
          : "Held-out flow processed successfully."
      );

      // Send the actual simulation result to Dashboard.
      // Dashboard will convert it into StreamFlow format
      // and select it for Detection / Risk / XAI views.
      onSimulated(result);
    } catch (error) {
      console.error(
        "Simulation failed:",
        error
      );

      setMessage(
        "Replay failed. Check the backend terminal."
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>
        Attack Simulator
      </h3>

      <p
        style={{
          color: "var(--muted)",
          fontSize: "0.9rem",
        }}
      >
        Replays one real held-out CICIDS2017 test flow
        through the deployed two-stage detection pipeline.
        No retraining or real network attack is performed.
      </p>

      <select
        value={selected}
        onChange={(event) => {
          setSelected(event.target.value);
          setMessage("");
        }}
        disabled={busy}
        style={{
          width: "100%",
          marginBottom: "0.5rem",
          padding: "0.4rem",
        }}
      >
        <option value="">
          All classes
        </option>

        {classes.map((attackClass) => (
          <option
            key={attackClass}
            value={attackClass}
          >
            {attackClass}
          </option>
        ))}
      </select>

      <button
        onClick={run}
        disabled={busy}
      >
        {busy
          ? "Processing..."
          : "Replay held-out flow"}
      </button>

      {message && (
        <p
          style={{
            marginTop: "0.75rem",
            color: "var(--muted)",
            fontSize: "0.9rem",
          }}
        >
          {message}
        </p>
      )}
    </div>
  );
}