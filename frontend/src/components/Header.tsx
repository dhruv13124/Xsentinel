import { useEffect, useState } from "react";
import { api } from "../engine/api";

export default function Header() {
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    api.health().then((h) => setLoaded(h.models_loaded)).catch(() => setLoaded(false));
  }, []);

  return (
    <header style={{ display: "flex", justifyContent: "space-between", marginBottom: "1rem" }}>
      <div>
        <h1 style={{ margin: 0, fontSize: "1.5rem" }}>XSentinel</h1>
        <p style={{ margin: 0, color: "var(--muted)" }}>
          Two-stage IDS · CICIDS2017 pipeline · live held-out replay
        </p>
      </div>
      <div className="badge" style={{ alignSelf: "center" }}>
        Models {loaded ? "ready" : "pending"}
      </div>
    </header>
  );
}
