import type { StreamFlow } from "../types";

export type StreamHandler = (flow: StreamFlow) => void;

export type LiveStatusHandler = (
  status: Record<string, unknown>
) => void;


// =========================================================
// Held-out CICIDS2017 replay
// =========================================================

export function connectStream(
  onFlow: StreamHandler,
  onDone?: () => void,
  attackClass?: string,
  limit = 30
): WebSocket {
  const params = new URLSearchParams({
    limit: String(limit),
  });

  if (attackClass) {
    params.set("attack_class", attackClass);
  }

  const proto =
    window.location.protocol === "https:"
      ? "wss:"
      : "ws:";

  const ws = new WebSocket(
    `${proto}//${window.location.host}/ws/stream?${params}`
  );

  ws.onmessage = (ev) => {
    const data = JSON.parse(ev.data);

    if (data.type === "flow") {
      onFlow(data as StreamFlow);
    }

    if (data.type === "done") {
      onDone?.();
    }
  };

  return ws;
}


// =========================================================
// Genuine live network stream
// =========================================================

export function connectLiveStream(
  onFlow: StreamHandler,
  onStatus?: LiveStatusHandler,
  onError?: (error: unknown) => void
): WebSocket {
  const proto =
    window.location.protocol === "https:"
      ? "wss:"
      : "ws:";

  const ws = new WebSocket(
    `${proto}//${window.location.host}/ws/live`
  );

  ws.onmessage = (ev) => {
    try {
      const data = JSON.parse(ev.data);

      if (data.type === "flow") {
        onFlow(data as StreamFlow);
        return;
      }

      if (data.type === "status") {
        onStatus?.(data);
        return;
      }

      if (data.type === "error") {
        console.error(
          "XSentinel live stream error:",
          data
        );

        onError?.(data);
      }
    } catch (error) {
      console.error(
        "Failed to parse live WebSocket event:",
        error
      );

      onError?.(error);
    }
  };

  ws.onerror = (event) => {
    console.error(
      "Live WebSocket connection error:",
      event
    );

    onError?.(event);
  };

  return ws;
}