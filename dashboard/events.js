/**
 * @param {{
 *   url: string,
 *   onState: (payload: import("./types").SseStatePayload) => void,
 *   onExpired: () => void,
 *   onStatusChange?: (state: import("./types").SseConnectionState) => void,
 * }} options
 */
export function createEventStream({ url, onState, onExpired, onStatusChange }) {
  /** @type {EventSource | null} */
  let eventSource = null;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let reconnectTimer = null;
  let attempt = 0;
  let active = false;

  /** @param {import("./types").SseConnectionState} state */
  function notifyStatus(state) {
    onStatusChange?.(state);
  }

  /** @param {boolean} [clearTimer] */
  function disconnect(clearTimer = true) {
    if (clearTimer && reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
  }

  function scheduleReconnect() {
    if (!active || document.hidden || reconnectTimer !== null) return;
    if (typeof globalThis.EventSource !== "function") {
      notifyStatus("offline");
      return;
    }
    const base = Math.min(30000, 1000 * (2 ** Math.min(attempt, 5)));
    const jitter = Math.floor(Math.random() * 500);
    attempt = Math.min(attempt + 1, 5);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connect();
    }, base + jitter);
  }

  function connect() {
    if (!active) {
      notifyStatus("offline");
      return;
    }
    if (typeof globalThis.EventSource !== "function") {
      notifyStatus("offline");
      return;
    }
    if (document.hidden || eventSource) return;
    notifyStatus("reconnecting");
    const es = new globalThis.EventSource(url);
    eventSource = es;
    es.addEventListener("open", () => {
      if (eventSource !== es || !active) return;
      attempt = 0;
      notifyStatus("live");
    });
    /** @param {Event} event */
    const onStateEvent = (event) => {
      if (eventSource !== es || !active) return;
      attempt = 0;
      const message = /** @type {MessageEvent} */ (event);
      /** @type {import("./types").SseStatePayload} */
      let payload;
      try {
        payload = JSON.parse(String(message.data || "{}"));
      } catch {
        return;
      }
      notifyStatus("live");
      onState(payload);
    };
    es.addEventListener("snapshot", onStateEvent);
    es.addEventListener("update", onStateEvent);
    es.addEventListener("expired", () => {
      if (eventSource !== es) return;
      active = false;
      attempt = 0;
      disconnect(true);
      notifyStatus("offline");
      onExpired();
    });
    es.addEventListener("error", () => {
      if (eventSource !== es) return;
      disconnect(false);
      if (!active) {
        notifyStatus("offline");
        return;
      }
      notifyStatus("reconnecting");
      scheduleReconnect();
    });
  }

  function start() {
    active = true;
    attempt = 0;
    connect();
  }

  function stop() {
    active = false;
    attempt = 0;
    disconnect(true);
    notifyStatus("offline");
  }

  /** @returns {boolean} True when becoming visible while active. */
  function handleVisibilityChange() {
    if (document.hidden) {
      disconnect(true);
      return false;
    }
    if (!active) return false;
    attempt = 0;
    connect();
    return true;
  }

  return {
    start,
    stop,
    connect,
    disconnect,
    handleVisibilityChange,
  };
}
