import { $, svgEl, text } from "./dom.js";

/** @param {number} seconds */
export function formatDuration(seconds) {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}

/** @param {number} bytes */
export function formatBytes(bytes) {
  const b = Math.max(0, Number(bytes) || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}

/**
 * Resolve a friendly per-tunnel label from overview reservations when available.
 * @param {Pick<import("./types").TelemetryTunnel, "requestId" | "protocol">} tunnel
 * @param {Map<string, import("./types").Reservation>} [reservationsById]
 */
export function resolveTunnelLabel(tunnel, reservationsById) {
  const reservation = reservationsById?.get(tunnel.requestId);
  if (reservation) {
    if (
      reservation.protocol === "http" &&
      typeof reservation.hostname === "string" &&
      reservation.hostname.trim() !== ""
    ) {
      return `HTTP · ${reservation.hostname}`;
    }
    if (
      (reservation.protocol === "tcp" || reservation.protocol === "udp") &&
      typeof reservation.port === "number" &&
      Number.isInteger(reservation.port) &&
      reservation.port > 0
    ) {
      return `${reservation.protocol.toUpperCase()} · ${reservation.port}`;
    }
  }
  return `${tunnel.protocol.toUpperCase()} · ${tunnel.requestId.slice(0, 12)}…`;
}

/** @param {import("./types").TelemetrySeriesBucket[]} series */
export function renderRequestChart(series) {
  const container = $("chart-requests");
  const svg = svgEl("svg", {
    class: "chart-svg",
    viewBox: "0 0 360 120",
    role: "img",
    "aria-label": series.length
      ? `Requests over the last ${series.length} recorded minutes, peak ${Math.max(1, ...series.map((b) => b.requests))} requests per minute.`
      : "Requests over the last 60 minutes: no requests recorded yet.",
  });
  for (const y of [20, 55, 90]) {
    svg.append(svgEl("line", { class: "chart-grid-line", x1: 8, y1: y, x2: 352, y2: y }));
  }
  if (!series.length) {
    const empty = svgEl("text", { class: "chart-empty", x: 180, y: 64, "text-anchor": "middle" });
    empty.textContent = "No requests recorded in the last 60 minutes";
    svg.append(empty);
    container.replaceChildren(svg);
    return;
  }
  const maxReq = Math.max(1, ...series.map((b) => b.requests));
  const width = 344;
  const step = width / series.length;
  const barW = Math.max(2, Math.min(10, step - 1.5));
  series.forEach((bucket, index) => {
    const x = (8 + index * step + Math.max(0, (step - barW) / 2)).toFixed(1);
    const h = Math.max(bucket.requests > 0 ? 3 : 0, Math.round((bucket.requests / maxReq) * 76));
    const y = 96 - h;
    const bar = svgEl("rect", { class: "chart-bar-req", x, y, width: barW.toFixed(1), height: h, rx: 1.5 });
    const title = svgEl("title");
    const errCount = (bucket.errors4xx || 0) + (bucket.errors5xx || 0);
    title.textContent = `${bucket.requests} req (${errCount} errors)`;
    bar.append(title);
    svg.append(bar);
    if (errCount > 0) {
      const eh = Math.max(2, Math.round((errCount / maxReq) * 76));
      svg.append(svgEl("rect", { class: "chart-bar-err", x, y: 96 - eh, width: barW.toFixed(1), height: eh, rx: 1 }));
    }
  });
  const axisLabel = svgEl("text", { class: "chart-label", x: 8, y: 112 });
  axisLabel.textContent = `Peak ${maxReq} req/min`;
  svg.append(axisLabel);
  container.replaceChildren(svg);
}

/** @param {import("./types").TelemetrySeriesBucket[]} series */
export function renderTrafficChart(series) {
  const container = $("chart-traffic");
  const totalBytes = series.reduce((sum, b) => sum + (b.bytesIn || 0) + (b.bytesOut || 0), 0);
  const svg = svgEl("svg", {
    class: "chart-svg",
    viewBox: "0 0 360 120",
    role: "img",
    "aria-label": totalBytes
      ? `Traffic volume over the last ${series.length} recorded minutes, total ${formatBytes(totalBytes)}.`
      : "Traffic volume over the last 60 minutes: no bytes recorded yet.",
  });
  for (const y of [20, 55, 90]) {
    svg.append(svgEl("line", { class: "chart-grid-line", x1: 8, y1: y, x2: 352, y2: y }));
  }
  if (!series.length || totalBytes === 0) {
    const empty = svgEl("text", { class: "chart-empty", x: 180, y: 64, "text-anchor": "middle" });
    empty.textContent = "No traffic bytes recorded in the last 60 minutes";
    svg.append(empty);
    container.replaceChildren(svg);
    return;
  }
  const maxB = Math.max(1, ...series.map((b) => Math.max(b.bytesIn || 0, b.bytesOut || 0)));
  const width = 344;
  const step = width / series.length;
  const subW = Math.max(1.5, Math.min(6, (step - 2) / 2));
  series.forEach((bucket, index) => {
    const x0 = 8 + index * step;
    const hIn = bucket.bytesIn > 0 ? Math.max(2, Math.round((bucket.bytesIn / maxB) * 76)) : 0;
    const hOut = bucket.bytesOut > 0 ? Math.max(2, Math.round((bucket.bytesOut / maxB) * 76)) : 0;
    if (hIn > 0) {
      svg.append(svgEl("rect", {
        class: "chart-bar-in",
        x: x0.toFixed(1),
        y: 96 - hIn,
        width: subW.toFixed(1),
        height: hIn,
        rx: 1,
      }));
    }
    if (hOut > 0) {
      svg.append(svgEl("rect", {
        class: "chart-bar-out",
        x: (x0 + subW + 0.5).toFixed(1),
        y: 96 - hOut,
        width: subW.toFixed(1),
        height: hOut,
        rx: 1,
      }));
    }
  });
  const axisLabel = svgEl("text", { class: "chart-label", x: 8, y: 112 });
  axisLabel.textContent = `Peak ${formatBytes(maxB)}/min (In / Out)`;
  svg.append(axisLabel);
  container.replaceChildren(svg);
}

/**
 * @param {"telemetry-tunnels" | "telemetry-devices"} containerId
 * @param {{label: string, detail: string, bytes: number}[]} rows
 * @param {string} emptyText
 */
export function renderBreakdownBars(containerId, rows, emptyText) {
  const container = $(containerId);
  container.replaceChildren();
  if (!rows.length) {
    container.append(text("p", "meta", emptyText));
    return;
  }
  const list = text("div", "breakdown-list", "");
  const maxBytes = Math.max(1, ...rows.map((r) => r.bytes));
  for (const item of rows.slice(0, 8)) {
    const row = text("div", "breakdown-row", "");
    const head = text("div", "breakdown-head", "");
    head.append(text("span", "", item.label), text("span", "meta", item.detail));
    const fillWidth = Math.max(item.bytes > 0 ? 4 : 0, Math.round((item.bytes / maxBytes) * 200));
    const svg = svgEl("svg", {
      class: "breakdown-bar-svg",
      viewBox: "0 0 200 8",
      role: "img",
      "aria-label": `${item.label}: ${item.detail}`,
    });
    svg.append(svgEl("rect", { class: "breakdown-bar-bg", x: 0, y: 0, width: 200, height: 8, rx: 4 }));
    if (fillWidth > 0) {
      svg.append(svgEl("rect", { class: "breakdown-bar-fill", x: 0, y: 0, width: fillWidth, height: 8, rx: 4 }));
    }
    row.append(head, svg);
    list.append(row);
  }
  container.append(list);
}

/**
 * @param {import("./types").TelemetrySnapshot} metrics
 * @param {{ enrollmentLabels?: Map<string, string>, reservationsById?: Map<string, import("./types").Reservation> }} [lookups]
 */
export function renderMetrics(metrics, lookups = {}) {
  const { enrollmentLabels = new Map(), reservationsById = new Map() } = lookups;
  $("kpi-uptime").textContent = formatDuration(metrics.uptimeSeconds);
  $("kpi-requests").textContent = `${metrics.requests.total.toLocaleString()} (${metrics.requests.perMinute.toFixed(1)}/min)`;
  $("kpi-connections").textContent =
    `HTTP ${metrics.connections.httpActive} · TCP ${metrics.connections.tcpActive} · UDP ${metrics.connections.udpAssociations} · Sessions ${metrics.connections.sessionsActive}`;
  $("kpi-latency").textContent =
    `${metrics.latencyMs.avg.toFixed(1)} / ${metrics.latencyMs.p50.toFixed(1)} / ${metrics.latencyMs.p95.toFixed(1)} ms`;
  $("kpi-status").textContent =
    `2xx ${metrics.requests.status.s2xx} · 4xx ${metrics.requests.status.s4xx} · 5xx ${metrics.requests.status.s5xx}`;
  $("kpi-traffic").textContent =
    `In ${formatBytes(metrics.traffic.bytesIn)} · Out ${formatBytes(metrics.traffic.bytesOut)}`;

  const series = Array.isArray(metrics.series) ? metrics.series : [];
  renderRequestChart(series);
  renderTrafficChart(series);

  const tunnelRows = (metrics.tunnels || []).map((t) => {
    const bytes = (t.bytesIn || 0) + (t.bytesOut || 0);
    return {
      label: resolveTunnelLabel(t, reservationsById),
      detail: `${t.requests} req · ${formatBytes(bytes)} · ${t.avgLatencyMs.toFixed(1)} ms`,
      bytes,
    };
  });
  renderBreakdownBars("telemetry-tunnels", tunnelRows, "No tunnel traffic recorded yet.");

  const deviceRows = (metrics.devices || []).map((d) => {
    const bytes = (d.bytesIn || 0) + (d.bytesOut || 0);
    const name = enrollmentLabels.get(d.enrollmentId) || d.enrollmentId.slice(0, 12) + "…";
    return {
      label: name,
      detail: `${d.requests} req · ${formatBytes(bytes)} · ${d.activeConnections} active`,
      bytes,
    };
  });
  renderBreakdownBars("telemetry-devices", deviceRows, "No device traffic recorded yet.");
}
