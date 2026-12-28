import { $, failureMessage, text } from "./dom.js";

const ACTIVITY_LIMIT = 25;

/**
 * @param {{ request: import("./types").RequestFn }} options
 */
export function createActivityController({ request }) {
  let generation = 0;
  let offset = 0;
  let loaded = false;
  /** @type {ReturnType<typeof setTimeout> | null} */
  let searchTimer = null;

  async function loadActivity() {
    const q = $("activity-search").value.trim();
    const actor = $("activity-actor").value;
    if (q && !/^[a-zA-Z0-9._:-]{1,64}$/.test(q)) {
      $("activity-status").textContent = "Use letters, numbers, ., _, :, or - (up to 64 characters).";
      return;
    }
    $("activity-status").textContent = "";
    const current = ++generation;
    const params = [
      `limit=${ACTIVITY_LIMIT}`,
      `offset=${offset}`,
      ...(actor ? [`actor=${encodeURIComponent(actor)}`] : []),
      ...(q ? [`q=${encodeURIComponent(q)}`] : []),
    ].join("&");
    try {
      /** @type {import("./types").ActivityPage} */
      const page = await request(`/owner/activity?${params}`);
      if (current !== generation) return;
      loaded = true;
      const host = $("activity");
      host.replaceChildren();
      if (!page.items.length) {
        host.append(text("div", "empty", "No matching activity records."));
      } else {
        for (const item of page.items) {
          const row = text("article", "device", "");
          const main = text("div", "device-main", "");
          main.append(
            text("strong", "", item.event),
            text("div", "meta", `${item.enrollmentId} · rev ${item.revision}`),
          );
          row.append(
            main,
            text("span", "tag", item.actor),
            text("time", "meta", new Date(item.at * 1000).toLocaleString()),
          );
          host.append(row);
        }
      }
      const start = page.items.length ? page.offset + 1 : 0;
      const end = page.offset + page.items.length;
      $("activity-range").textContent = page.items.length
        ? `Showing ${start}-${end} of ${page.total}`
        : `Showing 0 of ${page.total}`;
      $("activity-prev").disabled = page.offset <= 0;
      $("activity-next").disabled = page.offset + page.items.length >= page.total;
    } catch (e) {
      if (current !== generation) return;
      $("activity-status").textContent = failureMessage(e) || "Could not load activity.";
    }
  }

  /** @param {import("./types").OverviewResponse["events"]} events */
  function renderOverviewEvents(events) {
    if (loaded || $("activity-section").open) return;
    const host = $("activity");
    host.replaceChildren();
    for (const item of events) {
      const row = text("article", "device", "");
      row.append(
        text(
          "span",
          "device-main",
          item.action ? item.event + " · " + item.action : item.event,
        ),
        text("time", "meta", new Date(item.at * 1000).toLocaleString()),
      );
      host.append(row);
    }
  }

  function reset() {
    if (searchTimer !== null) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    generation++;
    offset = 0;
    loaded = false;
    $("activity-section").open = false;
    $("activity-search").value = "";
    $("activity-actor").value = "";
    $("activity-range").textContent = "Showing 0 of 0";
    $("activity-status").textContent = "";
    $("activity-prev").disabled = true;
    $("activity-next").disabled = true;
    $("activity").replaceChildren();
  }

  function bind() {
    $("activity-section").addEventListener("toggle", () => {
      if ($("activity-section").open) void loadActivity();
    });
    $("activity-search").addEventListener("input", () => {
      if (searchTimer !== null) clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        searchTimer = null;
        offset = 0;
        void loadActivity();
      }, 250);
    });
    $("activity-actor").addEventListener("change", () => {
      offset = 0;
      void loadActivity();
    });
    $("activity-prev").addEventListener("click", () => {
      offset = Math.max(0, offset - ACTIVITY_LIMIT);
      void loadActivity();
    });
    $("activity-next").addEventListener("click", () => {
      offset += ACTIVITY_LIMIT;
      void loadActivity();
    });
  }

  return {
    bind,
    loadActivity,
    renderOverviewEvents,
    reset,
  };
}
