export const SVG_NS = "http://www.w3.org/2000/svg";

/** @typedef {import("./types").Controls} Controls */

/**
 * @template {string} K
 * @param {K} id
 * @returns {K extends keyof Controls ? Controls[K] : HTMLElement}
 */
export function $(id) {
  const element = document.getElementById(id);
  if (!element) throw Error("Missing dashboard element " + id);
  return /** @type {K extends keyof Controls ? Controls[K] : HTMLElement} */ (element);
}

/**
 * @template {keyof HTMLElementTagNameMap} T
 * @param {T} tag
 * @param {string} cls
 * @param {string} value
 */
export function text(tag, cls, value) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = value;
  return n;
}

/**
 * @param {string} tag
 * @param {Record<string, string | number>} [attrs]
 */
export function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

/** @param {unknown} error */
export function failureMessage(error) {
  return error instanceof Error ? error.message : "The operation failed.";
}
