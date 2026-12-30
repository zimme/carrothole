// Carrothole pull-based GitOps reconciler for Bunny Edge Scripting.
// Receives signed GitHub tag/release webhooks, fetches carrothole.json at the exact
// tag, validates all security invariants, and converges the pinned Bunny resources.
//
// Plain environment variables:
//   CARROTHOLE_REPO        (owner/repo)
//   CARROTHOLE_TAG_PREFIX  (optional custom prefix; defaults to CalVer or SemVer tags)
//   CARROTHOLE_APP_ID      (Magic Containers app ID)
//   CARROTHOLE_MGMT_PZ_ID  (management Pull Zone ID)
//   CARROTHOLE_APP_PZ_ID   (application Pull Zone ID)
//   CARROTHOLE_DNS_ZONE_ID (optional Bunny DNS zone ID)
//
// Encrypted write-only secrets:
//   BUNNY_API_KEY          (resource-pinned scoped Bunny API key)
//   GITHUB_WEBHOOK_SECRET  (HMAC-SHA256 webhook secret)
//   GITHUB_READ_TOKEN      (optional fine-grained contents:read PAT for private repos)

import * as BunnySDK from "@bunny.net/edgescript-sdk";
import process from "node:process";

const BUNNY_API = "https://api.bunny.net";
const DNS_TYPE_CNAME = 2;
const DNS_TYPE_PZ = 7;
const DNS_TTL = 60;
const TLS_ISSUANCE_TIMEOUT_MS = 4000;
const MAX_WEBHOOK_BYTES = 1024 * 1024;
const MAX_API_RESPONSE_BYTES = 1024 * 1024;
const MAX_MANIFEST_BYTES = 128 * 1024;
const BUNNY_SUBREQUEST_LIMIT = 50;
const RESERVED_WORKER_LABELS = new Set(["carrothole", "quic", "www", "mail"]);
const SHA40_RE = /^[0-9a-f]{40}$/;
const ZERO_SHA = "0".repeat(40);
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REDACT_TOKEN_RE = /\b(?:bnyscpd_|github_pat_|ghp_|gho_|ghs_|ghu_|ghr_)[A-Za-z0-9_-]{8,}\b/g;

export class SubrequestBudgetExhaustedError extends Error {
  constructor(message = "Bunny Edge Script subrequest budget exhausted.") {
    super(message);
    this.name = "SubrequestBudgetExhaustedError";
  }
}

export class PayloadTooLargeError extends Error {
  constructor(message) {
    super(message);
    this.name = "PayloadTooLargeError";
  }
}

export class SubrequestBudget {
  #used = 0;
  #limit;

  constructor(limit = BUNNY_SUBREQUEST_LIMIT) {
    if (!Number.isSafeInteger(limit) || limit < 1) {
      throw new Error("Subrequest budget limit must be a positive integer.");
    }
    this.#limit = limit;
  }

  get used() {
    return this.#used;
  }

  get remaining() {
    return this.#limit - this.#used;
  }

  consume(count = 1) {
    if (!Number.isSafeInteger(count) || count < 1) {
      throw new Error("Subrequest consume count must be a positive integer.");
    }
    if (this.remaining < count) {
      throw new SubrequestBudgetExhaustedError();
    }
    this.#used += count;
  }
}

export function redactSecrets(input, extraSecrets = []) {
  let out = String(input ?? "").replaceAll(REDACT_TOKEN_RE, "[REDACTED]");
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6) {
      out = out.replaceAll(secret, "[REDACTED]");
    }
  }
  if (out.length > 300) {
    out = `${out.slice(0, 300)}...`;
  }
  return out;
}

// Isolate-local delivery anti-replay cache (bounded in-memory V8 Map per Edge Script isolate).
// Across cold starts, isolate restarts, or multi-PoP routing, a signed GitHub delivery can be
// accepted more than once by a different isolate. Residual impact is bounded because every
// webhook is authenticated with HMAC-SHA256 before recording, manifests are fetched strictly
// by immutable 40-hex commit SHA, and reconcile() is idempotent. Older tag commits remain
// accepted so tag-based Day-1+ rollbacks work without an external shared store.
export class SeenDeliveries {
  constructor({ maxEntries = 512, ttlMs = 3600_000, now = () => Date.now() } = {}) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.now = now;
    this.entries = new Map();
  }

  prune(currentTime) {
    for (const [id, expiresAt] of this.entries) {
      if (expiresAt <= currentTime) {
        this.entries.delete(id);
      }
    }
  }

  record(deliveryId) {
    const currentTime = this.now();
    this.prune(currentTime);
    const key = deliveryId.trim().toLowerCase();
    if (!key || this.entries.has(key)) {
      return false;
    }
    while (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
    this.entries.set(key, currentTime + this.ttlMs);
    return true;
  }
}

const defaultSeenDeliveries = new SeenDeliveries();

function isCommitSha(value) {
  return typeof value === "string" && SHA40_RE.test(value) && value !== ZERO_SHA;
}

function isValidRepo(repo) {
  if (typeof repo !== "string" || !REPO_RE.test(repo)) return false;
  const [owner, name] = repo.split("/");
  return owner !== "." && owner !== ".." && name !== "." && name !== "..";
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "application/json; charset=utf-8",
    },
  });
}

function isDnsLabel(label) {
  return (
    label.length >= 1 &&
    label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

function isFqdn(name) {
  if (typeof name !== "string" || name.length > 253) return false;
  const parts = name.split(".");
  if (parts.length < 2) return false;
  if (!parts.every(isDnsLabel)) return false;
  return !/^[0-9]+$/.test(parts[parts.length - 1]);
}

function isHex64(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function isVersionForChannel(version, channel) {
  if (typeof version !== "string") return false;
  if (channel === "stable") return /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0$/.test(version);
  if (channel === "rc") return /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0-rc\.[1-9][0-9]*$/.test(version);
  return false;
}

export function validateManifest(manifest) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("carrothole.json must be a JSON object");
  }
  const allowedKeys = new Set([
    "domain",
    "region",
    "version",
    "image_digest",
    "owner_public_key",
    "channel",
    "application_hostnames",
    "websocket_hosts",
    "forward_client_ip",
    "manage_dns",
    "volume_size_gb",
    "application_name",
    "image_namespace",
    "image_name",
    "provisioning",
    "gitops",
  ]);
  for (const key of Object.keys(manifest)) {
    if (!allowedKeys.has(key)) throw new Error(`unknown manifest field: ${key}`);
  }
  const channel = manifest.channel ?? "stable";
  if (!isFqdn(manifest.domain) || manifest.domain.startsWith("carrothole.")) {
    throw new Error("invalid domain");
  }
  if (typeof manifest.region !== "string" || !/^[A-Z]{2,4}$/.test(manifest.region)) {
    throw new Error("invalid region");
  }
  if (!isVersionForChannel(manifest.version, channel)) {
    throw new Error("version does not match channel");
  }
  if (typeof manifest.image_digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(manifest.image_digest)) {
    throw new Error("invalid image_digest");
  }
  if (!isHex64(manifest.owner_public_key)) {
    throw new Error("invalid owner_public_key");
  }
  const volumeSize = manifest.volume_size_gb ?? 1;
  if (!Number.isInteger(volumeSize) || volumeSize < 1 || volumeSize > 100) {
    throw new Error("invalid volume_size_gb");
  }
  const manageDns = manifest.manage_dns ?? true;
  if (typeof manageDns !== "boolean") throw new Error("invalid manage_dns");
  const forwardClientIp = manifest.forward_client_ip ?? true;
  if (typeof forwardClientIp !== "boolean") throw new Error("invalid forward_client_ip");
  const mgmtHost = `carrothole.${manifest.domain}`;
  const seen = new Set([mgmtHost]);
  const appHosts = manifest.application_hostnames ?? [];
  if (!Array.isArray(appHosts)) throw new Error("invalid application_hostnames");
  const appHostSet = new Set();
  for (const host of appHosts) {
    if (!isFqdn(host) || seen.has(host)) throw new Error(`invalid or duplicate hostname: ${host}`);
    if (manageDns && host !== manifest.domain && !host.endsWith(`.${manifest.domain}`)) {
      throw new Error(`hostname outside managed domain: ${host}`);
    }
    seen.add(host);
    appHostSet.add(host);
  }
  const wsHosts = manifest.websocket_hosts ?? [];
  if (!Array.isArray(wsHosts) || wsHosts.length > 128) {
    throw new Error("invalid websocket_hosts");
  }
  const seenWs = new Set();
  for (const host of wsHosts) {
    if (!isFqdn(host) || host === mgmtHost || seenWs.has(host) || !appHostSet.has(host)) {
      throw new Error(`invalid websocket_hosts entry: ${host}`);
    }
    seenWs.add(host);
  }
  const prov = manifest.provisioning ?? { mode: "reviewed" };
  const mode = prov.mode ?? "reviewed";
  if (mode === "integrated" && !manageDns) {
    throw new Error("integrated provisioning requires manage_dns=true");
  }
  if (mode === "worker") {
    const zone = prov.worker_dns_zone_domain;
    const key = prov.provision_public_key;
    const suffix = `.${manifest.domain}`;
    if (!isHex64(key) || typeof zone !== "string" || !zone.endsWith(suffix)) {
      throw new Error("invalid worker provisioning config");
    }
    const label = zone.slice(0, -suffix.length);
    if (!isFqdn(zone) || label.includes(".") || RESERVED_WORKER_LABELS.has(label)) {
      throw new Error("invalid worker_dns_zone_domain");
    }
  }
  return {
    ...manifest,
    channel,
    manage_dns: manageDns,
    volume_size_gb: volumeSize,
    application_hostnames: appHosts,
    websocket_hosts: wsHosts,
    forward_client_ip: forwardClientIp,
    image_namespace: manifest.image_namespace ?? "zimme",
    image_name: manifest.image_name ?? "carrothole-host",
    application_name:
      manifest.application_name ?? `carrothole-${manifest.domain.replaceAll(".", "-")}`,
    provisioning: { ...prov, mode },
    management_hostname: mgmtHost,
  };
}

function constantTimeEqual(left, right) {
  const encoder = new TextEncoder();
  const leftBytes = encoder.encode(left);
  const rightBytes = encoder.encode(right);
  const length = Math.max(leftBytes.length, rightBytes.length);
  let diff = leftBytes.length ^ rightBytes.length;
  for (let i = 0; i < length; i += 1) {
    diff |= (leftBytes[i] ?? 0) ^ (rightBytes[i] ?? 0);
  }
  return diff === 0;
}

export async function verifySignature(rawBody, signatureHeader, secret) {
  if (!secret || typeof signatureHeader !== "string" || !signatureHeader.startsWith("sha256=")) {
    return false;
  }
  const presented = signatureHeader.slice("sha256=".length);
  if (!/^[0-9a-f]{64}$/i.test(presented)) {
    return false;
  }
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(rawBody));
  const hex = Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
  return constantTimeEqual(hex, presented.toLowerCase());
}

const SEMVER_TAG =
  /^v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const CALVER_TAG =
  /^v?20[0-9]{2}[.-](?:0?[1-9]|1[0-2])(?:[.-](?:0?[1-9]|[12][0-9]|3[01]))?(?:[.-][0-9A-Za-z-]+)?$/;

export function isVersionTag(tag) {
  return typeof tag === "string" && (SEMVER_TAG.test(tag) || CALVER_TAG.test(tag));
}

function extractDeployTag(event, payload, tagPrefix) {
  let tag = null;
  if (event === "push") {
    if (payload?.deleted === true) return null;
    if (typeof payload?.ref === "string" && payload.ref.startsWith("refs/tags/")) {
      tag = payload.ref.slice("refs/tags/".length);
    }
  } else if (event === "release" && payload?.action === "published") {
    if (typeof payload?.release?.tag_name === "string") {
      tag = payload.release.tag_name;
    }
  }
  if (typeof tag !== "string" || !tag) return null;
  if (typeof tagPrefix === "string" && tagPrefix.length > 0) {
    return tag.startsWith(tagPrefix) ? tag : null;
  }
  return isVersionTag(tag) ? tag : null;
}

async function readBoundedBytes(message, maxBytes, label) {
  const contentLength = message.headers?.get("content-length");
  if (contentLength && /^\d+$/.test(contentLength)) {
    if (Number(contentLength) > maxBytes) {
      await message.body?.cancel();
      throw new PayloadTooLargeError(
        `${label} exceeds maximum allowed size of ${maxBytes} bytes.`,
      );
    }
  }

  if (!message.body) {
    return new Uint8Array(0);
  }
  const reader = message.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLargeError(
          `${label} exceeds maximum allowed size of ${maxBytes} bytes.`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function bunnyApi(fetchImpl, apiKey, method, path, body, budget = new SubrequestBudget()) {
  budget.consume();
  const headers = {
    AccessKey: apiKey,
    Accept: "application/json",
  };
  const init = {
    method,
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetchImpl(`${BUNNY_API}${path}`, init);
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(
      redactSecrets(`Bunny API ${method} ${path} failed (HTTP ${res.status})`, [apiKey]),
    );
  }
  if (res.status === 204) {
    await res.body?.cancel();
    return null;
  }
  const bytes = await readBoundedBytes(
    res,
    MAX_API_RESPONSE_BYTES,
    `Bunny API ${method} ${path} response`,
  );
  const text = new TextDecoder().decode(bytes).trim();
  return text ? JSON.parse(text) : null;
}

function systemCdnHostname(pz) {
  for (const h of pz?.Hostnames ?? []) {
    if ((h.IsSystemHostname || h.IsManagedHostname) && h.Value) return h.Value;
  }
  return null;
}

function hasHostname(pz, hostname) {
  return (pz?.Hostnames ?? []).some((h) => h.Value?.toLowerCase() === hostname.toLowerCase());
}

function relativeDnsName(domain, hostname) {
  if (hostname.toLowerCase() === domain.toLowerCase()) return "";
  const suffix = `.${domain}`;
  return hostname.endsWith(suffix) ? hostname.slice(0, -suffix.length) : hostname;
}

function buildEnv(manifest, appPzId, dnsZoneId, appCdn) {
  const pairs = [
    ["CARROTHOLE_APPLICATION_LISTEN", "0.0.0.0:8081"],
    ["CARROTHOLE_DOMAIN", manifest.domain],
    ["CARROTHOLE_MANAGEMENT_LISTEN", "0.0.0.0:8080"],
    ["CARROTHOLE_OWNER_PUBLIC_KEY", manifest.owner_public_key],
    ["CARROTHOLE_PUBLIC_HTTP", "true"],
    ["CARROTHOLE_QUIC_AUTHORITY", `${manifest.management_hostname}:7443`],
    ["CARROTHOLE_QUIC_EPHEMERAL", "true"],
    ["CARROTHOLE_QUIC_LISTEN", "127.0.0.1:7443"],
    ["CARROTHOLE_STATE_DIR", "/data/state"],
  ];
  if (manifest.websocket_hosts.length > 0) {
    pairs.push(["CARROTHOLE_WEBSOCKET_HOSTS", [...manifest.websocket_hosts].sort().join(",")]);
  }
  if (manifest.forward_client_ip) {
    pairs.push(["CARROTHOLE_FORWARD_CLIENT_IP", "true"]);
  }
  if (manifest.provisioning.mode === "integrated") {
    pairs.push(["CARROTHOLE_PROVISION_API_KEY_FILE", "/data/provision-api-key"]);
    if (appCdn) pairs.push(["CARROTHOLE_PROVISION_DNS_TARGET", appCdn]);
    if (dnsZoneId) pairs.push(["CARROTHOLE_PROVISION_DNS_ZONE_ID", String(dnsZoneId)]);
    pairs.push(["CARROTHOLE_PROVISION_PULL_ZONE_ID", String(appPzId)]);
    pairs.push(["CARROTHOLE_TRUSTED_HTTP_ZONE", manifest.domain]);
  } else if (manifest.provisioning.mode === "worker") {
    pairs.push(["CARROTHOLE_PROVISION_PUBLIC_KEY", manifest.provisioning.provision_public_key]);
    pairs.push(["CARROTHOLE_TRUSTED_HTTP_ZONE", manifest.provisioning.worker_dns_zone_domain]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return pairs.map(([name, value]) => ({ name, value }));
}

function pullzonePolicy(websockets) {
  return {
    EnableWebSockets: websockets,
    AddHostHeader: true,
    EnableTLS1: false,
    EnableTLS1_1: false,
    OriginRetries: 0,
    OriginRetryConnectionTimeout: false,
    OriginRetry5XXResponses: false,
    OriginRetryResponseTimeout: false,
    CacheControlMaxAgeOverride: 0,
    CacheControlPublicMaxAgeOverride: 0,
    EnableSmartCache: false,
    CacheErrorResponses: false,
    EnableCacheSlice: false,
    IgnoreQueryStrings: false,
  };
}

export async function fetchManifest(
  fetchImpl,
  repo,
  ref,
  token,
  budget = new SubrequestBudget(),
) {
  if (!isValidRepo(repo)) {
    throw new Error("invalid repository");
  }
  if (!isCommitSha(ref)) {
    throw new Error("manifest ref must be a non-zero 40-hex commit SHA");
  }
  budget.consume();
  const url = `https://api.github.com/repos/${repo}/contents/carrothole.json?ref=${ref}`;
  const headers = {
    Accept: "application/vnd.github.raw+json",
    "User-Agent": "carrothole-deployer",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetchImpl(url, {
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`failed to fetch carrothole.json at ${ref} (HTTP ${res.status})`);
  }
  const bytes = await readBoundedBytes(res, MAX_MANIFEST_BYTES, "carrothole.json");
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function githubApiJson(fetchImpl, url, token, budget = new SubrequestBudget()) {
  budget.consume();
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "carrothole-deployer",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetchImpl(url, {
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`GitHub API request failed (HTTP ${res.status})`);
  }
  const bytes = await readBoundedBytes(res, MAX_MANIFEST_BYTES, "GitHub API response");
  const parsed = JSON.parse(new TextDecoder().decode(bytes));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("GitHub API returned an invalid JSON object");
  }
  return parsed;
}

export async function resolveCommitSha(
  event,
  payload,
  tag,
  repo,
  fetchImpl,
  token,
  budget = new SubrequestBudget(),
) {
  if (!isValidRepo(repo)) {
    throw new Error("invalid repository");
  }
  if (event === "push") {
    if (!isCommitSha(payload?.after)) {
      throw new Error("missing or invalid commit sha");
    }
    return payload.after;
  }
  if (event === "release") {
    if (isCommitSha(payload?.release?.target_commitish)) {
      return payload.release.target_commitish;
    }
    const refData = await githubApiJson(
      fetchImpl,
      `https://api.github.com/repos/${repo}/git/ref/tags/${encodeURIComponent(tag)}`,
      token,
      budget,
    );
    if (refData?.object?.type === "commit" && isCommitSha(refData.object.sha)) {
      return refData.object.sha;
    }
    if (refData?.object?.type === "tag" && isCommitSha(refData.object.sha)) {
      const tagData = await githubApiJson(
        fetchImpl,
        `https://api.github.com/repos/${repo}/git/tags/${refData.object.sha}`,
        token,
        budget,
      );
      if (tagData?.object?.type === "commit" && isCommitSha(tagData.object.sha)) {
        return tagData.object.sha;
      }
    }
    throw new Error("unable to resolve release commit sha");
  }
  throw new Error("unsupported deploy event");
}

function recordFqdn(domain, name) {
  const trimmed = (name ?? "").trim().toLowerCase();
  const dom = domain.toLowerCase();
  if (!trimmed || trimmed === "@") return dom;
  if (trimmed === dom || trimmed.endsWith(`.${dom}`)) return trimmed;
  return `${trimmed}.${dom}`;
}

async function reconcile(fetchImpl, env, manifest, budget = new SubrequestBudget()) {
  const apiKey = env.BUNNY_API_KEY;
  const appId = env.CARROTHOLE_APP_ID;
  const mgmtPzId = Number(env.CARROTHOLE_MGMT_PZ_ID);
  const appPzId = Number(env.CARROTHOLE_APP_PZ_ID);
  const dnsZoneId = env.CARROTHOLE_DNS_ZONE_ID ? Number(env.CARROTHOLE_DNS_ZONE_ID) : null;
  if (!apiKey || !appId || !mgmtPzId || !appPzId) {
    throw new Error("deployer environment is incomplete");
  }

  const actions = [];
  const [app, mgmtPz, appPz] = await Promise.all([
    bunnyApi(fetchImpl, apiKey, "GET", `/mc/apps/${appId}`, undefined, budget),
    bunnyApi(fetchImpl, apiKey, "GET", `/pullzone/${mgmtPzId}`, undefined, budget),
    bunnyApi(fetchImpl, apiKey, "GET", `/pullzone/${appPzId}`, undefined, budget),
  ]);
  const appCdn = systemCdnHostname(appPz);
  const envVars = buildEnv(manifest, appPzId, dnsZoneId, appCdn);
  const registryId = app?.containerTemplates?.[0]?.imageRegistryId ?? "1156";
  const packageId = app?.containerTemplates?.[0]?.packageId ?? "d2c1b95e-65e7-42a3-adb3-d27d9d1a4f72";
  const containerId = app?.containerTemplates?.[0]?.id;

  const container = {
    name: "host",
    packageId,
    imageNamespace: manifest.image_namespace,
    imageName: manifest.image_name,
    imageTag: manifest.version,
    imageDigest: manifest.image_digest,
    imageRegistryId: String(registryId),
    imagePullPolicy: "Always",
    entryPoint: { command: "", arguments: "", workingDirectory: "" },
    environmentVariables: envVars,
    endpoints: [
      {
        displayName: "application",
        cdn: { isSslEnabled: false, stickySessions: null, portMappings: [{ containerPort: 8081 }] },
      },
      {
        displayName: "management",
        cdn: { isSslEnabled: false, stickySessions: null, portMappings: [{ containerPort: 8080 }] },
      },
    ],
    probes: {
      liveness: { initialDelaySeconds: 10, periodSeconds: 10, timeoutSeconds: 3, failureThreshold: 3, successThreshold: 1, httpGet: { request: { path: "/healthz", portNumber: 8080 }, response: { expectedStatusCode: "OK" } } },
      readiness: { initialDelaySeconds: 2, periodSeconds: 5, timeoutSeconds: 3, failureThreshold: 3, successThreshold: 1, httpGet: { request: { path: "/healthz", portNumber: 8080 }, response: { expectedStatusCode: "OK" } } },
      startup: { initialDelaySeconds: 2, periodSeconds: 5, timeoutSeconds: 3, failureThreshold: 30, successThreshold: 1, httpGet: { request: { path: "/healthz", portNumber: 8080 }, response: { expectedStatusCode: "OK" } } },
    },
    volumeMounts: [{ name: "state", mountPath: "/data" }],
  };
  if (containerId) container.id = containerId;

  const desiredApp = {
    id: appId,
    name: manifest.application_name,
    runtimeType: "Shared",
    autoScaling: { min: 1, max: 1 },
    regionSettings: {
      allowedRegionIds: [manifest.region],
      requiredRegionIds: [manifest.region],
      maxAllowedRegions: 1,
    },
    volumes: [{ name: "state", size: manifest.volume_size_gb }],
    containerTemplates: [container],
  };

  await bunnyApi(fetchImpl, apiKey, "PUT", `/mc/apps/${appId}`, desiredApp, budget);
  actions.push(`updated mc_app ${appId} to ${manifest.version}`);

  await bunnyApi(fetchImpl, apiKey, "POST", `/pullzone/${mgmtPzId}`, pullzonePolicy(true), budget);
  await bunnyApi(
    fetchImpl,
    apiKey,
    "POST",
    `/pullzone/${appPzId}`,
    pullzonePolicy(manifest.websocket_hosts.length > 0),
    budget,
  );
  actions.push("hardened management and application pull zones");

  const dnsZone =
    manifest.manage_dns && dnsZoneId
      ? await bunnyApi(fetchImpl, apiKey, "GET", `/dnszone/${dnsZoneId}`, undefined, budget)
      : null;

  for (const [pzId, pz, hosts] of [
    [mgmtPzId, mgmtPz, [manifest.management_hostname]],
    [appPzId, appPz, manifest.application_hostnames],
  ]) {
    for (const host of hosts) {
      if (!hasHostname(pz, host)) {
        await bunnyApi(
          fetchImpl,
          apiKey,
          "POST",
          `/pullzone/${pzId}/addHostname`,
          { Hostname: host },
          budget,
        );
        actions.push(`added hostname ${host}`);
      }
      if (dnsZone && pzId) {
        const rel = relativeDnsName(manifest.domain, host);
        const existing = (dnsZone.Records ?? []).find(
          (r) => (r.Name ?? "").toLowerCase() === rel.toLowerCase(),
        );
        const pzIdStr = String(pzId);
        const pzName = typeof pz?.Name === "string" && pz.Name ? pz.Name : pzIdStr;
        const recBody = {
          Name: rel,
          Type: DNS_TYPE_PZ,
          Value: pzName,
          PullZoneId: pzId,
          LinkName: pzIdStr,
          Ttl: DNS_TTL,
          Accelerated: false,
          Disabled: false,
          AutoSslIssuance: false,
          Comment: "carrothole-managed",
        };
        const matchesPz =
          existing &&
          existing.Type === DNS_TYPE_PZ &&
          (existing.PullZoneId === pzId || String(existing.LinkName ?? "") === pzIdStr);
        if (!existing) {
          await bunnyApi(
            fetchImpl,
            apiKey,
            "PUT",
            `/dnszone/${dnsZoneId}/records`,
            recBody,
            budget,
          );
          actions.push(`created dns ${host}`);
        } else if (matchesPz) {
          // Already converged to the target Bunny Pull Zone record.
        } else if (existing.Type === DNS_TYPE_PZ) {
          await bunnyApi(
            fetchImpl,
            apiKey,
            "POST",
            `/dnszone/${dnsZoneId}/records/${existing.Id}`,
            recBody,
            budget,
          );
          actions.push(`updated dns ${host}`);
        } else {
          await bunnyApi(
            fetchImpl,
            apiKey,
            "DELETE",
            `/dnszone/${dnsZoneId}/records/${existing.Id}`,
            undefined,
            budget,
          );
          await bunnyApi(
            fetchImpl,
            apiKey,
            "PUT",
            `/dnszone/${dnsZoneId}/records`,
            recBody,
            budget,
          );
          actions.push(`replaced dns ${host} with PZ record`);
        }
      }
      const entry = (pz?.Hostnames ?? []).find((h) => h.Value?.toLowerCase() === host.toLowerCase());
      if (!entry?.HasCertificate) {
        let certOk = false;
        try {
          budget.consume();
          const res = await fetchImpl(
            `${BUNNY_API}/pullzone/loadFreeCertificate?hostname=${encodeURIComponent(host)}`,
            {
              headers: { AccessKey: apiKey },
              redirect: "error",
              signal: AbortSignal.timeout(TLS_ISSUANCE_TIMEOUT_MS),
            },
          );
          await res.body?.cancel();
          if (res.ok) {
            certOk = true;
          } else {
            actions.push(`tls pending ${host} (HTTP ${res.status})`);
          }
        } catch (err) {
          if (err instanceof SubrequestBudgetExhaustedError) throw err;
          actions.push(`tls pending ${host}`);
        }
        if (certOk) {
          await bunnyApi(
            fetchImpl,
            apiKey,
            "POST",
            `/pullzone/${pzId}/setForceSSL`,
            {
              Hostname: host,
              ForceSSL: true,
            },
            budget,
          );
          actions.push(`issued tls and enabled ForceSSL for ${host}`);
        }
      } else if (!entry?.ForceSSL) {
        await bunnyApi(
          fetchImpl,
          apiKey,
          "POST",
          `/pullzone/${pzId}/setForceSSL`,
          {
            Hostname: host,
            ForceSSL: true,
          },
          budget,
        );
        actions.push(`enabled ForceSSL for ${host}`);
      }
    }
  }

  const desiredAppHosts = new Set(manifest.application_hostnames.map((h) => h.toLowerCase()));
  const mgmtHostLower = manifest.management_hostname.toLowerCase();
  const workerDnsHosts = new Set();
  for (const rec of dnsZone?.Records ?? []) {
    if (typeof rec.Comment === "string" && rec.Comment.startsWith("carrothole:v1:")) {
      workerDnsHosts.add(recordFqdn(manifest.domain, rec.Name));
    }
  }
  const workerZoneDomain =
    manifest.provisioning.mode === "worker" &&
    typeof manifest.provisioning.worker_dns_zone_domain === "string"
      ? manifest.provisioning.worker_dns_zone_domain.toLowerCase()
      : null;
  const isWorkerOwned = (host) => {
    const lower = host.toLowerCase();
    if (workerDnsHosts.has(lower)) return true;
    return Boolean(
      workerZoneDomain && (lower === workerZoneDomain || lower.endsWith(`.${workerZoneDomain}`)),
    );
  };

  if (!(manifest.provisioning.mode === "integrated" && !dnsZone)) {
    for (const entry of appPz?.Hostnames ?? []) {
      if (entry.IsSystemHostname || entry.IsManagedHostname || !entry.Value) continue;
      const lower = entry.Value.toLowerCase();
      if (desiredAppHosts.has(lower) || lower === mgmtHostLower || isWorkerOwned(lower)) {
        continue;
      }
      if (entry.HasCertificate === true) {
        await bunnyApi(
          fetchImpl,
          apiKey,
          "DELETE",
          `/pullzone/${appPzId}/removeCertificate`,
          {
            Hostname: entry.Value,
          },
          budget,
        );
        actions.push(`removed certificate for ${entry.Value}`);
      }
      await bunnyApi(
        fetchImpl,
        apiKey,
        "DELETE",
        `/pullzone/${appPzId}/removeHostname`,
        {
          Hostname: entry.Value,
        },
        budget,
      );
      actions.push(`removed hostname ${entry.Value}`);
    }
  }

  if (dnsZone) {
    for (const rec of dnsZone.Records ?? []) {
      if (
        (rec.Type !== DNS_TYPE_PZ && rec.Type !== DNS_TYPE_CNAME) ||
        rec.Comment !== "carrothole-managed"
      ) {
        continue;
      }
      const fqdn = recordFqdn(manifest.domain, rec.Name);
      if (fqdn !== mgmtHostLower && !desiredAppHosts.has(fqdn)) {
        await bunnyApi(
          fetchImpl,
          apiKey,
          "DELETE",
          `/dnszone/${dnsZoneId}/records/${rec.Id}`,
          undefined,
          budget,
        );
        actions.push(`deleted orphaned dns ${fqdn}`);
      }
    }
  }
  return actions;
}

export async function handleRequest(
  request,
  env,
  fetchImpl = fetch,
  seenDeliveries = defaultSeenDeliveries,
  budget = new SubrequestBudget(),
) {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/healthz") {
    return jsonResponse(200, { ok: true });
  }
  if (request.method !== "POST" || url.pathname !== "/webhook") {
    await request.body?.cancel();
    return jsonResponse(404, { ok: false, error: "not found" });
  }
  const deliveryId = request.headers.get("x-github-delivery");
  if (!deliveryId || !UUID_RE.test(deliveryId)) {
    await request.body?.cancel();
    return jsonResponse(400, { ok: false, error: "invalid delivery id" });
  }
  let rawBody;
  try {
    const bodyBytes = await readBoundedBytes(request, MAX_WEBHOOK_BYTES, "Webhook payload");
    rawBody = new TextDecoder().decode(bodyBytes);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonResponse(413, { ok: false, error: "payload too large" });
    }
    throw err;
  }
  const sig = request.headers.get("x-hub-signature-256");
  const valid = await verifySignature(rawBody, sig, env.GITHUB_WEBHOOK_SECRET);
  if (!valid) {
    return jsonResponse(401, { ok: false, error: "invalid signature" });
  }
  // Isolate-local anti-replay check (only after HMAC-SHA256 passes so unauthenticated traffic
  // cannot pollute or evict the bounded cache). Cross-isolate replay requires an external store,
  // but impact is bounded by immutable 40-hex commit SHA manifest fetches and idempotent reconcile().
  if (!seenDeliveries.record(deliveryId)) {
    return jsonResponse(409, { ok: false, error: "replay" });
  }
  let payload;
  try {
    const parsed = JSON.parse(rawBody);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse(400, { ok: false, error: "invalid json" });
    }
    payload = parsed;
  } catch {
    return jsonResponse(400, { ok: false, error: "invalid json" });
  }
  const expectedRepo = env.CARROTHOLE_REPO;
  if (!isValidRepo(expectedRepo) || payload?.repository?.full_name !== expectedRepo) {
    return jsonResponse(403, { ok: false, error: "repository mismatch" });
  }
  const event = request.headers.get("x-github-event") ?? "";
  const tagPrefix = env.CARROTHOLE_TAG_PREFIX || "";
  const tag = extractDeployTag(event, payload, tagPrefix);
  if (!tag) {
    return jsonResponse(200, { ok: true, ignored: true });
  }
  if (event === "push" && !isCommitSha(payload?.after)) {
    return jsonResponse(400, { ok: false, error: "missing or invalid commit sha" });
  }
  try {
    const commitSha = await resolveCommitSha(
      event,
      payload,
      tag,
      expectedRepo,
      fetchImpl,
      env.GITHUB_READ_TOKEN,
      budget,
    );
    const rawManifest = await fetchManifest(
      fetchImpl,
      expectedRepo,
      commitSha,
      env.GITHUB_READ_TOKEN,
      budget,
    );
    const manifest = validateManifest(rawManifest);
    const actions = await reconcile(fetchImpl, env, manifest, budget);
    return jsonResponse(200, {
      ok: true,
      tag,
      commitSha,
      version: manifest.version,
      actions,
    });
  } catch (err) {
    const secrets = [
      env.BUNNY_API_KEY,
      env.GITHUB_WEBHOOK_SECRET,
      env.GITHUB_READ_TOKEN,
    ].filter(Boolean);
    const message = err instanceof Error
      ? redactSecrets(err.message, secrets)
      : "reconciliation failed";
    const status = err instanceof SubrequestBudgetExhaustedError ? 503 : 500;
    return jsonResponse(status, { ok: false, error: message });
  }
}

if (typeof BunnySDK?.net?.http?.serve === "function") {
  BunnySDK.net.http.serve(async (request) => handleRequest(request, process.env, fetch));
}
