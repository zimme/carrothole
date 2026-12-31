// Browser-side contracts for the signed commands in docs/rfcs/control.openapi.yaml.
// These are type-checker inputs only. The Rust host serves the original ES modules.
export type DevicePresence = {
  online: boolean;
  transport: "quic" | "wss" | null;
  connectedAt: number | null;
  lastSeenAt: number | null;
};

export type Enrollment = {
  activeGrants?: number;
  pendingRequests?: number;
  presence?: DevicePresence;
  id: string;
  revision: number;
  status: "pending" | "active" | "revoked" | "expired";
  label: string;
  verificationPhrase: string;
  devicePublicKey: string;
  createdAt: number;
  expiresAt: number | null;
  archivedAt?: number | null;
};

export type Reservation = {
  requestId: string;
  digest: string;
  revision: number;
  status: "awaiting" | "approved" | "denied" | "expired" | "revoked" | "released";
  stoppable: boolean;
  protocol: "http" | "tcp" | "udp";
  hostname: string | null;
  port: number | null;
  persistent: boolean;
  state: "pending" | "provisioning" | "ready" | "offline" | "retiring" | "failed";
  serving: boolean;
  device?: string | null;
};

export type OverviewResponse = {
  reservations: Reservation[];
  truncated: boolean;
  events: { event: string; action?: string | null; at: number }[];
  archiveRetentionDays?: number;
};

export type TelemetrySeriesBucket = {
  minute: number;
  requests: number;
  errors4xx: number;
  errors5xx: number;
  bytesIn: number;
  bytesOut: number;
};

export type TelemetryTunnel = {
  requestId: string;
  enrollmentId: string;
  protocol: "http" | "tcp" | "udp";
  requests: number;
  bytesIn: number;
  bytesOut: number;
  status2xx: number;
  status4xx: number;
  status5xx: number;
  activeConnections: number;
  avgLatencyMs: number;
  lastActivityAt: number;
};

export type TelemetryDevice = {
  enrollmentId: string;
  requests: number;
  bytesIn: number;
  bytesOut: number;
  activeConnections: number;
  status2xx: number;
  status4xx: number;
  status5xx: number;
  lastActivityAt: number;
};

export type TelemetrySnapshot = {
  hostStartedAt: number;
  uptimeSeconds: number;
  generatedAt: number;
  requests: {
    total: number;
    perMinute: number;
    status: { s2xx: number; s4xx: number; s5xx: number; other: number };
  };
  latencyMs: { avg: number; p50: number; p95: number };
  traffic: { bytesIn: number; bytesOut: number; tcpBytes: number; udpBytes: number };
  connections: {
    httpActive: number;
    tcpActive: number;
    udpAssociations: number;
    sessionsActive: number;
    sessionsPending: number;
  };
  series: TelemetrySeriesBucket[];
  tunnels: TelemetryTunnel[];
  devices: TelemetryDevice[];
};

export type ActivityItem = {
  at: number;
  event: string;
  actor: "owner-key" | "passkey" | "device";
  enrollmentId: string;
  subject: string | null;
  revision: number;
};

export type ActivityPage = {
  items: ActivityItem[];
  total: number;
  limit: number;
  offset: number;
};

export type PasskeySummary = {
  id: string;
  digest: string;
  active?: boolean;
  createdAt: number;
  lastUsedAt: number | null;
  label?: string | null;
  aaguid?: string | null;
  archivedAt?: number | null;
};

export type PasskeyListResponse = {
  revision: number;
  digest: string;
  rpId?: string;
  userId?: string;
  items: PasskeySummary[];
};

export type Scope =
  | { protocol: "http"; hostname: string }
  | { protocol: "tcp" | "udp"; ports: { first: number; last: number } };

export type GrantSpec = {
  scope: Scope;
  consent: "confirm" | "automatic";
  privateNetwork: boolean;
  persistent: boolean;
  maxLifetimeSeconds: number;
  quota: number;
  expiresAt: number;
};

export type TrustedHttp = {zone:string; persistent?:boolean; maxLifetimeSeconds:number; expiresAt:number; quota:number};
export type GrantTerms = Omit<GrantSpec, "scope"> & {scope: Scope | {protocol:"http-dynamic";zone:string}};
export type Grant = GrantTerms & {
  id: string;
  enrollmentId: string;
  digest: string;
  revision: number;
  status: "active" | "expired" | "revoked";
  archivedAt?: number | null;
};

export type Suggestions = { trustedHttpZone?: string | null; truncated?: boolean; http: string[]; tcp: number[]; udp: number[] };
export type GrantListState = {
  enrollmentId: string;
  grants: Grant[];
  loading: boolean;
  error: string;
};

export type Route = {
  id: string;
  enrollmentId: string;
  grantId: string;
  digest: string;
  public: { protocol: "http"; hostname: string } | { protocol: "tcp" | "udp"; port: number };
  destination: {
    address: string;
    port: number;
    scheme: "http" | "https" | "tcp" | "udp";
    trustRootSha256?: string;
    serverName?: string;
  };
  privateNetwork: boolean;
  persistent: boolean;
  lifetimeSeconds: number;
  expiresAt: number;
  policyRevision: number;
  confirmBy: number | null;
  status: "awaiting" | "approved" | "released" | "expired" | "revoked" | "denied";
  createdAt: number;
  operationId: string;
  archivedAt?: number | null;
};

export type PasskeyOptions = {
  ceremony: string;
  verifier: "passkey";
  challenge: string;
  rpId: string;
  allowCredentials: string[];
  timeoutMs: number;
};

export type RequestFn = <T>(path: string, init?: RequestInit) => Promise<T>;
export type OwnerActions = {
  request: RequestFn;
  getAssertion: (options: PasskeyOptions, signal?: AbortSignal) => Promise<unknown>;
};
export type CommandChallenge = {
  scope: {purpose: "command"; action: string; subject: string; expectedRevision: number};
  options: PasskeyOptions;
};

export type Approval = {
  dynamicZone?: string;
  enrollment: Enrollment;
  choices: {input: HTMLInputElement; scope: Scope}[];
  controller: AbortController | null;
  committing: boolean;
};

export type SseConnectionState = "live" | "reconnecting" | "offline";

export type SseStatePayload = {
  overview?: OverviewResponse;
  metrics?: TelemetrySnapshot;
  presence?: Record<string, DevicePresence>;
  devices?: Enrollment[];
  devicesTruncated?: boolean;
  suggestions?: Suggestions;
  pendingReviewCount?: number;
  activeDeviceCount?: number;
};

export type Controls = {
  "theme-toggle": HTMLElementTagNameMap["button"];
  "sse-status": HTMLElementTagNameMap["span"];
  "approval-dynamic": HTMLElementTagNameMap["input"];
  "approval-trusted": HTMLElementTagNameMap["button"];
  "approval-restricted": HTMLElementTagNameMap["button"];
  "extend-access": HTMLElementTagNameMap["button"];
  "sign-out": HTMLElementTagNameMap["button"];
  "sign-in-button": HTMLElementTagNameMap["button"];
  "registration": HTMLElementTagNameMap["details"];
  "challenge-button": HTMLElementTagNameMap["button"];
  "copy-challenge": HTMLElementTagNameMap["button"];
  "copy-challenge-tip": HTMLElementTagNameMap["span"];
  "copy-owner-cmd": HTMLElementTagNameMap["button"];
  "copy-owner-cmd-tip": HTMLElementTagNameMap["span"];
  "registration-challenge": HTMLElementTagNameMap["textarea"];
  "registration-form": HTMLElementTagNameMap["form"];
  "first-passkey-label": HTMLElementTagNameMap["input"];
  "signature-status": HTMLElementTagNameMap["p"];
  "owner-signature": HTMLElementTagNameMap["input"];
  "refresh": HTMLElementTagNameMap["button"];
  "telemetry-panel": HTMLElementTagNameMap["section"];
  "kpi-uptime": HTMLElementTagNameMap["strong"];
  "kpi-requests": HTMLElementTagNameMap["strong"];
  "kpi-connections": HTMLElementTagNameMap["strong"];
  "kpi-latency": HTMLElementTagNameMap["strong"];
  "kpi-status": HTMLElementTagNameMap["strong"];
  "kpi-traffic": HTMLElementTagNameMap["strong"];
  "chart-requests": HTMLElementTagNameMap["div"];
  "chart-traffic": HTMLElementTagNameMap["div"];
  "telemetry-tunnels": HTMLElementTagNameMap["div"];
  "telemetry-devices": HTMLElementTagNameMap["div"];
  "activity-section": HTMLElementTagNameMap["details"];
  "activity-search": HTMLElementTagNameMap["input"];
  "activity-actor": HTMLElementTagNameMap["select"];
  "activity-range": HTMLElementTagNameMap["span"];
  "activity-prev": HTMLElementTagNameMap["button"];
  "activity-next": HTMLElementTagNameMap["button"];
  "activity-status": HTMLElementTagNameMap["p"];
  "passkeys-section": HTMLElementTagNameMap["details"];
  "passkeys-message": HTMLElementTagNameMap["p"];
  "passkey-list": HTMLElementTagNameMap["div"];
  "add-passkey-label": HTMLElementTagNameMap["input"];
  "add-passkey-button": HTMLElementTagNameMap["button"];
  "advanced-grant": HTMLElementTagNameMap["details"];
  "grant-form": HTMLElementTagNameMap["form"];
  "grant-protocol": HTMLElementTagNameMap["select"];
  "grant-host": HTMLElementTagNameMap["input"];
  "grant-port-first": HTMLElementTagNameMap["input"];
  "grant-port-last": HTMLElementTagNameMap["input"];
  "grant-consent": HTMLElementTagNameMap["select"];
  "grant-expiry": HTMLElementTagNameMap["select"];
  "grant-route-lifetime": HTMLElementTagNameMap["select"];
  "grant-quota": HTMLElementTagNameMap["input"];
  "grant-private": HTMLElementTagNameMap["input"];
  "grant-persistent": HTMLElementTagNameMap["input"];
  "grant-submit": HTMLElementTagNameMap["button"];
  "approval-dialog": HTMLElementTagNameMap["dialog"];
  "approval-form": HTMLElementTagNameMap["form"];
  "approval-fields": HTMLElementTagNameMap["fieldset"];
  "approval-verified": HTMLElementTagNameMap["input"];
  "approval-host": HTMLElementTagNameMap["input"];
  "approval-add-host": HTMLElementTagNameMap["button"];
  "approval-identity-only": HTMLElementTagNameMap["input"];
  "approval-persistent": HTMLElementTagNameMap["input"];
  "approval-confirm": HTMLElementTagNameMap["input"];
  "approval-advanced": HTMLElementTagNameMap["details"];
  "approval-expiry": HTMLElementTagNameMap["select"];
  "approval-lifetime": HTMLElementTagNameMap["select"];
  "approval-quota": HTMLElementTagNameMap["input"];
  "approval-cancel": HTMLElementTagNameMap["button"];
  "approval-submit": HTMLElementTagNameMap["button"];
};
