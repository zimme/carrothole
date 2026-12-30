# Protocol

Pair with the HTTPS management origin via `/.well-known/carrothole`. Verify the
fingerprint independently and retain the host key. An owner can sign the device and up to 16 initial
permissions together. An empty selection uses the enrollment digest and
authorizes no routes. For a nonempty selection, use ObjectDigest::of with kind
`enrollment-grants` and the concatenation of the raw 32-byte enrollment digest
and each 32-byte grant creation digest in display order. Only the final
approval carries `initialGrants`. The store rechecks the owner, pending identity,
deadline and revision and creates every permission in one transaction. Conflicts
leave the device pending. Each scope names one HTTP hostname or one protocol
and port. Initial grants allow only loopback destinations. Approval alone never
opens a listener. See [control operations](rfcs/control.openapi.yaml)
for the proposed API and [process tests](../tests/control.rs) for implemented behavior.

An owner can extend an active enrollment with the same endpoint and action.
The final request includes `extendAccess: true` and 1–16 new exact grants.
The digest kind is `enrollment-access-extension` with the same ordered bytes
as initial approval. Pending and active proofs cannot be interchanged. The
transaction checks the active identity and current revision and retains prior
permissions. A conflict rejects the whole batch. Trusted is a dashboard preset
for automatic grants. Optional trustedHttp signs the exact configured zone
and limits using enrollment-trusted-http or enrollment-trusted-http-extension
over the base approval digest followed by the dynamic grant creation digest.
Each temporary loopback route still claims one exact hostname. The private
POST /api/v1/provision/snapshot endpoint accepts a signed, fresh worker poll
and returns host-signed ensure intents bound to its nonce. See the
[worker contract](provisioning.md) and [wire format](../src/provision/snapshot.rs).

The connector obtains the host-signed certificate binding from
`/.well-known/carrothole/quic`. It uses direct QUIC or opens
`/carrothole/v1/connect` with subprotocol `carrothole.v1` and
[inner TLS](decisions/wss-inner-tls.md). Both ends authenticate the session.
The [wire implementation](../src/transport.rs) defines framing and bounds.
Use matching binaries during evaluation. Wire revisions are internal.

An HTTP viewer selects only a configured hostname. The host checks route ownership
and session state before dispatch. When a check cannot get capacity or times out
after 250 ms, the host declines new forwarding. Existing HTTP and TCP streams
can survive brief contention. A route worker retires when a check is still busy
one second after its most recent successful check. Confirmed denial cancels the
worker immediately. Before forwarding to an origin, the HTTP bridge strips hop-by-hop,
internal `x-carrothole-*`, and proxy forwarding/client-IP spoofing headers
(`forwarded`, `x-forwarded-*`, `x-real-ip`, `true-client-ip`, `cf-connecting-ip`,
`x-client-ip`, `x-originating-ip`, `via`), setting `x-forwarded-host` and
`x-forwarded-proto: https` from the validated route. When
`CARROTHOLE_FORWARD_CLIENT_IP=true` is configured behind a non-bypassable CDN edge
(default `true` for Bunny Magic Containers CDN-only deployments), a single strictly
parsed `x-forwarded-for` IP is re-emitted canonically as `x-forwarded-for` and
`x-real-ip` while all other forwarding headers remain stripped. Preserve backpressure and
propagate cancellation.
See [HTTP tests](../tests/http_bridge.rs) and [cleanup timing](development.md#http-through-a-separate-application-cdn).

## Owner dashboard and control API

The management HTTP API exposes the following endpoints alongside enrollment, grant,
and route-request operations (see [control operations](rfcs/control.openapi.yaml)):

- **Bootstrap status:** unauthenticated `GET /api/v1/owner/bootstrap-status` returns
  only `{ "needsFirstPasskey": true|false }` so the dashboard expands initial
  passkey registration only when zero active passkeys exist.
- **Passkey labels and AAGUID:** `POST /api/v1/owner/passkeys/finish` and
  `/add/finish` accept an optional 1 to 64 character `label` and extract the
  16-byte authenticator `aaguid`. `GET /api/v1/owner/passkeys` returns `rpId`,
  `userId`, and each credential's `label` and UUID `aaguid`;
  `POST /api/v1/owner/passkeys/{credentialId}/label` updates the label.
- **Live presence, activity, and telemetry:** `GET /api/v1/owner/overview` includes
  per-device `presence` (`online`, `transport`, `connectedAt`, `lastSeenAt`) and
  `stoppable` state on open reservations. `GET /api/v1/owner/activity` provides
  bounded search and filtering (`limit`, `offset`, `actor`, `q`).
  `GET /api/v1/owner/metrics` returns in-memory process-local telemetry (since host
  start / last 60m; resets to zero on container restart or redeploy): uptime,
  HTTP/TCP/UDP request and byte totals, TTFB latency (`avg`, `p50`, `p95`), 60-minute
  series buckets, and bounded per-tunnel/per-device counters.
- **Authenticated SSE stream:** `GET /api/v1/owner/events` returns
  `X-Accel-Buffering: no`, authenticates on initial connect (emitting `Set-Cookie` only
  if rotated on connect), caps concurrent subscribers at 8 (`503` when full) and stream
  lifetime at 900 seconds, emits an initial `snapshot` and 1-second debounced `update`
  events carrying `overview`, `metrics`, `presence`, `devices` (up to 100 items),
  `devicesTruncated`, `suggestions`, `pendingReviewCount`, and `activeDeviceCount` (so
  new `carrothole login` enrollments refresh the Devices panel automatically), runs
  read-only non-rotating `session_is_active` checks on 15-second keepalive ticks
  (advancing uptime and the 60-minute rolling window while idle, and emitting
  `event: expired` and closing if revoked), and exits immediately on host shutdown.
- **Stop live route:** `POST /api/v1/owner/route-requests/{requestId}/stop`
  requires a passkey command signed for `OwnerAction::StopRoute` (`"route.stop"`),
  the request digest, and the current enrollment revision. `Store::stop_route`
  transitions `awaiting` or `approved` requests to `released`, advances the
  revision, queues cleanup via schema trigger without deleting `route_reservations`,
  and triggers immediate cancellation on active HTTP/TCP/UDP listeners followed by
  disconnected route retirement.

## Viewer upgrades

Only an opted-in exact HTTP route can accept a viewer WebSocket. Both HTTP bridges
check the HTTP/1.1 GET, one version-13 key, a single Upgrade connection token, and
the handshake response bound to that key. Forward a selected subprotocol only if
offered. Extensions are stripped from requests and rejected on responses. No arbitrary
protocol or CONNECT tunneling is allowed. The connection task owns the bounded
bidirectional copy until closure, idle timeout or lease cancellation. In
declarative `carrothole.json` deployments, `websocket_hosts` (up to 128 lowercase
FQDNs, strict subset of `application_hostnames`, excluding the management hostname)
configures `CARROTHOLE_WEBSOCKET_HOSTS` and enables `EnableWebSockets` on the
application Pull Zone only when non-empty. The
[session tests](../src/client/tests.rs) exercise a WebSocket beside SSE over both
transports. This is local evidence only.

## Connector service CLI

`carrothole service install [--state-dir <path>] [--transport auto|quic|wss]`,
`carrothole service uninstall`, and `carrothole service status` manage user-scoped
background services (`launchd` `dev.carrothole.connector` on macOS and
`systemd --user` `carrothole-connector.service` on Linux). Generated commands invoke
`carrothole connector` (with `--quic` or `--wss` when selected) and set
`CARROTHOLE_STATE_DIR` to the validated absolute state directory path.

## UDP listeners

`CARROTHOLE_UDP_LOOPBACK` enables a local UDP listener on an explicitly granted
public port. The connector uses the independently selected local port on IPv4
loopback. This requires authenticated QUIC with datagrams negotiated at both
ends. WSS refuses UDP. No Bunny Anycast mapping is implied.

For [public UDP](configuration.md), each peer accrues reply credit only
when the host forwards a viewer datagram. Both the number of replies and
their total payload bytes are limited by that peer's input. Credit caps at
64 packets and 64 maximum payloads and expires with the association.
Larger replies can be dropped, so this mode is unsuitable for protocols
requiring amplification. Loopback-only tests retain unrestricted reply sizes
within the datagram limit.

Each datagram contains the 16-byte request ID, a nonzero 16-bit public port,
a random nonzero 64-bit peer token and up to 1,124 payload bytes. Integers use
network byte order. The host retains viewer addresses locally. A reply must
match the current session, route, port and live peer. Oversized packets are
dropped whole. Up to 64 peers share each listener and up to 64 associations
share the connector. They expire after 30 seconds without viewer traffic.
The [wire tests](../src/udp/wire.rs) cover framing and the
[session tests](../src/client/tests.rs) check separate peers and release.

A stop command can wait up to 250 ms for the database job permit and then
500 ms for the store lock. This wait precedes the transaction and the
current-session check. Busy replies never trigger automatic write retries.

Integrated publication adds an optional `publication` field to the internal
HTTP attachment and status reply. Pending and Blocked leases never dispatch
to a local origin. A matching request and session generation are required to
clear the gate. Use the matching connector for integrated mode.

## Private controller origins

The controller can send an optional `private_ip` on HTTP, TCP or UDP prepare
and attach commands. Omission selects IPv4 loopback. A present value requires
an exact public endpoint, a persistent route and an RFC 1918 IPv4 address.
The host records the protocol, IP, port and private-network consent in the
route request and checks them again at attachment. The public endpoint and
enrollment must also match. Viewer traffic cannot supply an origin address.
UDP replies must come from the registered origin socket address.

Use a matching host and connector. See [controller permissions](controllers.md#private-route-allowlist).

## Renewal and recovery

A renewal can return Busy before it touches the store. Only that explicit
reply leaves the previous local lease intact for another attempt. The deadline
does not move. A refusal, timeout or mismatched reply cancels local forwarding.
On a running session the connector checks one inactive, previously started
persistent route per maintenance tick, with at least five seconds between
attempts for the same route. A fresh approved request and the original binding
are required before attachment. A terminal host decision disables retries.

## Atomic persistent HTTP replacement

An active persistent HTTP route using an existing automatic exact-hostname grant
may replace its origin destination without releasing or quarantining the public
hostname. The connector stages the replacement with `StageReplaceHttpV1` (read-only
validation plus a short-lived single-use staged ID), registers the candidate target
locally before commit, and sends `CommitReplaceHttpV1`. The host revalidates the
enrollment, current session generation, predecessor readiness, grant terms, and
operation uniqueness in one store transaction (schema v8), releases the predecessor,
inserts the approved replacement, transfers the `route_reservations` row in place,
and swaps the live HTTP registry entry before stopping the predecessor worker. Any
refusal, timeout, confirmation-grant mismatch, or policy error rolls back cleanly
and leaves the predecessor serving. Direct `StageReplaceHttpV1` and
`CommitReplaceHttpV1` commands are rejected on local IPC.
