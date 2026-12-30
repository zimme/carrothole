# Trust boundaries

- Treat DNS, CDN responses and enrollment requests as untrusted. Independently confirm
  the paired key. Require signed challenges and host admission. A CDN can observe
  viewer HTTP traffic and affect availability. Inner TLS protects connector payloads.
- Keep owner credentials, device signing keys, host state and provisioning credentials
  separate. Do not copy private keys into dashboard fields, logs, deployment
  manifests, or chat.
- Reject ambiguous hostnames, spoofed forwarding fields, proxy client-IP spoofing
  headers (`true-client-ip`, `cf-connecting-ip`, `x-client-ip`, `x-originating-ip`,
  `x-real-ip`, `forwarded`, `x-forwarded-*`, `via`), `x-carrothole-*` headers, and
  hop-by-hop headers. Only when `CARROTHOLE_FORWARD_CLIENT_IP=true` is explicitly set
  behind a non-bypassable CDN edge (enabled by default in Bunny Magic Containers
  CDN-only deployments, where zero direct public ports exist) does the host accept a
  single, strictly parsed `X-Forwarded-For` IP and re-emit canonical `X-Forwarded-For`
  and `X-Real-IP` headers (failing closed on comma lists, duplicates, or malformed
  values). Enforce exact grants, protocol and public port. Restrict
  `websocket_hosts` to at most 128 FQDNs inside `application_hostnames` (never the
  management hostname). Limit origins to loopback unless private networking is
  explicitly authorized. Keep management off application ingress.
- Management API replies enforce `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store`, and
  sign-out emits `Clear-Site-Data: "cookies"`. Same-origin `GET` endpoints
  (`/api/v1/owner/passkeys`, `/api/v1/owner/events`) validate `Origin` and
  `Sec-Fetch-Site` when present, while all `POST`/`DELETE` writes require exact
  `Origin` plus `X-Carrothole-CSRF`. Missing or mismatched `Origin` returns `403` with
  `error.code: "wrong-origin"`, whereas a missing or invalid `X-Carrothole-CSRF` header
  (including on passkey management and session sign-out endpoints) returns `403` with
  `error.code: "csrf"`. `/api/v1/owner/bootstrap-status` discloses only
  whether zero active passkeys exist. `/api/v1/owner/events` authenticates and rotates
  session tokens only on connect, performs non-rotating `session_is_active` checks on
  keepalive ticks, caps concurrent subscribers at 8, and caps stream lifetime at 15
  minutes. `StopRoute` requires a fresh passkey command bound to `route.stop`, the
  request digest, and the current enrollment revision.
- Treat Trusted as reviewed endpoints plus any explicitly signed HTTP zone. An existing device gains
  access only after a fresh owner signature over its identity, current revision
  and ordered permissions. Use a distinct signature subject for access extensions.
  Zone access allows claiming unreserved direct children. Give it only to
  devices trusted with those names. Route quotas limit concurrent usage, not
  cumulative DNS or certificate costs. Integrated publication puts the scoped
  credential in host memory. A compromised host can change **any** record in
  the selected DNS zone, even management DNS, and the selected application Pull Zone.
  Pin the API destination and omit credentials from every viewer probe. Restrict the [worker](provision-worker.md)
  to dedicated resources. Provider effects already in flight can outlast revocation.
  Keep checking live authority on ingress independently of DNS and certificate state.
- Bound reads, queues and lifetimes. Fence replaced sessions and expired leases.
  Verify revocation, disconnect and cleanup under concurrency. A single host is a
  deliberate availability limit. Protect offline backups like signing keys.

The connector's OS account and local control socket are trusted to choose
origins. Keep untrusted discovery data separate from the operator-owned
private allowlist. The allowlist constrains the controller, not other programs
running as the connector user. A private host grant lets that device request
RFC 1918 destinations for its assigned public endpoint. Choose confirmation
on each request when the owner must review the exact backend. Revoke the
host grant to stop an existing route immediately. Editing the local file alone
does not cancel active forwarding. After a connector process restart, private
routes need a new controller reconciliation and host authorization.

## GitOps deployment and local tooling

- **Immutable manifest fetch and isolate-local anti-replay:** The Bunny Edge Script deployer
  (`src/deploy/deployer.js`) validates UUID `x-github-delivery` headers and verifies
  the HMAC-SHA256 `x-hub-signature-256` signature before checking or inserting into
  `SeenDeliveries` (512 entries, 1-hour TTL), refusing replays within the same isolate
  with `409`. Because `SeenDeliveries` lives in per-isolate V8 memory, a signed GitHub
  delivery can be accepted more than once across cold starts, isolate restarts, or
  multi-PoP routing (full cross-isolate replay rejection would require an external shared
  store). Residual impact is bounded because every delivery is HMAC-SHA256 authenticated,
  manifests are fetched exclusively by immutable 40-hex non-zero commit SHA
  (`payload.after` on `push`, or resolved tag commit SHA on `release`), never by a
  mutable tag ref, and `reconcile()` is idempotent. Older tag commits remain accepted
  so tag-based Day-1+ rollbacks stay supported.
- **Safe hostname and DNS pruning:** Reconciliation prunes unreferenced custom
  hostnames on the application Pull Zone (deleting certificates before hostnames) and
  orphaned `carrothole-managed` DNS records (`PZ` type 7 and legacy CNAME type 2), while
  protecting `IsSystemHostname`,
  `IsManagedHostname`, `management_hostname`, `worker_dns_zone_domain` subtrees,
  `carrothole:v1:` worker records, user-created DNS records, and `integrated` mode when
  `dnsZone` is unavailable.
- **Workflow input checks:** Deployment template workflows validate `.version`
  against `^[0-9]+\.[0-9]+\.0(-rc\.[1-9][0-9]*)?$` before downloading installers, and
  validate `release.json` `.version` and `sha256:` `.host_digest` before updating
  manifests.
- **Local browser capture and service definitions:** Local GitOps browser token
  capture enforces loopback `Host`, `Origin` checks on POST, constant-time nonce
  comparison, CSP and framing headers, and HTML escaping. `carrothole service` rejects
  control characters, XML metacharacters, and systemd specifiers (`%`, `$`, `\`) in
  executable and state directory paths.

## Post-quantum posture

- **Transport key exchange:** All Rust TLS 1.3 clients and servers (management HTTPS,
  inner WSS TLS, QUIC, and native Bunny API calls) prefer hybrid `X25519MLKEM768`
  (`0x11ec`, pure-Rust FIPS 203 ML-KEM-768 + X25519) with classical `X25519` and
  `secp256r1` fallback. Bunny Pull Zones disable legacy TLS 1.0/1.1 (`EnableTLS1: false`,
  `EnableTLS1_1: false`).
- **Identities and signatures:** Host, device, descriptor, QUIC discovery bundle,
  session handshake, provisioning intent, and offline owner keys use hybrid
  `Ed25519 + ML-DSA-65` (FIPS 204): verification succeeds only when **both** strict
  Ed25519 and ML-DSA-65 accept. Environment and SQLite owner and worker
  configuration store compact 64-hex SHA-256 commitments (`OwnerKeyCommitment`).
- **Browser WebAuthn boundary:** Browser passkey assertions rely on standard browser
  WebAuthn algorithms (`ES256` / `EdDSA` Ed25519), so passkey authentication remains
  classical until browsers standardize post-quantum WebAuthn algorithms. The offline
  owner recovery/bootstrap key is fully hybrid post-quantum.
