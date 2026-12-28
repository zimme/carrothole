---
name: bunny-deployment
description: Work on Bunny Magic Container, CDN, release image, and credential-safe deployment configuration.
---

# Bunny deployment work

Read `AGENTS.md`, `docs/architecture.md`, and `docs/deployment.md`. Recheck current
official Bunny and GitHub documentation before changing platform claims or APIs.

Keep releases tag-only and immutable. Pin actions to stable commit SHAs; never use a
mutable branch action. Never expose deployment secrets to pull requests or coding
agents. Pause for human-only dashboard and private-terminal steps and resume only from
non-sensitive IDs, hostnames, image digests, and health status.

Do not enable multiple regions or host replicas. Keep legacy TLS 1.0/1.1 disabled
(`EnableTLS1: false`, `EnableTLS1_1: false`) on both Pull Zones, disable caching and
origin retries, preserve `AddHostHeader: true`, and enable `EnableWebSockets` on the
management Pull Zone and on the application Pull Zone only when `websocket_hosts` is
non-empty. Verify production containers are non-root, health endpoints match probe
roles (`/healthz` on port `8080`), dynamic traffic is not cached, and the deployed image
is one already tested and published by the release workflow.

For a consumer deployment, use the `carrothole-setup` skill and the copyable template
under `templates/bunny-deployment/`. When changing declarative deployment logic
(`src/deploy/manifest.rs`, `src/deploy/reconcile.rs`, `src/deploy/deployer.js`, and
`templates/bunny-deployment/`), verify:

- strict `carrothole.json` schema validation (including `channel`, `image_digest`,
  `application_hostnames`, `websocket_hosts`, `manage_dns`, `provisioning`, and `gitops`);
- Magic Containers single-region/single-replica (`/data` volume) and Pull Zone/DNS
  convergence in `reconcile.rs` and `src/deploy/deployer.js`;
- GitOps webhook validation (UUID `x-github-delivery`, HMAC-SHA256 verification before
  isolate-local `SeenDeliveries` recording, immutable 40-hex commit SHA manifest fetch);
- safe Pull Zone hostname and `carrothole-managed` CNAME pruning (removing TLS
  certificates before hostnames while protecting system/managed, management, worker,
  and un-zoned integrated hostnames); and
- secret-free protected default-branch workflows and standalone template instructions.
