---
name: bunny-deployment
description: Work on Bunny Magic Container, CDN, release image, and credential-safe deployment configuration.
---

# Bunny deployment work

Read `AGENTS.md`, `docs/architecture.md`, and `docs/deployment.md`. Recheck current
official Bunny and GitHub documentation before changing platform claims or APIs.

Pause for human-only dashboard and private-terminal steps and resume only from
non-sensitive IDs, hostnames, image digests, and health status. Verify any deployed
image is already tested and published by the release workflow.

For a consumer deployment, use `carrothole-setup` and `templates/bunny-deployment/`.
When changing declarative deployment logic (`src/deploy/manifest.rs`,
`src/deploy/reconcile.rs`, `src/deploy/deployer.js`, `templates/bunny-deployment/`),
preserve single-region/single-replica sizing, Pull Zone hardening, strict manifest
validation, GitOps webhook verification/pruning, and secret-free workflows as enforced
by `reconcile.rs` / `deployer.js` tests, `scripts/check-rust.sh`, and
`scripts/check-image.sh`, and update `docs/deployment.md` if operator behavior changes.
