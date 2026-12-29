---
name: github-actions
description: Change or review Carrothole GitHub Actions workflows, composite actions, and Copilot setup.
---

# GitHub Actions work

Read `AGENTS.md`, `scripts/check-workflows.sh`, and the relevant workflow or action. For
development setup, also read `docs/development.md` and `compose.yaml`.

Scope job permissions to least privilege on non-PR workflows, quote dynamic values in
shell code, and preserve protected environments and required validation gates. Only the
protected `Release` job may publish tested artifacts; never approve your own deployment
or release.

Run `sh scripts/check-workflows.sh`, `sh scripts/check-delivery.sh`, and
`sh scripts/check-product.sh`.
