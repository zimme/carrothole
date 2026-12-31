---
name: carrothole-setup
description: Scaffold, validate, deploy, and upgrade a declarative Carrothole host using carrothole.json, the hidden carrothole --initial-setup operator command, and the pull-based Bunny Edge Script GitOps reconciler.
---

# Carrothole consumer setup

Use this skill for deploying, adopting, reviewing, validating, or upgrading a
declarative Carrothole host on Bunny Magic Containers. If the task modifies application
code, protocol behavior, release artifacts, or repository CI, switch to
`tunnel-protocol`, `bunny-deployment`, or `github-actions` instead.

## Read first

Read `AGENTS.md`, `docs/architecture.md`, `docs/protocol.md`, `docs/threat-model.md`,
`docs/deployment.md`, and `templates/bunny-deployment/README.md`. Load references as
needed:

- [workflow.md](references/workflow.md): Day-0 setup, Day-1+ GitOps, upgrades, and
  rollback;
- [handoff-schema.md](references/handoff-schema.md): sanitized handoff format for
  pausing or resuming;
- [review-checklist.md](references/review-checklist.md): attacker, operator, and
  supply-chain audit checklist.

## Sparse-prompt intake

When the user gives a short prompt (for example, `"Set up Carrothole on example.com"`),
inspect local tools (`carrothole`, `bunny`, `gh`) and existing repo state first (never
printing secrets), then ask **once** in a single compact confirmation proposing sensible
defaults:

- `domain`: `<domain>` (management at `carrothole.<domain>`)
- `region`: Bunny Magic Containers region code (for example `SE` or `DE`)
- `channel`: `stable` (`MAJOR.MINOR.0`); ask about `rc` (`MAJOR.MINOR.0-rc.N`) only when
  evaluating a pre-release
- `bunny` CLI profile to authorize (for example `zimme`)
- GitHub deployment repository (`<owner/repo>`, private by default; pass `--public-repo`
  if public)

Once approved:

1. Install the verified `carrothole` CLI binary if missing
   (`install.sh` with `CARROTHOLE_VERIFY_ATTESTATION=1`; pass
   `CARROTHOLE_VERSION=<version>` when installing a pre-release `-rc.N` tag since
   `/releases/latest` only returns stable releases).
2. Run `carrothole --initial-setup` with the approved arguments. Do **not** ask to
   install OpenTofu or Terraform, do **not** create an S3 state Storage Zone, and do
   **not** add Bunny API keys to GitHub.
3. After `--initial-setup` finishes and the deployment repo is pushed, probe
   `https://carrothole.<domain>/healthz` and
   `https://carrothole.<domain>/.well-known/carrothole`. If `pending_tls` is non-empty,
   check `dig +short NS <domain>` before assuming DNS is not delegated; if Bunny's
   nameservers are already active, retry
   `carrothole --deploy carrothole.json --bunny-profile <profile>` once to finish TLS
   issuance and `ForceSSL`.

## Post-setup handoff to the user

Once live verification passes, guide the user to:

1. Back up `~/.config/carrothole/offline-owner` privately offline (keep `~/.config/carrothole` out of dotfiles).
2. Register their first owner passkey at `https://carrothole.<domain>` using `carrothole owner-passkey` in a private terminal.
3. Pair a device with `carrothole login <domain>`, approve it in the dashboard, start `carrothole connector`, and expose a service (for example `carrothole http 3000`).

For Day-1+ updates in the deployment repo, recommend CalVer tags (`YYYY.MM.N`, for example `2026.12.1`, `2026.12.2`; SemVer tags also work) while `carrothole.json` pins Carrothole's SemVer `version` and `image_digest`. See [workflow.md](references/workflow.md) for detailed Day-1+, dashboard-fallback, and rollback procedures.

## WebSocket hosts and GitOps pruning

`carrothole --validate carrothole.json` enforces `websocket_hosts` rules (optional strict subset of `application_hostnames`, max 128); see `docs/deployment.md` for Pull Zone `EnableWebSockets` and safe DNS/hostname pruning behavior.

## Hidden operator commands

Everyday `carrothole --help` stays focused on tunneling (pass `--help` with each flag below for full options):

- **Day-0 setup:** `carrothole --initial-setup --domain <domain> --region <REGION> --bunny-profile <profile> --repo <owner/repo> --json`
- **Offline validation:** `carrothole --validate carrothole.json --json`
- **Read-only plan:** `carrothole --deploy carrothole.json --plan --bunny-profile <profile> --json`
- **Manual convergence:** `carrothole --deploy carrothole.json --plan-hash <sha256:...> --bunny-profile <profile> --json`
- **Rotate GitHub read token:** `carrothole --initial-setup --set-github-token --bunny-profile <profile> --repo <owner/repo>`
- **Upgrade GitOps Edge Script only:** `carrothole --initial-setup --update-gitops --bunny-profile <profile>`

## Leak-free secret boundary

- All secret minting, encrypted Edge Script uploads, webhook registration, and private-repo `GITHUB_READ_TOKEN` capture stay inside the compiled `carrothole` binary.
- Never run secret-producing shell pipes (`bunny config show`, `bunny storage zones credentials`, raw `POST /apikey/scoped`) or inspect any Bunny CLI profile not explicitly authorized by the user.
- GitHub holds only public `carrothole.json` and the webhook URL/HMAC secret; the host container holds zero `MagicContainers.Update` permissions.
- Every release `version` must be paired with its SLSA-verified `image_digest`.
- Reject any handoff containing secrets or private keys; use only [handoff-schema.md](references/handoff-schema.md).
