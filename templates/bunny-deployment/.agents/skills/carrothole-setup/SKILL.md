---
name: carrothole-setup
description: Scaffold, validate, deploy, and upgrade a declarative Carrothole host using carrothole.json, the hidden carrothole --initial-setup operator command, and the pull-based Bunny Edge Script GitOps reconciler.
---

# Carrothole consumer setup

Use this skill for setting up, reviewing, validating, or upgrading a declarative
Carrothole host deployment on Bunny Magic Containers.

## Sparse-prompt intake

When the user asks to set up Carrothole on `<domain>` from an empty folder:

1. Check local tools (`carrothole`, `bunny`, `gh`) without printing any credentials.
2. Ask **once** in a single compact confirmation proposing sensible defaults:
   - `domain`: `<domain>` (management at `carrothole.<domain>`)
   - `region`: Bunny Magic Containers region code (for example `SE` or `DE`)
   - `channel`: `stable` (ask only if opting into `rc`)
   - `bunny` CLI profile to authorize (for example `zimme`)
   - GitHub deployment repo (`<owner/repo>`, private by default; pass `--public-repo` if public)
3. Once approved, install the verified `carrothole` CLI if missing (pass
   `CARROTHOLE_VERSION=<version>` to `install.sh` for `-rc.N` pre-releases) and run
   `carrothole --initial-setup`. Do not ask the user to install OpenTofu or Terraform,
   do not create an S3 state Storage Zone, and do not put Bunny secrets in GitHub.
   When `--initial-setup` opens the local GitHub token form for a private repo, remind
   the user that GitHub's pre-filled link cannot pre-select a single repository, so
   they must choose **Repository access: Only select repositories -> `<owner/repo>`**
   and confirm **Repository permissions: Contents: Read-only** (fine-grained
   `github_pat_` only; classic `ghp_` tokens are rejected).
4. After `--initial-setup` finishes and the deployment repo is pushed, probe
   `https://carrothole.<domain>/healthz` and
   `https://carrothole.<domain>/.well-known/carrothole`. If `pending_tls` is non-empty,
   check `dig +short NS <domain>` before assuming DNS is not delegated; if Bunny's
   nameservers are already active, retry
   `carrothole --deploy carrothole.json --bunny-profile <profile>` once to finish TLS
   issuance and `ForceSSL`.

## Post-setup handoff to the user

Once live verification passes, give the user concise step-by-step instructions for:

1. **Backing up the offline owner key:** back up `~/.config/carrothole/offline-owner`
   privately offline, and keep `~/.config/carrothole` out of any dotfiles repo.
2. **Claiming ownership (registering the first owner passkey):**
   - Open `https://carrothole.<domain>`, expand **Register the first owner passkey**,
     and click **Create registration challenge**.
   - In a private terminal, run `carrothole owner-passkey` (no extra env var needed).
   - Paste the single-line challenge JSON, compare the displayed host fingerprint, type
     `yes`, and paste the returned one-time signature back into the browser form to
     register the passkey.
   - Click **Continue with passkey** to sign in.
3. **Pairing a device and exposing a local service:**
   - Run `carrothole login <domain>` in a private terminal, verify the host fingerprint
     and pairing phrase, and approve the device in the dashboard.
   - Start `carrothole connector` and expose a local service (for example
     `carrothole http 3000`).

For Day-1+ config changes and upgrades in the deployment repo, recommend CalVer tags
(`YYYY.MM.DD` or `YYYY.MM.DD.N` for same-day deploys; SemVer tags are also accepted)
while `carrothole.json` pins Carrothole's SemVer `version` and `image_digest`.

## Device grants and persistent services

When explaining device approval and tunnel lifetimes to the user:

- **Approval prompts are short-lived (15 minutes):** pending device pairings and
  per-route confirmation prompts expire quickly by design so unattended requests never
  linger.
- **Active grants and route lifetimes are separate:** when approving an always-on
  server running `carrothole-controller` (Docker Compose or Kubernetes), enable
  **Persistent routes**, review **Advanced limits** (which opens automatically), and
  choose an appropriate **Grant expires after** (up to `1 year`) and **Maximum
  lifetime for each route** (up to `30 days`) so the server does not lose access after
  24 hours.
- **Automatic recovery:** `carrothole-controller` automatically rotates and
  re-establishes persistent routes when a route lifetime expires, is released, or is
  revoked, as long as an active grant covers the hostname. Explicit owner denials are
  not retried automatically.

## WebSocket hosts, client IP forwarding, and GitOps pruning

`carrothole --validate carrothole.json` enforces `websocket_hosts` rules (optional strict subset of `application_hostnames`, max 128). Reconciliation updates `EnableWebSockets` on the application Pull Zone accordingly and safely prunes orphaned custom hostnames and `carrothole-managed` DNS records (PZ and legacy CNAME) while preserving system, management, worker, and un-zoned integrated hostnames.

Because Bunny Magic Containers CDN-only deployments expose no direct public ports, `forward_client_ip` defaults to `true` in `carrothole.json` (setting `CARROTHOLE_FORWARD_CLIENT_IP=true`), so the host accepts only a single strictly parsed `X-Forwarded-For` IP from Bunny's edge and re-emits canonical `X-Forwarded-For` and `X-Real-IP` headers (set `"forward_client_ip": false` to disable). When exposing reverse-proxy-strict backends (for example Home Assistant), configure `use_x_forwarded_for: true` and `trusted_proxies: [127.0.0.1, ::1]` on the backend *before* enabling client IP forwarding so it accepts requests with `200` instead of returning `400 Bad Request` (Home Assistant 2026+ stores HTTP settings in `.storage/http` after migration; older releases use `configuration.yaml`).

Note that Bunny's web dashboard may display the target column blank for `PZ` (`Type: 7`) DNS records linked to Magic Containers Pull Zones (`OriginType: 5`), because those Pull Zones are omitted from `GET /pullzone`. This is a dashboard display quirk only; verify the actual linkage with `bunny api GET /dnszone/<id> --profile <profile>` (`LinkName`) and live DNS queries (`dig`).

## Commands

Pass `--help` with each operator command for full flags:

- **Initial setup:**
  `carrothole --initial-setup --domain <domain> --region <REGION> --bunny-profile <profile> --repo <owner/repo> --json`
- **Offline validation (no secrets):**
  `carrothole --validate carrothole.json --json`
- **Read-only live plan:**
  `carrothole --deploy carrothole.json --plan --bunny-profile <profile> --json`
- **Manual convergence:**
  `carrothole --deploy carrothole.json --plan-hash <sha256:...> --bunny-profile <profile> --json`
- **Rotate GitHub read token:**
  `carrothole --initial-setup --set-github-token --bunny-profile <profile> --repo <owner/repo>`
- **Upgrade GitOps Edge Script only:**
  `carrothole --initial-setup --update-gitops --bunny-profile <profile>`

## Security boundaries

- All secret generation, scoping, encrypted Edge Script upload, and loopback browser
  PAT handoff stay inside the compiled `carrothole` binary. Never run secret-producing
  shell pipes (`bunny storage zones credentials`, `bunny config show`, or raw
  `POST /apikey/scoped` via shell).
- Never query, inspect, or use any Bunny CLI profile other than the single profile
  explicitly authorized by the user.
- GitHub holds only public `carrothole.json` plus the webhook URL/HMAC secret; zero
  Bunny API keys live in GitHub.
- The running Carrothole host container holds zero `MagicContainers.Update` permissions.
- Every release `version` must be paired with its SLSA-verified `image_digest`.
- For pausing or resuming across sessions, use only sanitized facts matching
  [references/handoff-schema.md](references/handoff-schema.md).
