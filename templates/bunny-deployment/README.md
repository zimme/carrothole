# Carrothole deployment repository

This repository declaratively manages one Carrothole host on Bunny Magic Containers.
All desired host configuration (domain, region, pinned release version, OCI digest,
release channel, owner public key commitment, and exact application hostnames) lives in
`carrothole.json`.

No Terraform, OpenTofu, remote state bucket, or Bunny API keys in GitHub are required.

## Day 0 setup

1. Ensure `carrothole` and `bunny` are installed (`bunny login` completed once).
2. Run the hidden operator setup command from this repository:

```sh
carrothole --initial-setup \
  --domain example.com \
  --region SE \
  --bunny-profile <profile> \
  --repo <owner/repo>
```

The command handles everything in one leak-free pass:

- Generates your offline hybrid `Ed25519 + ML-DSA-65` owner identity under
  `~/.config/carrothole/offline-owner` and writes only the 64-hex public commitment to
  `carrothole.json`.
- Creates or updates the Bunny DNS zone (when `manage_dns` is `true`), Magic
  Containers app, and hardened management/application Pull Zones (no cache, no retries,
  legacy TLS 1.0/1.1 disabled, WebSockets on management and conditionally on
  application when `websocket_hosts` is non-empty).
- Mints a resource-pinned scoped Bunny API key and random webhook secret strictly in
  memory, deploys the pull-based Bunny Edge Script reconciler, stores both values in
  Bunny's encrypted write-only Edge Script secrets, and registers the GitHub webhook.
- For private repositories, opens a local one-shot loopback form with a pre-filled
  GitHub fine-grained PAT link (`contents: read`) so the token goes directly into Bunny
  without touching AI chat, shell history, or logs. Because GitHub's pre-filled link
  cannot pre-select a repository, choose **Repository access: Only select repositories
  -> `<owner/repo>`**, confirm **Contents: Read-only** (**Metadata: Read-only** is
  added automatically), and paste the fine-grained `github_pat_` token (classic `ghp_`
  tokens are rejected).

Pass `--public-repo` for public deployment repositories (no GitHub read token needed),
`--no-gitops` to skip the Edge Script and manage deploys manually via
`carrothole --deploy`, or `--scaffold-only` to generate files without touching Bunny.

## Claim ownership and first tunnel

1. Back up `~/.config/carrothole/offline-owner` privately offline (keep
   `~/.config/carrothole` out of any dotfiles repo).
2. Open `https://carrothole.<domain>`, expand **Register the first owner passkey**,
   and click **Create registration challenge**.
3. In a private terminal, run `carrothole owner-passkey`, paste the challenge JSON,
   verify the host fingerprint, type `yes`, and paste the returned one-time signature
   back into the dashboard to register your passkey.
4. Click **Continue with passkey** to sign in.
5. Run `carrothole login <domain>`, approve the device in the dashboard, start
   `carrothole connector` (or install it persistently with `carrothole service install`),
   and expose a service (for example `carrothole http 3000`).

Pending device pairings and per-route confirmation prompts expire quickly (15 minutes).
Active grants last up to 1 year and individual routes up to 30 days. For always-on
servers running `carrothole-controller` (Docker Compose or Kubernetes), enable
**Persistent routes** and pick suitable limits under **Advanced limits**; the
controller automatically renews expired persistent routes while an active grant covers
the hostname.

## Day 1+ changes (declarative GitOps)

1. Edit `carrothole.json` (version, `image_digest`, `channel`, `application_hostnames`,
   `websocket_hosts`, `forward_client_ip`, or `provisioning`). Set `websocket_hosts` to
   the exact subset of `application_hostnames` (up to 128 entries) that require viewer
   WebSocket upgrades. `forward_client_ip` defaults to `true` on Bunny CDN-only
   deployments so origins receive canonical `X-Forwarded-For` and `X-Real-IP` headers
   from Bunny's edge (set `"forward_client_ip": false` to disable). Backends that
   enforce trusted proxies (such as Home Assistant) need `use_x_forwarded_for: true`
   and `trusted_proxies: [127.0.0.1, ::1]` (Home Assistant 2026+ stores HTTP settings
   in `.storage/http` after migration; older releases use `configuration.yaml`).
2. Open a pull request. The secret-free `Check deployment` workflow verifies the release
   manifest with `carrothole --validate carrothole.json`.
3. Merge and push a CalVer tag (recommended, for example `2026.12.27` or
   `2026.12.27.1`; SemVer tags are also accepted) or publish a matching GitHub
   Release. Bunny's Edge Script verifies the webhook HMAC and isolate-local delivery ID,
   fetches `carrothole.json` at the tag's immutable commit SHA (`payload.after` on tag
   pushes, or the resolved release tag commit SHA), validates every invariant, converges
   Bunny, uses native Bunny Pull Zone (`PZ`, type 7) DNS records (migrating legacy
   `carrothole-managed` CNAMEs), caps webhook TLS checks so GitHub's 10-second webhook
   timeout does not trip, and prunes removed custom Pull Zone hostnames (certificates
   first) and orphaned `carrothole-managed` DNS records while protecting worker-owned
   zones/records. Set
   optional `gitops.tag_prefix` only if you want a custom prefix such as `prod-`.

To run the same reconciler manually instead of using the webhook:

```sh
carrothole --deploy carrothole.json --plan --bunny-profile <profile>
carrothole --deploy carrothole.json --bunny-profile <profile>
```

To upgrade the GitOps Edge Script deployer itself when a new Carrothole release updates
it (without rotating secrets or touching the host container):

```sh
carrothole --initial-setup --update-gitops --bunny-profile <profile>
```

## Automated update PRs

`.github/workflows/check-updates.yml` runs weekly (or on demand) with zero Bunny
secrets. It checks `zimme/carrothole` releases matching `channel` (`stable` or `rc`),
verifies the GitHub SLSA attestation on `carrothole-deployment.tar.gz`, and opens a PR
updating `version` and `image_digest` in `carrothole.json`.

## Rules for AI agents

Read [AGENTS.md](AGENTS.md) and
[.agents/skills/carrothole-setup/SKILL.md](.agents/skills/carrothole-setup/SKILL.md)
before making changes. Never request, print, or commit secrets.
