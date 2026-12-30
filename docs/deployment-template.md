# Consumer GitOps deployment template

[`templates/bunny-deployment`](../templates/bunny-deployment) is a minimal, copyable
starting repository for operating one released Carrothole host declaratively with
`carrothole.json`, the hidden `carrothole --initial-setup` operator command, and a
pull-based Bunny Edge Script GitOps reconciler.

No Terraform, OpenTofu, remote state bucket, or Bunny API keys in GitHub are required.

## Day 0 setup

Install the verified `carrothole` CLI, run `bunny login` once, and execute inside your
new private deployment repository:

```sh
carrothole --initial-setup \
  --domain example.com \
  --region SE \
  --bunny-profile <profile> \
  --repo <owner/repo>
```

`carrothole --initial-setup` performs these steps inside the compiled Rust binary:

1. Initializes the hybrid `Ed25519 + ML-DSA-65` offline owner identity in
   `~/.config/carrothole/offline-owner` and writes only the 64-hex public commitment into
   `carrothole.json`.
2. Writes the minimal repo files (`carrothole.json`, `README.md`, `AGENTS.md`,
   `.agents/skills/carrothole-setup/SKILL.md`, `.gitignore`,
   `.github/workflows/check.yml`, and `.github/workflows/check-updates.yml`).
3. Converges Bunny in one idempotent pass: DNS zone (when `manage_dns` is `true`),
   Magic Containers app (1 region, 1 replica, `/data` volume, pinned version and
   `image_digest`, `/healthz` probes), both hardened Pull Zones (no caching, no retries,
   legacy TLS 1.0/1.1 disabled, WebSockets on management and conditionally on application
   when `websocket_hosts` is non-empty), exact hostnames, Bunny Pull Zone (`PZ`, type 7)
   DNS records (migrating legacy `carrothole-managed` CNAMEs), free TLS, and pruning of
   removed custom hostnames and orphaned `carrothole-managed` DNS records.
4. Mints a resource-pinned scoped Bunny API key (`POST /apikey/scoped`) and random
   webhook secret strictly in memory, deploys the Bunny Edge Script reconciler
   (`src/deploy/deployer.js`), uploads write-only encrypted secrets, optionally captures
   a fine-grained read-only GitHub PAT (`github_pat_` only; classic `ghp_` tokens are
   rejected) through a one-shot loopback browser form (or echo-off TTY prompt), and
   registers the GitHub webhook over stdin. Because GitHub's pre-filled link cannot
   pre-select a repository, select **Repository access: Only select repositories ->
   `<owner/repo>`** and confirm **Repository permissions: Contents: Read-only**
   (**Metadata: Read-only** is added automatically).
   (Note: `SeenDeliveries` anti-replay in `src/deploy/deployer.js` is isolate-local; see
   [threat model](threat-model.md#gitops-deployment-and-local-tooling).)

For manual or CI runs without the Edge Script, pass `--no-gitops` and use:

```sh
carrothole --deploy carrothole.json --plan --bunny-profile <profile>
carrothole --deploy carrothole.json --plan-hash <sha256:...> --bunny-profile <profile>
```

See [`templates/bunny-deployment/README.md`](../templates/bunny-deployment/README.md)
for the complete consumer workflow.

## Declared topology

Both `carrothole --deploy` and the Bunny Edge Script reconciler enforce identical
hardcoded invariants:

- one Magic Container application in one allowed and required region;
- one running host instance with autoscaling disabled (`min = 1, max = 1`);
- one persistent volume mounted at `/data` with private state under `/data/state`;
- one port-8080 management CDN endpoint for the dashboard, API, and connector WSS;
- one port-8081 CDN endpoint for exact public application hostnames; and
- no wildcard hostnames, no direct public container ports, no caching, no origin
  retries, and legacy TLS 1.0/1.1 disabled.

## Automated update PRs

The template's `.github/workflows/check-updates.yml` runs weekly (or on demand) with
zero Bunny secrets. It checks `zimme/carrothole` releases matching `channel` (`stable`
or `rc`) in `carrothole.json`, verifies the GitHub SLSA attestation on
`carrothole-deployment.tar.gz`, and opens a PR bumping `version` and `image_digest`.
