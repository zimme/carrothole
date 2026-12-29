# Agent instructions

Carrothole is a security-sensitive reverse tunnel written in Rust.
This file is the canonical instruction source for all coding agents.

## Agent workflow

AI agents do the repository's implementation, tests, documentation, and review work.
Complete the requested change and its verification; do not leave routine coding steps
for a human. Humans make product and deployment decisions and perform private credential
operations. If a required decision or credential is unavailable, finish the independent
work and report the precise remaining step without asking for a secret.

Read the nearest `AGENTS.md` first; the copyable deployment template has its own.
Task-specific skills are discoverable under `.agents/skills/`:

| Skill | Perspective / when to load |
| --- | --- |
| `carrothole` | Consumer usage: exposing local HTTP/TCP/UDP services, webhooks, or Compose/K8s routes on an existing host |
| `carrothole-setup` | Operator/deployment agent: deploying, adopting, reviewing, or auditing a released host template |
| `bunny-deployment` | Maintainer: changing this repo's deployment template, provider usage, or release pipeline |
| `tunnel-protocol` | Maintainer: changing Rust host/connector, wire protocol, crypto, routing, or dashboard |
| `github-actions` | Maintainer: changing CI, release, or security workflows |
| `code-review` | Reviewer: reviewing pull requests for correctness, security, and operability defects |

Before editing, inspect the current code, its tests, and the relevant contract docs.
Keep changes focused, add behavior tests when behavior changes, and update affected
documentation in the same change.

Before changing tunnel placement, read the
[Carrothole routing decision](docs/decisions/carrothole-edge-routing.md).
Read the architectural decisions in `docs/decisions/` (especially the
[runtime decision](docs/decisions/rust-runtime.md)) and the contracts in
[architecture](docs/architecture.md), [protocol](docs/protocol.md), and
[threat model](docs/threat-model.md). There is one product and one Cargo version.
Link behavior evidence when completing work.

### Rule enforcement

- **Promote to deterministic checks:** Encode rules, invariants, and guardrails in
  types/newtypes that make invalid states unrepresentable, `[lints.rust]` /
  `[lints.clippy]`, `tsc`, `shellcheck`, OpenAPI/contract tests, `scripts/check-*.sh`,
  or mutation witnesses in `scripts/check-rust.sh` whenever possible.
- **Trim enforced prose:** Once a deterministic gate enforces a rule, shrink or remove
  the redundant prose from `AGENTS.md` and `.agents/skills/*/SKILL.md` so only
  judgment calls, human checkpoints, and skill routing remain.
- **Preserve checks:** Never weaken or remove a deterministic gate or mutation witness
  to make a change pass.

## Code map and validation

- `src/` holds the library, host, and CLI. `dashboard/` is embedded in the host.
- Read [docs/architecture.md](docs/architecture.md), [docs/protocol.md](docs/protocol.md), and [docs/threat-model.md](docs/threat-model.md) for trust boundaries, and [docs/AGENTS.md](docs/AGENTS.md) before editing docs.
- See [docs/development.md](docs/development.md) for the pinned toolchain and individual checks. Run focused `cargo test --locked` tests, then `sh scripts/check-all.sh` (or `sh scripts/check-all.sh --full` before release/PR; `--fast` skips Rust/image/supply-chain). Mechanical rules are enforced by `[lints.rust]` / `[lints.clippy]` in `Cargo.toml` and `scripts/check-{product,workflows,delivery,secrets}.sh`.
- Keep per-worktree Compose resources isolated and use random loopback ports for tests.
- Check [docs/versioning.md](docs/versioning.md) before changing public APIs or releases.

## Invariants

- Preserve one region, one host instance, and one active connector per enrollment. Do
  not claim multi-region, multi-replica, or end-to-end HTTP/2 support. Application
  WebSocket, TCP, and UDP routes are disabled by default and require explicit host
  configuration, owner grants, and provider/Anycast mapping.
- Preserve the trust boundaries in [docs/threat-model.md](docs/threat-model.md) and
  [docs/protocol.md](docs/protocol.md): exact-host HTTP routing, explicit TCP/UDP
  port grants, loopback-default origins, hybrid `Ed25519 + ML-DSA-65` auth,
  `X25519MLKEM768` TLS 1.3, header stripping, and zero secret logging.
- Never request credentials in an agent-controlled conversation or command. Pause while
  a human uses the dashboard or a private interactive terminal.
- Do not move the tunnel data plane or live session host onto Edge Scripting or Bunny
  Database: neither supplies documented affinity for the process holding the live
  connector session (Edge Scripting is used only for the stateless, pull-based GitOps
  reconciler in `src/deploy/deployer.js`).
- Agents may prepare stable or evaluation releases and create new version tags on
  reviewed, validated `main` commits to trigger `.github/workflows/release.yml`, without
  additional conversational approval. Follow [docs/versioning.md](docs/versioning.md)
  and verify that the protected `Release` environment requires a human reviewer and
  permits the proposed tag before creating it. Publication runs only through that
  workflow after human approval in GitHub Actions; never approve or bypass that gate,
  weaken its protection, publish directly, or move existing release tags. If the
  required protection cannot be verified, finish preparation and report the remaining
  human step.
- Bunny resources and deployments require explicit authorization.
- Keep `templates/bunny-deployment` copyable and self-contained. Its live workflows are
  manual, default-branch-only, protected-environment operations; PR checks receive no
  deployment or state credentials.
- Add behavior tests for protocol/security changes and run the production-image Compose
  integration path.
- Use Conventional Commits. Follow [docs/versioning.md](docs/versioning.md) for
  releases; stable consumer deployment remains the default, and `-rc.N` evaluation
  releases require explicit opt-in.

Copilot setup uses the same Dev Container as CI and installs frozen dependencies. In a
Copilot session, run commands with `docker compose exec -T --user vscode development`;
start the service with `docker compose up --build --detach development` if it is no
longer running.

## Correctness evidence

Read [docs/correctness.md](docs/correctness.md) before changing protocol, authorization,
persistence, or lifecycle behavior. Enumerate applicable input, identity, time,
lifecycle, concurrency, partial-effect, and exposure cases before implementation and map
each to a behavior test or enforced invariant. Security changes must maintain a
mutation witness in `scripts/check-rust.sh`; replace a witness that a control change
outgrows rather than removing the gate. Prefer explicit state/event transitions and one
owner for effects, with awaited cleanup and bounded cancellation.

## Completion

Run the validation gates above. Review the diff for secrets, generated output, stale
branding, unsupported claims, and unrelated changes. In the handoff, summarize the
change, test evidence, compatibility or security impact, and checks that could not run.
Never claim a check passed unless it ran against the current change.
