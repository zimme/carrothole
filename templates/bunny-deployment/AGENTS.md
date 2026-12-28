# Carrothole deployment repository rules

Read `.agents/skills/carrothole-setup/SKILL.md` before changing this repository.

## Allowed actions

- Edit `carrothole.json` (version, `image_digest`, `channel`, `application_hostnames`,
  `websocket_hosts`, `manage_dns`, `volume_size_gb`, `provisioning`, `gitops`). Any
  `websocket_hosts` entry must also appear in `application_hostnames` (max 128).
- Run `carrothole --validate carrothole.json` offline before opening a pull request.
- Run `carrothole --initial-setup` or `carrothole --deploy --plan` using the user's
  explicitly authorized `--bunny-profile <name>`. Secret handling happens entirely
  inside the compiled `carrothole` binary and never enters shell stdout or transcripts.
- To upgrade the Bunny Edge Script deployer itself (keeping secrets untouched), run
  `carrothole --initial-setup --update-gitops --bunny-profile <name>`.

## Non-negotiable boundaries

- Never request, print, commit, or pipe Bunny API keys, GitHub PATs, webhook secrets,
  offline owner private keys, passkey responses, or connector state.
- Never weaken `.github/workflows/check.yml` or add Bunny secrets to GitHub Actions.
- Default to `channel: "stable"` (`MAJOR.MINOR.0`). Use `channel: "rc"`
  (`MAJOR.MINOR.0-rc.N`) only with explicit user approval.
- Always pair `version` with the SLSA-verified `image_digest` (`sha256:...`).
