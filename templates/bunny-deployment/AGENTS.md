# Carrothole deployment repository rules

Read `.agents/skills/carrothole-setup/SKILL.md` before changing this repository.

## Allowed actions

- Edit `carrothole.json` and run `carrothole --validate carrothole.json` offline before
  opening a pull request.
- Run `carrothole --initial-setup` or `carrothole --deploy --plan` using the user's
  explicitly authorized `--bunny-profile <name>`. Secret handling stays inside the
  compiled `carrothole` binary and never enters shell stdout or transcripts.
- To upgrade the Bunny Edge Script deployer itself (keeping secrets untouched), run
  `carrothole --initial-setup --update-gitops --bunny-profile <name>`.

## Non-negotiable boundaries

- Never request, print, commit, or pipe Bunny API keys, GitHub PATs, webhook secrets,
  offline owner private keys, passkey responses, or connector state.
- Never weaken `.github/workflows/check.yml` or add Bunny secrets to GitHub Actions.
- Default to `channel: "stable"`. Use `channel: "rc"` only with explicit user approval.
- Always pair `version` with its SLSA-verified `image_digest`.
