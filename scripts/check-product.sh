#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
js_rt=$(printf 'de%s' 'no')
for path in CHANGELOG.md "${js_rt}"*.json "${js_rt}"*.lock Dockerfile.rust* compose.rust.yaml third_party/frp.* apps packages; do
  if [ -e "$path" ]; then echo "Retired product input: $path" >&2; exit 1; fi
done
if grep -Ein "${js_rt}[ :/@.]|frp[ :/@.]|"'Dockerfile\.rust' Dockerfile compose*.yaml .github/workflows/*.yml; then
  echo 'Unexpected legacy build or release path' >&2
  exit 1
fi
# Prevent the forbidden legacy JS runtime word across tracked text files
# (only the historical Accepted ADR docs/decisions/rust-runtime.md is exempt).
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  bad_rt=$(git ls-files -z | xargs -0 grep -IinH "$js_rt" -- | grep -Ev '^docs/decisions/rust-runtime\.md:' || true)
else
  bad_rt=$(find . \( -name .git -o -name target -o -name node_modules -o -name coverage -o -name __pycache__ -o -name .terraform \) -prune -o -type f ! -path './docs/decisions/rust-runtime.md' -print0 | xargs -0 grep -IinH "$js_rt" -- || true)
fi
if [ -n "$bad_rt" ]; then
  printf '%s\n' "$bad_rt" >&2
  echo 'Forbidden legacy JS runtime reference found (only docs/decisions/rust-runtime.md is exempt)' >&2
  exit 1
fi
# Prevent stale pre-rename product branding without embedding the literal token here.
old_brand=$(printf 'bun%s[-_ ]?hole' 'ny')
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  bad_brand=$(git ls-files -z | xargs -0 grep -IinHE "$old_brand" -- || true)
else
  bad_brand=$(find . \( -name .git -o -name target -o -name node_modules -o -name coverage -o -name __pycache__ -o -name .terraform \) -prune -o -type f -print0 | xargs -0 grep -IinHE "$old_brand" -- || true)
fi
if [ -n "$bad_brand" ]; then
  printf '%s\n' "$bad_brand" >&2
  echo 'Stale product branding found in tracked files' >&2
  exit 1
fi
for file in scripts/*.sh .devcontainer/*.sh tests/check_release_test.sh; do sh -n "$file"; done
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import json, pathlib, py_compile, sys
for p in sorted(pathlib.Path(".").rglob("*.py")):
    if any(part in {".git", "target", ".terraform", "__pycache__"} for part in p.parts):
        continue
    py_compile.compile(str(p), doraise=True)
for p in sorted(pathlib.Path(".").rglob("*.json")):
    if any(part in {".git", "target", ".terraform", "node_modules"} for part in p.parts):
        continue
    json.loads(p.read_text(encoding="utf-8"))
'
fi
grep -Eq '^FROM .*@sha256:[0-9a-f]{64} AS runtime-base$' Dockerfile
for target in host connector; do
  grep -Eq "^FROM runtime-base AS $target$" Dockerfile
  grep -q "^      target: $target$" compose.test.yaml
done
grep -Fq 'cargo build --offline --locked --release --bin carrothole-host --bin carrothole --bin carrothole-controller' Dockerfile
check_skill_frontmatter() {
  skill_file=$1
  skill_dir=$(basename "$(dirname "$skill_file")")
  awk -v dir="$skill_dir" -v file="$skill_file" '
    NR == 1 && $0 != "---" { print "Missing YAML frontmatter in " file > "/dev/stderr"; exit 1 }
    NR > 1 && $0 == "---" { closed = 1; exit }
    /^name:[[:space:]]*/ { n = $0; sub(/^name:[[:space:]]*/, "", n); gsub(/^["'\'']|["'\'']$/, "", n); name = n }
    /^description:[[:space:]]*/ { d = $0; sub(/^description:[[:space:]]*/, "", d); desc = d }
    END {
      if (!closed) { print "Unclosed YAML frontmatter in " file > "/dev/stderr"; exit 1 }
      if (name != dir) { print "Skill name " name " != directory " dir " in " file > "/dev/stderr"; exit 1 }
      if (desc == "") { print "Missing description in " file > "/dev/stderr"; exit 1 }
    }
  ' "$skill_file" || exit 1
}
for skill_file in .agents/skills/*/SKILL.md; do
  check_skill_frontmatter "$skill_file"
  skill_dir=$(basename "$(dirname "$skill_file")")
  grep -Fq "\`$skill_dir\`" AGENTS.md || {
    echo "Skill '$skill_dir' is not listed in root AGENTS.md" >&2
    exit 1
  }
done
for skill_file in templates/bunny-deployment/.agents/skills/*/SKILL.md; do
  check_skill_frontmatter "$skill_file"
done
release=.github/workflows/release.yml
grep -Fxq '    environment: Release' "$release"
grep -Fq 'sh scripts/check-release.sh "$TAG"' "$release"
ci=.github/workflows/ci.yml
grep -Fq 'sh scripts/check-image.sh "$RUNNER_TEMP/host-image-id" "$RUNNER_TEMP/connector-image-id"' "$ci"
grep -Fq 'sh scripts/prepare-release-inputs.sh' "$ci"
grep -Fq 'python3 scripts/fetch-release-inputs.py' "$release"
if grep -Eq 'check-image\.sh|docker (build |compose )|cargo build' "$release"; then
  echo 'Unexpected build in the tag workflow' >&2
  exit 1
fi
for role in host connector; do
  grep -Fq "ghcr.io/\${{ github.repository }}-$role" "$release"
done
cmp -s .agents/skills/carrothole-setup/references/handoff-schema.md \
  templates/bunny-deployment/.agents/skills/carrothole-setup/references/handoff-schema.md || {
  echo 'handoff-schema.md drifted between root and templates/bunny-deployment' >&2
  exit 1
}

# Pure POSIX sh + awk Markdown link and #heading-anchor checker.
slugify_headings() {
  awk '
    /^```/ || /^~~~/ { fence = !fence; next }
    fence { next }
    /^#+[ \t]+/ {
      match($0, /^#+/)
      if (RLENGTH > 6) next
      line = substr($0, RLENGTH + 1)
      sub(/^[ \t]+/, "", line)
      sub(/[ \t]+#+[ \t]*$/, "", line)
      sub(/[ \t]+$/, "", line)
      line = tolower(line)
      gsub(/`/, "", line)
      # Strip inline markdown links [text](url) -> text without interval/backreference quirks
      while (match(line, /\[[^][]+\]\([^()]+\)/)) {
        chunk = substr(line, RSTART + 1, RLENGTH - 1)
        mid = index(chunk, "](")
        label = substr(chunk, 1, mid - 1)
        line = substr(line, 1, RSTART - 1) label substr(line, RSTART + RLENGTH)
      }
      # GitHub-style slug: keep ASCII alnum, underscore, hyphen, space; drop other punctuation
      out = ""
      n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (c ~ /[a-z0-9_ -]/) out = out c
      }
      gsub(/ /, "-", out)
      if (out != "") {
        cnt = seen[out]++
        if (cnt == 0) print out
        else print out "-" cnt
      }
    }
  ' "$1"
}

broken_links=0
anchor_cache=$(mktemp -d)
trap 'rm -rf "$anchor_cache"' EXIT

check_anchor() {
  target_file=$1
  want=$2
  source_md=$3
  href=$4
  case "$target_file" in
    *.md) ;;
    *) return 0 ;;
  esac
  cache_key=$(printf '%s' "$target_file" | tr '/' '_')
  cache_file="$anchor_cache/$cache_key"
  if [ ! -f "$cache_file" ]; then
    slugify_headings "$target_file" > "$cache_file"
  fi
  if ! grep -Fxq -- "$want" "$cache_file"; then
    echo "Broken markdown anchor in $source_md -> $href (missing #$want in $target_file)" >&2
    broken_links=1
  fi
}

# Repo-wide U+2014 em-dash check across all tracked text files (including fenced code blocks).
em_dash=$(printf '\342\200\224')
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  bad_em=$(git ls-files -z | xargs -0 grep -InH "$em_dash" -- || true)
else
  bad_em=$(find . \( -name .git -o -name target -o -name node_modules -o -name coverage -o -name __pycache__ -o -name .terraform \) -prune -o -type f -print0 | xargs -0 grep -InH "$em_dash" -- || true)
fi
if [ -n "$bad_em" ]; then
  printf '%s\n' "$bad_em" >&2
  echo "Em dash (U+2014) found in tracked files (use colons, commas, or separate sentences)" >&2
  exit 1
fi

for md in $(find AGENTS.md README.md CONTRIBUTING.md SECURITY.md SUPPORT.md \
  .agents docs templates/bunny-deployment \
  -path '*/.terraform' -prune -o -name '*.md' -type f -print | sort); do
  dir=$(dirname "$md")
  links=$(awk '
    /^```/ || /^~~~/ { fence = !fence; next }
    fence { next }
    {
      line = $0
      gsub(/`[^`]*`/, "", line)
      while (match(line, /\]\([^)]+\)/)) {
        target = substr(line, RSTART + 2, RLENGTH - 3)
        sub(/^[[:space:]]+/, "", target)
        sub(/[[:space:]]+$/, "", target)
        # Skip inline code spans immediately preceding if needed; print target
        print target
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$md")
  old_ifs=$IFS
  IFS='
'
  for href in $links; do
    IFS=$old_ifs
    case "$href" in
      http://*|https://*|mailto:*) continue ;;
    esac
    case "$href" in
      \#*)
        anchor=${href#\#}
        [ -n "$anchor" ] && check_anchor "$md" "$anchor" "$md" "$href"
        continue
        ;;
    esac
    path="${href%%#*}"
    anchor=""
    case "$href" in
      *#*) anchor="${href#*#}" ;;
    esac
    [ -n "$path" ] || continue
    target="$dir/$path"
    if [ ! -e "$target" ]; then
      echo "Broken markdown link in $md -> $href" >&2
      broken_links=1
      continue
    fi
    case "$md" in
      templates/bunny-deployment/*)
        template_root=$(cd templates/bunny-deployment && pwd -P)
        if [ -d "$target" ]; then
          resolved_target=$(cd "$target" && pwd -P)
        else
          resolved_target="$(cd "$(dirname "$target")" && pwd -P)/$(basename "$target")"
        fi
        case "$resolved_target" in
          "$template_root"|"$template_root"/*) ;;
          *)
            echo "Template markdown link escapes templates/bunny-deployment in $md -> $href" >&2
            broken_links=1
            continue
            ;;
        esac
        ;;
    esac
    if [ -n "$anchor" ] && [ -f "$target" ]; then
      check_anchor "$target" "$anchor" "$md" "$href"
    fi
  done
  IFS=$old_ifs
done
[ "$broken_links" -eq 0 ] || exit 1
echo 'check-product: ok'
