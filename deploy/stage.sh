#!/usr/bin/env bash
set -euo pipefail
host='' source_dir='' release='' apply=false
while (($#)); do
  case "$1" in
    --host|--source|--release)
      (($# >= 2)) || { printf 'Missing option value\n' >&2; exit 2; }
      case "$1" in
        --host) host="$2";;
        --source) source_dir="$2";;
        --release) release="$2";;
      esac
      shift 2;;
    --apply) apply=true; shift;;
    *) printf 'Usage: stage.sh --host USER@HOST --source SITE --release v0.1.0-alpha [--apply]\n' >&2; exit 2;;
  esac
done
[[ "$host" =~ ^([A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || { printf 'Explicit SSH host required\n' >&2; exit 2; }
[[ "$release" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-[A-Za-z0-9.-]+$ ]] || { printf 'Explicit prerelease identifier required\n' >&2; exit 2; }
[[ -d "$source_dir" ]] || { printf 'Extracted site directory required\n' >&2; exit 2; }
script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
source_dir="$(cd -- "$source_dir" && pwd)"
files="$(mktemp)"
trap 'rm -f -- "$files"' EXIT
node "$script_dir/verify-site.ts" "$source_dir" > "$files"
target="/www/wwwroot/pqvault.sergiomeloni.com-releases/$release/site"
printf 'Verified site. Stage target: %s:%s\n' "$host" "$target"
if [[ "$apply" != true ]]; then
  printf 'DRY RUN: no network or remote commands. Add --apply to stage only.\n'
  exit 0
fi
# No activation, deletion, privilege escalation, panel, TLS or firewall changes.
ssh -o BatchMode=yes -- "$host" "test ! -e '$target' && mkdir -p '$target'"
rsync -rlt --safe-links --no-owner --no-group --files-from="$files" -- "$source_dir/" "$host:$target/"
printf 'Staged only. Verify and activate manually through aaPanel; no live root was changed.\n'
