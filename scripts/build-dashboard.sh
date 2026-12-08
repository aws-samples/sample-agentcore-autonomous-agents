#!/usr/bin/env bash
# SPDX-License-Identifier: MIT-0
# Build the dashboard bundle and place it where the CLI ships it from.
#
# `forge dashboard` serves the SPA out of package data at `cli/forge_cli/web/`, so the Vite
# output has to be copied there before the CLI is installed or packaged. That copy is a build
# step rather than a committed artifact: checking in `dist/` would mean a stale bundle silently
# shipping whenever someone edits `web/src` and forgets to rebuild.
#
# Usage:  ./scripts/build-dashboard.sh [--install]
#           --install  also reinstall the CLI with pipx afterwards
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="$root/cli/forge_cli/web"

echo "==> building web/dist"
cd "$root/web"
if [ ! -d node_modules ]; then
  npm install
fi
npm run build

echo "==> copying bundle into $target"
rm -rf "$target"
mkdir -p "$target"
# `dist/.` rather than `dist` so the contents land in `web/`, not `web/dist/`.
cp -R "$root/web/dist/." "$target/"

if [ ! -f "$target/index.html" ]; then
  echo "error: no index.html in $target — the build produced nothing usable" >&2
  exit 1
fi

echo "==> bundle ready ($(du -sh "$target" | cut -f1))"

if [ "${1:-}" = "--install" ]; then
  echo "==> reinstalling the CLI"
  pipx install --force "$root/cli"
  echo "==> run: forge dashboard"
fi
