#!/usr/bin/env bash
# Publishes wiki/ to the GitHub Pages branch as a browsable documentation site.
set -euo pipefail
BRANCH="gh-pages"
TMP=$(mktemp -d)
git worktree add "$TMP" --orphan "$BRANCH" >/dev/null 2>&1 || { rm -rf "$TMP"; git checkout -qb "$BRANCH"; TMP=$(pwd); }
cp wiki/*.md "$TMP"/ 2>/dev/null || true
cp Home.md "$TMP/Home.md" 2>/dev/null || cp wiki/Home.md "$TMP/Home.md"
( cd "$TMP" && git add -A && git -c user.email=sqlo@ci -c user.name=sqlo commit -qm "wiki sync $(date -u +%FT%TZ)" && git push -f origin "$BRANCH":"$BRANCH" )
rm -rf "$TMP"
