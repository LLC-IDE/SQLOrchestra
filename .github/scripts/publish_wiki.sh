#!/usr/bin/env bash
# Publishes wiki/ to the gh-pages branch as a browsable documentation site.
set -euo pipefail
BRANCH="gh-pages"
TMP=$(mktemp -d)
git -C . worktree add "$TMP" --orphan "$BRANCH" >/dev/null 2>&1 || {
  rm -rf "$TMP"; TMP=$(mktemp -d); git init -q "$TMP"; git -C "$TMP" remote add origin "$(git remote get-url origin)"
}
cp wiki/*.md "$TMP"/ 2>/dev/null || true
[ -f Home.md ] && cp Home.md "$TMP/Home.md" || cp wiki/Home.md "$TMP/Home.md"
cat > "$TMP/index.html" <<'HTML'
<!doctype html><meta charset="utf-8"><title>SQLOrchestra docs</title>
<meta http-equiv="refresh" content="0; url=Home.md">
<p>SQLOrchestra documentation — see <a href="Home.md">Home</a>.</p>
HTML
git -C "$TMP" add -A
git -C "$TMP" -c user.email=sqlo@ci -c user.name=sqlo commit -qm "wiki sync $(date -u +%FT%TZ)"
git -C "$TMP" push -f origin "HEAD:$BRANCH"
rm -rf "$TMP"
