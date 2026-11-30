#!/bin/bash
# build_deb.sh — сборка sqlo_<ver>_all.deb из корня репозитория.
# Использование: ./packaging/deb/build_deb.sh  (нужен dpkg-deb)
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"; PKG="$HERE/deb"
ROOT="$(cd "$HERE/.." && pwd)"

STAGE="$PKG/usr/share/sqlo"
VER="$(grep -m1 '__version__' "$ROOT/sqli_orchestrator.py" | sed "s/.*'\(.*\)'.*/\1/;s/.*\"\(.*\)\".*/\1/" || echo 4.0.0)"

rm -rf "$PKG/usr/share/sqlo"      # чистим только staging кода:
                                   # desktop/man из usr/share/{applications,man} храним в git
mkdir -p "$STAGE"
cp -r "$ROOT/sqlo" "$ROOT/bin" "$ROOT/tools" "$ROOT/scripts" "$ROOT/db_matrix.py" "$ROOT/models.py" "$ROOT/sqli_orchestrator.py" "$STAGE/"
[ -f "$ROOT/worm_config.example.json" ] && cp "$ROOT/worm_config.example.json" "$STAGE/"
find "$STAGE" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
# в staging не тащим мусор: только python-исходники
: # (man/desktop лежат вне STAGE — не трогаем) 2>/dev/null || true

chmod 755 "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm"
sed -i "s/^Version:.*/Version: ${VER}/" "$PKG/DEBIAN/control"

dpkg-deb --build "$PKG" "$ROOT/sqlo_${VER}_all.deb"
echo "[+] Готово: $ROOT/sqlo_${VER}_all.deb"
