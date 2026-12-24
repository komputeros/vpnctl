#!/bin/sh
# Paczka wydania z zapisanego commitu, bez testów i laboratorium. Wynik: dist/
set -eu
cd "$(dirname "$0")"
[ -z "$(git status --porcelain)" ] || { echo "BŁĄD: są niezapisane zmiany, najpierw commit" >&2; exit 1; }
v=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/vpnctl/__init__.py)
mkdir -p dist
git -c tar.umask=022 archive --format=tar.gz --prefix="vpnctl-$v/" -o "dist/vpnctl-$v.tar.gz" HEAD install.py src runtime README.md docs/WDROZENIE.md
cd dist
sha256sum "vpnctl-$v.tar.gz" | tee "vpnctl-$v.tar.gz.sha256"
