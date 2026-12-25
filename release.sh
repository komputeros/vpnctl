#!/bin/sh
# release.sh key: klucz podpisu wydań, raz. release.sh: podpisana paczka z zapisanego commitu w dist/
set -eu
umask 077
cd "$(dirname "$0")"
dir=${VPNCTL_RELEASE_DIR:-$HOME/.config/vpnctl-release}
key=$dir/release.key
if [ "${1:-}" = key ]; then
    [ ! -e "$key" ] || { echo "BŁĄD: $key już istnieje" >&2; exit 1; }
    mkdir -p "$dir"
    openssl genpkey -algorithm ed25519 | openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 600000 ${VPNCTL_RELEASE_PASS:+-passout "file:$VPNCTL_RELEASE_PASS"} -out "$key.new"
    openssl pkey -in "$key.new" ${VPNCTL_RELEASE_PASS:+-passin "file:$VPNCTL_RELEASE_PASS"} -pubout -out "$dir/release.pub"
    mv "$key.new" "$key"
    echo "Klucz podpisu: $key"
    echo "Klucz publiczny na serwer: $dir/release.pub"
    sha256sum "$dir/release.pub"
    exit
fi
[ -e "$key" ] || { echo "BŁĄD: brak klucza podpisu, najpierw: make release-key" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "BŁĄD: są niezapisane zmiany, najpierw commit" >&2; exit 1; }
v=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' src/vpnctl/__init__.py)
mkdir -p dist
git -c tar.umask=022 archive --format=tar.gz --prefix="vpnctl-$v/" -o "dist/vpnctl-$v.tar.gz" HEAD install.py vpnctl-ca src runtime README.md LICENSE PLAN.md docs
cp "$dir/release.pub" dist/release.pub
cd dist
openssl pkeyutl -sign -rawin -inkey "$key" ${VPNCTL_RELEASE_PASS:+-passin "file:$VPNCTL_RELEASE_PASS"} -in "vpnctl-$v.tar.gz" -out "vpnctl-$v.tar.gz.sig"
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in "vpnctl-$v.tar.gz" -sigfile "vpnctl-$v.tar.gz.sig"
sha256sum release.pub "vpnctl-$v.tar.gz"
