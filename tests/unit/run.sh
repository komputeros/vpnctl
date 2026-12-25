#!/bin/sh
# Niezależne klasy testów równolegle. Kod wyjścia 1, gdy którakolwiek zawiedzie.
cd "$(dirname "$0")" || exit 1
export PYTHONDONTWRITEBYTECODE=1
printf '%s\n' test_authd test_docs test_vpnctl.Data test_vpnctl.Life test_vpnctl.Kill test_vpnctl.Routes test_vpnctl.Network test_vpnctl.Separate test_vpnctl.CaCrash test_vpnctl.Interrupted.test_add test_vpnctl.Interrupted.test_rekey \
  test_vpnctl.Interrupted.test_remove test_vpnctl.Interrupted.test_block_and_credentials test_vpnctl.Interface |
  xargs -P 4 -I{} sh -c 'o=$(python3 -m unittest {} 2>&1) && echo "OK    {} $(echo "$o" | grep ^Ran)" || { echo "BŁĄD  {}"; echo "$o"; exit 1; }'
