#!/usr/bin/env python3
"""Cykl życia laboratorium: up, status, check, stop, destroy. Tylko własne kontenery."""
import argparse
import sys

from vpnlab import ROLES, Lab, LabError, parallel


def up(a):
    lab = Lab.pick(a.id) if a.id or (Lab.list_ids() and not a.new) else Lab.create(a.image)
    print(f"lab {lab.id} ({lab.meta['image']})", flush=True)
    lab.launch("srv")  # pierwszy pobiera obraz, reszta korzysta z pamięci podręcznej
    parallel(lab.launch, ROLES[1:])
    parallel(lab.packages, ROLES)
    check(a, lab)


def check(a, lab=None):
    lab = lab or Lab.pick(a.id)
    srv = lab.ip("srv")

    def one(role):
        lab.verify(role)
        return lab.out(role, f"""set -e
. /etc/os-release; echo "system: $PRETTY_NAME"
echo "wirtualizacja: $(systemd-detect-virt); uid 0 -> $(awk 'NR==1{{print $2}}' /proc/self/uid_map)"
test -c /dev/net/tun
ip tuntap add dev vpnprobe0 mode tun; ip tuntap del dev vpnprobe0 mode tun; echo "TUN: OK"
ping -c1 -W2 {srv} >/dev/null; echo "serwer {srv}: osiągalny"
dpkg-query -W openvpn easy-rsa openssl python3 libpam-google-authenticator 2>/dev/null | tr '\\t' ' ' || true""")
    for role, text in zip(ROLES, parallel(one, ROLES)):
        print(f"[{lab.name(role)}]\n{text}", end="")


def status(a):
    for i in [a.id] if a.id else Lab.list_ids():
        lab = Lab(i)
        print(i, lab.meta["image"], {r: "jest" if lab.exists(r) else "brak" for r in ROLES})


def stop(a):
    from vpnlab import run
    lab = Lab.pick(a.id)
    for r in ROLES:
        if lab.exists(r):
            lab.verify(r)
            run(["lxc", "stop", f"local:{lab.name(r)}"], timeout=90, check=False)
    print("zatrzymano", lab.id)


def destroy(a):
    if not a.id:
        raise LabError("destroy wymaga jawnego --id")
    Lab.pick(a.id).destroy()
    print("usunięto", a.id)


p = argparse.ArgumentParser(description=__doc__)
p.add_argument("cmd", choices=["up", "status", "check", "stop", "destroy"])
p.add_argument("--id")
p.add_argument("--image", default="ubuntu:24.04")
p.add_argument("--new", action="store_true", help="utwórz kolejny lab obok istniejącego")
a = p.parse_args()
try:
    globals()[a.cmd](a)
except (LabError, OSError) as e:
    sys.exit(f"BŁĄD: {e}")
