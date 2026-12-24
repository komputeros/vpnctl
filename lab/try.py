#!/usr/bin/env python3
"""Ręczne wypróbowanie vpnctl w laboratorium: prepare (czysta instalacja), menu, connect."""
import argparse
import os
import re
import subprocess
import sys

from i2lab import CA_PASS, I2Lab
from vpnlab import BASE, Lab, LabError, parallel


def prepare(a, lab):
    lab.exclusive()
    parallel(lab.launch, BASE)
    I2Lab(lab).deploy()
    print(f"vpnctl {lab.out('srv', 'vpnctl --version').split()[-1]} gotowy w {lab.name('srv')}. Hasło testowej CA: {CA_PASS}. Dalej: make lab-menu ID={lab.id}")


def menu(a, lab):
    lab.verify("srv")
    os.execvp("lxc", ["lxc", "exec", f"local:{lab.name('srv')}", "-t", "--", "vpnctl", "menu"])


def connect(a, lab):
    """Prawdziwy klient OpenVPN na terminalu. Profil trafia do kontenera c1 i znika po rozłączeniu."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", a.cn or ""):
        raise LabError("podaj urządzenie, np. CN=test-laptop")
    p = lab.sh("srv", f"cat /run/vpnctl/export/{a.cn}.ovpn", check=False)
    if p.returncode:
        raise LabError(f"nie ma profilu {a.cn}. Profile znikają po 30 minutach, nowy wydasz w menu: „Wydaj nowy klucz i profil”")
    f = f"/run/{a.cn}.ovpn"
    lab.push("c1", {f: (p.stdout, "root", "root", 0o600)})
    print("Szukaj wiersza „Initialization Sequence Completed”. Ctrl+C rozłącza.", flush=True)
    try:
        subprocess.run(["lxc", "exec", f"local:{lab.name('c1')}", "-t", "--", "openvpn", "--config", f])
    except KeyboardInterrupt:
        pass
    finally:
        lab.sh("c1", f"rm -f {f}")


p = argparse.ArgumentParser(description=__doc__)
p.add_argument("cmd", choices=["prepare", "menu", "connect"])
p.add_argument("--id")
p.add_argument("--cn")
a = p.parse_args()
try:
    globals()[a.cmd](a, Lab.pick(a.id))
except LabError as e:
    sys.exit(f"BŁĄD: {e}")
