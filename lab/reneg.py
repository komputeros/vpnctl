#!/usr/bin/env python3
"""Pomiar L2: renegocjacja TLS z TOTP oraz standardowa wtyczka auth-pam bez danych.

Krótkie reneg-sec (20 s) tylko na czas pomiaru. Dwa warianty serwera: bez tokenów
i z auth-gen-token external-auth, gdzie authd nadal sprawdza politykę przy każdej renegocjacji.
"""
import argparse
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import server
from authlab import AUTHD, TOKENS, AuthLab
from vpnlab import Lab, LabError

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--id")
lab = Lab.pick(ap.parse_args().id).exclusive()
DEV = {"rena-cert": ("rena", "cert"), "rena-pass": ("rena2", "cert-pass"), "rena-totp": ("rena3", "cert-totp"),
       "sewer-nocache": ("sewer", "cert-totp"), "tola-both": ("tola", "cert-pass-totp"), "tola-totp": ("tola", "cert-totp"),
       "ucja-cert": ("ucja", "cert")}
RENEG = "reneg-sec 20 20\nhand-window 10\ntran-window 10\n"
HOLD = 50


def show(name, r, log):
    hp = r.get("hold_ping") or {}
    print(f"\n[{name}] stan końcowy={r['state']} pytania o dane={r['prompts']} ostatni ping={hp.get('ostatni_s')} s "
          f"max przerwa={hp.get('max_przerwa_s')} s czas={r['total_s']} s")
    print("  klient:", [e for e in r["events"] if "klucze" not in e[1]])
    print("  serwer:", log)


def variant(al, title, extra, cases):
    print(f"\n=== {title}", flush=True)
    al.deploy(RENEG + extra)
    cur = server.cursor(lab)

    def one(c):
        role, name, cn, req, prof = c
        return al.connect(role, cn, req, profile=prof, hold=HOLD)
    with ThreadPoolExecutor(8) as ex:
        fut = [ex.submit(one, c) for c in cases]
        time.sleep(28)  # po pierwszej renegocjacji, przed drugą
        if "auth-gen-token" in extra:
            al.put_device("ucja-cert", enabled=False)
            al.put_device("tola-totp", version=2)
            print("  (28 s: ucja-cert zablokowana, polityka tola-totp zmieniona)")
        rs = [f.result() for f in fut]
    j = server.journal(lab, cur, AUTHD)
    for c, r in zip(cases, rs):
        show(c[1], r, re.findall(rf"decision=(\w+) reason=(\S+) cn={c[2]} .*session=(\S+)", j))
    return rs


try:
    al = AuthLab(lab, DEV)
    pr = lambda cn, cache, **kw: al.pki.profile(cn, al.srv, **kw).replace("auth-nocache\n", "" if cache else "auth-nocache\n")
    sec = al.users["sewer"]["totp"]
    a = al.creds("rena-totp", "totp")
    fresh = {"username": "sewer", "totp_secret": sec, "otp_as_password": True}
    print("system:", lab.out("srv", '. /etc/os-release; echo "$PRETTY_NAME"; openvpn --version | head -1').replace("\n", " | "))
    variant(al, "bez tokenów, renegocjacja co 20 s", "", [
        ("c1", "cert", "rena-cert", {}, pr("rena-cert", True)),
        ("c1", "cert-pass, klient pamięta hasło", "rena-pass", al.creds("rena-pass", "pass"), pr("rena-pass", True, login=True)),
        ("c1", "cert-totp, klient pamięta kod", "rena-totp", a, pr("rena-totp", True, login=True)),
        ("c2", "cert-totp, auth-nocache i świeży kod na żądanie", "sewer-nocache", fresh, pr("sewer-nocache", False, login=True))])
    variant(al, "auth-gen-token external-auth, renegocjacja co 20 s", TOKENS, [
        ("c1", "cert + token", "rena-cert", {}, pr("rena-cert", True)),
        ("c1", "cert-pass + token", "rena-pass", al.creds("rena-pass", "pass"), pr("rena-pass", True, login=True)),
        ("c1", "cert-pass-totp + token", "tola-both", al.creds("tola-both", "both"), pr("tola-both", False, challenge=True)),
        ("c2", "cert-totp + token, zmiana polityki w 28 s", "tola-totp", al.creds("tola-totp", "totp"), pr("tola-totp", False, login=True)),
        ("c2", "cert + token, blokada urządzenia w 28 s", "ucja-cert", {}, pr("ucja-cert", True))])

    print("\n=== token użyty w nowym połączeniu")
    al.put_device("tola-totp", version=1)
    t = al.connect("c1", "tola-totp", al.creds("tola-totp", "totp"), want_token=True).get("token")
    print("token wydany dla tola-totp:", bool(t))
    for cn in ("tola-both", "tola-totp"):
        cur = server.cursor(lab)
        r = al.connect("c2", cn, {"username": "tola", "raw_password": t or "-"})
        print(f"[token z tola-totp na {cn}] klient={r['state']} serwer={re.findall(r'decision=.*', server.journal(lab, cur, AUTHD))}")

    print("\n=== standardowa wtyczka auth-pam z auth-user-pass-optional")
    plug = lab.out("srv", "dpkg -L openvpn | grep -m1 openvpn-plugin-auth-pam.so").strip()
    server.start(lab, server.BASE_CONF + f'auth-user-pass-optional\nplugin {plug} vpnctl-totp\n')
    cur = server.cursor(lab)
    r = al.connect("c1", "rena-cert", {}, timeout=10)
    j = server.journal(lab, cur)
    print(f"[cert bez danych] klient={r['state']}; serwer: {re.findall(r'.*(?:PLUGIN|AUTH-PAM|TLS Auth).*', j)[-3:]}")
    al.deploy()
except LabError as e:
    sys.exit(f"BŁĄD: {e}")
