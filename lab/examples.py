#!/usr/bin/env python3
"""Próba docs/PRZYKLADY.md: wykonuje wszystkie bloki poleceń na serwerze z lokalną CA, z konta z sudo.

Fragmenty w `…` z wiersza ✅ muszą wystąpić w wyniku. Metody logowania i ustawienia sieci sprawdza też prawdziwy klient.
Anna z hasłem istnieje na początku, tak jak po instrukcji START. Kasuje dane testowe labu.
"""
import argparse
import json
import re
import sys
import time

from authlab import totp
from i2lab import CA_PASS, I2Lab, User
from mddoc import blocks
from vpnlab import BASE, Lab, LabError, parallel

DOC = blocks("PRZYKLADY.md")
PW = {u: f"testowe-haslo-{u}" for u in ("anna", "piotr", "marta", "ola", "czujnik", "drukarnia")}
users, results, profiles = {u: User(u, p) for u, p in PW.items()}, [], {}


def say(ok, what, out=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else "\n" + out), flush=True)


def pending(lab, login):
    """Osoba zdalna: sekret z pliku QR. Lab bierze go z katalogu roota."""
    return lab.out("srv", f"cat /var/lib/vpnctl/pending/u$(python3 -c \"import sqlite3;print(sqlite3.connect('/var/lib/vpnctl/vpnctl.db').execute('SELECT id FROM users WHERE login=?',('{login}',)).fetchone()[0])\").totp").strip()


def drive(il, script, login):
    """Blok na terminalu, z konta jan."""
    answers = []
    if "mfa confirm" in script:  # kod z telefonu, na który trafił QR z pliku
        users[login].secret = pending(il.lab, login)
        users[login].used = {int(time.time()) // 30}
        answers = [["Kod, który", totp(users[login].secret, int(time.time()) // 30)]]
    r = json.loads(il.lab.sh("srv", "cd / && exec /usr/local/sbin/ptydrive", timeout=150, data=json.dumps(
        {"cmd": ["su", "-P", "-", "jan", "-c", "set -e\n" + script], "password": PW[login], "ca_pass": CA_PASS, "answers": answers, "timeout": 120}).encode()).stdout)
    if r["secret"]:
        users[login].secret, users[login].used = r["secret"], {r["step"]}
    return r["code"], r["out"]


def block(il, b):
    code, out = drive(il, b.text, next((u for u in PW if re.search(rf"\b{u}\b", b.text)), "anna"))
    missing = [w for w in b.want if w not in re.sub(r"[ \t]+", " ", out)]
    say(code == 0 and not missing, f"{b.title}: {b.text.splitlines()[0][:80]}", f"kod {code}, brak: {missing}\n" + re.sub(r"Klucz: \S+", "Klucz: …", re.sub(r"[█▀▄ ]{20,}", "", out))[-2500:])


def client(il, cn, mode, push=(), without=(), traffic=None):
    """Prawdziwy klient z profilem z serwera: połączenie, adres i opcje, które dostał."""
    u = users[cn.split("-")[0]]
    profiles[cn] = il.profile(cn) if il.lab.sh("srv", f"test -e /run/vpnctl/export/{cn}.ovpn", check=False).returncode == 0 else profiles[cn]
    if "totp" in mode:
        time.sleep(31)  # limit prób modułu TOTP
    h = il.hold("c1", cn, profiles[cn], u.creds(mode), seconds=60)
    text = " | ".join(h.stop().get("push", []))
    say(all(x in text for x in push) and not any(x in text for x in without), f"klient {cn} ({mode}) łączy się i dostaje właściwe ustawienia", text)


def denied(il, cn, mode):
    r, why, log = il.connect("c1", cn, profiles[cn], users[cn.split("-")[0]].creds(mode))
    say(r["state"] != "connected" and bool(why or "certificate revoked" in log), f"stary profil {cn} odrzucony", f"{r['state']} {why}")


def confirm(il, login):
    code, out = drive(il, f"sudo vpnctl mfa confirm {login}", login)
    say(code == 0, f"potwierdzenie kodu: {login}", out)


CORP = "route 10.20.0.0 255.255.0.0"
AFTER = {
    "Hasło i kod z telefonu": lambda il: client(il, "piotr-laptop", "cert-pass-totp", (CORP,), ("redirect-gateway",)),
    "Osoba z daleka": lambda il: client(il, "marta-laptop", "cert-pass-totp", (CORP,)),
    "Dodaj kod komuś, kto ma samo hasło": lambda il: (denied(il, "anna-laptop", "cert-pass"), client(il, "anna-laptop", "cert-pass-totp", (CORP,))),
    "Sam kod, bez hasła": lambda il: client(il, "ola-laptop", "cert-totp", (CORP,)),
    "Urządzenie bez człowieka": lambda il: client(il, "czujnik-magazyn", "cert", ("route 10.20.0.10 255.255.255.255",), (CORP,)),
    "Drugie urządzenie tej samej osoby": lambda il: client(il, "anna-telefon", "cert-pass", (CORP,)),
    "Cały internet przez VPN": lambda il: client(il, "anna-laptop", "cert-pass-totp", ("redirect-gateway def1 ipv6", CORP)),
    "Tylko wybrane sieci": lambda il: client(il, "piotr-laptop", "cert-pass-totp", ("route 10.20.5.0 255.255.255.0", "route 10.20.7.0 255.255.255.0"), (CORP, "redirect-gateway")),
    "Własny DNS": lambda il: client(il, "piotr-laptop", "cert-pass-totp", ("route 10.20.5.0 255.255.255.0", "dhcp-option DNS 10.20.5.53", "dhcp-option DOMAIN dzial.firma.lan")),
    "Cofnij własne ustawienia": lambda il: client(il, "piotr-laptop", "cert-pass-totp", (), ("route 10.20", "DNS")),
    "Zgubiony laptop": lambda il: (denied(il, "anna-laptop", "cert-pass-totp"), client(il, "anna-laptop", "cert-pass-totp", ("redirect-gateway", CORP))),
    "Nowy telefon z kodami": lambda il: (confirm(il, "marta"), client(il, "piotr-laptop", "cert-pass-totp"), client(il, "marta-laptop", "cert-pass-totp")),
    "Zapomniane hasło": lambda il: client(il, "anna-telefon", "cert-pass"),
    "Blokada na jakiś czas": lambda il: client(il, "marta-laptop", "cert-pass-totp"),
    "Odejście pracownika": lambda il: denied(il, "ola-laptop", "cert-totp"),
    "Nowy profil przed końcem ważności": lambda il: client(il, "anna-telefon", "cert-pass"),
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--id")
    lab = Lab.pick(p.parse_args().id).exclusive()
    t0 = time.time()
    parallel(lab.launch, BASE)
    il = I2Lab(lab)
    il.deploy()
    lab.sh("srv", "command -v sudo >/dev/null || (apt-get -q update && apt-get -qy install sudo) >/dev/null 2>&1; userdel -r jan 2>/dev/null; useradd -m -s /bin/bash jan; echo 'jan ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/lab; chmod 440 /etc/sudoers.d/lab", timeout=200)
    code, out = drive(il, "sudo vpnctl add anna --device laptop --auth cert-pass --routes 10.20.0.0/16", "anna")
    say(code == 0, "Anna z instrukcji START", out)
    client(il, "anna-laptop", "cert-pass", (CORP,))
    titles = list(dict.fromkeys(b.title for b in DOC))
    assert set(AFTER) <= set(titles), "sprawdzenie bez rozdziału"
    for title in titles:
        for b in DOC:
            if b.title == title:
                block(il, b)
        if title in AFTER:
            AFTER[title](il)
    print(f"{sum(results)}/{len(results)} PASS, bloków: {len(DOC)}, czas {time.time() - t0:.0f} s, lab {lab.id}")
    return 0 if all(results) else 1


try:
    sys.exit(main())
except (LabError, AssertionError) as e:
    sys.exit(f"BŁĄD: {e}")
