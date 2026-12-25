#!/usr/bin/env python3
"""Próba docs/PRZYKLADY.md: wykonuje wszystkie bloki poleceń na serwerze z lokalną CA i porównuje wyniki z dokumentem.

Pod blokiem ```bash stoi blok ```text z wybranymi wierszami. Każdy z nich musi wystąpić w wyniku, w tej samej kolejności.
Daty i odstępy są pomijane. Metody logowania i ustawienia sieci sprawdza też prawdziwy klient. Kasuje dane testowe labu.
"""
import argparse
import json
import re
import sys
import time

from authlab import totp
from i2lab import CA_PASS, I2Lab, User
from vpnlab import BASE, REPO, Lab, LabError, parallel

DOC = (REPO / "docs/PRZYKLADY.md").read_text()
BLOCK = re.compile(r"^```bash\n(.*?)^```(?:\n+```text\n(.*?)^```)?", re.M | re.S)
PW = {u: f"testowe-haslo-{u}" for u in ("anna", "piotr", "marta", "jan", "ewa", "tomek", "sonda", "drukarnia")}
users, results, profiles = {u: User(u, p) for u, p in PW.items()}, [], {}


def norm(s):
    return re.sub(r"\d{4}-\d\d-\d\d", "DATA", re.sub(r"\s+", " ", s)).strip()


def say(ok, what, out=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else "\n" + out), flush=True)


def pending(lab, login):
    """Osoba zdalna: sekret z pliku QR. Lab bierze go z katalogu roota."""
    return lab.out("srv", f"cat /var/lib/vpnctl/pending/u$(python3 -c \"import sqlite3;print(sqlite3.connect('/var/lib/vpnctl/vpnctl.db').execute('SELECT id FROM users WHERE login=?',('{login}',)).fetchone()[0])\").totp").strip()


def block(il, title, script, want):
    lab, login = il.lab, next((u for u in PW if re.search(rf"\b{u}\b", script)), "anna")
    out = ""
    # mfa confirm pyta o kod z sekretu, który powstał wierszem wyżej, więc te polecenia idą osobno
    for part in script.split("\n") if "mfa confirm" in script else [script]:
        if not part.strip():
            continue
        answers = [["ncryption password", "haslo-kopii"]] * 2 + [["ecryption password", "haslo-kopii"]] if "openssl enc" in part else []
        if "mfa confirm" in part:
            users[login].secret = pending(lab, login)
            users[login].used = {int(time.time()) // 30}
            answers = [["Kod, który", totp(users[login].secret, int(time.time()) // 30)]]
        r = json.loads(lab.sh("srv", "cd /root && exec /usr/local/sbin/ptydrive", timeout=150, data=json.dumps(
            {"cmd": ["bash", "-c", part], "password": PW[login], "ca_pass": CA_PASS, "answers": answers, "timeout": 120}).encode()).stdout)
        if r["secret"]:
            users[login].secret, users[login].used = r["secret"], {r["step"]}
        out += r["out"]
        if r["code"]:
            say(False, f"{title}: kod {r['code']}", out[-1500:])
            return
    have, pos, missing = norm(out), 0, []
    for line in filter(None, map(norm, (want or "").split("\n"))):
        i = have.find(line, pos)
        missing += [line] if i < 0 else []
        pos = pos if i < 0 else i + len(line)
    say(not missing, f"{title}: {script.strip().splitlines()[0][:90]}", "brak w wyniku: " + " / ".join(missing) + "\n" + re.sub(r"Klucz: \S+", "Klucz: …", re.sub(r"[█▀▄ ]{20,}", "", out))[-2500:])


def client(il, cn, mode, push=(), without=(), traffic=None):
    """Prawdziwy klient z profilem z serwera: połączenie, adres i opcje, które dostał."""
    u = users[cn.split("-")[0]]
    profiles[cn] = il.profile(cn) if il.lab.sh("srv", f"test -e /run/vpnctl/export/{cn}.ovpn", check=False).returncode == 0 else profiles[cn]
    if "totp" in mode:
        time.sleep(31)  # limit prób modułu TOTP
    h = il.hold("c1", cn, profiles[cn], u.creds(mode), seconds=60)
    text = " | ".join(h.stop().get("push", []))
    say(all(x in text for x in push) and not any(x in text for x in without), f"klient {cn} ({mode}) łączy się i dostaje właściwe ustawienia", text)


def denied(il, cn, creds):
    r, why, log = il.connect("c1", cn, profiles[cn], creds)
    say(r["state"] != "connected" and ("certificate_not_approved" in why or "certificate revoked" in log), f"stary profil {cn} odrzucony", f"{r['state']} {why}")


AFTER = {
    "Osoba na miejscu: hasło i kod TOTP": lambda il: client(il, "anna-laptop", "cert-pass-totp"),
    "Osoba zdalna: kod QR w pliku": lambda il: client(il, "piotr-laptop", "cert-pass-totp"),
    "Tylko hasło": lambda il: client(il, "marta-laptop", "cert-pass"),
    "Tylko kod TOTP": lambda il: client(il, "jan-laptop", "cert-totp"),
    "Sonda bez hasła": lambda il: client(il, "sonda-magazyn", "cert"),
    "Jeden klient: cały ruch przez VPN": lambda il: client(il, "anna-laptop", "cert-pass-totp", ("redirect-gateway def1 ipv6", "dhcp-option DNS 10.20.0.53")),
    "Własny DNS jednego urządzenia": lambda il: client(il, "piotr-laptop", "cert-pass-totp", ("route 10.20.5.0 255.255.255.0", "dhcp-option DNS 10.20.5.53", "dhcp-option DOMAIN dzial.firma.lan"), ("redirect-gateway", "route 10.20.0.0 ")),
    "Dostęp tylko do jednego serwera": lambda il: client(il, "sonda-magazyn", "cert", ("route 10.20.0.10 255.255.255.255",), ("DNS", "route 10.20.0.0 ")),
    "Zgubiony laptop": lambda il: (denied(il, "anna-laptop", users["anna"].creds("cert-pass-totp")), client(il, "anna-laptop", "cert-pass-totp", ("redirect-gateway",))),
    "Nowy telefon z TOTP": lambda il: client(il, "piotr-laptop", "cert-pass-totp"),
    "Zapomniane hasło": lambda il: client(il, "marta-laptop", "cert-pass"),
    "Zmiana metody logowania": lambda il: client(il, "marta-laptop", "cert-pass-totp"),
    "Wymiana kluczy przed końcem ważności": lambda il: client(il, "jan-laptop", "cert-totp"),
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--id")
    lab = Lab.pick(p.parse_args().id).exclusive()
    t0 = time.time()
    parallel(lab.launch, BASE)
    il = I2Lab(lab)
    il.deploy()
    lab.sh("srv", "command -v sudo >/dev/null || (apt-get -q update && apt-get -qy install sudo) >/dev/null 2>&1; rm -rf /etc/systemd/system/vpnctl-monitor.service.d /etc/systemd/system/vpnctl-alarm.service /root/*.haslo", timeout=200)
    n = 0
    for part in re.split(r"^### ", DOC, flags=re.M)[1:]:
        title, body = part.split("\n", 1)
        for m in BLOCK.finditer(body.split("\n## ")[0]):
            n += 1
            block(il, title, m[1], m[2])
        if title in AFTER:
            AFTER[title](il)
    assert n == DOC.count("```bash"), "blok poza rozdziałem"
    assert set(AFTER) <= set(re.findall(r"^### (.+)$", DOC, re.M)), "sprawdzenie bez rozdziału"
    say(lab.sh("srv", "systemctl stop openvpn-server@vpnctl; systemctl start vpnctl-monitor; sleep 2; journalctl -q --since -1min -t logger -t root -o cat | grep -q 'vpnctl zgłasza problem'", check=False).returncode == 0, "alarm z przykładu działa, gdy serwer VPN stoi")
    print(f"{sum(results)}/{len(results)} PASS, bloków: {n}, czas {time.time() - t0:.0f} s, lab {lab.id}")
    return 0 if all(results) else 1


try:
    sys.exit(main())
except (LabError, AssertionError) as e:
    sys.exit(f"BŁĄD: {e}")
