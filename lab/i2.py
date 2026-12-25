#!/usr/bin/env python3
"""I2: vpnctl na prawdziwym serwerze i z prawdziwym klientem OpenVPN. Niezależne grupy działają równolegle."""
import argparse
import base64
import json
import re
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import server
from authlab import AUTHD
from i2lab import I2Lab, User
from vpnlab import Lab, LabError

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--id")
ap.add_argument("--part", choices=["main", "ca", "crl", "token"], default="main", help="ca: tylko grupy zależne od CA; token: czas życia tokenu i A10, około 9 minut")
args = ap.parse_args()
lab, t_start = Lab.pick(args.id).exclusive(), time.time()
il = I2Lab(lab)
rec, users = il.record, {}
MODES = ("cert", "cert-pass", "cert-totp", "cert-pass-totp")


def user(login):
    users[login] = User(login, "Zażółć " + secrets.token_urlsafe(12))
    return users[login]


def add(u, name, mode, *extra, code=0):
    """Dodaje urządzenie na terminalu i zwraca (cn, profil, ip)."""
    cn = f"{u.login}-{name}"
    il.tty(u, "add", u.login, f"--device={name}", f"--auth={mode}", *extra, code=code)
    d = next(x for x in il.v("list") if x["cn"] == cn)
    return cn, il.profile(cn), d["ip"]


def g_path():
    """Ścieżka robocza: cztery metody, ten sam adres wszędzie, rozłączenie, blokada, usunięcie."""
    u = user("anna")
    dev = {}
    for name, mode in zip(("sonda", "laptop", "telefon", "praca"), MODES):
        r = il.tty(u, "add", "anna", f"--device={name}", f"--auth={mode}")
        asks = ("hasło VPN" in r["out"], "Kod z aplikacji" in r["out"])
        rec("CLI", asks == {"cert": (0, 0), "cert-pass": (1, 0), "cert-totp": (0, 1), "cert-pass-totp": (0, 0)}[mode], f"add {mode}: pyta tylko o brakujący składnik", asks)
        cn = f"anna-{name}"
        dev[mode] = cn, il.profile(cn), next(x["ip"] for x in il.v("list") if x["cn"] == cn)
    for mode, (cn, prof, ip) in dev.items():
        il.allowed("N01", f"{mode}: połączenie i adres z rejestru", cn, prof, u.creds(mode), ip)
    ccd = {cn: lab.out("srv", f"cat /etc/openvpn/ccd/{cn}").split()[1] for cn, _, _ in dev.values()}
    s = il.v("show", "anna")
    rec("CLI", {d["cn"]: d["ip"] for d in s["devices"]} == ccd and s["password_set"] and s["totp_enrolled"], "show: adresy zgodne z CCD, hasło i TOTP ustawione")
    rec("CLI", {d["cn"] for d in il.v("devices", "anna")} == set(ccd), "devices")

    cn, prof, ip = dev["cert"]
    h = il.hold("c1", cn, prof, {})
    rec("CLI", any(x["cn"] == cn and x["ip"] == ip for x in il.v("sessions")), "sessions pokazuje trwającą sesję")
    n = il.v("disconnect", cn)["sessions_closed"]
    time.sleep(6)
    back = server.sessions(lab).get(cn)
    rec("CLI", n == 1 and back == ip, "disconnect: sesja przerwana, klient wraca z tym samym adresem", f"zakończone={n} powrót={back}")
    n = il.v("device", "disable", cn, "--yes")["sessions_closed"]
    rec("CLI", n == 1 and il.gone(cn, timeout=3), "device disable kończy sesję", f"zakończone={n}")
    h.stop()
    il.denied("CLI", "po device disable", cn, prof, {}, "device_disabled")
    il.v("device", "enable", cn)
    il.allowed("CLI", "po device enable", cn, prof, {}, ip)
    h = il.hold("c1", cn, prof, {})
    n = il.v("device", "remove", cn, "--yes")
    rec("CLI", n["sessions_closed"] == 1 and il.gone(cn), "device remove kończy sesję", f"adres wycofany={n['ip_retired']}")
    h.stop()
    il.denied("CLI", "po device remove", cn, prof, {}, "revoked")
    rec("CLI", lab.sh("srv", f"test -e /run/vpnctl/export/{cn}.ovpn -o -e /etc/openvpn/ccd/{cn}", check=False).returncode == 1, "device remove usuwa profil i CCD")
    il.v("user", "remove", "anna", "--yes")
    il.denied("CLI", "po user remove", dev["cert-pass"][0], dev["cert-pass"][1], u.creds("cert-pass"), "revoked")
    rec("CLI", il.v("show", "anna", code=2)["code"] == 2, "usunięty użytkownik nie jest widoczny")


def g_passwd():
    """A09: reset hasła podczas sesji."""
    u = user("bartek")
    cn, prof, ip = add(u, "laptop", "cert-pass")
    other, oprof, _ = add(u, "sonda", "cert")
    old, new = u.pw, "Nowe " + secrets.token_urlsafe(12)
    side = il.hold("c1", other, oprof, {})
    # Klient po zerwaniu próbuje tokenu, potem pyta o hasło i dostaje stare. Po złym haśle standardowy klient kończy pracę.
    h = il.hold("c1", cn, prof, u.creds("cert-pass"), answers=[{"username": "bartek", "password": old}])
    r = il.tty(u, "passwd", "bartek", pw=new)
    h.wait_reason("password_wrong", 25)
    h.stop()
    d = h.reasons()
    rec("A09", "Zakończone sesje: 1" in r["out"], "passwd rozłącza sesję z hasłem")
    rec("A09", d == ["ok", "token_not_bound", "password_wrong"] and il.gone(cn), "stary token i stare hasło odrzucone", ",".join(d))
    il.denied("A09", "stare hasło w nowym połączeniu", cn, prof, {"username": "bartek", "password": old}, "password_wrong")
    il.allowed("A09", "nowe hasło działa, ten sam IP", cn, prof, u.creds("cert-pass"), ip)
    hp = side.stop()["hold_ping"]
    rec("A09", hp["max_przerwa_s"] < 1, "sonda tego samego użytkownika bez przerwy", hp)


def g_mfa():
    """A09: reset TOTP podczas sesji."""
    u = user("celina")
    cn, prof, ip = add(u, "telefon", "cert-totp")
    lap, lprof, _ = add(u, "laptop", "cert-pass")
    side = il.hold("c1", lap, lprof, u.creds("cert-pass"))
    old = u.secret
    h = il.hold("c1", cn, prof, u.creds("cert-totp"), answers=[{"username": "celina", "totp_secret": old, "otp_as_password": True}])
    r = il.tty(u, "mfa", "reset", "celina")
    seen = h.wait_reason("totp_unavailable", 10) or h.wait_reason("totp_rejected", 15)  # zależnie od chwili: przed lub po rejestracji nowego
    h.stop()
    d = h.reasons()
    rec("A09", "Zakończone sesje: 1" in r["out"] and u.secret != old, "mfa reset rozłącza sesję z TOTP i rejestruje nowy sekret")
    rec("A09", seen and "token_not_bound" in d and "ok" not in d[1:], "stary token i kody ze starego sekretu odrzucone", ",".join(d))
    time.sleep(31)  # limit prób modułu TOTP
    il.allowed("A09", "kod z nowego sekretu działa", cn, prof, u.creds("cert-totp"), ip)
    hp = side.stop()["hold_ping"]
    rec("A09", hp["max_przerwa_s"] < 1, "sesja z samym hasłem bez przerwy", hp)
    il.v("mfa", "reset", "celina", "--later", "--yes")
    st = il.v("mfa", "status", "celina")
    rec("CLI", not st["enrolled"] and st["devices"] == [cn], "mfa reset --later i mfa status", st)
    il.denied("CLI", "TOTP unieważniony, brak nowego", cn, prof, u.creds("cert-totp"), "totp_unavailable")
    il.tty(u, "mfa", "enroll", "celina")
    il.allowed("CLI", "po mfa enroll", cn, prof, u.creds("cert-totp"), ip)


def g_policy():
    """A09: zaostrzenie metody podczas sesji. P01: rekey."""
    u = user("darek")
    cn, prof, ip = add(u, "laptop", "cert-pass")
    h = il.hold("c1", cn, prof, u.creds("cert-pass"))
    r = il.tty(u, "auth", "set", cn, "cert-pass-totp")
    rec("A09", il.gone(cn) and "Kod z aplikacji" in r["out"] and "hasło VPN" not in r["out"], "auth set kończy sesję i pyta tylko o TOTP")
    h.stop()
    il.denied("A09", "stary, słabszy profil", cn, prof, u.creds("cert-pass"), "revoked")
    prof2 = il.profile(cn)
    il.allowed("A09", "nowy profil: hasło i TOTP, ten sam IP", cn, prof2, u.creds("cert-pass-totp"), ip)
    h = il.hold("c1", cn, prof2, u.creds("cert-pass-totp"))
    il.v("rekey", cn, "--yes")
    rec("P01", il.gone(cn), "rekey kończy starą sesję")
    h.stop()
    il.denied("P01", "stary profil po rekey", cn, prof2, u.creds("cert-pass"), "revoked")
    time.sleep(31)
    il.allowed("P01", "nowy profil po rekey, ten sam IP", cn, il.profile(cn), u.creds("cert-pass-totp"), ip)


def g_account():
    """P04: blokada konta z dwiema sesjami."""
    u = user("ewa")
    a, b, c = add(u, "a", "cert"), add(u, "b", "cert"), add(u, "c", "cert")
    il.v("device", "disable", c[0], "--yes")
    with ThreadPoolExecutor(2) as ex:
        h = list(ex.map(lambda x: il.hold("c1", x[0], x[1], {}), (a, b)))
    n = il.v("user", "disable", "ewa", "--yes")["sessions_closed"]
    rec("P04", n == 2 and il.gone(a[0], b[0]), "user disable kończy obie sesje", f"zakończone={n}")
    [x.stop() for x in h]
    il.denied("P04", "zablokowane konto", a[0], a[1], {}, "user_disabled")
    r = il.v("user", "enable", "ewa")
    rec("P04", r["disabled_devices"] == [c[0]], "user enable wskazuje osobno zablokowane urządzenie", r["disabled_devices"])
    il.allowed("P04", "po odblokowaniu", b[0], b[1], {}, b[2])
    il.denied("P04", "wcześniejsza blokada urządzenia pozostaje", c[0], c[1], {}, "device_disabled")


def g_ip():
    """N02, N04: konflikt adresów i zwalnianie."""
    ip = "10.203.47.200"
    with ThreadPoolExecutor(2) as ex:
        rs = list(ex.map(lambda x: il.v("add", x, "--device=x", "--auth=cert", f"--ip={ip}", code=None), ("filip", "gosia")))
    ok = [r for r in rs if r.get("ok") is not False]
    bad = [r for r in rs if r.get("ok") is False]
    rec("N02", len(ok) == 1 and len(bad) == 1 and bad[0]["code"] == 3, "dwa równoległe add z tym samym IP: jeden sukces", [r.get("error", "ok") for r in rs])
    cn = ok[0]["cn"]
    il.v("device", "remove", cn, "--yes")
    used = [x["ip"] for x in il.v("ip", "list") if x["state"] == "retired"]
    r = il.v("add", "filip2", "--device=x", "--auth=cert", f"--ip={ip}", code=3)
    rec("N04", ip in used and ip not in il.v("ip", "free")["next"], "adres po usunięciu jest wycofany, add go odmawia", r["error"])
    il.v("ip", "release", ip, "--yes")
    r = il.v("add", "filip3", "--device=x", "--auth=cert", f"--ip={ip}")
    a = json.loads(lab.out("srv", """python3 -c "
import sqlite3, json
c = sqlite3.connect('file:/var/lib/vpnctl/vpnctl.db?mode=ro', uri=True); c.row_factory = sqlite3.Row
print(json.dumps([dict(r) for r in c.execute('SELECT * FROM audit')]))" """))
    who = [x for x in a if ip in json.dumps(x) and "ip-release" in json.dumps(x)]
    rec("N04", r["ip"] == ip and who and "root" in json.dumps(who), "po ip release adres dostępny, operator zapisany")


def g_ccd():
    """N03: brak i błąd CCD, DEFAULT, konflikt."""
    u = user("hania")
    (cn, prof, ip), (cn2, prof2, ip2) = add(u, "a", "cert"), add(u, "b", "cert")
    p = f"/etc/openvpn/ccd/{cn}"
    lab.sh("srv", f"rm {p}")
    r, d, j = il.connect("c1", cn, prof, {})
    f = il.findings()
    rec("N03", r["ip"] is None and "ok" not in d and ("ccd_missing", cn) in f, "brak CCD: odmowa i wpis audytu", f"{r['state']} {','.join(d) or 'ccd-exclusive'}")
    lab.sh("srv", f"echo 'ifconfig-push {ip2} 255.255.255.0' > {p}; chown root:vpn-svc {p}; chmod 640 {p}")
    il.denied("N03", "obcy adres w CCD", cn, prof, {}, "ccd_invalid")
    f = il.findings()
    rec("N03", ("ccd_mismatch", cn) in f and ("ip_conflict", ip2) in f, "audyt wskazuje zły adres i konflikt")
    lab.sh("srv", f"rm {p}; echo 'ifconfig-push 10.203.47.249 255.255.255.0' > /etc/openvpn/ccd/DEFAULT; chown root:vpn-svc /etc/openvpn/ccd/DEFAULT; chmod 640 /etc/openvpn/ccd/DEFAULT")
    r, d, _ = il.connect("c1", cn, prof, {})
    f = il.findings()
    rec("N03", r["ip"] is None and "ok" not in d and ("ccd_default", "DEFAULT") in f, "plik DEFAULT nie daje adresu zastępczego", f"{r['state']} {','.join(d)}")
    lab.sh("srv", "rm /etc/openvpn/ccd/DEFAULT")
    il.v("device", "enable", cn)
    il.allowed("N03", "device enable odtwarza CCD z rejestru", cn, prof, {}, ip)


def g_dup():
    """N05: ten sam certyfikat z dwóch miejsc."""
    u = user("igor")
    cn, prof, ip = add(u, "a", "cert")
    h1 = il.hold("c1", cn, prof, {}, retry_max=1, seconds=40)
    cur = server.cursor(lab)
    r = server.client(lab, "c2", {"profile": prof, "timeout": 15, "hold": 2, "retry_max": 1})
    n = sum(l.startswith(f"CLIENT_LIST,{cn},") for l in lab.out("srv", "cat /run/openvpn-server/vpnctl.status").splitlines())
    rec("N05", r["ip"] == ip and n <= 1, "drugie połączenie tym samym CN zastępuje pierwsze", f"sesji naraz={n}")
    h1.stop()


def g_menu():
    """Menu na prawdziwym terminalu."""
    u = user("jola")
    r = il.tty(u, "menu", menu=["Dodaj urządzenie", "certyfikat + hasło + kod TOTP", "Jak dla wszystkich", "Użytkownik jest przy mnie", "Lista urządzeń", "Szczegóły użytkownika", "jola"],
               answers=[["Login użytkownika", "jola"], ["Nazwa urządzenia", "tablet"]])
    o = r["out"]
    rec("MENU", not r["unused"] and "Gotowe: jola-tablet" in o and "Użytkownik: jola (aktywny)" in o, "dodanie, lista, szczegóły", r["unused"] or "")
    ip = next(x["ip"] for x in il.v("list") if x["cn"] == "jola-tablet")
    il.allowed("MENU", "profil wydany z menu działa", "jola-tablet", il.profile("jola-tablet"), u.creds("cert-pass-totp"), ip)
    r = il.tty(u, "menu", menu=["Zablokuj urządzenie", "jola-tablet", "Odblokuj urządzenie", "jola-tablet", "Zmień hasło użytkownika", "jola",
                                "Zresetuj TOTP użytkownika", "jola", "Aktywne sesje", "Adresy", "Wygasające certyfikaty"], pw="Z menu " + secrets.token_urlsafe(12))
    rec("MENU", not r["unused"] and "Błąd" not in r["out"], "blokada, odblokowanie, hasło, TOTP, sesje, adresy, terminy", r["unused"] or "")
    il.allowed("MENU", "hasło i TOTP ustawione z menu działają", "jola-tablet", il.profile("jola-tablet"), u.creds("cert-pass-totp"), ip)


def g_input():
    """S02: nieprawidłowe dane i dowiązania."""
    bad = [("add", "../etc", "--device=x"), ("add", "Adam", "--device=x"), ("add", "a;id", "--device=x"), ("add", "root", "--device=x"), ("add", "ala", "--device=../x"),
           ("add", "ala", "--device=x\ny"), ("add", "ala", "--device=x", "--ip=10.0.0.1"), ("add", "ala", "--device=x", "--ip=10.203.47.1"), ("add", "ala", "--device=x", "--days=0"),
           ("rekey", "../../etc/passwd", "--yes"), ("settings", "token-lifetime", "4m"), ("settings", "token-lifetime", "169h"), ("settings", "token-lifetime", "8")]
    codes = [il.v(*b, *(["--auth=cert"] if b[0] == "add" else []), code=None).get("code") for b in bad]
    rec("S02", set(codes) == {2}, f"{len(bad)} nieprawidłowych danych odrzuconych kodem 2", codes)
    lab.sh("srv", "echo cel > /root/cel; ln -sf /root/cel /run/vpnctl/export/ala-x.ovpn")
    il.v("add", "ala", "--device=x", "--auth=cert")
    o = lab.out("srv", "cat /root/cel; test -L /run/vpnctl/export/ala-x.ovpn && echo link; ls /etc/openvpn/ccd").split()
    rec("S02", o[0] == "cel" and "link" not in o and not any(x in o for x in ("Adam-x", "passwd")), "dowiązanie w katalogu profili nie nadpisuje celu")


def g_source_ip():
    """N06, N07: podszycie pod adres i próbna reguła filtrowania po IP klienta."""
    u = user("karol")
    cn, prof, ip = add(u, "a", "cert")
    c2 = lab.ip("c2")
    web = lambda port, bind: f"systemctl stop labweb{port} 2>/dev/null; systemctl reset-failed labweb{port} 2>/dev/null; systemd-run -q --unit=labweb{port} -p DynamicUser=yes python3 -m http.server {port} --bind {bind} --directory /usr/share/doc\n"
    lab.sh("c2", web(8081, "0.0.0.0") + web(8082, "0.0.0.0"))
    h = il.hold("c1", cn, prof, {})
    try:
        dev = lab.out("c1", f"ip -4 -o addr | awk '/ {ip}\\//{{print $2}}'").strip()
        rules = f"""table inet labtest {{
 counter allowed {{ }}
 counter blocked {{ }}
 counter foreign {{ }}
 chain przekaz {{ type filter hook forward priority 0; policy accept;
  iifname "tun-vpnctl" ip saddr != {ip} ip daddr {c2} counter name foreign drop
  iifname "tun-vpnctl" ip saddr {ip} ip daddr {c2} tcp dport 8081 counter name allowed accept
  iifname "tun-vpnctl" ip saddr {ip} counter name blocked drop; }}
 chain wejscie {{ type filter hook input priority 0; policy accept;
  iifname "tun-vpnctl" ip saddr 10.203.47.248 counter name foreign drop
  iifname "tun-vpnctl" ip saddr {ip} tcp dport 8083 counter name blocked drop; }}
 chain maska {{ type nat hook postrouting priority 100; ip saddr 10.203.47.0/24 oifname "eth0" masquerade; }}
}}
"""
        try:
            lab.sh("srv", web(8083, "10.203.47.1") + "sysctl -qw net.ipv4.ip_forward=1 && nft -f -", data=rules.encode())
        except LabError as e:
            if "not permitted" not in str(e):
                raise
            for t in ("N06", "N07"):
                il.results.append({"id": t, "status": "BLOCKED", "test": "nftables lub forwarding w kontenerze", "evidence": str(e)[:200]})
                print(f"BLOCKED {t} {e}")
            return
        lab.sh("c1", f"ip route replace {c2}/32 dev {dev}")
        get = lambda host, port, src=ip: lab.sh("c1", f"""python3 -c "
import socket
s = socket.create_connection(('{host}', {port}), 3, ('{src}', 0)); s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n'); print(s.recv(12))" """, check=False).returncode == 0
        got = [get(c2, 8081), get(c2, 8082), get("10.203.47.1", 8083)]
        cnt = lambda: {x["counter"]["name"]: x["counter"]["packets"] for x in json.loads(lab.out("srv", "nft -j list counters table inet labtest"))["nftables"] if "counter" in x}
        c = cnt()
        rec("N07", got == [True, False, False] and c["allowed"] > 0 and c["blocked"] > 0, "dozwolony cel działa, drugi cel i usługa serwera nie; liczniki widzą IP klienta", f"{got} {c}")
        free = "10.203.47.248"
        lab.sh("c1", f"ip addr add {free}/32 dev {dev}")
        spoof = [get(c2, 8081, free), lab.sh("c1", f"ping -c3 -i0.2 -W1 -I {free} 10.203.47.1", check=False).returncode == 0]
        c = cnt()
        rec("N06", spoof == [False, False] and c["foreign"] == 0, "wolny adres jako źródło: pakiety odrzuca OpenVPN, nie dochodzą do filtra", f"obce pakiety w filtrze={c['foreign']}")
        rec("N06", get(c2, 8081), "własny adres nadal działa")
    finally:
        h.stop()
        lab.sh("srv", "nft delete table inet labtest; systemctl stop labweb8083", check=False)
        lab.sh("c2", "systemctl stop labweb8081 labweb8082", check=False)


KILLER = """import sqlite3, subprocess, sys, time
login, kind, delay = sys.argv[1], sys.argv[2], float(sys.argv[3])
p = subprocess.Popen(['vpnctl', 'add', login, '--device=x', '--auth=cert', '--ca-pass-file=/root/ca.pass'], stdout=-3, stderr=-3)
db = sqlite3.connect('file:/var/lib/vpnctl/vpnctl.db?mode=ro', uri=True)
count = lambda: db.execute("SELECT COUNT(*) FROM operations WHERE kind=?", (kind,)).fetchone()[0]
n = count()
while p.poll() is None and count() == n:
    time.sleep(0.001)
time.sleep(delay)
p.kill()
p.wait()
"""


def serial_failures():
    """S03, S04, P02 i pełna pula. Zmieniają stan całego serwera, więc po kolei."""
    ids = []
    for i in range(24):  # na zmianę: przygotowanie żądania (add) i wydanie profilu (ca-import). Następne add samo kończy przerwany import.
        lab.sh("srv", f"python3 - kill{i} {('add', 'ca-import')[i % 2]} {i * 0.003:.3f}", data=KILLER.encode())
        ids += [t for c, t in il.findings(code=None) if c == "operation_incomplete" and t not in ids]
    phases = lab.out("srv", """python3 -c "
import sqlite3
print(*[r[0] for r in sqlite3.connect('file:/var/lib/vpnctl/vpnctl.db?mode=ro', uri=True).execute(\\"SELECT phase FROM operations WHERE status='running'\\")])" """).split()
    open_ = [d["cn"] for d in il.v("list") if d["cn"].startswith("kill") and d["effective_status"] == "active"]
    done = [d for d in open_ if lab.sh("srv", f"grep -q '\"enabled\": true' /etc/openvpn/vpnctl-policy/devices/{d}.json", check=False).returncode == 0]
    rec("S03", bool(ids), "audit wskazuje operacje przerwane przez SIGKILL", f"przerwane={len(ids)} etapy={phases} ukończone={len(done)}")
    for i in ids:
        il.v("recover", "--operation", i, code=None)
        il.v("recover", "--operation", i, code=None)  # powtórka niczego nie zmienia
    il.v("ca", "sign")
    clean = il.v("audit", code=None)
    left = lab.out("srv", "ls -A /var/lib/vpnctl/pending").split() + [w["cn"] for w in il.v("ca", "status")["waiting"]]
    rec("S03", clean == {"findings": []} and not left, "recover dwa razy i ca sign: audit czysty, nic nie czeka, brak kluczy roboczych", clean if clean != {"findings": []} else "")

    u = user("lidka")
    cn, prof, ip = add(u, "a", "cert")
    lab.sh("srv", "mv /run/openvpn-server/vpnctl.sock /run/openvpn-server/x.sock")
    r = il.v("device", "disable", cn, "--yes", code=6)
    il.denied("S04", "socket zarządzania niedostępny: blokada i tak działa", cn, prof, {}, "device_disabled")
    lab.sh("srv", "mv /run/openvpn-server/x.sock /run/openvpn-server/vpnctl.sock")
    il.v("recover", "--operation", r["operation"])
    il.v("device", "enable", cn)
    il.allowed("S04", "po powrocie socketu i recover", cn, prof, {}, ip)

    lock = "python3 -c \"import sqlite3, time; c = sqlite3.connect('/var/lib/vpnctl/vpnctl.db', isolation_level=None); c.execute('BEGIN EXCLUSIVE'); time.sleep(14)\""
    with ThreadPoolExecutor(1) as ex:
        w = ex.submit(lab.sh, "srv", lock)
        time.sleep(1)
        r = il.v("add", "zajety", "--device=x", "--auth=cert", code=None)
        w.result()
    rec("S04", r.get("code") == 5, "zablokowane SQLite: czytelny błąd", r.get("error"))

    lab.sh("srv", "mount -t tmpfs -o size=4k,mode=0700 tmpfs /run/vpnctl/export && head -c 4096 /dev/zero > /run/vpnctl/export/pelny")
    r = il.v("add", "pelny", "--device=x", "--auth=cert", code=None)
    lab.sh("srv", "umount /run/vpnctl/export")
    act = [d for d in il.v("list") if d["cn"] == "pelny-x" and d["effective_status"] == "active"]
    il.v("ca", "sign")
    now = [d for d in il.v("list") if d["cn"] == "pelny-x" and d["effective_status"] == "active"]
    rec("S04", r.get("code") == 5 and not act and now and il.v("audit", code=None) == {"findings": []}, "brak miejsca na profil: błąd, brak dostępu, ca sign kończy wydanie", r.get("error"))

    il.v("device", "remove", cn, "--yes", sign=False)
    il.denied("P02", "bez hasła CA: dostęp odebrany od razu", cn, prof, {}, "device_unknown")
    f = [x["cn"] for x in il.v("ca", "status")["revocations_waiting"]]
    il.v("ca", "sign")
    rec("P02", f == [cn] and not il.v("ca", "status")["revocations_waiting"] and il.v("audit", code=None) == {"findings": []}, "ca sign zamyka oczekujące unieważnienie", f)
    il.denied("P02", "po synchronizacji CRL", cn, prof, {}, "revoked")

    lab.sh("srv", "cp -p /etc/vpnctl/vpnctl.conf /root/vpnctl.conf.bak")
    lab.sh("srv", "sed -i 's/^pool_start.*/pool_start = 10.203.47.240/; s/^pool_end.*/pool_end = 10.203.47.241/; s/^exclude.*/exclude = 10.203.47.241/' /etc/vpnctl/vpnctl.conf")
    a, b = il.v("add", "pula", "--device=a", "--auth=cert"), il.v("add", "pula", "--device=b", "--auth=cert", code=3)
    lab.sh("srv", "cp -p /root/vpnctl.conf.bak /etc/vpnctl/vpnctl.conf")
    rec("N02", a["ip"] == "10.203.47.240", "pełna pula i adres wyłączony: odmowa", b["error"])


def crl_faults():
    """A08: uszkodzona CRL podczas pracy serwera."""
    u = user("nina")
    cn, prof, ip = add(u, "a", "cert")
    gone, gprof, _ = add(u, "b", "cert")
    il.v("device", "remove", gone, "--yes")
    p, w = "/etc/openvpn/certificates/crl.pem", "/run/crltest"
    expired = f"""set -e; rm -rf {w}; mkdir {w}; : > {w}/index.txt
printf '[ca]\ndefault_ca=d\n[d]\ndatabase={w}/index.txt\ncertificate=/var/lib/vpnctl/ca/ca.crt\nprivate_key=/var/lib/vpnctl/ca/ca.key\ndefault_md=sha256\n' > {w}/c
openssl ca -config {w}/c -passin file:/root/ca.pass -gencrl -crl_lastupdate 20260101000000Z -crl_nextupdate 20260102000000Z -out {w}/crl 2>/dev/null
cat {w}/crl > {p}; rm -rf {w}"""
    for what, cmd, code, proof in (("usunięta", f"rm {p}", "crl_invalid", "crl_unavailable"),
                                   ("nieczytelna", f"chown root:root {p}; chmod 000 {p}", None, "crl_unavailable|certificate CRL"),
                                   ("uszkodzona", f"echo zepsute > {p}", "crl_invalid", "crl_unavailable|certificate CRL"),
                                   ("pusta", f": > {p}", "crl_invalid", "crl_unavailable|certificate CRL"),
                                   ("wygasła", expired, "crl_expired", "CRL has expired")):
        lab.sh("srv", cmd)
        r, d, j = il.connect("c1", cn, prof, {}, timeout=6)
        m = re.search(proof, " ".join(d) + j)
        f = [c for c, _ in il.findings(code=None)] if il.v("audit", code=None) != {"findings": []} else []
        rec("A08", r["ip"] is None and "ok" not in d and bool(m) and (code or "permissions") in f, f"CRL {what}: nowa sesja odrzucona, audit zgłasza", f"{r['state']} | {m and m[0]} | {f}")
        il.v("ca", "sign")
        ok = il.v("audit", code=None) == {"findings": []}
        il.allowed("A08", f"CRL {what}: po ca sign działa" + ("" if ok else " (audit NIE jest czysty)"), cn, prof, {}, ip)
        if not ok:
            rec("A08", False, "audit po naprawie", "")
    il.denied("A08", "odwołany certyfikat nadal odrzucany po naprawach", gone, gprof, {}, "revoked")


def restart_and_rights():
    u = user("marta")
    cn, prof, ip = add(u, "a", "cert-pass")
    lab.sh("srv", f"touch -d '1 hour ago' /run/vpnctl/export/{cn}.ovpn; systemctl start vpnctl-export-clean.service")
    gone = lab.sh("srv", f"test -e /run/vpnctl/export/{cn}.ovpn", check=False).returncode == 1
    timer = lab.out("srv", "systemctl is-active vpnctl-export-clean.timer", check=False).strip()
    rec("P03*", gone and timer == "active", "profil po terminie usunięty przez usługę, timer aktywny")
    who = lambda user_, path: lab.sh("srv", f"runuser -u {user_} -- test -r {path}", check=False).returncode == 0
    r = {f"{x}:{p}": who(x, p) for x in ("vpn-svc", "vpn-auth", "nobody") for p in ("/var/lib/vpnctl/vpnctl.db", "/var/lib/vpnctl/ca/ca.key", "/etc/openvpn/private/server.key", "/etc/vpnctl/vpnctl.conf")}
    r |= {f"{x}:{p}": who(x, p) for x in ("vpn-svc", "nobody") for p in ("/var/lib/vpn-auth/passwords", "/var/lib/vpn-auth/totp", "/etc/openvpn/vpnctl-policy")}
    rec("S01*", not any(r.values()), "konta usług i zwykły użytkownik nie czytają bazy, kluczy i sekretów", [k for k, v in r.items() if v] or f"{len(r)} prób")
    from vpnlab import run
    lab.verify("srv")
    run(["lxc", "restart", f"local:{lab.name('srv')}"], timeout=90)
    lab.wait_net("srv")
    for _ in range(60):
        if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock", check=False).returncode == 0:
            break
        time.sleep(0.5)
    il.allowed("N01", "po restarcie kontenera serwera: ten sam IP bez ręcznych kroków", cn, prof, u.creds("cert-pass"), ip)
    d = {c["check"]: c["ok"] for c in il.v("doctor")["checks"]}
    rec("CLI", all(d.values()), "doctor po restarcie", f"{len(d)} kontroli")


SAMPLER = """import glob, os, time
seen, end = set(), time.time() + 900
while time.time() < end and not os.path.exists('/run/sampler.stop'):
    for p in glob.glob('/proc/[0-9]*'):
        for n in ('cmdline', 'environ'):
            try: seen.add(open(p + '/' + n, 'rb').read())
            except OSError: pass
    time.sleep(0.05)
open('/run/sampler.out', 'wb').write(b'\\n'.join(seen))"""


def leak_scan():
    needles = []
    for u in users.values():
        for x in filter(None, (u.pw, u.secret)):
            needles += [x, base64.b64encode(x.encode()).decode()]
    lab.sh("srv", "touch /run/sampler.stop; sleep 1")
    # Sekret TOTP ma prawo istnieć tylko w swoim katalogu, hasło nigdzie
    o = lab.out("srv", """cat > /run/needles; journalctl -q -o cat > /run/journal.txt
grep -rlaF -f /run/needles /run/journal.txt /run/sampler.out /etc /var/lib /var/log /var/tmp /tmp /root /run/vpnctl /run/openvpn-server /run/vpnctl-tmp /opt 2>/dev/null | grep -v '^/var/lib/vpn-auth/totp/'
echo "== $(wc -c < /run/sampler.out) $(ls -A /run/vpnctl/work | wc -l)"; rm -f /run/needles /run/journal.txt /run/sampler.*""", data="\n".join(needles).encode(), check=False, timeout=90).splitlines()
    rec("S05*", o[:-1] == [] and int(o[-1].split()[1]) > 1000 and o[-1].endswith(" 0"), "hasła i sekrety: dziennik, argv, środowisko, baza, pliki", o[:-1] or f"{len(needles)} wzorców, próbki procesów {o[-1].split()[1]} B")


def main_part():
    il.deploy()
    print("system:", lab.out("srv", '. /etc/os-release; echo "$PRETTY_NAME"; openvpn --version | head -1; vpnctl --version').replace("\n", " | "), f"przygotowanie {time.time() - t_start:.0f} s", flush=True)
    lab.sh("srv", "rm -f /run/sampler.*; systemctl reset-failed labsampler 2>/dev/null; systemd-run -q --unit=labsampler python3 -c \"$(cat)\"", data=SAMPLER.encode())
    w = user("swiadek")
    cn, prof, ip = add(w, "a", "cert")
    witness = il.hold("c2", cn, prof, {}, seconds=400)
    il.run([g_policy, g_path, g_ip] if args.part == "ca" else [g_mfa, g_policy, g_path, g_passwd, g_account, g_source_ip, g_ip, g_menu, g_ccd, g_dup, g_input])
    il.run([serial_failures])
    il.run([crl_faults])
    r = witness.stop()
    hp = r["hold_ping"]
    rec("M02", r["state"] == "connected" and hp["max_przerwa_s"] < 1, "świadek: jedna sesja działa bez przerwy przez wszystkie operacje", hp)
    a = il.v("audit", code=None)
    rec("CLI", a == {"findings": []}, "audit na końcu czysty", "" if a == {"findings": []} else [f"{f['code']}:{f['target']}" for f in a["findings"]])
    il.run([leak_scan])
    il.run([restart_and_rights])


def token_part():
    """Skrócenie i wydłużenie ważności tokenu na żywych sesjach oraz A10. reneg-sec 60 tylko w teście."""
    il.deploy("reneg-sec 60 60\nhand-window 20\n")
    a, b, c, d = user("ola"), user("piotr"), user("rafal"), user("sonia")
    A, B = add(a, "a", "cert-pass"), add(b, "b", "cert-totp")
    C, D = add(c, "c", "cert"), add(d, "d", "cert-pass-totp")
    rec("TTL", il.v("settings", "show")["token_lifetime"] == "8h", "wartość domyślna 8h")
    pid = lab.out("srv", "systemctl show -p MainPID --value openvpn-server@vpnctl")
    t0 = time.time()
    at = lambda s: time.sleep(max(0, t0 + s - time.time()))
    ha = il.hold("c1", A[0], A[1], a.creds("cert-pass"), answers=[a.creds("cert-pass")], seconds=600)
    hc = il.hold("c1", C[0], C[1], {}, seconds=600)
    # Jedyna sesja na c2, bo test zrywa tam transport
    hd = il.hold("c2", D[0], D[1], d.creds("cert-pass-totp"), answers=[{"username": "sonia", "password": d.pw, "totp_secret": d.secret}], seconds=600)
    at(20)
    r = il.v("settings", "token-lifetime", "5m", code=2)
    rec("TTL", "--yes" in r["error"], "skrócenie wymaga potwierdzenia", r["error"][:60])
    r = il.tty(a, "settings", "token-lifetime", "5m")
    s = server.sessions(lab)
    rec("TTL", all(x[0] in s for x in (A, C, D)) and "5m" in r["out"], "8h → 5m bez rozłączania i bez restartu", f"sesje={len(s)}")
    at(75)
    lab.sh("c2", f"ip route add blackhole {il.srv}/32")
    at(110)
    hb = il.hold("c1", B[0], B[1], b.creds("cert-totp"), answers=[{"username": "piotr", "totp_secret": b.secret, "otp_as_password": True}], seconds=600)
    tb = time.time()
    at(150)
    lab.sh("c2", f"ip route del blackhole {il.srv}/32")
    for _ in range(60):
        if len(hd.reasons()) > 2 and server.sessions(lab).get(D[0]):  # logowanie, odnowienie przed przerwą i powrót
            break
        time.sleep(1)
    dd = re.findall(rf"reason=(\S+) cn={D[0]} .*session=(\S+)", server.journal(lab, hd.cur, AUTHD))
    rec("A10", server.sessions(lab).get(D[0]) == D[2] and dd[0] == ("ok", "Initial") and len(dd) >= 3 and set(dd[1:]) == {("ok", "Authenticated")}, "75 s bez transportu: klient wraca tokenem, ten sam IP, bez pytania o kod", f"decyzje={dd}")
    # B zalogował się pod limitem 5m. Przed jego końcem wydłużamy.
    exp = ha.wait_reason("token_expired", 240)
    age = time.time() - t0
    rec("TTL", exp and 295 <= age <= 375, "sesja sprzed zmiany: token odrzucony przy renegocjacji po 5 min od logowania", f"po {age:.0f} s, decyzje={ha.reasons()}")
    il.v("settings", "token-lifetime", "1h")
    for _ in range(30):
        if ha.reasons()[-1] == "ok":
            break
        time.sleep(1)
    rec("TTL", ha.reasons()[-1] == "ok", "po ponownym podaniu hasła użytkownik wraca", ha.reasons()[-2:])
    left = tb + 385 - time.time()
    time.sleep(max(0, left))
    rb = hb.reasons()
    rec("TTL", set(rb) == {"ok"} and len(rb) >= 6, "wydłużenie 5m → 1h działa na wydany wcześniej token (wiek > 6 min)", f"wiek={time.time() - tb:.0f} s decyzje={len(rb)}×ok")
    rc = hc.reasons()
    rec("TTL", pid == lab.out("srv", "systemctl show -p MainPID --value openvpn-server@vpnctl"), "OpenVPN nie był restartowany")
    hp = hc.stop()
    lab.sh("srv", "systemctl restart openvpn-server@vpnctl")
    for h, X, what in ((hb, B, "cert-totp"), (ha, A, "cert-pass")):
        for _ in range(60):
            if server.sessions(lab).get(X[0]):
                break
            time.sleep(1)
        ds = h.reasons()
        rec("A10", server.sessions(lab).get(X[0]) == X[2] and "token_invalid" in ds, f"restart OpenVPN, {what}: stary token odrzucony, wymagane pełne dane", ds[-3:])
    out = [h.stop() for h in (ha, hb)] + [hp, hd.stop()]
    rec("TTL", set(rc) == {"ok"} and out[2]["prompts"] == 0, "tryb cert: brak przerwy z powodu limitu", f"decyzje={len(rc)}×ok")
    gap = hp["hold_ping"]
    rec("TTL", len(rc) >= 5 and gap["max_przerwa_s"] < 1, "renegocjacje z tokenem nie przerywają ruchu", gap)
    print("  pytania o dane:", dict(zip("ABCD", (x["prompts"] for x in out))), "zdarzenia A:", [e for e in out[0]["events"] if "klucze" not in e[1]][:12])


try:
    {"token": token_part, "crl": lambda: (il.deploy(), crl_faults())}.get(args.part, main_part)()
    (lab.dir / f"i2-{args.part}.json").write_text(json.dumps(il.results, ensure_ascii=False, indent=1))
    n = {s: sum(r["status"] == s for r in il.results) for s in ("PASS", "FAIL", "BLOCKED")}
    print(f"\n{n}, błędy narzędzia: {len(il.errors)}, czas {time.time() - t_start:.0f} s")
    for e in il.errors:
        print("BŁĄD:", e)
    sys.exit(bool(n["FAIL"] or il.errors))
except LabError as e:
    sys.exit(f"BŁĄD: {e}")
