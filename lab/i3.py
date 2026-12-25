#!/usr/bin/env python3
"""Osobna CA, TOTP z pliku, monitor oraz aktualizacja i wycofanie, na prawdziwym serwerze i kliencie OpenVPN.

Kontener ca jest maszyną CA. Pliki przenosi host, tak jak administrator na nośniku. Wydania buduje i podpisuje
release.sh z tymczasowego klonu repozytorium, testowym kluczem, który znika razem z katalogiem.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import server
from i2lab import CA_PASS, OLD, I2Lab, User
from vpnlab import BASE, REPO, Lab, LabError, parallel, run

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--id")
args = ap.parse_args()
lab, t_start = Lab.pick(args.id).exclusive(), time.time()
VERSION = re.search(r'__version__ = "(.+)"', (REPO / "src/vpnctl/__init__.py").read_text())[1]
nxt = lambda n: f"{VERSION.rsplit('.', 1)[0]}.{int(VERSION.rsplit('.', 1)[1]) + n}"
CA = "/home/vpnca/vpnctl"


def releases(tmp):
    """Cztery podpisane paczki: bieżąca, dobra, zepsuta i z nowym formatem bazy."""
    env = os.environ | {"VPNCTL_RELEASE_DIR": f"{tmp}/key", "VPNCTL_RELEASE_PASS": f"{tmp}/pass"}
    Path(tmp, "pass").write_text("hasło klucza wydań\n")
    src = Path(tmp, "src")
    git = lambda *a: run(["git", "-c", "user.name=lab", "-c", "user.email=lab@localhost", "-C", src, *a])
    run(["git", "clone", "-q", REPO, src])
    subprocess.run(["./release.sh", "key"], cwd=src, env=env, check=True, capture_output=True)
    out = {}
    for name, n, patch in (("now", 0, None), ("good", 1, None), ("broken", 2, ("src/vpnctl/cli.py", "def c_doctor(a, o, t):\n", "def c_doctor(a, o, t):\n    raise VpnctlError('zepsute wydanie', 5)\n")),
                           ("schema", 3, ("src/vpnctl/registry.py", 'CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);\n"""]', 'CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);\n""", "CREATE TABLE nowa(x INTEGER);"]'))):
        git("checkout", "-q", "HEAD", "--", ".")
        git("reset", "-q", "--hard", "origin/HEAD")
        if n:
            f = src / "src/vpnctl/__init__.py"
            f.write_text(f.read_text().replace(VERSION, nxt(n)))
            a = src / "runtime/vpnctl_authd.py"
            a.write_text(a.read_text() + f"# {n}\n")
        if patch:
            f = src / patch[0]
            assert patch[1] in f.read_text(), patch[0]
            f.write_text(f.read_text().replace(patch[1], patch[2]))
        if n:
            git("commit", "-qam", name)
        subprocess.run(["./release.sh"], cwd=src, env=env, check=True, capture_output=True)
        p = src / f"dist/vpnctl-{nxt(n)}.tar.gz"
        out[name] = (p.name, p.read_bytes(), Path(f"{p}.sig").read_bytes())
    return out, Path(tmp, "key/release.pub").read_bytes()


def put(role, path, body, owner="root", mode=0o600):
    lab.push(role, {path: (body, owner, owner, mode)})


def ca_tty(*argv, code=0, answers=(), ca_pass=CA_PASS):
    r = json.loads(lab.sh("ca", "exec /usr/local/sbin/ptydrive", data=json.dumps({"cmd": ["runuser", "-u", "vpnca", "--", f"{CA}/vpnctl-ca", *argv], "ca_pass": ca_pass, "answers": list(answers)}).encode(), timeout=90).stdout)
    if code is not None and r["code"] != code:
        raise LabError(f"vpnctl-ca {' '.join(argv)}: kod {r['code']} zamiast {code}: {r['out'][-400:]}")
    return r


def gone(cn, timeout=5):
    """Z interfejsu zarządzania: plik statusu serwer odświeża zbyt rzadko."""
    end = time.time() + timeout
    while any(x["cn"] == cn for x in il.v("sessions")):
        if time.time() > end:
            return False
        time.sleep(0.3)
    return True


n_req = 0


def export():
    return lab.sh("srv", "vpnctl ca export").stdout


def sign(req, *extra, **kw):
    """Żądanie na maszynę CA, podpis na terminalu, odpowiedź z powrotem na serwer."""
    global n_req
    n_req += 1
    a, b = f"/home/vpnca/z{n_req}.json", f"/home/vpnca/o{n_req}.json"
    put("ca", a, req, "vpnca")
    r = ca_tty("sign", a, "--out", b, *extra, **kw)
    if r["code"] == 0:
        put("srv", "/root/odp.json", lab.sh("ca", f"cat {b}").stdout)
    return r


def cycle(*extra):
    sign(export(), *extra)
    return il.v("ca", "import", "/root/odp.json")


def inst(cmd, code=0, tree="/opt/vpnctl/current"):
    p = lab.sh("srv", f"python3 -I {tree}/install.py {cmd}", check=False, timeout=120)
    if code is not None and p.returncode != code:
        raise LabError(f"install.py {cmd}: kod {p.returncode} zamiast {code}: {(p.stdout + p.stderr).decode()[-600:]}")
    return p.returncode, (p.stdout + p.stderr).decode()


def setup():
    parallel(lab.launch, (*BASE, "ca"))
    parallel(lab.packages, (*BASE, "ca"))
    drive = {"/usr/local/sbin/ptydrive": ((REPO / "lab/ptydrive.py").read_text(), "root", "root", 0o755)}
    lab.sh("srv", "set -e\n" + OLD + "rm -rf /usr/local/libexec\n")  # jak na czystym systemie
    lab.sh("srv", "rm -f /root/*.key /root/*.tgz /root/*.sig /root/*.json")
    lab.push("srv", drive), lab.push("ca", drive)
    for r in ("c1", "c2"):
        lab.push(r, {"/usr/local/sbin/labclient": ((REPO / "lab/labclient.py").read_text(), "root", "root", 0o755)})
        lab.sh(r, "rm -f /run/vpnctl-stop-*")
    name, body, _ = rel["now"]
    put("srv", "/root/p.tgz", body), put("srv", "/root/release.pub", pub), put("srv", "/root/ca.pass", CA_PASS + "\n")
    lab.sh("srv", "cd /root && mkdir vpnctl-lab && tar --no-same-owner -xzf p.tgz -C vpnctl-lab --strip-components=1")
    lab.sh("ca", "id vpnca >/dev/null 2>&1 || useradd -m -s /bin/bash vpnca; rm -rf /home/vpnca/*; install -d -o vpnca -g vpnca " + CA)
    put("ca", "/home/vpnca/p.tgz", body, "vpnca")
    lab.sh("ca", f"runuser -u vpnca -- tar -xzf /home/vpnca/p.tgz -C {CA} --strip-components=1")


def g_install():
    base = f"--remote {il.srv} --release-key /root/release.pub"
    c, o = inst(f"check {base}", 4, "/root/vpnctl-lab")
    rec("CA", "--ca separate" in o, "instalator wymaga jawnego wyboru CA")
    c, o = inst(f"install {base} --ca separate", 0, "/root/vpnctl-lab")
    st = lab.out("srv", "systemctl is-active openvpn-server@vpnctl; systemctl --failed --no-legend --plain", check=False).split()
    rec("CA", "ca export" in o and st == ["inactive"], "osobna CA: instalacja kończy się instrukcją, serwer czeka bez błędów", st)
    rec("CA", il.v("add", "za", "--device=wczesnie", "--auth=cert", code=4)["code"] == 4, "przed importem CA nie można dodawać urządzeń")
    r = ca_tty("init")
    fp = re.search(r"SHA-256.*\n\s+([0-9a-f ]+)", r["out"])[1].strip()
    rec("CA", lab.sh("ca", f"{CA}/vpnctl-ca status", check=False).returncode == 4, "vpnctl-ca odmawia pracy jako root")
    req = export()
    rec("CA", b"PRIVATE" not in req and sign(req, code=None)["code"] == 2, "certyfikat serwera wymaga --allow-server, żądanie bez kluczy")
    rec("CA", sign(req, "--allow-server", code=None, ca_pass="złe hasło urzędu")["code"] == 2, "złe hasło CA: niczego nie podpisano")
    sign(req, "--allow-server")
    rec("CA", il.v("ca", "import", "/root/odp.json", "--fingerprint=" + "0" * 64, code=3)["code"] == 3, "obcy odcisk CA odrzucony")
    r = il.tty(User("x"), "ca", "import", "/root/odp.json")
    rec("CA", fp in r["out"].replace("\r", ""), "pierwszy import pokazuje ten sam odcisk co maszyna CA")
    d = il.v("doctor")["checks"]
    rec("CA", all(c["ok"] for c in d) and any("osobnej" in str(c) for c in d), "serwer działa po imporcie, doctor pokazuje osobną CA")
    keys = lab.out("srv", "grep -rlE '^-----BEGIN ([A-Z]+ )?PRIVATE KEY' /etc /var/lib /opt /run /root 2>/dev/null | grep -v '^/etc/ssl\\|^/etc/ssh'", check=False).split()
    rec("CA", keys == ["/etc/openvpn/private/server.key"] and lab.sh("srv", "test -e /var/lib/vpnctl/ca/ca.key", check=False).returncode == 1, "na serwerze jest tylko klucz TLS serwera", keys)
    enc = lab.out("ca", "head -1 /home/vpnca/vpnctl-ca/ca.key; stat -c '%U %a' /home/vpnca/vpnctl-ca /home/vpnca/vpnctl-ca/ca.key").split("\n")
    rec("CA", "ENCRYPTED" in enc[0] and enc[1:3] == ["vpnca 700", "vpnca 600"], "klucz CA zaszyfrowany, prawa 700/600", enc[1:3])


def g_totp():
    u = users["ola"] = User("ola", "Hasło zdalne 12345")
    il.tty(u, "add", "ola", "--device=dom", "--auth=cert-pass-totp", "--totp-file=txt")
    f = "/run/vpnctl/export/ola-totp.txt"
    mode = lab.out("srv", f"stat -c '%U %a' {f}").strip()
    u.secret = re.search(r"Klucz: ([A-Z2-7]{32})", lab.out("srv", f"cat {f}"))[1]
    rec("TOTP", mode == "root 600", "plik TOTP osobno od profilu, tylko dla roota", mode)
    cycle()
    ip = next(x["ip"] for x in il.v("list") if x["cn"] == "ola-dom")
    prof = il.profile("ola-dom")
    rec("TOTP", u.secret not in prof, "profil nie zawiera sekretu TOTP")
    il.denied("TOTP", "przed potwierdzeniem logowanie odrzucone", "ola-dom", prof, u.creds("cert-pass-totp"), "totp_unavailable")
    rec("TOTP", il.v("mfa", "confirm", "ola", "--code=000000", code=2)["code"] == 2, "zły kod nie włącza TOTP")
    il.v("mfa", "confirm", "ola", "--code=" + u.code())
    rec("TOTP", lab.sh("srv", f"test -e {f}", check=False).returncode == 1, "po potwierdzeniu plik usunięty")
    il.allowed("TOTP", "po potwierdzeniu działa", "ola-dom", prof, u.creds("cert-pass-totp"), ip)
    il.v("mfa", "reset", "ola", "--file=png", "--yes")
    head = lab.sh("srv", "head -c 8 /run/vpnctl/export/ola-totp.png").stdout
    lab.sh("srv", "touch -d '1 hour ago' /run/vpnctl/export/ola-totp.png; systemctl start vpnctl-export-clean.service")
    gone = lab.sh("srv", "test -e /run/vpnctl/export/ola-totp.png", check=False).returncode == 1
    rec("TOTP", head[1:4] == b"PNG" and gone, "QR jako PNG, usuwany po terminie")
    db = lab.sh("srv", f"grep -c {u.secret} /var/lib/vpnctl/vpnctl.db; journalctl -q | grep -c {u.secret}", check=False).stdout.split()
    rec("TOTP", db == [b"0", b"0"], "sekretu nie ma w bazie ani w dzienniku")


KILLER = """import sqlite3, subprocess, sys, time
p = subprocess.Popen(['vpnctl', 'ca', 'import', '/root/odp.json'], stdout=-3, stderr=-3)
db = sqlite3.connect('file:/var/lib/vpnctl/vpnctl.db?mode=ro', uri=True)
done = lambda: db.execute("SELECT COUNT(*) FROM operations WHERE kind='ca-import'").fetchone()[0]
n = done()
while p.poll() is None and done() == n:
    time.sleep(0.001)
time.sleep(float(sys.argv[1]))
p.kill()
p.wait()
"""


def g_cycle():
    """P01, P02, P03, S03 przy osobnej CA."""
    il.v("add", "ela", "--device=a", "--auth=cert"), il.v("add", "ela", "--device=b", "--auth=cert")
    rec("P03", len(il.v("ca", "status")["waiting"]) == 2 and lab.sh("srv", "ls /run/vpnctl/export/ela-*", check=False).returncode, "profil powstaje dopiero po podpisie")
    cycle()
    ip = {x["cn"]: x["ip"] for x in il.v("list")}
    a, b = il.profile("ela-a"), il.profile("ela-b")
    il.allowed("P01", "urządzenie z osobnej CA", "ela-a", a, {}, ip["ela-a"])
    il.v("renew", "ela-a", "--yes")
    il.allowed("P01", "renew: do importu działa stary certyfikat", "ela-a", a, {}, ip["ela-a"])
    cycle()
    crt = lab.out("srv", "cat /run/vpnctl/export/ela-a.crt")
    il.denied("P01", "renew: stary certyfikat po imporcie", "ela-a", a, {}, "revoked")
    a = re.sub(r"<cert>.*?</cert>", lambda _: f"<cert>\n{crt.strip()}\n</cert>", a, flags=re.S)
    il.allowed("P01", "renew: nowy certyfikat ze starym kluczem, ten sam IP", "ela-a", a, {}, ip["ela-a"])
    h = il.hold("c1", "ela-a", a, {})
    il.v("rekey", "ela-a", "--lost", "--yes")
    rec("P01", gone("ela-a"), "rekey --lost kończy sesję od razu, bez udziału CA")
    h.stop()
    r, d, _ = il.connect("c1", "ela-a", a, {})
    rec("P01", r["ip"] is None and d and "ok" not in d, "rekey --lost: stary profil odrzucony przed podpisem", ",".join(d))
    cycle()
    il.allowed("P01", "rekey: nowy profil, ten sam IP", "ela-a", il.profile("ela-a"), {}, ip["ela-a"])

    lab.verify("ca")
    run(["lxc", "stop", f"local:{lab.name('ca')}"], timeout=90)
    h = il.hold("c1", "ela-b", b, {})
    n = il.v("device", "remove", "ela-b", "--yes")
    rec("P02", n["sessions_closed"] == 1 and n["revocation"] == "pending" and gone("ela-b"), "maszyna CA wyłączona: sesja zakończona od razu, unieważnienie czeka")
    h.stop()
    il.denied("P02", "maszyna CA wyłączona: dostęp odebrany", "ela-b", b, {}, "device_unknown")
    il.allowed("S07", "logowanie działa bez maszyny CA i bez katalogu projektu", "ela-a", il.profile("ela-a"), {}, ip["ela-a"])
    lab.launch("ca")
    old = lab.sh("srv", "cat /root/odp.json").stdout
    cycle()
    rec("P02", not il.v("ca", "status")["revocations_waiting"], "po powrocie CA kolejka zamknięta")
    il.denied("P02", "po synchronizacji CRL", "ela-b", b, {}, "revoked")
    put("srv", "/root/stara.json", old)
    rec("P02", il.v("ca", "import", "/root/stara.json", code=6)["code"] == 6, "starsza odpowiedź CA nie cofa unieważnienia")

    for i in range(6):
        il.v("add", "ela", f"--device=k{i}", "--auth=cert")
    sign(export())
    left = []
    for i in range(12):  # SIGKILL w trakcie otwartej operacji importu
        lab.sh("srv", f"python3 - {i * 0.012:.3f}", data=KILLER.encode())
        left += [t for c, t in il.findings(code=None) if c == "operation_incomplete" and t not in left]
    il.v("ca", "import", "/root/odp.json")
    act = [x for x in il.v("list") if x["cn"].startswith("ela-k") and x["effective_status"] == "active"]
    clean = il.v("audit", code=None)
    rec("S03", left and len(act) == 6 and clean == {"findings": []}, "import przerywany SIGKILL: powtórzenie kończy pracę, audit czysty", f"przerwane={len(left)}")
    keys = lab.out("srv", "ls -A /var/lib/vpnctl/pending | grep -v totp; ls -A /run/vpnctl/work; grep -rlE '^-----BEGIN ([A-Z]+ )?PRIVATE KEY' /var/lib/vpnctl /opt/vpnctl /etc/vpnctl", check=False).split()
    rec("P03", keys == [], "po wydaniu nie ma dodatkowych kopii kluczy", keys)
    lab.sh("srv", "touch -d '1 hour ago' /run/vpnctl/export/*; systemctl start vpnctl-export-clean.service")
    rec("P03", lab.out("srv", "ls -A /run/vpnctl/export") == "", "profile po terminie usunięte")


def g_monitor():
    f = "/run/vpnctl-monitor/status.json"
    lab.sh("srv", "systemctl start vpnctl-monitor.service")
    s = json.loads(lab.out("srv", f"cat {f}"))
    rec("I5", s["ok"] and s["crl_days_remaining"] >= 178 and lab.out("srv", f"stat -c '%U:%G %a' {f}").strip() == "root:vpnctl-monitor 640", "status.json: stan poprawny, prawa 640", s["problems"] or "")
    who = lambda u, g: lab.sh("srv", f"setpriv --reuid={u} --regid={u} --groups={g} cat {f} >/dev/null", check=False).returncode == 0
    gid = lab.out("srv", "getent group vpnctl-monitor | cut -d: -f3").strip()
    rec("I5", who(65534, gid) and not who(65534, 65534), "czyta grupa vpnctl-monitor, inni nie")
    cycle("--crl-days", "7")
    time.sleep(1)
    lab.sh("srv", "systemctl start vpnctl-monitor.service", check=False)
    failed = "vpnctl-monitor" in lab.out("srv", "systemctl --failed --no-legend --plain", check=False)
    s = json.loads(lab.out("srv", f"cat {f}"))
    r = il.tty(User("x"), "list")
    rec("I5", failed and [p["code"] for p in s["problems"]] == ["crl_expiring"] and "UWAGA: Lista CRL" in r["out"], "krótka CRL: alarm w systemd, status.json i na terminalu", s["problems"])
    cycle()
    lab.sh("srv", "systemctl start vpnctl-monitor.service")
    rec("I5", json.loads(lab.out("srv", f"cat {f}"))["ok"], "po nowej CRL alarm znika")


def g_upgrade():
    """S06: aktualizacja i wycofanie przy trwającej sesji, bez wskrzeszania uprawnień."""
    for k, (name, body, sig) in rel.items():
        put("srv", f"/root/{k}.tgz", body), put("srv", f"/root/{k}.tgz.sig", sig)
    ver = lambda: lab.out("srv", "vpnctl --version").split()[-1]
    il.v("add", "iza", "--device=a", "--auth=cert"), il.v("add", "iza", "--device=b", "--auth=cert"), il.v("add", "iza", "--device=c", "--auth=cert")
    cycle()
    p = {x: il.profile(f"iza-{x}") for x in "abc"}
    ip = {x["cn"]: x["ip"] for x in il.v("list")}
    lab.sh("srv", "cp /root/good.tgz /root/bad.tgz; printf x >> /root/bad.tgz; cp /root/good.tgz.sig /root/bad.tgz.sig; cp /root/good.tgz /root/none.tgz")
    a, b = inst("upgrade /root/bad.tgz", 5)[1], inst("upgrade /root/none.tgz", 5)[1]
    lab.sh("srv", "openssl genpkey -algorithm ed25519 -out /root/obcy.key; cp /root/good.tgz /root/obcy.tgz; openssl pkeyutl -sign -rawin -inkey /root/obcy.key -in /root/obcy.tgz -out /root/obcy.tgz.sig")
    c = inst("upgrade /root/obcy.tgz", 5)[1]
    rec("S06", ver() == VERSION and "Podpis" in a and "Podpis" in c, "zmieniona paczka, brak podpisu i obcy podpis odrzucone")
    h = il.hold("c2", "iza-a", p["a"], {}, seconds=300)
    inst("upgrade /root/good.tgz")
    rec("S06", ver() == nxt(1) and il.v("audit", code=None) == {"findings": []}, "aktualizacja z podpisem", ver())
    il.v("device", "disable", "iza-b", "--yes"), il.v("device", "remove", "iza-c", "--yes")
    cycle()
    inst("rollback")
    rec("S06", ver() == VERSION, "wycofanie", ver())
    il.denied("S06", "blokada założona po aktualizacji zostaje po wycofaniu", "iza-b", p["b"], {}, "device_disabled")
    il.denied("S06", "unieważnienie po aktualizacji zostaje po wycofaniu", "iza-c", p["c"], {}, "revoked")
    c, o = inst("upgrade /root/broken.tgz", 5)
    rec("S06", ver() == VERSION and "Wrócono" in o, "zepsute wydanie: automatyczny powrót")
    for i in range(6):
        lab.sh("srv", f"timeout -s KILL {0.4 + i * 0.5:.1f} python3 -I /opt/vpnctl/current/install.py upgrade /root/good.tgz >/dev/null 2>&1", check=False)
    inst("upgrade /root/good.tgz")
    rec("S06", ver() == nxt(1) and il.v("audit", code=None) == {"findings": []}, "aktualizacja przerywana SIGKILL: powtórzenie kończy ją poprawnie")
    rec("S06", inst("upgrade /root/now.tgz", 3)[0] == 3, "starsza paczka odrzucona")
    inst("upgrade /root/schema.tgz")
    c, o = inst("rollback", 3)
    rec("S06", ver() == nxt(3) and "Niczego nie zmieniono" in o, "po zmianie formatu bazy wycofanie odmawia, zamiast przywracać starą bazę")
    il.denied("S06", "blokada nadal działa", "iza-b", p["b"], {}, "device_disabled")
    hp = h.stop()["hold_ping"]
    rec("S06", hp["max_przerwa_s"] < 1, "trwająca sesja bez przerwy przez wszystkie zmiany wersji", hp)
    n = lab.out("srv", "ls /opt/vpnctl/releases; ls -A /opt/vpnctl | grep upgrade", check=False).split()
    rec("S06", len(n) == 2, "zostają dwa ostatnie wydania, bez plików roboczych", n)
    m = lab.out("srv", "stat -c '%U %a' /var/lib/vpnctl/backup /var/lib/vpnctl/backup/* | sort -u").split("\n")[:-1]
    rec("S06", m == ["root 600", "root 700"], "kopie bazy sprzed zmian czyta tylko root", m)
    il.allowed("S06", "nowe połączenie po wszystkim", "iza-a", p["a"], {}, ip["iza-a"])


try:
    with tempfile.TemporaryDirectory(prefix="vpnctl-rel-") as tmp:
        rel, pub = releases(tmp)
    setup()
    il, users = I2Lab(lab), {}
    rec = il.record
    print("system:", lab.out("srv", '. /etc/os-release; echo "$PRETTY_NAME"').strip(), f"przygotowanie {time.time() - t_start:.0f} s", flush=True)
    for g in (g_install, g_totp, g_cycle, g_monitor, g_upgrade):
        il.run([g])
        if g is g_install and il.errors:
            break
    (lab.dir / "i3.json").write_text(json.dumps(il.results, ensure_ascii=False, indent=1))
    n = {s: sum(r["status"] == s for r in il.results) for s in ("PASS", "FAIL")}
    print(f"\n{n}, błędy narzędzia: {len(il.errors)}, czas {time.time() - t_start:.0f} s")
    sys.exit(bool(n["FAIL"] or il.errors))
except LabError as e:
    sys.exit(f"BŁĄD: {e}")
