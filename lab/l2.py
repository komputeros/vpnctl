#!/usr/bin/env python3
"""L2: macierz 4 × 4 i A01–A07 z prawdziwym klientem OpenVPN. Niezależne grupy działają równolegle."""
import argparse
import base64
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import server
from authlab import AUTHD, TOKENS, AuthLab, totp
from vpnlab import NET, PKI, Lab, LabError

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--id")
ap.add_argument("--tokens", action="store_true", help="z auth-gen-token external-auth")
ap.add_argument("--part", choices=["all", "tests", "measure"], default="all", help="measure uruchamiaj na nieobciążonym hoście")
args = ap.parse_args()
lab = Lab.pick(args.id).exclusive()
DEVICES = {
    "monitoring-probe": ("monitoring", "cert"), "adam-laptop": ("adam", "cert-pass"),
    "robert-telefon": ("robert", "cert-totp"), "robert-laptop": ("robert", "cert-pass-totp"),
    "ola-probe": ("ola", "cert"), "ola-laptop": ("ola", "cert-pass"),
    "ewa-laptop": ("ewa", "cert-pass-totp"), "ewa-telefon": ("ewa", "cert-pass"), "ewa-tablet": ("ewa", "cert-totp"),
    "fryderyk-laptop": ("fryderyk", "cert-pass"), "gosia-tablet": ("gosia", "cert-totp"), "hania-laptop": ("hania", "cert-pass-totp"),
    "iga-a": ("iga", "cert-totp"), "iga-b": ("iga", "cert-totp"),
    **{f"jan{i}-{x}": (f"jan{i}", "cert-totp") for i in (1, 2, 3) for x in "ab"},
    "kaja-laptop": ("kaja", "cert-pass"), "lena-laptop": ("lena", "cert-pass"), "marek-tablet": ("marek", "cert-totp"),
    "olga-probe": ("olga", "cert"), "piotr-probe": ("piotr", "cert"), "ula-probe": ("ula", "cert"),
    "ryszard-tablet": ("ryszard", "cert-totp"), "stefan-tablet": ("stefan", "cert-totp"), "tomek-laptop": ("tomek", "cert-pass"),
    "wanda-tablet": ("wanda", "cert-totp"), "zenon-laptop": ("zenon", "cert-pass"),
}
results, out_lock = [], threading.Lock()
t_start = time.time()


def record(tid, ok, what, evidence):
    with out_lock:
        results.append({"id": tid, "status": "PASS" if ok else "FAIL", "test": what, "evidence": evidence})
        print(f"{'PASS' if ok else 'FAIL'}  {tid:<7} {what} | {evidence}", flush=True)


def decisions(cur, cn):
    for _ in range(10):
        d = re.findall(rf"decision=(\w+) reason=(\S+) cn={re.escape(cn)} ", server.journal(lab, cur, AUTHD))
        if d:
            return d
        time.sleep(0.2)
    return []


def go(tid, what, cn, creds, expect, *, role="c1", **kw):
    """expect: 'ok' albo dokładny kod przyczyny odmowy z dziennika serwera."""
    for _ in range(30):  # poprzednia, poprawna sesja musi zniknąć, zanim jej brak będzie dowodem
        if cn not in server.sessions(lab):
            break
        time.sleep(0.5)
    cur = server.cursor(lab)
    r = al.connect(role, cn, creds, **kw)
    d = decisions(cur, cn)
    if expect == "ok":
        ok = r["state"] == "connected" and r["ip"] == f"{NET}.{al.host[cn]}" and r["ping"] and d == [("allow", "ok")]
    else:
        ok = r["state"] == "auth_failed" and r["ip"] is None and d == [("deny", expect)] and cn not in server.sessions(lab)
    record(tid, ok, what, f"klient={r['state']} ip={r['ip']} serwer={','.join(':'.join(x) for x in d) or 'brak wpisu'}")
    return r


KINDS = {"none": "brak danych", "pass": "login+hasło", "totp": "login+TOTP", "both": "login+hasło+TOTP"}
MATRIX = {"monitoring-probe": {"none": "ok", "pass": "unexpected_credentials", "totp": "unexpected_credentials", "both": "unexpected_credentials"},
          "adam-laptop": {"none": "credentials_missing", "pass": "ok", "totp": "password_wrong", "both": "challenge_format"},
          "robert-telefon": {"none": "credentials_missing", "pass": "otp_format", "totp": "ok", "both": "challenge_format"},
          "robert-laptop": {"none": "credentials_missing", "pass": "challenge_format", "totp": "challenge_format", "both": "ok"}}


def matrix(cn):
    mode = DEVICES[cn][1]
    for k, exp in MATRIX[cn].items():
        go("4x4", f"{mode} / {KINDS[k]}", cn, al.creds(cn, k), exp)
    k = al.RIGHT[mode]
    if mode == "cert" or mode == "cert-pass":  # kontrola pozytywna po odmowach
        go("4x4+", f"{mode} / kontrola po odmowach", cn, al.creds(cn, k), "ok")


def a01():
    pki, srv = al.pki, al.srv
    other = PKI(lab.dir / "pki-obca").init("obca CA")
    other.issue("ola-probe", "ola-probe")
    tc2 = pki.read("ola-probe.tc2")
    cases = [("brak certyfikatu", pki.profile("ola-probe", srv, with_cert=False, login=True), r"peer did not return a certificate"),
             ("obca CA", other.profile("ola-probe", srv, ca=pki, tc2_from=tc2), r"VERIFY ERROR.*(unable to get local issuer|signature failure).*CN=ola-probe"),
             ("wygasły", pki.profile("a01-wygasly", srv), r"VERIFY ERROR.*certificate has expired.*CN=a01-wygasly"),
             ("zły EKU (serverAuth)", pki.profile("a01-eku", srv, tc2_from=tc2), r"VERIFY EKU ERROR|VERIFY ERROR.*(unsupported|unsuitable) certificate purpose.*CN=a01-eku"),
             ("odwołany", pki.profile("a01-odwolany", srv), r"VERIFY ERROR.*certificate revoked.*CN=a01-odwolany")]
    go("A01+", "kontrola przed", "ola-probe", {}, "ok")
    cur = server.cursor(lab)
    creds = {"username": "ola", "password": al.users["ola"]["pw"]}
    with ThreadPoolExecutor(5) as ex:
        rs = list(ex.map(lambda c: server.client(lab, "c1", {"profile": c[1], "timeout": 8, **creds}), cases))
    log, auth = server.journal(lab, cur), server.journal(lab, cur, AUTHD)
    for (name, _, rx), r in zip(cases, rs):
        m = re.search(rx, log)
        record("A01", r["state"] != "connected" and bool(m) and not re.search(r"cn=(ola-probe|a01-)", auth), name,
               f"klient={r['state']} serwer={m[0][:110] if m else 'BRAK DOWODU'}")
    go("A01+", "kontrola po", "ola-probe", {}, "ok")


def a02():
    go("A02", "ten sam CN, inny odcisk, poprawne hasło", "ola-laptop", al.creds("ola-laptop", "pass"), "certificate_not_approved", tag="a02-ola-laptop")
    go("A02", "ten sam CN, inny odcisk, tryb cert", "ola-probe", {}, "certificate_not_approved", role="c2", tag="a02-ola-probe")


def a03():
    adam = al.creds("adam-laptop", "pass")
    go("A03", "cert ewa-telefon + poprawne dane adama", "ewa-telefon", adam, "login_mismatch")
    go("A03", "cert ewa-laptop + poprawne dane adama", "ewa-laptop", adam, "login_mismatch")
    go("A03", "cert ewa-laptop + login adama w SCRV1", "ewa-laptop", adam | {"otp": al.code("ewa")}, "login_mismatch")
    go("A03", "cert ewa-laptop wg polityki ewa-telefon", "ewa-laptop", al.creds("ewa-telefon", "pass"), "challenge_format")
    go("A03", "cert ewa-tablet wg polityki ewa-telefon", "ewa-tablet", al.creds("ewa-telefon", "pass"), "otp_format")
    go("A03", "cert ewa-telefon wg polityki ewa-laptop", "ewa-telefon", al.creds("ewa-telefon", "pass") | {"otp": al.code("ewa")}, "challenge_format")
    go("A03+", "kontrola: ewa-telefon", "ewa-telefon", al.creds("ewa-telefon", "pass"), "ok")


def a04_pass():
    cn, good = "fryderyk-laptop", al.creds("fryderyk-laptop", "pass")
    go("A04", "cert-pass: puste hasło", cn, good | {"password": ""}, "credentials_missing")
    # Standardowy klient sam odrzuca pusty login, więc nic nie dociera do serwera. Odmowę serwera sprawdza test jednostkowy.
    r = al.connect("c1", cn, good | {"username": ""}, timeout=5)
    record("A04", r["state"] == "timeout" and any("could not read Auth" in x for x in r["log_tail"]) and cn not in server.sessions(lab),
           "cert-pass: pusty login zatrzymany przez klienta", f"klient={r['state']} ip={r['ip']}")
    go("A04", "cert-pass: złe hasło", cn, good | {"password": good["password"] + "x"}, "password_wrong")
    go("A04", "cert-pass: usunięte dyrektywy", cn, {}, "credentials_missing")
    go("A04+", "cert-pass: kontrola", cn, good, "ok")


def a04_totp():
    cn = "gosia-tablet"
    c = al.creds(cn, "totp")
    go("A04", "cert-totp: błędny kod", cn, c | {"password": f"{(int(c['password']) + 1) % 10 ** 6:06d}"}, "totp_rejected")
    go("A04", "cert-totp: 8 cyfr (kod ratunkowy)", cn, c | {"password": "12345678"}, "otp_format")
    go("A04", "cert-totp: usunięte dyrektywy", cn, {}, "credentials_missing")
    go("A04+", "cert-totp: kontrola", cn, c, "ok")


def a04_both():
    cn = "hania-laptop"
    c = al.creds(cn, "both")
    b = lambda x: base64.b64encode(x.encode()).decode()
    pw, otp = c["password"], c["otp"]
    raw = lambda s: {"username": "hania", "raw_password": s, "otp": "-"}
    go("A04", "cert-pass-totp: złe hasło, dobry kod", cn, c | {"password": "zle"}, "password_wrong")
    go("A04", "cert-pass-totp: dobre hasło, zły kod", cn, c | {"otp": f"{(int(otp) + 1) % 10 ** 6:06d}"}, "totp_rejected")
    go("A04", "cert-pass-totp: pusty kod", cn, c | {"otp": ""}, "credentials_missing")
    go("A04", "cert-pass-totp: puste hasło", cn, c | {"password": ""}, "credentials_missing")
    go("A04", "SCRV1: brak części", cn, raw(f"SCRV1:{b(pw)}"), "challenge_format")
    go("A04", "SCRV1: nadmiarowa część", cn, raw(f"SCRV1:{b(pw)}:{b(otp)}:x"), "challenge_format")
    go("A04", "SCRV1: błędny base64", cn, raw(f"SCRV1:{b(pw)}:@@@"), "challenge_format")
    go("A04", "SCRV1: jawne pola", cn, raw(f"SCRV1:haslo:{otp}"), "challenge_format")
    go("A04", "cert-pass-totp: usunięte dyrektywy", cn, {}, "credentials_missing")
    go("A04+", "cert-pass-totp: kontrola", cn, al.creds(cn, "both"), "ok")  # pierwszy kod mógł już wygasnąć


def a05_seq():
    c = al.creds("iga-a", "totp")
    go("A05", "kod użyty pierwszy raz", "iga-a", c, "ok")
    go("A05", "ten sam kod, drugie urządzenie właściciela", "iga-b", c, "totp_rejected")
    go("A05+", "nowy kod, drugie urządzenie", "iga-b", al.creds("iga-b", "totp"), "ok")


def a05_par(i):
    cur, c = server.cursor(lab), al.creds(f"jan{i}-a", "totp")
    with ThreadPoolExecutor(2) as ex:
        rs = list(ex.map(lambda x: al.connect(x[0], x[1], c, hold=1), (("c1", f"jan{i}-a"), ("c2", f"jan{i}-b"))))
    d = [decisions(cur, f"jan{i}-{x}") for x in "ab"]
    ok = sorted(r["state"] for r in rs) == ["auth_failed", "connected"] and sorted(sum(d, [])) == [("allow", "ok"), ("deny", "totp_rejected")]
    record("A05", ok, f"jeden kod równolegle z c1 i c2, próba {i}", f"klienci={[r['state'] for r in rs]} serwer={d}")


def a06(cn, kind, wrong, reason, other):
    for i in range(3):
        go("A06", f"{cn}: zła próba {i + 1}", cn, wrong(i), reason)
    go("A06", f"{cn}: poprawne dane w limicie", cn, al.creds(cn, kind), "rate_limited")
    t = time.time()
    if other:
        go("A06", "inny użytkownik w tym czasie", other, al.creds(other, "pass"), "ok", role="c2")
    time.sleep(max(0, 31 - (time.time() - t)))
    go("A06", f"{cn}: poprawne dane po limicie", cn, al.creds(cn, kind), "ok")


def a07_single(cn, what, broken, reason, kind):
    broken()
    go("A07", what, cn, al.creds(cn, kind), reason, role="c2")


def a07_global():
    z, w = "zenon-laptop", "wanda-tablet"
    lab.sh("srv", "mv /etc/pam.d/vpnctl-totp /root/pam.bak")
    go("A07", "brak usługi PAM: cert-totp", w, al.creds(w, "totp"), "pam_unavailable")
    go("A07", "brak usługi PAM: cert-pass bez wpływu", z, al.creds(z, "pass"), "ok")
    lab.sh("srv", "sed 's/pam_google_authenticator/pam_nie_ma/' /root/pam.bak > /etc/pam.d/vpnctl-totp")
    go("A07", "brak modułu PAM: cert-totp", w, al.creds(w, "totp"), "totp_rejected")
    lab.sh("srv", "mv /root/pam.bak /etc/pam.d/vpnctl-totp")

    def down(what, before, after, timeout):
        # Serwer zamyka sesję 5 s po rozłączeniu klienta; liczymy tylko sesje powstałe w czasie awarii
        for _ in range(30):
            if not server.sessions(lab):
                break
            time.sleep(0.5)
        lab.sh("srv", before)
        with ThreadPoolExecutor(2) as ex:
            rs = list(ex.map(lambda x: al.connect(x[0], x[1], al.creds(x[1], x[2]), timeout=timeout),
                             (("c1", "monitoring-probe", "none"), ("c2", z, "pass"))))
        s = server.sessions(lab)
        lab.sh("srv", after)
        for r, m in zip(rs, ("cert", "cert-pass")):
            record("A07", r["state"] == "auth_failed" and not s, f"{what}: {m}", f"klient={r['state']} sesje={len(s)}")

    down("authd zatrzymany", f"systemctl stop vpnctl-authd.socket {AUTHD}", "systemctl start vpnctl-authd.socket", 20)
    lab.sh("srv", f"systemctl start {AUTHD}")
    down("authd zawieszony", f"systemctl kill -s STOP {AUTHD}", f"systemctl kill -s CONT {AUTHD}", 20)
    lab.sh("srv", "chmod 000 /etc/openvpn/vpnctl-policy")
    go("A07", "nieczytelny katalog polityk", "monitoring-probe", {}, "policy_unreadable")
    lab.sh("srv", "chmod 750 /etc/openvpn/vpnctl-policy")
    go("A07+", "kontrola: cert", "monitoring-probe", {}, "ok")
    go("A07+", "kontrola: cert-pass", z, al.creds(z, "pass"), "ok")
    go("A07+", "kontrola: cert-totp", w, al.creds(w, "totp"), "ok")


def measure():
    """Wpływ logowań na działającą sesję i czas decyzji."""
    box = {}
    th = threading.Thread(target=lambda: box.update(al.connect("c2", "monitoring-probe", {}, hold=8)))
    th.start()
    time.sleep(2)
    cur = server.cursor(lab)
    with ThreadPoolExecutor(4) as ex:
        rs = list(ex.map(lambda cn: al.connect("c1", cn, al.creds(cn, "pass")), ("adam-laptop", "zenon-laptop", "lena-laptop", "fryderyk-laptop")))
    th.join()
    ms = sorted(int(x) for x in re.findall(r"mode=cert-pass .*ms=(\d+)", server.journal(lab, cur, AUTHD)))
    hp = box["hold_ping"]
    record("M01", all(r["state"] == "connected" for r in rs) and hp["max_przerwa_s"] < 1, "4 równoległe logowania przy działającej sesji",
           f"decyzja {ms} ms, ping sesji max {hp['max_ms']} ms, największa przerwa {hp['max_przerwa_s']} s")


def secrets_scan():
    needles = []
    for u in al.users.values():
        needles += [u["pw"], u["totp"], base64.b64encode(u["pw"].encode()).decode()]
        needles += [f"otp={totp(u['totp'], s)}" for s in u["used"]]
    j = lab.out("srv", "journalctl -o cat -q; cat /run/openvpn-server/vpnctl.status")
    hits = sum(n in j for n in needles)
    # OpenVPN trzyma puste lub jednobajtowe pliki sterujące do końca sesji. Po zamknięciu sesji ma nie zostać nic.
    for _ in range(40):
        tmp = lab.out("srv", "ls -A /run/vpnctl-tmp").split()
        if not tmp:
            break
        time.sleep(1)
    record("S05*", not hits and not tmp, "hasła i sekrety w journalu serwera, pliki w tmp-dir", f"trafienia={hits} z {len(needles)} wzorców, pliki={len(tmp)}")


try:
    al = AuthLab(lab, DEVICES)
    p = al.pki
    for tag, cn, kw in (("a01-wygasly", "a01-wygasly", {"expired": True}), ("a01-eku", "a01-eku", {"role": "server"}), ("a01-odwolany", "a01-odwolany", {}),
                        ("a02-ola-laptop", "ola-laptop", {}), ("a02-ola-probe", "ola-probe", {})):
        new = not (p.d / f"{tag}.crt").exists()
        p.issue(tag, cn, **kw)
        if new and tag == "a01-odwolany":
            p.revoke(tag)
    al.deploy(TOKENS if args.tokens else "")
    print("system:", lab.out("srv", '. /etc/os-release; echo "$PRETTY_NAME"; openvpn --version | head -1; python3 -V').replace("\n", " | "), f"tokeny={args.tokens} przygotowanie {time.time() - t_start:.0f} s")
    rm = lambda path: lambda: lab.sh("srv", f"rm {path}")
    uid = lambda u: al.users[u]["id"]
    groups = [lambda cn=cn: matrix(cn) for cn in MATRIX] + [
        lambda: (a01(), a02()), a03, a04_pass, a04_totp, a04_both, a05_seq,
        lambda: [a05_par(i) for i in (1, 2, 3)],
        lambda: a06("kaja-laptop", "pass", lambda i: {"username": "kaja", "password": f"zle{i}"}, "password_wrong", "lena-laptop"),
        lambda: a06("marek-tablet", "totp", lambda i: {"username": "marek", "password": f"{(int(totp(al.users['marek']['totp'], 0)) + i) % 10 ** 6:06d}"}, "totp_rejected", None),
        lambda: [a07_single(*x) for x in (
            ("olga-probe", "brak pliku polityki", rm("/etc/openvpn/vpnctl-policy/devices/olga-probe.json"), "device_unknown", "none"),
            ("piotr-probe", "nieznany tryb", lambda: al.put_device("piotr-probe", mode="cert-sms"), "mode_unknown", "none"),
            ("ula-probe", "uszkodzony JSON", lambda: lab.sh("srv", "echo '{' > /etc/openvpn/vpnctl-policy/devices/ula-probe.json"), "policy_unreadable", "none"),
            ("ryszard-tablet", "brak sekretu TOTP", rm(f"/var/lib/vpn-auth/totp/{uid('ryszard')}"), "totp_unavailable", "totp"),
            ("stefan-tablet", "sekret TOTP 0644", lambda: lab.sh("srv", f"chmod 644 /var/lib/vpn-auth/totp/{uid('stefan')}"), "totp_permissions", "totp"),
            ("tomek-laptop", "brak skrótu hasła", rm(f"/var/lib/vpn-auth/passwords/{uid('tomek')}"), "password_unavailable", "pass"))]]
    errs = []

    def guarded(g):
        try:
            g()
        except Exception as e:  # błąd narzędzia to nie wynik testu
            errs.append(f"{type(e).__name__}: {e}"[:400])
    if args.part != "measure":
        with ThreadPoolExecutor(5) as ex:
            list(ex.map(guarded, groups))
        guarded(a07_global)
    if args.part != "tests":
        guarded(measure)
    guarded(secrets_scan)
    (lab.dir / f"l2{'-tokens' if args.tokens else ''}{'' if args.part == 'all' else '-' + args.part}.json").write_text(json.dumps(results, ensure_ascii=False, indent=1))
    n = sum(r["status"] == "PASS" for r in results)
    print(f"\n{n}/{len(results)} PASS, błędy narzędzia: {len(errs)}, czas {time.time() - t_start:.0f} s")
    for e in errs:
        print("BŁĄD:", e)
    sys.exit(n != len(results) or bool(errs))
except LabError as e:
    sys.exit(f"BŁĄD: {e}")
