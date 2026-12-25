"""Interfejs poleceń. Dane idą na stdout, komunikaty i pytania na stderr lub terminal."""
import argparse
import getpass
import hashlib
import ipaddress
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

from . import VpnctlError, __version__, audit, config, credentials, ipam, monitor, network, pki
from .ca import LocalCA, SeparateCA, check_password, fingerprint, pretty, read_json
from .config import MODES, format_lifetime
from .operations import Operations, pki_summary
from .registry import Registry, now
from .sessions import Sessions

MODE_LABELS = {"cert": "tylko certyfikat", "cert-pass": "certyfikat + hasło", "cert-totp": "certyfikat + kod TOTP",
               "cert-pass-totp": "certyfikat + hasło + kod TOTP"}
STATUS = {"active": "aktywne", "disabled": "zablokowane", "pending": "w trakcie", "removed": "usunięte", "assigned": "przydzielony", "retired": "wycofany", "waiting": "czeka na podpis CA"}


class Terminal:
    """Rozmowa z administratorem. Hasła bez echa, sekret TOTP tylko na prywatnym terminalu."""

    def tty(self):
        return sys.stdin.isatty() and sys.stdout.isatty()

    def tell(self, text):
        print(text, file=sys.stderr, flush=True)

    def ask(self, prompt):
        sys.stderr.write(prompt)
        sys.stderr.flush()
        line = sys.stdin.readline()
        if not line:
            raise KeyboardInterrupt
        return line.strip()

    def confirm(self, text, yes):
        if yes:
            return
        if not sys.stdin.isatty():
            raise VpnctlError(f"{text} Potwierdź opcją --yes.", 2)
        if self.ask(f"{text} Kontynuować? [t/N] ").lower() not in ("t", "tak"):
            raise VpnctlError("Anulowano. Nic nie zmieniono.", 2)

    def password(self, login, from_stdin=False):
        if from_stdin:
            pw = sys.stdin.readline().rstrip("\n")
            credentials.check_password_rules(pw)
            return pw
        if not sys.stdin.isatty():
            raise VpnctlError("Hasło podaj na terminalu albo przez --password-stdin.", 2)
        for _ in range(3):
            pw = getpass.getpass(f"Nowe hasło VPN dla {login}: ")
            try:
                credentials.check_password_rules(pw)
            except VpnctlError as e:
                self.tell(str(e))
                continue
            if getpass.getpass("Powtórz hasło: ") == pw:
                return pw
            self.tell("Hasła są różne.")
        raise VpnctlError("Nie ustawiono hasła. Nic nie zmieniono.", 2)

    def new_ca_password(self):
        if not sys.stdin.isatty():
            raise VpnctlError("Hasło nowej CA podaj na terminalu albo przez --ca-pass-file.", 2)
        for _ in range(3):
            pw = getpass.getpass("Nowe hasło CA: ")
            try:
                check_password(pw)
            except VpnctlError as e:
                self.tell(str(e))
                continue
            if getpass.getpass("Powtórz hasło CA: ") == pw:
                return pw
            self.tell("Hasła są różne.")
        raise VpnctlError("Nie ustawiono hasła CA. Nic nie zmieniono.", 2)

    def unlock(self, a, ca, optional=False):
        """Hasło lokalnej CA przed zmianami. Bez niego odebranie dostępu i tak działa, a unieważnienie czeka."""
        if ca.kind != "local" or getattr(a, "dry_run", False):
            return
        if a.ca_pass_file:
            return ca.unlock(pass_file(a.ca_pass_file))
        if not sys.stdin.isatty():
            if optional:
                return
            raise VpnctlError("Hasło CA podaj na terminalu albo przez --ca-pass-file.", 2)
        for _ in range(3):
            pw = getpass.getpass("Hasło CA (Enter = podpisz później): " if optional else "Hasło CA: ")
            if not pw and optional:
                return
            try:
                return ca.unlock(pw)
            except VpnctlError as e:
                self.tell(str(e))
        raise VpnctlError("Nie podano prawidłowego hasła CA. Nic nie zmieniono.", 2)

    def enroll(self, login):
        """Zwraca (sekret, zużyty krok) dopiero po potwierdzeniu kodem z aplikacji."""
        if not self.tty():
            raise VpnctlError("Rejestracja TOTP wymaga prywatnego terminala.", 2)
        secret = credentials.new_totp_secret()
        code = credentials.qr(credentials.otpauth(login, secret))
        print(f"\nTOTP dla {login}. Zeskanuj kod w aplikacji uwierzytelniającej. Nie zostanie pokazany ponownie.")
        print((code or "(brak programu qrencode, wpisz klucz ręcznie)\n") + f"Klucz: {secret}", flush=True)
        for _ in range(3):
            step = credentials.confirm_totp(secret, self.ask("Kod z aplikacji (6 cyfr): "))
            if step is not None:
                return secret, step
            self.tell("Kod jest nieprawidłowy.")
        raise VpnctlError("Nie potwierdzono TOTP. Nowy sekret odrzucono.", 2)

    def factors(self, login, need, password_stdin=False, totp_file=None):
        c = {}
        if need[0]:
            c["password_hash"] = credentials.hash_password(self.password(login, password_stdin))
        if need[1]:
            if totp_file:
                c["totp_file"] = credentials.totp_file(login, totp_file)
            else:
                c["totp"] = self.enroll(login)
        return c


def pass_file(path):
    """Hasło CA z pliku, który może czytać tylko root. Do automatyzacji, nie do przechowywania na stałe."""
    st = os.stat(path)
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise VpnctlError(f"{path}: plik z hasłem CA musi należeć do roota i mieć prawa 600.", 4)
    with open(path, encoding="utf-8") as f:
        return f.readline().rstrip("\n")


# --- polecenia: każde zwraca dane, a tekst powstaje w show_* ---------------------
def c_add(a, o, t):
    if not a.login or not a.device or not a.auth:
        raise VpnctlError("Podaj login, --device i --auth. Metoda logowania nie ma wartości domyślnej.", 2)
    plan = o.plan_add(a.login, a.device, a.auth, a.ip, a.days)
    own = {k: v for k, v in own_settings(a, a.traffic).items() if v is not None}
    cfg, notes = o.network_plan(fresh=own) if own else (o.cfg, [])
    if a.dry_run:
        n = network.describe(cfg, own)
        return {"dry_run": True, **plan, "traffic": n["traffic"], "routes": ", ".join(n["routes"]) or "–", "dns": ", ".join(n["dns"]) or "–", "notes": " ".join(notes) or "–"}
    gateway = cfg.nat == "on" and o.cfg.nat != "on"
    if gateway:
        t.confirm("\n".join(notes) + "\n", a.yes)
    elif notes:
        t.tell("\n".join(notes))
    t.unlock(a, o.ca)
    creds = t.factors(a.login, (plan["needs_password"], plan["needs_totp"]), a.password_stdin, a.totp_file)
    if gateway:
        o.network_set(nat="on")
    return o.add(a.login, a.device, a.auth, a.ip, a.days, creds, a.description, own)


def c_auth_set(a, o, t):
    d = o.reg.device(a.cn)
    if d["mode"] == a.mode:
        raise VpnctlError(f"{a.cn} już używa metody {a.mode}.", 3)
    need = o.missing_factors(d["login"], a.mode)
    if a.dry_run:
        return {"dry_run": True, "cn": a.cn, "auth": a.mode, "ip": d["ip"], "needs_password": need[0], "needs_totp": need[1]}
    t.confirm(f"Stary profil {a.cn} przestanie działać, a sesja zostanie rozłączona. Trzeba zaimportować nowy profil.", a.yes)
    t.unlock(a, o.ca)
    return o.rekey(a.cn, a.days, a.mode, t.factors(d["login"], need, a.password_stdin, a.totp_file))


def c_rekey(a, o, t):
    d = o.reg.device(a.cn)
    if a.dry_run:
        return {"dry_run": True, "cn": a.cn, "auth": d["mode"], "ip": d["ip"]}
    later = o.ca.kind == "separate" and not a.lost
    t.confirm(f"Stary profil {a.cn} przestanie działać {'po imporcie odpowiedzi CA' if later else 'od razu'}, a sesja zostanie rozłączona.", a.yes)
    t.unlock(a, o.ca, optional=a.lost)
    return o.rekey(a.cn, a.days, lost=a.lost)


def c_renew(a, o, t):
    d = o.reg.device(a.cn)
    if a.dry_run:
        return {"dry_run": True, "cn": a.cn, "not_after": d["not_after"]}
    t.confirm(f"Dotychczasowy certyfikat {a.cn} przestanie działać po wydaniu nowego. Użytkownik musi podmienić blok <cert> w profilu.", a.yes)
    t.unlock(a, o.ca)
    return o.renew(a.cn, a.days)


def change(method, text, field):
    def f(a, o, t):
        v = getattr(a, field)
        (o.reg.user if field == "login" else o.reg.device)(v)
        if a.dry_run:
            return {"dry_run": True, field: v, "effect": text.format(v)}
        if text:
            t.confirm(text.format(v), a.yes)
        if hasattr(a, "ca_pass_file"):
            t.unlock(a, o.ca, optional=True)
        return getattr(o, method)(v)
    return f


def c_passwd(a, o, t):
    o.reg.user(a.login)
    if a.dry_run:
        return {"dry_run": True, "login": a.login}
    return o.set_password(a.login, credentials.hash_password(t.password(a.login, a.password_stdin)))


def c_mfa_reset(a, o, t):
    s = o.mfa_status(a.login)
    if a.dry_run:
        return {"dry_run": True, **s}
    offer = credentials.totp_file(a.login, a.file) if a.file and not a.later else None
    if not a.later and not offer and not t.tty():
        raise VpnctlError("Rejestracja TOTP wymaga terminala. Samo unieważnienie: --later.", 2)
    t.confirm(f"Obecny TOTP użytkownika {a.login} przestanie działać od razu, a sesje z TOTP zostaną rozłączone.", a.yes)
    n = o.mfa_drop(a.login)
    if a.later:
        return {"login": a.login, "enrolled": False, "sessions_closed": n}
    if offer:
        return o.mfa_offer(a.login, *offer) | {"sessions_closed": n}
    try:
        secret, step = t.enroll(a.login)
    except (VpnctlError, KeyboardInterrupt):
        raise VpnctlError(f"Stary TOTP jest unieważniony, nowego nie zarejestrowano. Dokończ: vpnctl mfa enroll {a.login}", 6)
    o.mfa_store(a.login, secret, step)
    return {"login": a.login, "enrolled": True, "sessions_closed": n}


def c_mfa_enroll(a, o, t):
    if o.mfa_status(a.login)["enrolled"]:
        raise VpnctlError(f"{a.login} ma już TOTP. Użyj vpnctl mfa reset {a.login}.", 3)
    if a.file:
        return o.mfa_offer(a.login, *credentials.totp_file(a.login, a.file))
    o.mfa_store(a.login, *t.enroll(a.login))
    return {"login": a.login, "enrolled": True}


def c_mfa_confirm(a, o, t):
    if not o.mfa_status(a.login)["pending"]:
        raise VpnctlError(f"{a.login} nie ma TOTP czekającego na potwierdzenie.", 3)
    return o.mfa_confirm(a.login, a.code or t.ask("Kod, który użytkownik widzi teraz w aplikacji (6 cyfr): "))


# --- CA -------------------------------------------------------------------------
def c_ca_export(a, o, t):
    if o.ca.kind == "local":
        raise VpnctlError("CA jest na tym serwerze. Użyj vpnctl ca sign.", 3)
    if sys.stdout.isatty():
        raise VpnctlError("Skieruj wynik do pliku: sudo vpnctl ca export > zadanie.json", 2)
    b = o.ca_export()
    body = json.dumps(b)
    sys.stdout.write(body)
    sys.stdout.flush()
    t.tell(f"Certyfikaty do podpisu: {len(b['certificates'])}, unieważnienia: {len(b['revocations'])}, suma: {hashlib.sha256(body.encode()).hexdigest()[:16]}")


def after_server(o, r):
    """Nowy certyfikat serwera: pierwszy uruchamia OpenVPN, kolejny wymaga restartu w wybranej chwili."""
    unit = f"openvpn-server@{o.cfg.instance}.service"
    if r["server_certificate"]:
        if subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode:
            subprocess.run(["systemctl", "reset-failed", unit], capture_output=True)
            if subprocess.run(["systemctl", "start", unit], capture_output=True).returncode:
                raise VpnctlError(f"Certyfikaty zapisano, ale {unit} nie wystartował. Sprawdź: journalctl -u {unit}", 5)
            r["next"] = "Serwer VPN działa"
        else:
            r["next"] = f"Nowy certyfikat serwera zadziała po: systemctl restart {unit}. To rozłączy wszystkich"
    subprocess.run(["systemctl", "start", "--no-block", "vpnctl-monitor.service"], capture_output=True)
    return r


def c_ca_import(a, o, t):
    if o.ca.kind == "local":
        raise VpnctlError("CA jest na tym serwerze. Użyj vpnctl ca sign.", 3)
    resp, _ = read_json(a.file)
    trusted = None
    if not (o.paths.certs / "ca.crt").exists():
        try:
            trusted = fingerprint(resp["ca"].encode())
        except (KeyError, TypeError, AttributeError):
            raise VpnctlError("To nie jest prawidłowa odpowiedź CA.", 2)
        if a.fingerprint:
            if a.fingerprint.replace(" ", "").replace(":", "").lower() != trusted:
                raise VpnctlError("Odcisk CA się nie zgadza. Niczego nie zmieniono.", 3)
        else:
            t.confirm(f"Pierwszy import. Porównaj odcisk CA z ekranem maszyny CA:\n  {pretty(trusted)}\nZgadza się co do znaku?", False)
    return after_server(o, o.ca_import(resp, trusted))


def c_ca_sign(a, o, t):
    if o.ca.kind == "local":
        t.unlock(a, o.ca)
    return after_server(o, o.ca_sign())


def c_ca_renew_server(a, o, t):
    if o.ca.kind == "local":
        t.unlock(a, o.ca)
    o.request_server()
    return after_server(o, o.ca_sign()) if o.ca.ready() else {"cn": o.cfg.server_name, "status": "waiting", "next": "vpnctl ca export"}


def c_ca_status(a, o, t):
    return o.ca_status()


def c_monitor(a, o, t):
    d = monitor.collect(o.cfg, o.paths, o.reg, o.ca, gateway=o.gateway_problems, network=o.gateway_warnings)
    monitor.publish(o.paths, d)
    if not d["ok"]:
        raise VpnctlError(f"Ostrzeżenia: {len(d['problems'])}.", 6, status=d)
    return d


def views(o, user_id=None):
    own = network.own(o.reg)
    return [view(d) | {"network": network.describe(o.cfg, own.get(d["id"], {}))} for d in o.reg.devices(user_id)]


def view(d):
    st = "disabled" if d["user_status"] != "active" else d["status"]
    return {"cn": d["cn"], "login": d["login"], "device": d["name"], "auth": d["mode"], "ip": d["ip"], "status": d["status"],
            "user_status": d["user_status"], "effective_status": st, "serial": d["serial"], "not_after": d["not_after"]}


def c_list(a, o, t):
    return views(o)


def c_devices(a, o, t):
    return views(o, o.reg.user(a.login)["id"])


def c_show(a, o, t):
    u = o.reg.user(a.login)
    return {"login": u["login"], "description": u["description"], "status": u["status"], "created": u["created"],
            "password_set": credentials.password_path(o.paths, u["id"]).exists(), "totp_enrolled": credentials.totp_path(o.paths, u["id"]).exists(),
            "totp_pending": credentials.pending_path(o.paths, u["id"]).exists(),
            "devices": views(o, u["id"])}


def c_sessions(a, o, t):
    return [{k: v for k, v in s.items() if k != "cid"} for s in o.session_list() if s["ip"]]


def c_expiry(a, o, t):
    days = o.cfg.warn_days if a.days is None else a.days
    limit = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = [{"kind": "client", "name": d["cn"], "not_after": d["not_after"]} for d in o.reg.devices() if d["not_after"]]
    for kind, f in (("ca", "ca.crt"), ("server", "server.crt")):
        rows.append({"kind": kind, "name": f, "not_after": pki.inspect((o.paths.certs / f).read_bytes())["not_after"]})
    rows.append({"kind": "crl", "name": "crl.pem", "not_after": pki_summary(o.paths)["crl_next_update"]})
    return {"days": days, "expiring": sorted((r for r in rows if r["not_after"] <= limit), key=lambda r: r["not_after"]), "checked": len(rows)}


def c_ip_list(a, o, t):
    return [{"ip": ip, "state": r["state"], "cn": r["cn"], "assigned_at": r["assigned_at"]} for ip, r in
            sorted(ipam.used(o.reg).items(), key=lambda x: tuple(map(int, x[0].split("."))))]


def c_ip_free(a, o, t):
    taken = set(ipam.used(o.reg)) | set(ipam.ccd_addresses(o.paths.ccd))
    f = list(ipam.free(o.cfg, taken))
    return {"count": len(f), "next": f[:10]}


def c_ip_release(a, o, t):
    r = ipam.used(o.reg).get(a.ip)
    if r and not a.dry_run:
        t.confirm(f"Adres {a.ip} należał do {r['cn']}. Reguły vpnctl już go nie znają. Sprawdź, czy inne zapory nie dają mu nadal dostępu.", a.yes)
    return {"dry_run": True, "ip": a.ip, "previous_cn": r and r["cn"]} if a.dry_run else o.ip_release(a.ip)


def c_audit(a, o, t):
    with o.lock():  # inaczej trwająca operacja wyglądałaby jak przerwana
        found = audit.check(o.cfg, o.paths, o.reg, o.ca, o.system)
    if found:
        raise VpnctlError(f"Znaleziono problemy: {len(found)}.", 6, findings=found)
    return {"findings": []}


def c_recover(a, o, t):
    return o.recover(a.operation)


def c_settings_show(a, o, t):
    c = o.cfg
    return {"token_lifetime": format_lifetime(c.token_seconds), "certificate_days": c.days, "export_ttl_minutes": c.ttl_minutes,
            "subnet": str(c.subnet), "pool": f"{c.pool[0]}–{c.pool[1]}", "remote": c.remote, "port": c.port, "ca": o.ca.info()}


def c_token(a, o, t):
    try:
        new = config.parse_lifetime(a.value)
    except ValueError as e:
        raise VpnctlError(f"Nieprawidłowa wartość: {e}.", 2)
    if a.dry_run:
        return {"dry_run": True, "token_lifetime": format_lifetime(new), "previous": format_lifetime(o.cfg.token_seconds)}
    if new < o.cfg.token_seconds:
        t.confirm(f"Skrócenie z {format_lifetime(o.cfg.token_seconds)} do {format_lifetime(new)} obejmie też trwające sesje: starsze niż nowy limit "
                  "poproszą o ponowne logowanie przy najbliższym odnowieniu kluczy.", a.yes)
    return o.set_token_lifetime(a.value)


def addresses(kind, values, name):
    """Lista adresów z opcji. Słowo none czyści ustawienie."""
    if [v.lower() for v in values] == ["none"]:
        return ()
    try:
        return tuple(kind(x) for v in values for x in v.replace(",", " ").split())
    except ValueError as e:
        raise VpnctlError(f"{name}: {e}.", 2)


def network_change(a, o, t, **kw):
    cfg, notes = o.network_plan(**kw)
    if a.dry_run:
        d = network.describe(cfg, {})
        if kw.get("device"):
            mine = network.own(o.reg).get(o.reg.device(kw["device"])["id"], {}) | kw["own"]
            d = {"cn": kw["device"], **network.describe(cfg, {k: v for k, v in mine.items() if v is not None})}
        d.pop("own")
        return {"dry_run": True, **{k: ", ".join(v) or "–" if isinstance(v, list) else v or "–" for k, v in d.items()}, "nat": cfg.nat or "off", "notes": "".join(f"\n    - {n}" for n in notes) or "–"}
    if notes:
        t.confirm("\n".join(notes) + "\n", a.yes)
    return o.network_set(**kw)


def own_settings(a, traffic):
    """Ustawienia jednego urządzenia z opcji. None przywraca domyślne, a czego nie podano, to się nie zmienia."""
    out, default = {}, lambda v: [x.lower() for x in v] == ["default"]
    if traffic:
        out["traffic"] = None if traffic == "default" else traffic
    for name, kind in (("routes", ipaddress.IPv4Network), ("dns", ipaddress.IPv4Address)):
        if (v := getattr(a, name)) is not None:
            out[name] = None if default(v) else addresses(kind, v, f"--{name}")
    if a.domain is not None:
        v = a.domain.lower().rstrip(".")
        out["domain"] = {"default": None, "none": ""}.get(v, v)
    return out


def c_network_device(a, o, t):
    own = own_settings(a, a.traffic)
    if a.traffic == "default":
        if len(own) > 1:
            raise VpnctlError("default przywraca wszystkie ustawienia domyślne. Nie łącz go z innymi opcjami.", 2)
        own = dict.fromkeys(network.OWN)
    if not own:
        o.reg.device(a.cn)
        return o.device_network(a.cn)
    return network_change(a, o, t, device=a.cn, own=own)


def c_network_set(a, o, t):
    new = {}
    if a.traffic:
        new["traffic"] = a.traffic
    if a.dns is not None:
        new["dns"] = addresses(ipaddress.IPv4Address, a.dns, "--dns")
    if a.domain is not None:
        new["domain"] = "" if a.domain.lower() == "none" else a.domain.lower().rstrip(".")
    if a.routes is not None:
        new["routes"] = addresses(ipaddress.IPv4Network, a.routes, "--routes")
    if a.nat:
        new["nat"] = a.nat
    if not new:
        raise VpnctlError("Podaj co zmienić, np. --traffic full. Pomoc: vpnctl network set --help", 2)
    return network_change(a, o, t, **new)


def c_doctor(a, o, t):
    out = []

    def test(name, fn):
        try:
            r = fn()
            out.append({"check": name, "ok": r is not False, "info": "" if r in (None, True, False) else str(r)})
        except (VpnctlError, OSError) as e:
            out.append({"check": name, "ok": False, "info": str(e)[:200]})
    for p in ("openvpn", "openssl"):
        test(f"program {p}", lambda p=p: bool(shutil.which(p)))
    test("program qrencode (opcjonalny)", lambda: "jest" if shutil.which("qrencode") else "brak, klucz TOTP trzeba przepisać")
    test("CA", lambda: o.ca.info() if (o.ca.kind == "local") == audit.ca_dir(o.paths) else False)
    helper = "/usr/local/libexec/vpnctl/vpnctl-auth-helper"
    test("pomocnik logowania dostępny dla vpn-svc", lambda: subprocess.run(["runuser", "-u", "vpn-svc", "--", "test", "-r", helper, "-a", "-x", helper], capture_output=True).returncode == 0)
    test("certyfikat serwera", lambda: f"ważny do {pki.inspect((o.paths.certs / 'server.crt').read_bytes())['not_after'][:10]}")
    test("CRL", lambda: f"ważna do {pki_summary(o.paths)['crl_next_update']}" if pki_summary(o.paths)["crl_next_update"] > now() else False)
    test("adres w profilach", lambda: o.cfg.remote or False)
    # Ostrzeżenie nie jest błędem: zależy od sieci wokół serwera, więc nie może cofać aktualizacji programu
    seen, problems = o.gateway_check(), o.gateway_problems()
    for name, key, bad in (("przekazywanie pakietów i NAT", "gateway", problems), ("trasy serwera do sieci klientów", "routes", [])):
        warn, info = seen[key]
        if bad or warn or info:
            out.append({"check": name, "ok": not bad, "warning": bool(warn), "info": " | ".join(bad or warn + info)})
    test("wolne miejsce", lambda: shutil.disk_usage(o.paths.state).free > 50 * 2 ** 20)
    for u in (f"openvpn-server@{o.cfg.instance}.service", "vpnctl-authd.socket", "vpnctl-monitor.timer", "vpnctl-export-clean.timer"):
        test(u, lambda u=u: subprocess.run(["systemctl", "is-active", "--quiet", u]).returncode == 0)
    test("socket zarządzania", lambda: f"sesje: {len(o.session_list())}")
    if not all(r["ok"] for r in out):
        raise VpnctlError("Kontrola wykryła problemy.", 4, checks=out)
    return {"checks": out}


def c_menu(a, o, t):
    from .menu import menu
    menu(o, t, lambda argv: dispatch(argv, o, t))


# --- parser ---------------------------------------------------------------------
class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise VpnctlError(f"Błędne polecenie: {message}. Pomoc: {self.prog} --help", 2)


def parser():
    p = Parser(prog="vpnctl", description="Zarządzanie klientami OpenVPN.")
    p.add_argument("--version", action="version", version=f"vpnctl {__version__}")
    sub = p.add_subparsers(dest="command", metavar="POLECENIE")

    def cmd(parent, name, fn, help, *args, write=False, confirm=False, sign=False):
        q = parent.add_parser(name, help=help, description=help)
        for flags, kw in args:
            q.add_argument(*flags, **kw)
        q.add_argument("--json", action="store_true", help="wynik w JSON")
        if write:
            q.add_argument("--dry-run", action="store_true", help="sprawdź i pokaż, niczego nie zmieniając")
        if sign:
            q.add_argument("--ca-pass-file", metavar="PLIK", help="hasło lokalnej CA z pliku roota zamiast z terminala")
        if confirm:
            q.add_argument("--yes", action="store_true", help="bez pytania o potwierdzenie")
        q.set_defaults(fn=fn, show=q.prog.removeprefix("vpnctl "))

    def group(name, help):
        g = sub.add_parser(name, help=help, description=help)
        return g.add_subparsers(dest="sub", metavar="DZIAŁANIE", required=True)
    login, cn = (("login",), {}), (("cn",), {"metavar": "URZĄDZENIE", "help": "identyfikator z vpnctl list, np. robert-laptop"})
    days = (("--days",), {"type": int, "help": "ważność certyfikatu w dniach"})
    pin = (("--password-stdin",), {"action": "store_true", "help": "hasło z pierwszego wiersza stdin"})

    own = ((("--routes",), {"nargs": "+", "metavar": "SIEĆ", "help": "sieci tylko dla tego urządzenia, none albo default"}),
           (("--dns",), {"nargs": "+", "metavar": "ADRES", "help": "DNS tylko dla tego urządzenia, none albo default"}), (("--domain",), {"help": "domena tylko dla tego urządzenia, none albo default"}))
    totp = (("--totp-file",), {"choices": credentials.FORMATS, "help": "TOTP dla osoby zdalnej: zapisz do pliku, potem mfa confirm"})
    cmd(sub, "menu", c_menu, "menu interaktywne")
    cmd(sub, "doctor", c_doctor, "sprawdź zależności i usługi")
    cmd(sub, "add", c_add, "dodaj urządzenie i wygeneruj profil", (("login",), {"nargs": "?"}), (("--device",), {}), (("--auth",), {"choices": MODES}),
        (("--ip",), {"default": "auto", "help": "adres albo auto"}), days, (("--description",), {"default": ""}), pin, totp,
        (("--traffic",), {"choices": ("split", "full"), "help": "full: cały ruch tego urządzenia przez VPN, split: tylko jego sieci; bez opcji jak dla wszystkich"}), *own, write=True, confirm=True, sign=True)
    cmd(sub, "list", c_list, "wszystkie urządzenia")
    cmd(sub, "show", c_show, "użytkownik i jego urządzenia", login)
    cmd(sub, "devices", c_devices, "urządzenia użytkownika", login)
    g = group("auth", "metoda logowania")
    cmd(g, "set", c_auth_set, "zmień metodę i wydaj nowy profil", cn, (("mode",), {"choices": MODES}), days, pin, totp, write=True, confirm=True, sign=True)
    cmd(sub, "passwd", c_passwd, "ustaw nowe hasło VPN i rozłącz sesje z hasłem", login, pin, write=True)
    ffile = (("--file",), {"choices": credentials.FORMATS, "help": "zapisz do pliku dla osoby zdalnej, potem mfa confirm"})
    g = group("mfa", "TOTP")
    cmd(g, "status", lambda a, o, t: o.mfa_status(a.login), "czy TOTP jest zarejestrowany", login)
    cmd(g, "reset", c_mfa_reset, "unieważnij TOTP i zarejestruj nowy", login, (("--later",), {"action": "store_true", "help": "tylko unieważnij"}), ffile, write=True, confirm=True)
    cmd(g, "enroll", c_mfa_enroll, "zarejestruj TOTP po unieważnieniu", login, ffile)
    cmd(g, "confirm", c_mfa_confirm, "włącz TOTP przekazany w pliku, po podaniu kodu przez użytkownika", login, (("--code",), {}))
    g = group("device", "blokowanie i usuwanie urządzeń")
    cmd(g, "disable", change("device_disable", "Urządzenie {} straci dostęp, a jego sesja zostanie rozłączona.", "cn"), "zablokuj", cn, write=True, confirm=True)
    cmd(g, "enable", change("device_enable", "", "cn"), "odblokuj", cn, write=True)
    cmd(g, "remove", change("device_remove", "Urządzenie {} zostanie trwale usunięte, a certyfikat odwołany.", "cn"), "usuń", cn, write=True, confirm=True, sign=True)
    g = group("user", "blokowanie i usuwanie użytkowników")
    cmd(g, "disable", change("user_disable", "Wszystkie urządzenia użytkownika {} stracą dostęp.", "login"), "zablokuj konto", login, write=True, confirm=True)
    cmd(g, "enable", change("user_enable", "", "login"), "odblokuj konto", login, write=True)
    cmd(g, "remove", change("user_remove", "Użytkownik {} i wszystkie jego urządzenia zostaną trwale usunięte.", "login"), "usuń konto", login, write=True, confirm=True, sign=True)
    cmd(sub, "sessions", c_sessions, "aktywne sesje")
    cmd(sub, "disconnect", lambda a, o, t: o.disconnect(a.cn), "rozłącz sesję, bez blokowania", cn)
    cmd(sub, "expiry", c_expiry, "wygasające certyfikaty i CRL", (("--days",), {"type": int}))
    cmd(sub, "rekey", c_rekey, "nowy klucz i profil, ten sam adres", cn, days,
        (("--lost",), {"action": "store_true", "help": "urządzenie zgubione: od razu odbierz dostęp staremu profilowi"}), write=True, confirm=True, sign=True)
    cmd(sub, "renew", c_renew, "nowy certyfikat dla tego samego klucza", cn, days, write=True, confirm=True, sign=True)
    g = group("ca", "urząd certyfikacji: podpisy i lista CRL")
    cmd(g, "status", c_ca_status, "gdzie jest CA, co czeka na podpis, ważność CRL")
    cmd(g, "sign", c_ca_sign, "CA na tym serwerze: podpisz oczekujące i odśwież CRL", sign=True)
    cmd(g, "export", c_ca_export, "CA osobno: żądanie na standardowe wyjście")
    cmd(g, "import", c_ca_import, "CA osobno: wczytaj odpowiedź", (("file",), {"metavar": "PLIK"}), (("--fingerprint",), {"help": "oczekiwany odcisk CA przy pierwszym imporcie"}))
    cmd(g, "renew-server", c_ca_renew_server, "nowy klucz i certyfikat serwera", sign=True)
    cmd(sub, "monitor", c_monitor, "sprawdź terminy i usługi, zapisz status.json")
    g = group("ip", "adresy")
    cmd(g, "list", c_ip_list, "przydzielone i wycofane adresy")
    cmd(g, "free", c_ip_free, "wolne adresy")
    cmd(g, "release", c_ip_release, "zwolnij wycofany adres", (("ip",), {}), write=True, confirm=True)
    cmd(sub, "audit", c_audit, "porównaj rejestr z plikami, CA i CRL")
    cmd(sub, "recover", c_recover, "doprowadź przerwaną operację do bezpiecznego stanu", (("--operation",), {"required": True, "metavar": "ID"}))
    g = group("settings", "ustawienia")
    cmd(g, "show", c_settings_show, "pokaż ustawienia")
    cmd(g, "token-lifetime", c_token, "czas od zalogowania do ponownego pytania o hasło i kod", (("value",), {"metavar": "CZAS", "help": "np. 8h albo 90m"}), write=True, confirm=True)
    g = group("network", "DNS dla klientów, cały ruch przez VPN, sieci firmowe i NAT")
    cmd(g, "show", lambda a, o, t: o.network_show(), "pokaż ustawienia sieci")
    cmd(g, "set", c_network_set, "zmień ustawienia dla wszystkich; profile zostają te same", (("--traffic",), {"choices": ("split", "full"), "help": "split: tylko sieci firmowe, full: cały ruch przez VPN"}),
        (("--dns",), {"nargs": "+", "metavar": "ADRES", "help": "serwery DNS dla klientów albo none"}), (("--domain",), {"help": "domena wyszukiwania, np. firma.lan, albo none"}),
        (("--routes",), {"nargs": "+", "metavar": "SIEĆ", "help": "sieci firmowe, np. 10.20.0.0/16, albo none"}),
        (("--nat",), {"choices": ("on", "off"), "help": "przekazywanie i NAT robi vpnctl; włącza się samo, gdy jest potrzebne, chyba że podasz off"}), write=True, confirm=True)
    cmd(g, "device", c_network_device, "tryb ruchu, sieci i DNS jednego urządzenia; bez opcji pokazuje obecne", cn,
        (("traffic",), {"nargs": "?", "choices": ("split", "full", "default"), "help": "split: tylko jego sieci, full: cały ruch, default: wszystko jak dla wszystkich"}), *own, write=True, confirm=True)
    cmd(g, "apply", lambda a, o, t: o.network_apply(), "zastosuj ustawienia z pliku jeszcze raz")
    cmd(g, "reset", lambda a, o, t: network_change(a, o, t, reset=True), "tryb split, bez DNS i NAT; sieci firmowe zostają", write=True, confirm=True)
    g = group("export", "wydane profile")
    cmd(g, "clean", lambda a, o, t: o.clean_exports(a.all), "usuń profile po terminie", (("--all",), {"action": "store_true"}))
    cmd(sub, "server-config", None, "wypisz konfigurację serwera OpenVPN")
    return p


# --- prezentacja ----------------------------------------------------------------
def table(rows, cols):
    if not rows:
        return "Brak pozycji."
    data = [[h for h, _ in cols]] + [[str(f(r) if callable(f) else r[f] if r[f] is not None else "–") for _, f in cols] for r in rows]
    w = [max(len(x[i]) for x in data) for i in range(len(cols))]
    return "\n".join("  ".join(c.ljust(n) for c, n in zip(x, w)).rstrip() for x in data)


DEVICES = (("URZĄDZENIE", "cn"), ("LOGOWANIE", "auth"), ("IP", "ip"), ("STAN", lambda r: STATUS[r["status"]] + (" (konto zablokowane)" if r["user_status"] != "active" else "")),
           ("WAŻNY DO", lambda r: (r["not_after"] or "–")[:10]), ("PRZEZ VPN", lambda r: reach(r["network"])))


def reach(n):
    """Dokąd dociera urządzenie i skąd to ustawienie."""
    nets = ", ".join(n["routes"][:2]) + (f" i {len(n['routes']) - 2} inne" if len(n["routes"]) > 2 else "")
    return ("cały ruch" if n["traffic"] == "full" else nets or "żadna sieć") + (" (własne)" if {"traffic", "routes"} & set(n["own"]) else " (domyślne)")


def network_rows(n):
    src = lambda *k: " (własne)" if set(k) & set(n["own"]) else " (domyślne)"
    return [f"Ruch: {'cały przez VPN (full)' if n['traffic'] == 'full' else 'tylko sieci z listy (split)'}{src('traffic')}", f"Sieci: {', '.join(n['routes']) or '–'}{src('routes')}",
            f"DNS: {', '.join(n['dns']) or 'bez zmian u klienta'}{src('dns')}", f"Domena: {n['domain'] or '–'}{src('domain')}"]


def render(what, d):
    if isinstance(d, dict) and d.get("dry_run"):
        return "Próba, nic nie zmieniono:\n" + "\n".join(f"  {k}: {v}" for k, v in d.items() if k != "dry_run")
    if what in ("list", "devices"):
        return table(d, DEVICES)
    if what == "show":
        yn = lambda v: "tak" if v else "nie"
        return (f"Użytkownik: {d['login']} ({'aktywny' if d['status'] == 'active' else 'zablokowany'})\n" + (f"Opis: {d['description']}\n" if d["description"] else "")
                + f"Hasło ustawione: {yn(d['password_set'])}\nTOTP zarejestrowany: {'czeka na potwierdzenie' if d['totp_pending'] else yn(d['totp_enrolled'])}\n\n" + table(d["devices"], DEVICES)
                + "".join(f"\n\n{x['cn']}\n  " + "\n  ".join(network_rows(x["network"])) for x in d["devices"]))
    if what in ("add", "rekey", "auth set", "renew") and d.get("status") == "waiting":
        return (f"Zapisano: {d['cn']}\nAdres VPN: {d['ip']}\nLogowanie: {MODE_LABELS[d['auth']]}\nProfil powstanie po podpisie CA. Następny krok: {d['next']}")
    if what == "renew":
        return f"Nowy certyfikat: {d['profile']} (zostanie usunięty po {d['profile_ttl_minutes']} min)\nWażny do: {d['not_after'][:10]}\nUżytkownik wkleja go w profilu między <cert> i </cert>. Klucz się nie zmienił."
    if what == "ca status":
        rows = [f"CA: {d['info']}"]
        if "fingerprint" in d:
            rows += [f"Odcisk CA: {pretty(d['fingerprint'])}", f"CRL numer {d['crl_number']}, ważna do: {d['crl_next_update'][:10]}"]
        rows += [f"Czeka na podpis: {', '.join(x['cn'] for x in d['waiting']) or 'nic'}", f"Czeka na unieważnienie: {', '.join(x['cn'] for x in d['revocations_waiting']) or 'nic'}"]
        if d["waiting"] or d["revocations_waiting"]:
            rows.append("Następny krok: sudo vpnctl ca sign" if d["ca"] == "local" else "Następny krok: sudo vpnctl ca export > zadanie.json")
        return "\n".join(rows)
    if what in ("ca import", "ca sign", "ca renew-server") and "issued" in d:
        rows = [f"Wydano: {x['cn']}  {x['profile']}" for x in d["issued"]] + [f"CRL numer {d['crl_number']}, ważna do: {d['crl_next_update'][:10]}"]
        return "\n".join(rows + ([f"Nadal czeka: {', '.join(d['still_waiting'])}"] if d["still_waiting"] else []) + ([d["next"] + "."] if d.get("next") else []))
    if what == "monitor":
        return f"Bez ostrzeżeń. CRL: {d['crl_days_remaining']} dni, serwer: {d['server_days_remaining']} dni, CA: {d['ca_days_remaining']} dni."
    if d and what in ("mfa enroll", "mfa reset") and d.get("pending"):
        return (f"Zapisano TOTP dla {d['login']}: {d['file']} (plik zniknie po {d['file_ttl_minutes']} min)\nPrzekaż go innym kanałem niż profil. "
                f"Logowanie jest zablokowane do potwierdzenia: sudo vpnctl mfa confirm {d['login']}")
    if what in ("add", "rekey", "auth set"):
        return (f"Gotowe: {d['cn']}\nAdres VPN: {d['ip']}\nLogowanie: {MODE_LABELS[d['auth']]}\nCertyfikat ważny do: {d['not_after'][:10]}\n"
                f"Profil: {d['profile']} (zostanie usunięty po {d['profile_ttl_minutes']} min)\nPrzekaż profil bezpiecznym kanałem. "
                + ("Sam plik daje pełny dostęp, bo ta metoda nie wymaga hasła." if d["auth"] == "cert" else "Hasła i kodu TOTP nie wysyłaj razem z nim."))
    if what == "sessions":
        return table(d, (("URZĄDZENIE", "cn"), ("IP", "ip"), ("POŁĄCZONO Z", "from"), ("OD", lambda r: time.strftime("%Y-%m-%d %H:%M", time.localtime(r["since"])))))
    if what == "ip list":
        return table(d, (("IP", "ip"), ("STAN", lambda r: STATUS[r["state"]]), ("URZĄDZENIE", "cn"), ("OD", "assigned_at")))
    if what == "ip free":
        return f"Wolne adresy: {d['count']}. Najbliższe: {', '.join(d['next']) or 'brak'}"
    if what == "expiry":
        return f"Wygasa w ciągu {d['days']} dni (sprawdzono {d['checked']}):\n" + table(d["expiring"], (("RODZAJ", "kind"), ("NAZWA", "name"), ("WAŻNY DO", "not_after")))
    if what == "audit":
        return "Rejestr, pliki, CA i CRL są zgodne."
    if what == "doctor":
        return checks(d["checks"])
    if what == "network device":
        rows = [f"Urządzenie: {d['cn']} ({d['ip'] or 'bez adresu'})", *network_rows(d)] + ([] if d["enforced"] else ["Zapora vpnctl jest wyłączona, więc serwer nie pilnuje tych ustawień."]) + [f"UWAGA: {p}" for p in d["problems"] + d["warnings"]]
        return "\n".join(rows + (["Urządzenie połączy się ponownie."] if d.get("reconnected") else []))
    if what.startswith("network "):
        rows = [f"Ruch klientów: {'cały przez VPN (full)' if d['traffic'] == 'full' else 'tylko sieci firmowe (split)'}", f"DNS: {', '.join(d['dns']) or 'bez zmian u klienta'}", f"Domena: {d['domain'] or '–'}",
                f"Sieci firmowe: {', '.join(d['routes']) or '–'}", f"Przekazywanie i NAT w vpnctl: {'włączone' if d['nat'] == 'on' else 'wyłączone'}"]
        rows += [f"Własne ustawienia: {cn}: {reach(v)}, DNS {', '.join(v['dns']) or '–'}" for cn, v in d["devices"].items()] + [f"UWAGA: {p}" for p in d["problems"] + d["warnings"]]
        return "\n".join(rows + ([f"Ponownie połączone urządzenia: {d['reconnected']}"] if d.get("reconnected") else []))
    if what == "settings token-lifetime":
        return f"Token sesji jest ważny {d['token_lifetime']} (wcześniej {d['previous']}). Działa od razu, bez restartu OpenVPN."
    if what == "settings show":
        names = {"token_lifetime": "Ważność tokenu sesji", "certificate_days": "Ważność certyfikatów (dni)", "export_ttl_minutes": "Usuwanie profili po (min)",
                 "subnet": "Podsieć VPN", "pool": "Pula adresów", "remote": "Adres serwera w profilach", "port": "Port UDP", "ca": "CA"}
        return "\n".join(f"{names[k]}: {v}" for k, v in d.items())
    pl = {"cn": "Urządzenie", "login": "Użytkownik", "status": "Stan", "sessions_closed": "Zakończone sesje", "ip_retired": "Adres wycofany z puli",
          "enrolled": "TOTP zarejestrowany", "pending": "TOTP czeka na potwierdzenie", "revocation": "Unieważnienie certyfikatu", "devices": "Urządzenia z TOTP", "devices_removed": "Usunięte urządzenia", "disabled_devices": "Nadal zablokowane osobno",
          "user_status": "Stan konta", "ip": "Adres", "previous_cn": "Poprzednie urządzenie", "operation": "Operacja", "next": "Następny krok",
          "removed": "Usunięte", "crl_number": "Numer CRL", "crl_last_update": "CRL wydana", "crl_next_update": "CRL ważna do", "revoked": "Odwołane certyfikaty", "created": "Utworzono"}
    if d.get("revocation"):
        d = d | {"revocation": "wykonane" if d["revocation"] == "done" else "czeka na CA, dostęp jest już zablokowany. Zobacz vpnctl ca status"}
    val = lambda v: "tak" if v is True else "nie" if v is False else ", ".join(v) or "brak" if isinstance(v, list) else STATUS.get(v, v) if isinstance(v, str) else v
    return "\n".join(f"{pl.get(k, k)}: {val(v)}" for k, v in d.items() if v is not None)


def checks(rows):
    return "\n".join(f"{'BŁĄD ' if not r['ok'] else 'UWAGA' if r.get('warning') else 'OK   '}  {r['check']}" + (f": {r['info']}" if r["info"] else "") for r in rows)


def failure(e):
    lines = [f"Błąd: {e}"]
    lines += [f"  [{f['code']}] {f['target']}: {f['message']}" for f in e.data.get("findings", ())]
    lines += [f"  {p['message']}" for p in e.data.get("status", {}).get("problems", ())]
    if "checks" in e.data:
        lines.append(checks(e.data["checks"]))
    if e.data.get("operation") and e.code == 6:
        lines.append(f"Operacja: {e.data['operation']}. Dokończ: vpnctl recover --operation {e.data['operation']}")
    return "\n".join(lines)


def dispatch(argv, ops, term, args=None):
    """Wspólne wejście CLI i menu. Zwraca kod wyjścia."""
    as_json = "--json" in argv
    try:
        a = args or parser().parse_args(argv)
        data = a.fn(a, ops, term)
        if data is not None:
            print(json.dumps({"ok": True, "data": data}, ensure_ascii=False) if as_json else render(a.show, data), flush=True)
        return 0
    except VpnctlError as e:
        err = e
    except sqlite3.IntegrityError:
        err = VpnctlError("Konflikt danych w rejestrze.", 3)
    except (sqlite3.Error, OSError) as e:
        err = VpnctlError(f"Błąd wykonania: {type(e).__name__} {getattr(e, 'strerror', None) or ''}".strip() + ".", 5)
    except KeyboardInterrupt:
        err = VpnctlError("Przerwano.", 2)
    finally:
        ops.ca.password = None  # w menu każde podpisanie pyta od nowa
    if as_json:
        print(json.dumps({"ok": False, "error": str(err), "code": err.code, **err.data}, ensure_ascii=False), flush=True)
    else:
        print(failure(err), file=sys.stderr, flush=True)
    return err.code


def actor():
    return os.environ.get("SUDO_USER") or "root"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    os.umask(0o077)
    paths = config.Paths()
    try:
        a = parser().parse_args(argv)
        if a.command is None:
            if not sys.stdin.isatty():
                raise VpnctlError("Podaj polecenie. Pomoc: vpnctl --help", 2)
            a = parser().parse_args(["menu"])
        if os.geteuid() != 0:
            raise VpnctlError("Uruchom jako root, np. przez sudo.", 4)
        cfg = config.load(paths.config)
        if a.command == "server-config":
            from .profiles import server
            print(server(cfg), end="")
            return 0
        reg = Registry(paths.db, actor(), __version__)
    except VpnctlError as e:
        print(json.dumps({"ok": False, "error": str(e), "code": e.code}, ensure_ascii=False) if "--json" in argv else failure(e),
              file=sys.stdout if "--json" in argv else sys.stderr)
        return e.code
    ca = LocalCA(paths.ca) if cfg.ca == "local" else SeparateCA()
    ops = Operations(cfg, paths, reg, ca, Sessions(paths.mgmt / f"{cfg.instance}.sock"))
    if sys.stderr.isatty() and "--json" not in argv and a.command != "monitor":
        for w in monitor.warnings(paths):
            print(f"UWAGA: {w}", file=sys.stderr)
    return dispatch(argv, ops, Terminal(), a)
