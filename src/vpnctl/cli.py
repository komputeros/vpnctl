"""Interfejs poleceń. Dane idą na stdout, komunikaty i pytania na stderr lub terminal."""
import argparse
import getpass
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

from . import VpnctlError, __version__, audit, config, credentials, ipam, pki, setup
from .config import MODES, format_lifetime
from .operations import Operations, pki_summary
from .registry import Registry, now
from .sessions import Sessions

MODE_LABELS = {"cert": "tylko certyfikat", "cert-pass": "certyfikat + hasło", "cert-totp": "certyfikat + kod TOTP",
               "cert-pass-totp": "certyfikat + hasło + kod TOTP"}
STATUS = {"active": "aktywne", "disabled": "zablokowane", "pending": "w trakcie", "removed": "usunięte", "assigned": "przydzielony", "retired": "wycofany"}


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

    def factors(self, login, need, password_stdin=False):
        c = {}
        if need[0]:
            c["password_hash"] = credentials.hash_password(self.password(login, password_stdin))
        if need[1]:
            c["totp"] = self.enroll(login)
        return c


# --- polecenia: każde zwraca dane, a tekst powstaje w show_* ---------------------
def c_add(a, o, t):
    if not a.login or not a.device or not a.auth:
        raise VpnctlError("Podaj login, --device i --auth. Metoda logowania nie ma wartości domyślnej.", 2)
    plan = o.plan_add(a.login, a.device, a.auth, a.ip, a.days)
    if a.dry_run:
        return {"dry_run": True, **plan}
    creds = t.factors(a.login, (plan["needs_password"], plan["needs_totp"]), a.password_stdin)
    return o.add(a.login, a.device, a.auth, a.ip, a.days, creds, a.description)


def c_auth_set(a, o, t):
    d = o.reg.device(a.cn)
    if d["mode"] == a.mode:
        raise VpnctlError(f"{a.cn} już używa metody {a.mode}.", 3)
    need = o.missing_factors(d["login"], a.mode)
    if a.dry_run:
        return {"dry_run": True, "cn": a.cn, "auth": a.mode, "ip": d["ip"], "needs_password": need[0], "needs_totp": need[1]}
    t.confirm(f"Stary profil {a.cn} przestanie działać, a sesja zostanie rozłączona. Trzeba zaimportować nowy profil.", a.yes)
    return o.rekey(a.cn, a.days, a.mode, t.factors(d["login"], need, a.password_stdin))


def c_rekey(a, o, t):
    d = o.reg.device(a.cn)
    if a.dry_run:
        return {"dry_run": True, "cn": a.cn, "auth": d["mode"], "ip": d["ip"]}
    t.confirm(f"Stary profil {a.cn} przestanie działać, a sesja zostanie rozłączona.", a.yes)
    return o.rekey(a.cn, a.days)


def change(method, text, field):
    def f(a, o, t):
        v = getattr(a, field)
        (o.reg.user if field == "login" else o.reg.device)(v)
        if a.dry_run:
            return {"dry_run": True, field: v, "effect": text.format(v)}
        if text:
            t.confirm(text.format(v), a.yes)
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
    if not a.later and not t.tty():
        raise VpnctlError("Rejestracja TOTP wymaga terminala. Samo unieważnienie: --later.", 2)
    t.confirm(f"Obecny TOTP użytkownika {a.login} przestanie działać od razu, a sesje z TOTP zostaną rozłączone.", a.yes)
    n = o.mfa_drop(a.login)
    if a.later:
        return {"login": a.login, "enrolled": False, "sessions_closed": n}
    try:
        secret, step = t.enroll(a.login)
    except (VpnctlError, KeyboardInterrupt):
        raise VpnctlError(f"Stary TOTP jest unieważniony, nowego nie zarejestrowano. Dokończ: vpnctl mfa enroll {a.login}", 6)
    o.mfa_store(a.login, secret, step)
    return {"login": a.login, "enrolled": True, "sessions_closed": n}


def c_mfa_enroll(a, o, t):
    if o.mfa_status(a.login)["enrolled"]:
        raise VpnctlError(f"{a.login} ma już TOTP. Użyj vpnctl mfa reset {a.login}.", 3)
    o.mfa_store(a.login, *t.enroll(a.login))
    return {"login": a.login, "enrolled": True}


def view(d):
    st = "disabled" if d["user_status"] != "active" else d["status"]
    return {"cn": d["cn"], "login": d["login"], "device": d["name"], "auth": d["mode"], "ip": d["ip"], "status": d["status"],
            "user_status": d["user_status"], "effective_status": st, "serial": d["serial"], "not_after": d["not_after"]}


def c_list(a, o, t):
    return [view(d) for d in o.reg.devices()]


def c_devices(a, o, t):
    return [view(d) for d in o.reg.devices(o.reg.user(a.login)["id"])]


def c_show(a, o, t):
    u = o.reg.user(a.login)
    return {"login": u["login"], "description": u["description"], "status": u["status"], "created": u["created"],
            "password_set": credentials.password_path(o.paths, u["id"]).exists(), "totp_enrolled": credentials.totp_path(o.paths, u["id"]).exists(),
            "devices": [view(d) for d in o.reg.devices(u["id"])]}


def c_sessions(a, o, t):
    return [{k: v for k, v in s.items() if k != "cid"} for s in o.sessions.list() if s["ip"]]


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
        t.confirm(f"Adres {a.ip} należał do {r['cn']}. Sprawdź, czy reguły firewalla nie dają mu nadal dostępu.", a.yes)
    return {"dry_run": True, "ip": a.ip, "previous_cn": r and r["cn"]} if a.dry_run else o.ip_release(a.ip)


def c_audit(a, o, t):
    with o.lock():  # inaczej trwająca operacja wyglądałaby jak przerwana
        found = audit.check(o.cfg, o.paths, o.reg, o.ca)
    if found:
        raise VpnctlError(f"Znaleziono problemy: {len(found)}.", 6, findings=found)
    return {"findings": []}


def c_recover(a, o, t):
    return o.recover(a.operation)


def c_settings_show(a, o, t):
    c = o.cfg
    return {"token_lifetime": format_lifetime(c.token_seconds), "certificate_days": c.days, "export_ttl_minutes": c.ttl_minutes,
            "subnet": str(c.subnet), "pool": f"{c.pool[0]}–{c.pool[1]}", "remote": c.remote, "port": c.port}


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
    test("Easy-RSA", lambda: os.access(f"{pki.EASYRSA}/easyrsa", os.X_OK))
    test("CA dostępna", o.ca.available)
    test("CRL", lambda: f"ważna do {pki_summary(o.paths)['crl_next_update']}" if pki_summary(o.paths)["crl_next_update"] > now() else False)
    test("adres w profilach", lambda: o.cfg.remote or False)
    test("wolne miejsce", lambda: shutil.disk_usage(o.paths.state).free > 50 * 2 ** 20)
    for u in (f"openvpn-server@{o.cfg.instance}.service", "vpnctl-authd.socket"):
        test(u, lambda u=u: subprocess.run(["systemctl", "is-active", "--quiet", u]).returncode == 0)
    test("socket zarządzania", lambda: f"sesje: {len(o.sessions.list())}")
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

    def cmd(parent, name, fn, help, *args, write=False, confirm=False):
        q = parent.add_parser(name, help=help, description=help)
        for flags, kw in args:
            q.add_argument(*flags, **kw)
        q.add_argument("--json", action="store_true", help="wynik w JSON")
        if write:
            q.add_argument("--dry-run", action="store_true", help="sprawdź i pokaż, niczego nie zmieniając")
        if confirm:
            q.add_argument("--yes", action="store_true", help="bez pytania o potwierdzenie")
        q.set_defaults(fn=fn, show=q.prog.removeprefix("vpnctl "))

    def group(name, help):
        g = sub.add_parser(name, help=help, description=help)
        return g.add_subparsers(dest="sub", metavar="DZIAŁANIE", required=True)
    login, cn = (("login",), {}), (("cn",), {"metavar": "URZĄDZENIE", "help": "identyfikator z vpnctl list, np. robert-laptop"})
    days = (("--days",), {"type": int, "help": "ważność certyfikatu w dniach"})
    pin = (("--password-stdin",), {"action": "store_true", "help": "hasło z pierwszego wiersza stdin"})

    cmd(sub, "menu", c_menu, "menu interaktywne")
    cmd(sub, "doctor", c_doctor, "sprawdź zależności i usługi")
    cmd(sub, "add", c_add, "dodaj urządzenie i wygeneruj profil", (("login",), {"nargs": "?"}), (("--device",), {}), (("--auth",), {"choices": MODES}),
        (("--ip",), {"default": "auto", "help": "adres albo auto"}), days, (("--description",), {"default": ""}), pin, write=True)
    cmd(sub, "list", c_list, "wszystkie urządzenia")
    cmd(sub, "show", c_show, "użytkownik i jego urządzenia", login)
    cmd(sub, "devices", c_devices, "urządzenia użytkownika", login)
    g = group("auth", "metoda logowania")
    cmd(g, "set", c_auth_set, "zmień metodę i wydaj nowy profil", cn, (("mode",), {"choices": MODES}), days, pin, write=True, confirm=True)
    cmd(sub, "passwd", c_passwd, "ustaw nowe hasło VPN i rozłącz sesje z hasłem", login, pin, write=True)
    g = group("mfa", "TOTP")
    cmd(g, "status", lambda a, o, t: o.mfa_status(a.login), "czy TOTP jest zarejestrowany", login)
    cmd(g, "reset", c_mfa_reset, "unieważnij TOTP i zarejestruj nowy", login, (("--later",), {"action": "store_true", "help": "tylko unieważnij"}), write=True, confirm=True)
    cmd(g, "enroll", c_mfa_enroll, "zarejestruj TOTP po unieważnieniu", login)
    g = group("device", "blokowanie i usuwanie urządzeń")
    cmd(g, "disable", change("device_disable", "Urządzenie {} straci dostęp, a jego sesja zostanie rozłączona.", "cn"), "zablokuj", cn, write=True, confirm=True)
    cmd(g, "enable", change("device_enable", "", "cn"), "odblokuj", cn, write=True)
    cmd(g, "remove", change("device_remove", "Urządzenie {} zostanie trwale usunięte, a certyfikat odwołany.", "cn"), "usuń", cn, write=True, confirm=True)
    g = group("user", "blokowanie i usuwanie użytkowników")
    cmd(g, "disable", change("user_disable", "Wszystkie urządzenia użytkownika {} stracą dostęp.", "login"), "zablokuj konto", login, write=True, confirm=True)
    cmd(g, "enable", change("user_enable", "", "login"), "odblokuj konto", login, write=True)
    cmd(g, "remove", change("user_remove", "Użytkownik {} i wszystkie jego urządzenia zostaną trwale usunięte.", "login"), "usuń konto", login, write=True, confirm=True)
    cmd(sub, "sessions", c_sessions, "aktywne sesje")
    cmd(sub, "disconnect", lambda a, o, t: o.disconnect(a.cn), "rozłącz sesję, bez blokowania", cn)
    cmd(sub, "expiry", c_expiry, "wygasające certyfikaty i CRL", (("--days",), {"type": int}))
    cmd(sub, "rekey", c_rekey, "nowy klucz i profil, ten sam adres", cn, days, write=True, confirm=True)
    g = group("crl", "lista odwołanych certyfikatów")
    cmd(g, "update", lambda a, o, t: o.crl_update(), "dokończ odwołania i odśwież CRL")
    g = group("ip", "adresy")
    cmd(g, "list", c_ip_list, "przydzielone i wycofane adresy")
    cmd(g, "free", c_ip_free, "wolne adresy")
    cmd(g, "release", c_ip_release, "zwolnij wycofany adres", (("ip",), {}), write=True, confirm=True)
    cmd(sub, "audit", c_audit, "porównaj rejestr z plikami, CA i CRL")
    cmd(sub, "recover", c_recover, "doprowadź przerwaną operację do bezpiecznego stanu", (("--operation",), {"required": True, "metavar": "ID"}))
    g = group("settings", "ustawienia")
    cmd(g, "show", c_settings_show, "pokaż ustawienia")
    cmd(g, "token-lifetime", c_token, "czas od zalogowania do ponownego pytania o hasło i kod", (("value",), {"metavar": "CZAS", "help": "np. 8h albo 90m"}), write=True, confirm=True)
    g = group("export", "wydane profile")
    cmd(g, "clean", lambda a, o, t: o.clean_exports(a.all), "usuń profile po terminie", (("--all",), {"action": "store_true"}))
    cmd(sub, "server-config", None, "wypisz konfigurację serwera OpenVPN")
    cmd(sub, "init", None, "przygotuj katalogi i rejestr", (("--local-ca",), {"action": "store_true", "help": "utwórz też CA na tym serwerze"}))
    return p


# --- prezentacja ----------------------------------------------------------------
def table(rows, cols):
    if not rows:
        return "Brak pozycji."
    data = [[h for h, _ in cols]] + [[str(f(r) if callable(f) else r[f] if r[f] is not None else "–") for _, f in cols] for r in rows]
    w = [max(len(x[i]) for x in data) for i in range(len(cols))]
    return "\n".join("  ".join(c.ljust(n) for c, n in zip(x, w)).rstrip() for x in data)


DEVICES = (("URZĄDZENIE", "cn"), ("LOGOWANIE", "auth"), ("IP", "ip"), ("STAN", lambda r: STATUS[r["status"]] + (" (konto zablokowane)" if r["user_status"] != "active" else "")),
           ("WAŻNY DO", lambda r: (r["not_after"] or "–")[:10]))


def render(what, d):
    if isinstance(d, dict) and d.get("dry_run"):
        return "Próba, nic nie zmieniono:\n" + "\n".join(f"  {k}: {v}" for k, v in d.items() if k != "dry_run")
    if what in ("list", "devices"):
        return table(d, DEVICES)
    if what == "show":
        yn = lambda v: "tak" if v else "nie"
        return (f"Użytkownik: {d['login']} ({'aktywny' if d['status'] == 'active' else 'zablokowany'})\n" + (f"Opis: {d['description']}\n" if d["description"] else "")
                + f"Hasło ustawione: {yn(d['password_set'])}\nTOTP zarejestrowany: {yn(d['totp_enrolled'])}\n\n" + table(d["devices"], DEVICES))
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
    if what == "settings token-lifetime":
        return f"Token sesji jest ważny {d['token_lifetime']} (wcześniej {d['previous']}). Działa od razu, bez restartu OpenVPN."
    if what == "settings show":
        names = {"token_lifetime": "Ważność tokenu sesji", "certificate_days": "Ważność certyfikatów (dni)", "export_ttl_minutes": "Usuwanie profili po (min)",
                 "subnet": "Podsieć VPN", "pool": "Pula adresów", "remote": "Adres serwera w profilach", "port": "Port UDP"}
        return "\n".join(f"{names[k]}: {v}" for k, v in d.items())
    pl = {"cn": "Urządzenie", "login": "Użytkownik", "status": "Stan", "sessions_closed": "Zakończone sesje", "ip_retired": "Adres wycofany z puli",
          "enrolled": "TOTP zarejestrowany", "devices": "Urządzenia z TOTP", "devices_removed": "Usunięte urządzenia", "disabled_devices": "Nadal zablokowane osobno",
          "user_status": "Stan konta", "ip": "Adres", "previous_cn": "Poprzednie urządzenie", "operation": "Operacja", "next": "Następny krok",
          "removed": "Usunięte", "crl_number": "Numer CRL", "crl_last_update": "CRL wydana", "crl_next_update": "CRL ważna do", "revoked": "Odwołane certyfikaty", "created": "Utworzono"}
    val = lambda v: "tak" if v is True else "nie" if v is False else ", ".join(v) or "brak" if isinstance(v, list) else STATUS.get(v, v) if isinstance(v, str) else v
    return "\n".join(f"{pl.get(k, k)}: {val(v)}" for k, v in d.items() if v is not None)


def checks(rows):
    return "\n".join(f"{'OK  ' if r['ok'] else 'BŁĄD'}  {r['check']}" + (f": {r['info']}" if r["info"] else "") for r in rows)


def failure(e):
    lines = [f"Błąd: {e}"]
    lines += [f"  [{f['code']}] {f['target']}: {f['message']}" for f in e.data.get("findings", ())]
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
        ca = pki.EasyRsaCA(paths.ca)
        if a.command == "init":
            r = setup.init(config.load(paths.config if paths.config.exists() else None), paths, ca, a.local_ca, actor(), __version__)
            print(json.dumps({"ok": True, "data": {"created": r["created"]}}) if a.json else "Utworzono: " + (", ".join(r["created"]) or "nic, wszystko już istnieje"))
            return 0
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
    ops = Operations(cfg, paths, reg, ca, Sessions(paths.mgmt / f"{cfg.instance}.sock"))
    return dispatch(argv, ops, Terminal(), a)
