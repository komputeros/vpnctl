"""Operacje biznesowe wspólne dla CLI i menu.

Zasady: odbieranie dostępu zaczyna się od pliku odmowy, a przyznawanie na nim się kończy.
Dane logowania są zbierane przed blokadą i przed pierwszą zmianą, więc anulowanie nic nie zostawia.
"""
import fcntl
import json
import os
import re
import shutil
import time
from contextlib import contextmanager

from . import VpnctlError, credentials, ipam, pki, policy, profiles
from .config import MODES, NEEDS, format_lifetime, parse_lifetime, remove_file, set_option, write_file
from .registry import now

LOGIN = re.compile(r"[a-z][a-z0-9._]{0,31}")
DEVICE = re.compile(r"[a-z0-9][a-z0-9_-]{0,23}")
RESERVED = {"default", "root", "server"}


def check_login(v):
    if not LOGIN.fullmatch(v or "") or v in RESERVED or ".." in v or v.endswith("."):
        raise VpnctlError("Login: małe litery ASCII, cyfry, kropka i podkreślenie, od litery, do 32 znaków.", 2)
    return v


def check_device(v):
    if not DEVICE.fullmatch(v or "") or v in RESERVED:
        raise VpnctlError("Nazwa urządzenia: małe litery ASCII, cyfry, myślnik i podkreślenie, do 24 znaków.", 2)
    return v


class Operations:
    def __init__(self, cfg, paths, reg, ca, sessions, step=lambda name: None):
        self.cfg, self.paths, self.reg, self.ca, self.sessions = cfg, paths, reg, ca, sessions
        self.step = step  # punkt zaczepienia testów przerwania operacji

    @contextmanager
    def lock(self, timeout=30):
        self.paths.lock.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.paths.lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            end = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > end:
                        raise VpnctlError("Trwa inna operacja vpnctl. Spróbuj ponownie.", 3)
                    time.sleep(0.1)
            pki.HELD.append(fd)
            yield
        finally:
            if fd in pki.HELD:
                pki.HELD.remove(fd)
            os.close(fd)

    # --- pomocnicze ---------------------------------------------------------
    def missing_factors(self, login, mode):
        """Które składniki trzeba zarejestrować. Istniejących nigdy nie resetujemy przy okazji."""
        if mode not in MODES:
            raise VpnctlError(f"Metoda logowania musi być jedną z: {', '.join(MODES)}.", 2)
        u = self.reg.one("SELECT * FROM users WHERE login=? AND status!='removed'", login)
        pw, otp = NEEDS[mode]
        return (pw and not (u and credentials.password_path(self.paths, u["id"]).exists()),
                otp and not (u and credentials.totp_path(self.paths, u["id"]).exists()))

    def _store_new(self, user, creds, need):
        """creds: {'password_hash':…, 'totp':(sekret, krok)}. Wywołuj pod blokadą."""
        have = (credentials.password_path(self.paths, user["id"]).exists(), credentials.totp_path(self.paths, user["id"]).exists())
        for i, (key, col, store) in enumerate((("password_hash", "password_version", credentials.store_password),
                                               ("totp", "totp_version", credentials.store_totp))):
            if not need[i] or have[i]:
                if creds.get(key) and have[i]:
                    raise VpnctlError("Składnik logowania został w międzyczasie ustawiony przez inną operację.", 3)
                continue
            if not creds.get(key):
                raise VpnctlError("Brakuje składnika logowania wymaganego przez wybraną metodę.", 2)
            v = creds[key] if isinstance(creds[key], tuple) else (creds[key],)
            store(self.paths, user["id"], *v)
            user[col] += 1
            self.reg.update("users", user["id"], **{col: user[col]}, updated=now())

    def ready_for_issue(self):
        if not self.ca.available():
            raise VpnctlError("CA jest niedostępna, nie można wystawić certyfikatu.", 4)
        try:
            crl = pki.inspect_crl((self.paths.certs / "crl.pem").read_bytes(), self.paths.certs / "ca.crt")
        except OSError:
            raise VpnctlError("Brak pliku CRL.", 4)
        if crl["next_update"] <= now():
            raise VpnctlError("CRL wygasła. Uruchom vpnctl crl update.", 4)
        if not self.cfg.remote:
            raise VpnctlError("Ustaw server.remote w /etc/vpnctl/vpnctl.conf.", 2)

    def _issue(self, op, dev, mode, days):
        """Klucz, CSR, podpis, kontrola i profil. Zwraca (id certyfikatu, info, ścieżka profilu)."""
        n = self.reg.one("SELECT COUNT(*) n FROM certificates WHERE device_id=?", dev["id"])["n"] + 1
        ca_name = f"d{dev['id']}-{n}-{op}"
        self.reg.update("operations", op, data=json.dumps(self._op_data(op) | {"device_id": dev["id"], "ca_name": ca_name}))
        work = self.paths.work / op
        work.mkdir(mode=0o700, parents=True)
        try:
            key, csr = pki.new_key_and_csr(work, dev["cn"])
            tc2 = pki.tls_crypt_client(self.paths.private / "tc2-server.key", work)
            self.step("before-sign")
            cert = self.ca.sign(ca_name, csr, days)
            self.step("signed")
            ca_pem = self.ca.certificate()
            info = pki.verify_issued(cert, ca_pem, key, dev["cn"], work)
            cid = self._record_cert(dev["id"], ca_name, info)
            self.reg.phase(op, "signed")
            text = profiles.client(self.cfg, mode, ca_pem, cert, key, tc2)
            self.paths.export.mkdir(mode=0o700, exist_ok=True)
            out = self.paths.export / f"{dev['cn']}.ovpn"
            write_file(out, text, 0o600)
            self.step("profile")
            return cid, info, out
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _record_cert(self, device_id, ca_name, info):
        return self.reg.insert("certificates", device_id=device_id, ca_name=ca_name, issuer=info["issuer"], serial=info["serial"],
                               sha256=info["sha256"], not_before=info["not_before"], not_after=info["not_after"], state="pending", created=now())

    def _revoke(self, certs, reason):
        """Odwołuje i publikuje CRL. False, gdy CA jest niedostępna i odwołanie czeka."""
        for c in certs:
            self.reg.update("certificates", c["id"], state="revocation-pending", reason=reason)
        return self.sync_crl()

    def sync_crl(self):
        """Dokończ oczekujące odwołania i opublikuj nową CRL, nigdy uboższą od poprzedniej."""
        waiting = self.reg.all("SELECT * FROM certificates WHERE state='revocation-pending'")
        if not self.ca.available():
            return False
        for c in waiting:
            self.ca.revoke(c["ca_name"], c["reason"] or "unspecified")
        self.step("ca-revoked")
        body = self.ca.crl()
        new, path = pki.inspect_crl(body, self.paths.certs / "ca.crt"), self.paths.certs / "crl.pem"
        try:
            old = pki.inspect_crl(path.read_bytes(), self.paths.certs / "ca.crt")
        except (OSError, VpnctlError):
            old = {"number": None, "last_update": "", "revoked": set()}  # brak lub uszkodzona: publikacja ją naprawia
        must = {pki.norm(c["serial"]) for c in self.reg.all("SELECT serial FROM certificates WHERE state IN('revoked','revocation-pending')")}
        older = new["number"] <= old["number"] if None not in (new["number"], old["number"]) else new["last_update"] < old["last_update"]
        if older or not new["revoked"] >= must | old["revoked"] or new["next_update"] <= now():
            raise VpnctlError("Nowa CRL jest starsza lub pomija odwołane certyfikaty. Nie publikuję.", 6)
        write_file(path, body, 0o640, "root", "vpn-svc")
        for c in waiting:
            self.reg.update("certificates", c["id"], state="revoked")
        return True

    def _kill(self, cns, halt, partial):
        """Rozłączenie po zapisanej już odmowie. Błąd nie cofa odmowy, tylko oznacza stan częściowy."""
        try:
            return self.sessions.kill(cns, halt)
        except VpnctlError as e:
            partial.append(f"{e} Nowe połączenia są już blokowane. Sprawdź ręcznie sesje: {', '.join(sorted(cns))}.")
            return 0

    @contextmanager
    def _op(self, kind, target, **data):
        op = self.reg.begin(kind, target, **data)
        try:
            yield op
        except Exception as e:
            self.reg.finish(op, "failed", error=str(e)[:200] if isinstance(e, VpnctlError) else type(e).__name__)
            self.reg.audit(kind, target, "failed", op)
            if isinstance(e, VpnctlError):
                e.data.setdefault("operation", op)
            raise

    def _done(self, op, kind, target, partial=(), **details):
        if partial:
            self.reg.finish(op, "failed", error=" ".join(partial)[:300])
            self.reg.audit(kind, target, "partial", op, **details)
            raise VpnctlError(" ".join(partial), 6, operation=op)
        self.reg.finish(op, "done")
        self.reg.audit(kind, target, "ok", op, **details)

    def _publish(self, cn, enabled):
        """Pliki urządzenia od nowa z rejestru."""
        d = self.reg.device(cn)
        if d["sha256"] and d["ip"]:
            policy.put_ccd(self.paths, self.cfg, cn, d["ip"])
            policy.put_device(self.paths, self.cfg, d, d["sha256"], enabled)
        else:
            policy.deny_device(self.paths, cn)

    # --- dodawanie ----------------------------------------------------------
    def plan_add(self, login, name, mode, ip, days):
        """Pełna walidacja bez zmian. Używana przez --dry-run i przed pytaniem o hasło."""
        check_login(login), check_device(name)
        need = self.missing_factors(login, mode)
        days = self.cfg.days if days is None else days
        if not 1 <= days <= 3650:
            raise VpnctlError("Ważność musi być w zakresie 1–3650 dni.", 2)
        cn = f"{login}-{name}"
        u = self.reg.one("SELECT * FROM users WHERE login=? AND status!='removed'", login)
        if u and u["status"] != "active":
            raise VpnctlError(f"Konto {login} jest zablokowane.", 3)
        if self.reg.one("SELECT 1 FROM devices WHERE cn=? AND status!='removed'", cn):
            raise VpnctlError(f"Urządzenie {cn} już istnieje.", 3)
        self.ready_for_issue()
        return {"cn": cn, "login": login, "device": name, "auth": mode, "ip": ipam.choose(self.cfg, self.reg, self.paths.ccd, ip),
                "days": days, "new_user": u is None, "needs_password": need[0], "needs_totp": need[1]}

    def add(self, login, name, mode, ip="auto", days=None, creds=None, description=""):
        creds = creds or {}
        with self.lock():
            plan = self.plan_add(login, name, mode, ip, days)
            cn = plan["cn"]
            with self._op("add", cn) as op:
                with self.reg.tx():
                    u = self.reg.one("SELECT * FROM users WHERE login=? AND status!='removed'", login)
                    uid = u["id"] if u else self.reg.insert("users", login=login, description=description, status="active", created=now(), updated=now())
                    addr = ipam.choose(self.cfg, self.reg, self.paths.ccd, ip)
                    did = self.reg.insert("devices", user_id=uid, name=name, cn=cn, mode=mode, status="pending", created=now(), updated=now())
                    self.reg.insert("ip_reservations", ip=addr, device_id=did, state="assigned", assigned_at=now(), assigned_by=self.reg.actor)
                    self.reg.update("operations", op, phase="reserved", data=json.dumps({"device_id": did, "new_user": u is None}))
                try:
                    self.step("reserved")
                    user = self.reg.user(login)
                    self._store_new(user, creds, NEEDS[mode])
                    self.step("credentials")
                    cid, info, out = self._issue(op, self.reg.device(cn), mode, plan["days"])
                except Exception:
                    if not self._issued(op):
                        self._rollback_add(did, u is None)
                    raise
                self.reg.update("certificates", cid, state="active")
                self._publish(cn, False)
                policy.put_user(self.paths, self.reg.user(login), True)
                self.reg.phase(op, "published")
                self.step("published")
                self.reg.update("devices", did, status="active", updated=now())
                self._publish(cn, True)
                self._done(op, "add", cn, ip=addr, serial=info["serial"], auth=mode)
        return {"cn": cn, "ip": addr, "auth": mode, "serial": info["serial"], "not_after": info["not_after"], "profile": str(out),
                "profile_ttl_minutes": self.cfg.ttl_minutes, "operation": op}

    def _op_data(self, op):
        return json.loads(self.reg.one("SELECT data FROM operations WHERE id=?", op)["data"])

    def _issued(self, op):
        name = self._op_data(op).get("ca_name")
        return bool(name and self.ca.issued(name))

    def _rollback_add(self, did, new_user):
        """Tylko gdy CA nic nie podpisała: adres wraca do puli, a nowe konto znika razem ze składnikami."""
        with self.reg.tx():
            d = self.reg.one("SELECT * FROM devices WHERE id=?", did)
            self.reg.db.execute("DELETE FROM ip_reservations WHERE device_id=?", (did,))
            self.reg.db.execute("DELETE FROM devices WHERE id=?", (did,))
            if new_user and not self.reg.one("SELECT 1 FROM devices WHERE user_id=?", d["user_id"]):
                credentials.drop_password(self.paths, d["user_id"])
                credentials.drop_totp(self.paths, d["user_id"])
                self.reg.db.execute("DELETE FROM users WHERE id=?", (d["user_id"],))

    # --- wymiana klucza i metody --------------------------------------------
    def rekey(self, cn, days=None, mode=None, creds=None):
        """Nowy klucz i profil przy tym samym CN i IP. mode zmienia też metodę logowania."""
        kind = "auth-set" if mode else "rekey"
        days = self.cfg.days if days is None else days
        with self.lock():
            d = self.reg.device(cn)
            new_mode = mode or d["mode"]
            self.missing_factors(d["login"], new_mode)
            if not 1 <= days <= 3650:
                raise VpnctlError("Ważność musi być w zakresie 1–3650 dni.", 2)
            self.ready_for_issue()
            partial = []
            with self._op(kind, cn, device_id=d["id"]) as op:
                user = self.reg.user(d["login"])
                self._store_new(user, creds or {}, NEEDS[new_mode])
                policy.put_user(self.paths, user, user["status"] == "active")
                cid, info, out = self._issue(op, d, new_mode, days)
                # Od tej chwili stary profil nie działa. Awaria zostawia urządzenie zablokowane.
                policy.deny_device(self.paths, cn)
                self.reg.phase(op, "switch")
                self.step("switch")
                old = self.reg.all("SELECT * FROM certificates WHERE device_id=? AND state='active'", d["id"])
                with self.reg.tx():
                    for c in old:
                        self.reg.update("certificates", c["id"], state="revocation-pending", reason="superseded")
                    self.reg.update("certificates", cid, state="active")
                    self.reg.update("devices", d["id"], mode=new_mode, version=d["version"] + 1, updated=now(),
                                    status="active" if d["status"] == "pending" else d["status"])
                self.step("switched")
                self._kill({cn}, True, partial)
                if not self.sync_crl():
                    partial.append("CA niedostępna: odwołanie starego certyfikatu czeka, ale jego odcisk jest już odrzucany.")
                self._publish(cn, d["status"] != "disabled")
                self._done(op, kind, cn, partial, ip=d["ip"], serial=info["serial"], auth=new_mode)
        return {"cn": cn, "ip": d["ip"], "auth": new_mode, "serial": info["serial"], "not_after": info["not_after"], "profile": str(out),
                "profile_ttl_minutes": self.cfg.ttl_minutes, "operation": op}

    # --- blokady ------------------------------------------------------------
    def device_disable(self, cn):
        with self.lock():
            d, partial = self.reg.device(cn), []
            with self._op("device-disable", cn, device_id=d["id"]) as op:
                policy.deny_device(self.paths, cn)
                self.step("denied")
                self.reg.update("devices", d["id"], status="disabled", version=d["version"] + 1, updated=now())
                self._publish(cn, False)
                n = self._kill({cn}, True, partial)
                self._done(op, "device-disable", cn, partial, sessions=n)
        return {"cn": cn, "status": "disabled", "sessions_closed": n}

    def device_enable(self, cn):
        with self.lock():
            d = self.reg.device(cn)
            if not d["sha256"]:
                raise VpnctlError(f"{cn} nie ma aktywnego certyfikatu. Użyj vpnctl rekey {cn}.", 3)
            if any(self.missing_factors(d["login"], d["mode"])):
                raise VpnctlError(f"Brakuje hasła lub TOTP użytkownika {d['login']}.", 3)
            with self._op("device-enable", cn, device_id=d["id"]) as op:
                self.reg.update("devices", d["id"], status="active", updated=now())
                self.step("enabling")
                self._publish(cn, True)
                self._done(op, "device-enable", cn)
        return {"cn": cn, "status": "active", "user_status": d["user_status"]}

    def user_disable(self, login):
        with self.lock():
            u, partial = self.reg.user(login), []
            with self._op("user-disable", login, user_id=u["id"]) as op:
                u["version"] += 1
                policy.put_user(self.paths, u, False)
                self.step("denied")
                self.reg.update("users", u["id"], status="disabled", version=u["version"], updated=now())
                n = self._kill({d["cn"] for d in self.reg.devices(u["id"])}, True, partial)
                self._done(op, "user-disable", login, partial, sessions=n)
        return {"login": login, "status": "disabled", "sessions_closed": n}

    def user_enable(self, login):
        with self.lock():
            u = self.reg.user(login)
            with self._op("user-enable", login, user_id=u["id"]) as op:
                self.reg.update("users", u["id"], status="active", updated=now())
                policy.put_user(self.paths, self.reg.user(login), True)
                self._done(op, "user-enable", login)
        return {"login": login, "status": "active",
                "disabled_devices": [d["cn"] for d in self.reg.devices(u["id"]) if d["status"] == "disabled"]}

    # --- usuwanie -----------------------------------------------------------
    def _remove(self, d, op, partial):
        cn = d["cn"]
        policy.deny_device(self.paths, cn)
        self.step("denied")
        self.reg.update("devices", d["id"], status="disabled", version=d["version"] + 1, updated=now())
        n = self._kill({cn}, True, partial)
        certs = self.reg.all("SELECT * FROM certificates WHERE device_id=? AND state IN('active','pending')", d["id"])
        if not self._revoke(certs, "cessationOfOperation"):
            partial.append("CA niedostępna: odwołanie certyfikatu czeka na vpnctl crl update. Dostęp jest już zablokowany.")
        self.step("revoked")
        policy.drop_device(self.paths, cn)
        remove_file(self.paths.export / f"{cn}.ovpn")
        with self.reg.tx():
            self.reg.db.execute("UPDATE ip_reservations SET state='retired', retired_at=? WHERE device_id=? AND state='assigned'", (now(), d["id"]))
            self.reg.update("devices", d["id"], status="removed", updated=now())
        return n

    def device_remove(self, cn):
        with self.lock():
            d, partial = self.reg.device(cn), []
            with self._op("device-remove", cn, device_id=d["id"]) as op:
                n = self._remove(d, op, partial)
                self._done(op, "device-remove", cn, partial, ip=d["ip"], sessions=n)
        return {"cn": cn, "status": "removed", "ip_retired": d["ip"], "sessions_closed": n}

    def user_remove(self, login):
        with self.lock():
            u, partial = self.reg.user(login), []
            devs = self.reg.devices(u["id"])
            with self._op("user-remove", login, user_id=u["id"]) as op:
                u["version"] += 1
                policy.put_user(self.paths, u, False)
                self.reg.update("users", u["id"], status="disabled", version=u["version"], updated=now())
                for d in devs:
                    self._remove(d, op, partial)
                credentials.drop_password(self.paths, u["id"])
                credentials.drop_totp(self.paths, u["id"])
                remove_file(policy.user_path(self.paths, u["id"]))
                self.reg.update("users", u["id"], status="removed", updated=now())
                self._done(op, "user-remove", login, partial, devices=len(devs))
        return {"login": login, "status": "removed", "devices_removed": [d["cn"] for d in devs]}

    # --- dane logowania -----------------------------------------------------
    def _users_with(self, uid, factor):
        return {d["cn"] for d in self.reg.devices(uid) if NEEDS[d["mode"]][factor]}

    def set_password(self, login, hashed):
        with self.lock():
            u, partial = self.reg.user(login), []
            with self._op("passwd", login, user_id=u["id"]) as op:
                credentials.store_password(self.paths, u["id"], hashed)
                self.step("credentials")
                # Nowa wersja unieważnia tokeny sesji powstałe przy starym haśle.
                self.reg.update("users", u["id"], password_version=u["password_version"] + 1, updated=now())
                policy.put_user(self.paths, self.reg.user(login), u["status"] == "active")
                n = self._kill(self._users_with(u["id"], 0), False, partial)
                self._done(op, "passwd", login, partial, sessions=n)
        return {"login": login, "sessions_closed": n}

    def mfa_drop(self, login):
        """Pierwszy krok resetu: stary sekret przestaje działać od razu. Tryb logowania się nie zmienia."""
        with self.lock():
            u, partial = self.reg.user(login), []
            with self._op("mfa-reset", login, user_id=u["id"]) as op:
                credentials.drop_totp(self.paths, u["id"])
                self.step("credentials")
                self.reg.update("users", u["id"], totp_version=u["totp_version"] + 1, updated=now())
                policy.put_user(self.paths, self.reg.user(login), u["status"] == "active")
                n = self._kill(self._users_with(u["id"], 1), False, partial)
                self._done(op, "mfa-reset", login, partial, sessions=n)
        return n

    def mfa_store(self, login, secret, step):
        with self.lock():
            u = self.reg.user(login)
            with self._op("mfa-enroll", login, user_id=u["id"]) as op:
                self._store_new(u, {"totp": (secret, step)}, (False, True))
                policy.put_user(self.paths, u, u["status"] == "active")
                self._done(op, "mfa-enroll", login)

    def mfa_status(self, login):
        u = self.reg.user(login)
        return {"login": login, "enrolled": credentials.totp_path(self.paths, u["id"]).exists(), "devices": sorted(self._users_with(u["id"], 1))}

    # --- adresy i pozostałe -------------------------------------------------
    def ip_release(self, ip):
        with self.lock():
            r = ipam.used(self.reg).get(ip)
            if not r:
                raise VpnctlError(f"Adres {ip} nie jest zarezerwowany.", 2)
            if r["state"] != "retired":
                raise VpnctlError(f"Adres {ip} jest przydzielony do {r['cn']}. Najpierw usuń urządzenie.", 3)
            if self.reg.one("SELECT 1 FROM certificates WHERE device_id=? AND state!='revoked'", r["device_id"]):
                raise VpnctlError(f"{r['cn']} ma nieodwołany certyfikat. Uruchom vpnctl crl update.", 3)
            if self.reg.one("SELECT 1 FROM operations WHERE target=? AND status IN('running','failed')", r["cn"]):
                raise VpnctlError(f"{r['cn']} ma niedokończoną operację. Sprawdź vpnctl audit.", 3)
            if any(s["ip"] == ip for s in self.sessions.list()):
                raise VpnctlError(f"Adres {ip} jest używany przez aktywną sesję.", 3)
            with self._op("ip-release", ip) as op:
                self.reg.update("ip_reservations", r["id"], state="released", released_at=now(), released_by=self.reg.actor)
                self._done(op, "ip-release", ip, previous_cn=r["cn"])
        return {"ip": ip, "previous_cn": r["cn"]}

    def session_list(self):
        with self.lock():  # socket zarządzania obsługuje jedno połączenie naraz
            return self.sessions.list()

    def disconnect(self, cn):
        self.reg.device(cn)
        with self.lock():  # socket zarządzania obsługuje jedno połączenie naraz
            n = self.sessions.kill({cn}, False)
        self.reg.audit("disconnect", cn, "ok", sessions=n)
        return {"cn": cn, "sessions_closed": n}

    def set_token_lifetime(self, text):
        """Działa od razu, bez restartu OpenVPN i bez rozłączania. Dotyczy też wydanych tokenów."""
        try:
            new = parse_lifetime(text)
        except ValueError as e:
            raise VpnctlError(f"{e}.".capitalize(), 2)
        old = self.cfg.token_seconds
        with self.lock(), self._op("settings", "token-lifetime") as op:
            set_option(self.paths.config, "auth", "token_lifetime", format_lifetime(new))
            policy.put_settings(self.paths, new)
            self.cfg.token_seconds = new
            self._done(op, "settings", "token-lifetime", old=format_lifetime(old), new=format_lifetime(new))
        return {"token_lifetime": format_lifetime(new), "previous": format_lifetime(old)}

    def crl_update(self):
        with self.lock(), self._op("crl-update", "crl") as op:
            if not self.sync_crl():
                raise VpnctlError("CA jest niedostępna. CRL bez zmian.", 4)
            for o in self.reg.all("SELECT * FROM operations WHERE status='failed' AND kind IN('device-remove','user-remove') AND error LIKE 'CA niedost%'"):
                self.reg.finish(o["id"], "recovered")
            self._done(op, "crl-update", "crl")
        return pki_summary(self.paths)

    def clean_exports(self, everything=False):
        removed = []
        limit = time.time() - self.cfg.ttl_minutes * 60
        for f in self.paths.export.glob("*") if self.paths.export.exists() else ():
            if everything or f.lstat().st_mtime < limit:
                remove_file(f)
                removed.append(f.name)
        with self.lock():
            self._sweep()
        return {"removed": removed}

    def _sweep(self):
        """Pliki tymczasowe i robocze po przerwanym procesie. Pod blokadą nikt ich nie używa."""
        p = self.paths
        for d in (p.ccd, p.certs, p.private, p.policy, p.policy / "devices", p.policy / "users", p.secrets / "passwords", p.secrets / "totp",
                  p.export, p.config.parent):
            for f in d.glob(".vpnctl-*") if d.exists() else ():
                remove_file(f)
        for w in p.work.glob("*") if p.work.exists() else ():
            shutil.rmtree(w)
        if self.ca.available():
            self.ca.adopt()

    def recover(self, op_id):
        """Doprowadza przerwaną operację do bezpiecznego stanu. Nigdy nie przywraca dostępu."""
        with self.lock():
            self._sweep()
            o = self.reg.one("SELECT * FROM operations WHERE id=?", op_id)
            if not o:
                raise VpnctlError(f"Nie ma operacji {op_id}.", 2)
            if o["status"] in ("done", "recovered"):
                return {"operation": op_id, "status": o["status"], "next": None}
            data, partial, nxt = json.loads(o["data"]), [], None
            d = self.reg.one(self.reg.DEVICE + "WHERE d.id=? AND d.status!='removed'", data["device_id"]) if "device_id" in data else None
            name = data.get("ca_name")
            if o["kind"] in ("add", "rekey", "auth-set") and d:
                pem = self.ca.issued(name) if name else None
                if pem and not self.reg.one("SELECT 1 FROM certificates WHERE ca_name=?", name):
                    self._record_cert(d["id"], name, pki.inspect(pem))
                pending = self.reg.all("SELECT * FROM certificates WHERE device_id=? AND state='pending'", d["id"])
                if o["kind"] == "add" and not pending and not d["sha256"]:
                    self._rollback_add(d["id"], data.get("new_user", False))
                else:
                    if pending and not self._revoke(pending, "cessationOfOperation"):
                        partial.append("CA niedostępna: odwołanie czeka.")
                    if o["kind"] == "add" or o["phase"] == "switch":
                        policy.deny_device(self.paths, d["cn"])
                        self.reg.update("devices", d["id"], status="disabled", updated=now())
                        self._publish(d["cn"], False)
                        u = self.reg.user(d["login"])
                        policy.put_user(self.paths, u, u["status"] == "active")
                        self._kill({d["cn"]}, True, partial)
                        if not self.sync_crl():
                            partial.append("CA niedostępna: odwołanie czeka.")
                        nxt = f"vpnctl rekey {d['cn']}, potem vpnctl device enable {d['cn']}"
            elif o["kind"] == "device-remove" and d:
                self._remove(d, op_id, partial)
            elif o["kind"] in ("device-disable", "device-enable") and d:
                policy.deny_device(self.paths, d["cn"])
                self.reg.update("devices", d["id"], status="disabled", updated=now())
                self._publish(d["cn"], False)
                self._kill({d["cn"]}, True, partial)
            elif o["kind"] in ("user-disable", "user-enable", "user-remove", "passwd", "mfa-reset", "mfa-enroll"):
                u = self.reg.one("SELECT * FROM users WHERE id=? AND status!='removed'", data["user_id"])
                if u:
                    # Wersje rosną, więc sesje i tokeny sprzed przerwania tracą ważność.
                    active = u["status"] == "active" and o["kind"] in ("passwd", "mfa-reset", "mfa-enroll")
                    v = {k: u[k] + 1 for k in ("version", "password_version", "totp_version")}
                    policy.put_user(self.paths, u | v, active)
                    self.reg.update("users", u["id"], status="active" if active else "disabled", updated=now(), **v)
                    self._kill({x["cn"] for x in self.reg.devices(u["id"])}, not active, partial)
                    if o["kind"] == "user-remove":
                        nxt = f"vpnctl user remove {u['login']}"
            if partial:
                self.reg.finish(op_id, "failed", error=" ".join(partial)[:300])
                raise VpnctlError(" ".join(partial), 6, operation=op_id)
            self.reg.finish(op_id, "recovered")
            self.reg.audit("recover", o["target"], "ok", op_id)
        return {"operation": op_id, "status": "recovered", "next": nxt}


def pki_summary(paths):
    c = pki.inspect_crl((paths.certs / "crl.pem").read_bytes(), paths.certs / "ca.crt")
    return {"crl_number": c["number"], "crl_last_update": c["last_update"], "crl_next_update": c["next_update"], "revoked": len(c["revoked"])}
