"""Operacje biznesowe wspólne dla CLI i menu.

Zasady: odbieranie dostępu zaczyna się od pliku odmowy, a przyznawanie na nim się kończy.
Dane logowania są zbierane przed blokadą i przed pierwszą zmianą, więc anulowanie nic nie zostawia.
"""
import copy
import fcntl
import json
import os
import re
import secrets
import shutil
import time
from contextlib import contextmanager

from . import VpnctlError, credentials, ipam, network, pki, policy, profiles
from .ca import SERVER_DAYS, check_csr, check_request, fingerprint
from .config import MODES, NEEDS, check_network, format_lifetime, parse_lifetime, remove_file, set_option, set_options, write_file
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
        self.system = network.System(paths)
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
            yield
        finally:
            os.close(fd)

    # --- pomocnicze ---------------------------------------------------------
    def missing_factors(self, login, mode):
        """Które składniki trzeba zarejestrować. Istniejących nigdy nie resetujemy przy okazji."""
        if mode not in MODES:
            raise VpnctlError(f"Metoda logowania musi być jedną z: {', '.join(MODES)}.", 2)
        u = self.reg.one("SELECT * FROM users WHERE login=? AND status!='removed'", login)
        pw, otp = NEEDS[mode]
        # TOTP czekający na potwierdzenie też jest zarejestrowany: do tego czasu logowanie jest odrzucane
        return (pw and not (u and credentials.password_path(self.paths, u["id"]).exists()),
                otp and not (u and (credentials.totp_path(self.paths, u["id"]).exists() or credentials.pending_path(self.paths, u["id"]).exists())))

    def _store_new(self, user, creds, need):
        """creds: {'password_hash':…, 'totp':(sekret, krok) albo 'totp_file':(sekret, format, obraz)}. Wywołuj pod blokadą."""
        have = (credentials.password_path(self.paths, user["id"]).exists(), credentials.totp_path(self.paths, user["id"]).exists())
        if need[1] and not have[1] and not creds.get("totp"):
            if creds.get("totp_file"):
                self._offer_totp(user, *creds["totp_file"])
            if credentials.pending_path(self.paths, user["id"]).exists():
                need = (need[0], False)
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

    def check_issue(self, days):
        if not 1 <= days <= 3650:
            raise VpnctlError("Ważność musi być w zakresie 1–3650 dni.", 2)
        if not (self.paths.certs / "ca.crt").exists():
            raise VpnctlError("Serwer nie ma jeszcze certyfikatu CA. Dokończ: vpnctl ca export i vpnctl ca import.", 4)
        if not self.cfg.remote:
            raise VpnctlError("Ustaw server.remote w /etc/vpnctl/vpnctl.conf.", 2)

    # --- żądania do CA ------------------------------------------------------
    def _request(self, op, dev, purpose, mode, days, csr=None):
        """Klucz i CSR czekające na podpis. Klucz leży u roota do chwili wydania profilu, potem znika."""
        self._cancel(dev["id"])
        name, work = f"d{dev['id']}-{op}", self.paths.work / op
        work.mkdir(mode=0o700, parents=True)
        try:
            if csr is None:
                key, csr = pki.new_key_and_csr(work, dev["cn"])
                write_file(self.paths.pending / f"{name}.key", key)
                self.step("key")
            self.reg.insert("ca_requests", name=name, kind="client", purpose=purpose, device_id=dev["id"], operation=op, mode=mode, cn=dev["cn"],
                            csr=csr.decode(), days=days, state="waiting", created=now(), updated=now())
            self.step("requested")
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return name

    def _cancel(self, device_id):
        """Wydany mimo to certyfikat zostanie unieważniony przy imporcie."""
        for q in self.reg.all("SELECT * FROM ca_requests WHERE device_id=? AND state='waiting'", device_id):
            self.reg.update("ca_requests", q["id"], state="cancelled", updated=now())
            remove_file(self.paths.pending / f"{q['name']}.key")

    def request_server(self):
        """Nowy klucz serwera. Obecny działa do importu odpowiedzi."""
        with self.lock(), self._op("server-request", self.cfg.server_name) as op:
            for q in self.reg.all("SELECT * FROM ca_requests WHERE kind='server' AND state='waiting'"):
                self.reg.update("ca_requests", q["id"], state="cancelled", updated=now())
                remove_file(self.paths.pending / f"{q['name']}.key")
            work = self.paths.work / op
            work.mkdir(mode=0o700, parents=True)
            try:
                key, csr = pki.new_key_and_csr(work, self.cfg.server_name)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            write_file(self.paths.pending / f"server-{op}.key", key)
            self.reg.insert("ca_requests", name=f"server-{op}", kind="server", purpose="server", operation=op, cn=self.cfg.server_name, csr=csr.decode(),
                            days=SERVER_DAYS, state="waiting", created=now(), updated=now())
            self._done(op, "server-request", self.cfg.server_name)
        return {"waiting": self.cfg.server_name}

    def waiting(self):
        """Żądania z dokończonych operacji. Przerwane najpierw wymagają recover."""
        return self.reg.all("SELECT q.* FROM ca_requests q JOIN operations o ON o.id=q.operation WHERE q.state='waiting' AND o.status='done' ORDER BY q.id")

    def _bundle(self):
        """Bez sekretów: CSR, nazwy i numery unieważnionych certyfikatów."""
        wait, ca = self.waiting(), self.paths.certs / "ca.crt"
        revoked = self.reg.all("SELECT c.*, d.cn FROM certificates c JOIN devices d ON d.id=c.device_id WHERE c.state IN('revoked','revocation-pending')")
        # Stary certyfikat traci ważność w tej samej CRL, z którą przychodzi nowy
        revoked += [c | {"reason": "superseded"} for q in wait if q["purpose"] not in ("add", "server") for c in
                    self.reg.all("SELECT c.*, d.cn FROM certificates c JOIN devices d ON d.id=c.device_id WHERE c.device_id=? AND c.state='active' AND c.ca_name!=?", q["device_id"], q["name"])]
        try:
            number = pki.inspect_crl((self.paths.certs / "crl.pem").read_bytes(), ca)["number"] or 0
        except (OSError, VpnctlError):
            number = 0
        number = max(number, int((self.reg.one("SELECT value FROM meta WHERE key='crl_number'") or {"value": 0})["value"]))
        return {"schema": 1, "type": "vpnctl-ca-request", "id": secrets.token_hex(6), "created": now(), "crl_number": number,
                "ca_sha256": fingerprint(ca.read_bytes()) if ca.exists() else None,
                "certificates": [{k: q[k] for k in ("name", "kind", "cn", "days", "csr")} for q in wait],
                "revocations": [{"serial": c["serial"], "cn": c["cn"], "reason": c["reason"] or "unspecified"} for c in revoked]}

    def ca_export(self):
        with self.lock():
            b = check_request(self._bundle())
            self.reg.audit("ca-export", b["id"], "ok", certificates=[c["name"] for c in b["certificates"]], revocations=len(b["revocations"]))
            return b

    def _sign_now(self):
        """CA na tym serwerze: to samo żądanie i ten sam import, tylko bez przenoszenia plików."""
        return self._import(self.ca.process(self._bundle(), allow_server=True), fingerprint(self.ca.certificate()))

    def ca_sign(self):
        if self.ca.kind != "local":
            raise VpnctlError("CA jest na osobnej maszynie. Użyj vpnctl ca export, a potem vpnctl ca import.", 4)
        if not self.ca.ready():
            raise VpnctlError("Podaj hasło CA.", 4)
        with self.lock():
            return self._sign_now()

    def ca_import(self, resp, trusted=None):
        """trusted: odcisk CA potwierdzony przez administratora. Potrzebny tylko przy pierwszym imporcie."""
        with self.lock():
            return self._import(resp, trusted)

    def _import(self, resp, trusted):
        """Najpierw pełna kontrola wszystkiego, potem zmiany. Przerwany import wystarczy powtórzyć."""
        with self._op("ca-import", "ca") as op:
            work, path, crl_path = self.paths.work / op, self.paths.certs / "ca.crt", self.paths.certs / "crl.pem"
            for old in self.paths.work.glob("*"):  # po przerwanym imporcie, który to wywołanie kończy
                shutil.rmtree(old)
            work.mkdir(mode=0o700, parents=True)
            try:
                try:
                    assert resp["schema"] == 1 and resp["type"] == "vpnctl-ca-response"
                    ca_pem, crl = resp["ca"].encode(), resp["crl"].encode()
                    certs = {c["name"]: c["cert"].encode() for c in resp["certificates"]}
                except (AssertionError, KeyError, TypeError, AttributeError):
                    raise VpnctlError("To nie jest prawidłowa odpowiedź CA.", 2)
                got = fingerprint(ca_pem)
                if got != (fingerprint(path.read_bytes()) if path.exists() else trusted):
                    raise VpnctlError("Odpowiedź pochodzi z innej CA niż ta, której ufa serwer. Niczego nie zmieniono.", 3)
                (work / "ca.crt").write_bytes(ca_pem)
                new = pki.inspect_crl(crl, work / "ca.crt")
                self._check_crl(new, path, crl_path)
                todo = []
                for name, pem in certs.items():
                    q = self.reg.one("SELECT * FROM ca_requests WHERE name=?", name)
                    if not q:
                        raise VpnctlError(f"Odpowiedź zawiera nieznany certyfikat {name}.", 5)
                    info = pki.verify_issued(pem, ca_pem, check_csr(q["csr"].encode(), q["cn"]), q["cn"], q["kind"], work)
                    if pki.norm(info["serial"]) in new["revoked"]:
                        raise VpnctlError(f"{q['cn']}: CA jednocześnie wydała i unieważniła certyfikat.", 5)
                    todo.append((q, pem, info))
                fresh = {q["device_id"] for q, _, _ in todo if q["state"] == "waiting"}
                for c in self.reg.all("SELECT c.serial, c.device_id, d.cn FROM certificates c JOIN devices d ON d.id=c.device_id WHERE c.state='active'"):
                    if pki.norm(c["serial"]) in new["revoked"] and c["device_id"] not in fresh:
                        raise VpnctlError(f"Odpowiedź unieważnia działający certyfikat {c['cn']} bez wydania nowego. Zrób nowy eksport i podpisz go.", 6)
                self.step("verified")
                partial, issued, server = [], [], False
                if not path.exists():
                    write_file(path, ca_pem, 0o640, "root", "vpn-svc")
                write_file(crl_path, crl, 0o640, "root", "vpn-svc")
                self.reg.db.execute("INSERT OR REPLACE INTO meta VALUES('crl_number',?)", (str(new["number"]),))
                self.step("crl")
                for q, pem, info in todo:
                    if q["kind"] == "server":
                        server = self._install_server(q, pem) or server
                    elif out := self._activate(op, q, pem, info, ca_pem, work, partial):
                        issued.append(out)
                for c in self.reg.all("SELECT * FROM certificates WHERE state='revocation-pending'"):
                    if pki.norm(c["serial"]) in new["revoked"]:
                        self.reg.update("certificates", c["id"], state="revoked")
                for o in self.reg.all("SELECT id FROM operations WHERE kind='ca-import' AND status IN('running','failed') AND id!=?", op):
                    self.reg.finish(o["id"], "recovered")
                self._done(op, "ca-import", "ca", partial, issued=[x["cn"] for x in issued], crl_number=new["number"])
            finally:
                shutil.rmtree(work, ignore_errors=True)
        return {"issued": issued, "server_certificate": server, "crl_number": new["number"], "crl_next_update": new["next_update"],
                "still_waiting": [q["cn"] for q in self.waiting()]}

    def _check_crl(self, new, ca, path):
        """CRL nigdy nie może być starsza ani uboższa od opublikowanej."""
        last = int((self.reg.one("SELECT value FROM meta WHERE key='crl_number'") or {"value": 0})["value"])
        if new["number"] is None or new["next_update"] <= now():
            raise VpnctlError("CRL z odpowiedzi wygasła albo nie ma numeru.", 5)
        if new["last_update"] > now():
            raise VpnctlError(f"CRL jest z przyszłości ({new['last_update']}). Sprawdź zegar maszyny CA i serwera.", 5)
        must = {pki.norm(c["serial"]) for c in self.reg.all("SELECT serial FROM certificates WHERE state='revoked'")}
        try:
            must |= pki.inspect_crl(path.read_bytes(), ca)["revoked"]
        except (OSError, VpnctlError):
            pass  # brak lub uszkodzona: publikacja ją naprawia
        if new["number"] < last or not new["revoked"] >= must:
            raise VpnctlError("Ta odpowiedź jest starsza niż ostatnio zaimportowana. Zrób nowy eksport i podpisz go.", 6)

    def _install_server(self, q, pem):
        if q["state"] != "waiting":
            return False
        write_file(self.paths.private / "server.key", (self.paths.pending / f"{q['name']}.key").read_bytes())
        write_file(self.paths.certs / "server.crt", pem, 0o640, "root", "vpn-svc")
        self.step("server")
        self.reg.update("ca_requests", q["id"], state="done", updated=now())
        remove_file(self.paths.pending / f"{q['name']}.key")
        return True

    def _activate(self, op, q, pem, info, ca_pem, work, partial):
        """Przełącza urządzenie na nowy certyfikat. Od tej chwili stary profil nie działa."""
        c = self.reg.one("SELECT * FROM certificates WHERE ca_name=?", q["name"])
        if q["state"] == "done" or q["state"] == "cancelled" and c:
            return None
        if not c:
            self.reg.insert("certificates", device_id=q["device_id"], ca_name=q["name"], issuer=info["issuer"], serial=info["serial"], sha256=info["sha256"],
                            not_before=info["not_before"], not_after=info["not_after"], created=now(), reason=None if q["state"] == "waiting" else "cessationOfOperation",
                            state="pending" if q["state"] == "waiting" else "revocation-pending")
            c = self.reg.one("SELECT * FROM certificates WHERE ca_name=?", q["name"])
        if q["state"] == "cancelled":
            return None
        self.step("signed")
        d, key = self.reg.device(q["cn"]), self.paths.pending / f"{q['name']}.key"
        self.paths.export.mkdir(mode=0o700, exist_ok=True)
        if q["purpose"] == "renew":
            out = self.paths.export / f"{q['cn']}.crt"
            write_file(out, pem)
        else:
            out = self.paths.export / f"{q['cn']}.ovpn"
            write_file(out, profiles.client(self.cfg, q["mode"], ca_pem, pem, key.read_bytes(), pki.tls_crypt_client(self.paths.private / "tc2-server.key", work)))
        self.step("profile")
        if q["purpose"] != "add":
            policy.deny_device(self.paths, q["cn"])
            self.reg.phase(op, "switch")
            self.step("switch")
        with self.reg.tx():
            self.reg.db.execute("UPDATE certificates SET state='revocation-pending', reason='superseded' WHERE device_id=? AND state='active' AND id!=?", (d["id"], c["id"]))
            self.reg.update("certificates", c["id"], state="active")
            if c["state"] != "active":
                self.reg.update("devices", d["id"], mode=q["mode"], version=d["version"] + 1, updated=now(), status="active" if d["status"] == "pending" else d["status"])
        self.step("switched")
        if q["purpose"] != "add":
            data = json.loads(self.reg.one("SELECT data FROM operations WHERE id=?", op)["data"])
            self.reg.update("operations", op, data=json.dumps({"kill": [*data.get("kill", []), q["cn"]]}))
            self._kill({q["cn"]}, True, partial)
        self._publish(q["cn"], self.reg.device(q["cn"])["status"] == "active")
        self.step("published")
        self.reg.update("ca_requests", q["id"], state="done", updated=now())
        remove_file(key)
        return {"cn": q["cn"], "purpose": q["purpose"], "ip": d["ip"], "auth": q["mode"], "serial": info["serial"], "not_after": info["not_after"], "profile": str(out)}

    def _revoke(self, device_id, reason):
        """Certyfikat czeka na CRL. Dostęp blokuje już polityka."""
        self._cancel(device_id)
        self.reg.db.execute("UPDATE certificates SET state='revocation-pending', reason=? WHERE device_id=? AND state IN('active','pending')", (reason, device_id))
        self.step("revoked")

    def _finish_ca(self, name=None):
        """Po operacji: podpis od razu, gdy CA jest tutaj i zna hasło, inaczej informacja, że żądanie czeka."""
        if self.ca.ready():
            try:
                self._sign_now()
            except VpnctlError as e:
                e.args = (f"{e} Zmiana jest zapisana i czeka na podpis: vpnctl ca sign.",)
                raise
        elif name is None:
            return {"revocation": "pending"} if self.reg.one("SELECT 1 FROM certificates WHERE state='revocation-pending'") else {}
        if name is None:
            return {"revocation": "done"}
        c = self.reg.one("SELECT * FROM certificates WHERE ca_name=? AND state='active'", name)
        q = self.reg.one("SELECT * FROM ca_requests WHERE name=?", name)
        d = self.reg.device(q["cn"])
        base = {"cn": q["cn"], "ip": d["ip"], "auth": q["mode"], "operation": q["operation"]}
        if not c:
            return base | {"status": "waiting", "next": "vpnctl ca sign" if self.ca.kind == "local" else "vpnctl ca export"}
        return base | {"serial": c["serial"], "not_after": c["not_after"], "profile": str(self.paths.export / f"{q['cn']}.{'crt' if q['purpose'] == 'renew' else 'ovpn'}"),
                       "profile_ttl_minutes": self.cfg.ttl_minutes}

    def ca_status(self):
        rows = self.reg.all("SELECT c.serial, d.cn, d.updated FROM certificates c JOIN devices d ON d.id=c.device_id WHERE c.state='revocation-pending'")
        out = {"ca": self.ca.kind, "info": self.ca.info(), "waiting": [{"cn": q["cn"], "purpose": q["purpose"], "since": q["created"]} for q in self.waiting()],
               "revocations_waiting": [{"cn": r["cn"], "serial": r["serial"], "since": r["updated"]} for r in rows]}
        if (self.paths.certs / "ca.crt").exists():
            out |= {"fingerprint": fingerprint((self.paths.certs / "ca.crt").read_bytes()), **pki_summary(self.paths)}
        return out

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
        if enabled:
            self._rules()  # najpierw zapora: bez jej reguł nie ma dostępu
        if d["sha256"] and d["ip"]:
            policy.put_ccd(self.paths, self.cfg, self.reg, d)
            policy.put_device(self.paths, self.cfg, d, d["sha256"], enabled)
        else:
            policy.deny_device(self.paths, cn)

    def _rules(self, partial=None):
        """Reguły zapory z rejestru. Z partial błąd nie przerywa odbierania dostępu, tylko oznacza stan częściowy."""
        if self.cfg.nat != "on":
            return
        try:
            if self.system.rules_problem(self._ruleset()):
                self._gateway()
            self.step("rules")
        except VpnctlError as e:
            if partial is None:
                raise
            partial.append(f"Nie udało się zmienić reguł zapory: {e}")

    # --- dodawanie ----------------------------------------------------------
    def plan_add(self, login, name, mode, ip, days):
        """Pełna walidacja bez zmian. Używana przez --dry-run i przed pytaniem o hasło."""
        check_login(login), check_device(name)
        need = self.missing_factors(login, mode)
        days = self.cfg.days if days is None else days
        self.check_issue(days)
        cn = f"{login}-{name}"
        u = self.reg.one("SELECT * FROM users WHERE login=? AND status!='removed'", login)
        if u and u["status"] != "active":
            raise VpnctlError(f"Konto {login} jest zablokowane.", 3)
        if self.reg.one("SELECT 1 FROM devices WHERE cn=? AND status!='removed'", cn):
            raise VpnctlError(f"Urządzenie {cn} już istnieje.", 3)
        return {"cn": cn, "login": login, "device": name, "auth": mode, "ip": ipam.choose(self.cfg, self.reg, self.paths.ccd, ip),
                "days": days, "new_user": u is None, "needs_password": need[0], "needs_totp": need[1]}

    def add(self, login, name, mode, ip="auto", days=None, creds=None, description="", own=None):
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
                    self._save_own(did, own or {})
                    self.reg.update("operations", op, phase="reserved", data=json.dumps({"device_id": did, "new_user": u is None}))
                try:
                    self.step("reserved")
                    self._store_new(self.reg.user(login), creds, NEEDS[mode])
                    self.step("credentials")
                    req = self._request(op, self.reg.device(cn), "add", mode, plan["days"])
                    policy.put_user(self.paths, self.reg.user(login), True)
                except Exception:
                    self._rollback_add(did, u is None)
                    raise
                self._done(op, "add", cn, ip=addr, auth=mode)
            return self._finish_ca(req)

    def _rollback_add(self, did, new_user):
        """Żądanie nie opuściło serwera: adres wraca do puli, a nowe konto znika razem ze składnikami."""
        self._cancel(did)
        with self.reg.tx():
            d = self.reg.one("SELECT * FROM devices WHERE id=?", did)
            self.reg.db.execute("DELETE FROM ca_requests WHERE device_id=?", (did,))
            self.reg.db.execute("DELETE FROM ip_reservations WHERE device_id=?", (did,))
            self._save_own(did, dict.fromkeys(network.OWN))
            self.reg.db.execute("DELETE FROM devices WHERE id=?", (did,))
            if new_user and not self.reg.one("SELECT 1 FROM devices WHERE user_id=?", d["user_id"]):
                credentials.drop_password(self.paths, d["user_id"])
                credentials.drop_totp(self.paths, d["user_id"])
                self._drop_offer(self.reg.one("SELECT * FROM users WHERE id=?", d["user_id"]))
                remove_file(policy.user_path(self.paths, d["user_id"]))
                self.reg.db.execute("DELETE FROM users WHERE id=?", (d["user_id"],))

    # --- wymiana klucza i metody --------------------------------------------
    def rekey(self, cn, days=None, mode=None, creds=None, lost=False):
        """Nowy klucz i profil przy tym samym CN i IP. mode zmienia też metodę, lost od razu odbiera dostęp staremu profilowi."""
        kind, days = "auth-set" if mode else "rekey", self.cfg.days if days is None else days
        with self.lock():
            d, partial = self.reg.device(cn), []
            new_mode = mode or d["mode"]
            self.missing_factors(d["login"], new_mode)
            self.check_issue(days)
            with self._op(kind, cn, device_id=d["id"]) as op:
                if lost:
                    self._forget(d, partial)
                user = self.reg.user(d["login"])
                self._store_new(user, creds or {}, NEEDS[new_mode])
                policy.put_user(self.paths, user, user["status"] == "active")
                req = self._request(op, d, kind if d["status"] != "pending" else "add", new_mode, days)
                self._done(op, kind, cn, partial, ip=d["ip"], auth=new_mode, lost=lost)
            return self._finish_ca(req)

    def _forget(self, d, partial):
        policy.deny_device(self.paths, d["cn"])
        self.step("denied")
        self._revoke(d["id"], "keyCompromise")
        self.reg.update("devices", d["id"], version=d["version"] + 1, updated=now())
        self._kill({d["cn"]}, True, partial)
        self._rules(partial)

    def renew(self, cn, days=None):
        """Nowy certyfikat dla tego samego klucza, z zapisanego CSR. Użytkownik podmienia tylko blok <cert>."""
        days = self.cfg.days if days is None else days
        with self.lock():
            d = self.reg.device(cn)
            self.check_issue(days)
            q = self.reg.one("SELECT q.* FROM ca_requests q JOIN certificates c ON c.ca_name=q.name WHERE c.device_id=? AND c.state='active'", d["id"])
            if not q:
                raise VpnctlError(f"{cn} nie ma aktywnego certyfikatu. Użyj vpnctl rekey {cn}.", 3)
            with self._op("renew", cn, device_id=d["id"]) as op:
                req = self._request(op, d, "renew", d["mode"], days, q["csr"].encode())
                self._done(op, "renew", cn, ip=d["ip"])
            return self._finish_ca(req)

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
                self._rules(partial)
                self._done(op, "device-disable", cn, partial, sessions=n)
        return {"cn": cn, "status": "disabled", "sessions_closed": n}

    def device_enable(self, cn):
        with self.lock():
            d = self.reg.device(cn)
            if not d["sha256"]:
                raise VpnctlError(f"{cn} nie ma aktywnego certyfikatu. Sprawdź vpnctl ca status albo użyj vpnctl rekey {cn}.", 3)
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
                self._rules(partial)
                self._done(op, "user-disable", login, partial, sessions=n)
        return {"login": login, "status": "disabled", "sessions_closed": n}

    def user_enable(self, login):
        with self.lock():
            u = self.reg.user(login)
            with self._op("user-enable", login, user_id=u["id"]) as op:
                self.reg.update("users", u["id"], status="active", updated=now())
                self._rules()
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
        self._revoke(d["id"], "cessationOfOperation")
        policy.drop_device(self.paths, cn)
        for ext in ("ovpn", "crt"):
            remove_file(self.paths.export / f"{cn}.{ext}")
        with self.reg.tx():
            self.reg.db.execute("UPDATE ip_reservations SET state='retired', retired_at=? WHERE device_id=? AND state='assigned'", (now(), d["id"]))
            self.reg.update("devices", d["id"], status="removed", updated=now())
            self._save_own(d["id"], dict.fromkeys(network.OWN))
        self._rules(partial)
        return n

    def device_remove(self, cn):
        with self.lock():
            d, partial = self.reg.device(cn), []
            with self._op("device-remove", cn, device_id=d["id"]) as op:
                n = self._remove(d, op, partial)
                self._done(op, "device-remove", cn, partial, ip=d["ip"], sessions=n)
            return {"cn": cn, "status": "removed", "ip_retired": d["ip"], "sessions_closed": n} | self._finish_ca()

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
                self._drop_offer(u)
                remove_file(policy.user_path(self.paths, u["id"]))
                self.reg.update("users", u["id"], status="removed", updated=now())
                self._done(op, "user-remove", login, partial, devices=len(devs))
            return {"login": login, "status": "removed", "devices_removed": [d["cn"] for d in devs]} | self._finish_ca()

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
                self._drop_offer(u)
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
                self._drop_offer(u)
                policy.put_user(self.paths, u, u["status"] == "active")
                self._done(op, "mfa-enroll", login)

    def _offer_totp(self, user, secret, fmt, body):
        """Sekret do przekazania osobnym kanałem. Nie działa, dopóki użytkownik nie poda kodu z aplikacji."""
        self._drop_offer(user)
        write_file(credentials.pending_path(self.paths, user["id"]), secret)
        self.paths.export.mkdir(mode=0o700, exist_ok=True)
        write_file(self.paths.export / f"{user['login']}-totp.{fmt}", body)
        self.reg.audit("mfa-export", user["login"], "ok", format=fmt)

    def _drop_offer(self, user):
        remove_file(credentials.pending_path(self.paths, user["id"]))
        for fmt in credentials.FORMATS:
            remove_file(self.paths.export / f"{user['login']}-totp.{fmt}")

    def mfa_offer(self, login, secret, fmt, body):
        with self.lock():
            u = self.reg.user(login)
            if credentials.totp_path(self.paths, u["id"]).exists():
                raise VpnctlError(f"{login} ma już TOTP. Użyj vpnctl mfa reset {login} --file {fmt}.", 3)
            self._offer_totp(u, secret, fmt, body)
        return {"login": login, "enrolled": False, "pending": True, "file": str(self.paths.export / f"{login}-totp.{fmt}"), "file_ttl_minutes": self.cfg.ttl_minutes}

    def mfa_confirm(self, login, code):
        """Kod podany przez użytkownika, np. przez telefon. Dopiero on włącza logowanie."""
        u = self.reg.user(login)
        try:
            secret = credentials.pending_path(self.paths, u["id"]).read_text()
        except FileNotFoundError:
            raise VpnctlError(f"{login} nie ma TOTP czekającego na potwierdzenie.", 3)
        step = credentials.confirm_totp(secret, code, past=4)
        if step is None:
            self.reg.audit("mfa-confirm", login, "failed")
            raise VpnctlError("Kod jest nieprawidłowy albo starszy niż 2 minuty. Logowanie nadal jest zablokowane.", 2)
        self.mfa_store(login, secret, step)
        return {"login": login, "enrolled": True}

    def mfa_status(self, login):
        u = self.reg.user(login)
        return {"login": login, "enrolled": credentials.totp_path(self.paths, u["id"]).exists(),
                "pending": credentials.pending_path(self.paths, u["id"]).exists(), "devices": sorted(self._users_with(u["id"], 1))}

    # --- adresy i pozostałe -------------------------------------------------
    def ip_release(self, ip):
        with self.lock():
            r = ipam.used(self.reg).get(ip)
            if not r:
                raise VpnctlError(f"Adres {ip} nie jest zarezerwowany.", 2)
            if r["state"] != "retired":
                raise VpnctlError(f"Adres {ip} jest przydzielony do {r['cn']}. Najpierw usuń urządzenie.", 3)
            if self.reg.one("SELECT 1 FROM certificates WHERE device_id=? AND state!='revoked'", r["device_id"]):
                raise VpnctlError(f"{r['cn']} ma nieodwołany certyfikat. Sprawdź vpnctl ca status.", 3)
            if self.reg.one("SELECT 1 FROM operations WHERE target=? AND status IN('running','failed')", r["cn"]):
                raise VpnctlError(f"{r['cn']} ma niedokończoną operację. Sprawdź vpnctl audit.", 3)
            if any(s["ip"] == ip for s in self.sessions.list()):
                raise VpnctlError(f"Adres {ip} jest używany przez aktywną sesję.", 3)
            self._rules()  # adres wraca do puli dopiero, gdy zapora na pewno go nie zna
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

    # --- sieć ---------------------------------------------------------------
    NETWORK = ("traffic", "dns", "domain", "routes", "nat")

    def network_show(self):
        c, own = self.cfg, network.own(self.reg)
        out = {"traffic": c.traffic, "dns": [str(x) for x in c.dns], "domain": c.domain, "routes": [str(x) for x in c.routes], "nat": c.nat or "off",
               "devices": {d["cn"]: network.describe(c, own[d["id"]]) for d in self.reg.devices() if d["id"] in own}}
        return out | {"problems": self.gateway_problems(), "warnings": self.gateway_warnings()}

    def _ruleset(self):
        return network.ruleset(self.cfg, self.reg.devices(), network.own(self.reg), network.own_masquerade(self.reg))

    def _save_own(self, device_id, values):
        """None usuwa własne ustawienie, więc wraca domyślne."""
        for k, v in values.items():
            self.reg.db.execute("DELETE FROM meta WHERE key=?", (f"{k}:{device_id}",))
            if v is not None:
                self.reg.db.execute("INSERT INTO meta VALUES(?,?)", (f"{k}:{device_id}", network.text(v)))

    def gateway_problems(self):
        if self.cfg.nat != "on":
            return []
        lost = [] if network.own_masquerade(self.reg) or self._foreign_masquerade() != [] else [
            "Maskarada z Twojej zapory, z której korzystał VPN, zniknęła albo nie obejmuje wszystkich sieci. vpnctl doda własną: sudo vpnctl network apply"]
        return lost + self.system.problems(self._ruleset(), network.tun(self.cfg))

    def _foreign_masquerade(self):
        return self.system.foreign_masquerade(self.cfg, *network.targets(self.cfg, self.reg.devices(), network.own(self.reg))[1:])

    def gateway_check(self):
        """Sieć oczami serwera, niezależnie od tego, kto prowadzi NAT. Tylko czyta. Zwraca opis bramy, opis tras i ostrzeżenia dla obu."""
        needed, nets, full = network.targets(self.cfg, self.reg.devices(), network.own(self.reg))
        if self.cfg.nat == "on":
            found, mine = self.system.foreign_masquerade(self.cfg, nets, full), network.own_masquerade(self.reg)
            gate = self.system.firewalld_warning(self.cfg, nets, full), ["przekazywanie włączone, " + ("maskarada załadowana, wróci po restarcie serwera" if mine else
                        f"maskaradę robi {' i '.join(found or ['Twoja zapora'])}, vpnctl nie dodaje drugiej")]
            if mine and found:
                gate[1].append(f"taką samą maskaradę robi też {' i '.join(found)}, własną usunie sudo vpnctl network apply")
        else:
            gate = self.system.outside(self.cfg, nets, full) if needed else ([], ["wyłączone i niepotrzebne, nikt nie ma dostępu do sieci za serwerem"])
        return {"gateway": gate, "routes": self.system.reachable(nets) if nets else ([], [])}

    def gateway_warnings(self):
        return [w for warn, _ in self.gateway_check().values() for w in warn]

    def network_plan(self, device=None, own=None, reset=False, fresh=None, **new):
        """Sprawdza zmianę i opisuje jej skutki. Niczego nie zmienia.

        own: ustawienia istniejącego urządzenia device, None w wartości przywraca domyślne. fresh: ustawienia urządzenia, które dopiero powstanie.
        """
        old, cfg = self.cfg, copy.copy(self.cfg)
        if reset:
            new = {"traffic": "split", "dns": (), "domain": "", "nat": ""}
        for k, v in new.items():
            setattr(cfg, k, v)
        devs, was = self.reg.devices(), network.own(self.reg)
        mine = {} if reset else {k: dict(v) for k, v in was.items()}
        one = None
        if device:
            d = self.reg.device(device)
            one = {k: v for k, v in (mine.get(d["id"], {}) | own).items() if v is not None}
            mine[d["id"]] = one
        elif fresh is not None:
            one = fresh
        every = [cfg] + [network.effective(cfg, mine.get(d["id"], {})) for d in devs] + ([network.effective(cfg, one)] if one is not None else [])
        needed = any(map(network.needs_gateway, every))
        asked = {k for k, v in (own or fresh or {}).items() if v is not None} | set(new)
        if not cfg.nat and not reset and needed and {"traffic", "dns", "routes"} & asked:
            cfg.nat = "on"
        try:
            for c in every:
                check_network(c)
        except ValueError as e:
            raise VpnctlError(f"Nieprawidłowe ustawienie: {e}.", 2)
        if cfg.nat == "on":
            self.system.check(network.ruleset(cfg, devs, mine))
        try:
            live = {s["cn"] for s in self.sessions.list()}
        except VpnctlError:
            live = set()
        restart = cfg.routes != old.routes
        hit = live if restart else {d["cn"] for d in devs if d["cn"] in live and d["ip"] and policy.ccd_text(cfg, self.reg, d, mine.get(d["id"], {})) != policy.ccd_text(old, self.reg, d, was.get(d["id"], {}))}
        note = []
        if (cfg.nat == "on") != (old.nat == "on"):
            note.append("Serwer zacznie przekazywać pakiety klientów i robić NAT. Reguły są w osobnej tablicy nftables vpnctl, inne zostają bez zmian." if cfg.nat == "on" else
                        "Serwer przestanie przekazywać ruch klientów VPN, robić NAT i pilnować, dokąd które urządzenie ma dostęp.")
        soon = [{"id": None, "ip": "nowy", "status": "active", "user_status": "active"}] if fresh is not None else []
        there = network.targets(cfg, devs + soon, mine | {None: one or {}})[1:]
        if cfg.nat == "on" and old.nat != "on" and (found := self.system.foreign_masquerade(cfg, *there)):
            note.append(f"Maskarada dla klientów VPN już działa ({' i '.join(found)}), więc vpnctl nie doda drugiej. Sprawdź, czy ta reguła wraca po restarcie serwera.")
        if cfg.nat != "on" and needed and not reset:
            note.append("NAT w vpnctl jest wyłączony: przekazywanie pakietów, NAT i blokady, także dla pojedynczych urządzeń, musisz ustawić samodzielnie.")
        if cfg.nat == "on":
            note += [f"{d} Potrzebne polecenie: {' ; '.join(c)}" for d, c in self.system.blockers(network.tun(cfg))]
            note += self.system.firewalld_warning(cfg, *there)
        shown = network.effective(cfg, one) if one is not None else cfg
        if any(c.traffic == "full" and not c.dns for c in ([shown] if one is not None else every)):
            note.append("Bez własnego DNS klient w trybie full użyje swojego dotychczasowego, więc zapytania mogą omijać VPN.")
        if one is not None and not network.needs_gateway(shown):
            note.append("To urządzenie nie ma żadnej sieci: połączy się, ale dotrze tylko do samego serwera VPN.")
        if (x := network.home_conflicts(shown.routes)) and "routes" in asked:
            note.append(f"Sieć {', '.join(x)} jest częsta w domach. Klient z taką samą siecią w domu może nie dotrzeć do firmowej.")
        kept = [d["cn"] for d in devs if set(was.get(d["id"], {})) & set(new)]
        if kept:
            note.append(f"Własne ustawienia {'stracą' if reset else 'zachowają'}: {', '.join(kept[:10])}{f' i {len(kept) - 10} innych' if len(kept) > 10 else ''}.")
        if hit:
            note.append(f"Połączone urządzenia ({len(hit)}) rozłączą się i same połączą ponownie.")
        return cfg, note

    def network_set(self, device=None, own=None, reset=False, **new):
        """Zapisuje ustawienia, a potem doprowadza system do zgodności z nimi. Po przerwaniu to samo robi recover."""
        with self.lock():
            cfg, _ = self.network_plan(device, own, reset, **new)
            with self._op("network", device or "settings") as op:
                with self.reg.tx():
                    if device:
                        self._save_own(self.reg.device(device)["id"], own)
                    if reset:
                        for i in network.own(self.reg):
                            self._save_own(i, dict.fromkeys(network.OWN))
                text = {"traffic": cfg.traffic if cfg.traffic != "split" else None, "domain": cfg.domain or None, "nat": cfg.nat or None,
                        "dns": network.text(cfg.dns) or None, "routes": network.text(cfg.routes)}
                if not device or cfg.nat != self.cfg.nat:
                    set_options(self.paths.config, "network", text)
                for k in self.NETWORK:
                    setattr(self.cfg, k, getattr(cfg, k))
                self.step("saved")
                partial = []
                n = self._converge(partial)
                details = {f"device_{k}": "default" if v is None else network.text(v) for k, v in own.items()} if device else {k: v or "" for k, v in text.items()}
                self._done(op, "network", device or "settings", partial, **details)
        return (self.device_network(device) if device else self.network_show()) | {"reconnected": n}

    def device_network(self, cn):
        d = self.reg.device(cn)
        return {"cn": cn, "ip": d["ip"], **network.describe(self.cfg, network.own(self.reg).get(d["id"], {})), "enforced": self.cfg.nat == "on", "problems": self.gateway_problems(), "warnings": self.gateway_warnings()}

    def network_apply(self):
        """Ustawienia z pliku konfiguracyjnego, także po ręcznej zmianie albo aktualizacji programu."""
        with self.lock(), self._op("network", "apply") as op:
            partial = []
            n = self._converge(partial)
            self._done(op, "network", "apply", partial)
        return self.network_show() | {"reconnected": n}

    def _gateway(self):
        if self.cfg.nat == "on":
            if not self.reg.one("SELECT 1 FROM meta WHERE key='ip_forward_before'"):
                self.reg.db.execute("INSERT INTO meta VALUES('ip_forward_before',?)", (self.system.forwarding(),))
            if (found := self._foreign_masquerade()) is not None:  # gdy nie da się ustalić, zostaje poprzednia decyzja
                self.reg.db.execute("DELETE FROM meta WHERE key='masquerade'")
                if found:
                    self.reg.db.execute("INSERT INTO meta VALUES('masquerade','foreign')")
            self.step("forward-noted")
            self.system.enable(self._ruleset())
        elif r := self.reg.one("SELECT value FROM meta WHERE key='ip_forward_before'"):
            self.system.disable(r["value"] == "0")
            self.step("gateway-off")
            self.reg.db.execute("DELETE FROM meta WHERE key IN ('ip_forward_before','masquerade')")

    def _converge(self, partial):
        """Reguły przed dostępem: bramę włączamy przed zmianą plików klientów, a wyłączamy po niej."""
        if self.cfg.nat == "on":
            self._gateway()
            self.step("gateway")
        changed = set()
        for d in self.reg.devices():
            f, want = self.paths.ccd / d["cn"], d["ip"] and policy.ccd_text(self.cfg, self.reg, d)
            if want and f.exists() and f.read_text() != want:
                policy.put_ccd(self.paths, self.cfg, self.reg, d)
                changed.add(d["cn"])
                self.step("ccd")
        if self.cfg.nat != "on":
            self._gateway()
        conf, text = self.paths.root / f"etc/openvpn/server/{self.cfg.instance}.conf", profiles.server(self.cfg)
        try:
            live = {s["cn"] for s in self.sessions.list()}
        except VpnctlError:
            live = set()
        if conf.exists() and (was := conf.read_text()).startswith(profiles.MARK) and was != text:
            write_file(conf, text)
            self.step("server-conf")
            if self.system.restart_server(self.cfg.instance):
                return len(live)
        return self._kill(changed & live, False, partial) if changed & live else 0

    def clean_exports(self, everything=False):
        removed = []
        limit = time.time() - self.cfg.ttl_minutes * 60
        for f in self.paths.export.glob("*") if self.paths.export.exists() else ():
            if everything or f.lstat().st_mtime < limit:
                remove_file(f)
                removed.append(f.name)
        with self.lock():
            self._sweep()
            for f in self.paths.pending.glob("*.totp"):  # niepotwierdzony przez 7 dni: trzeba wydać nowy
                if f.stat().st_mtime < time.time() - 7 * 86400:
                    remove_file(f)
        return {"removed": removed}

    def _sweep(self):
        """Pliki tymczasowe i robocze po przerwanym procesie. Pod blokadą nikt ich nie używa."""
        p = self.paths
        for d in (p.ccd, p.certs, p.private, p.policy, p.policy / "devices", p.policy / "users", p.secrets / "passwords", p.secrets / "totp",
                  p.export, p.pending, p.config.parent):
            for f in d.glob(".vpnctl-*") if d.exists() else ():
                remove_file(f)
        for w in p.work.glob("*") if p.work.exists() else ():
            shutil.rmtree(w)
        alive = {q["name"] for q in self.reg.all("SELECT name FROM ca_requests WHERE state='waiting'")}
        for f in p.pending.glob("*.key"):
            if f.stem not in alive:
                remove_file(f)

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
            if o["kind"] == "add" and d and d["status"] == "pending" and not d["sha256"]:
                self._rollback_add(d["id"], data.get("new_user", False))
            elif o["kind"] in ("rekey", "auth-set", "renew") and d:
                self.reg.db.execute("UPDATE ca_requests SET state='cancelled' WHERE operation=?", (op_id,))
                self._sweep()
                u = self.reg.user(d["login"])
                policy.put_user(self.paths, u, u["status"] == "active")
                nxt = f"vpnctl {'renew' if o['kind'] == 'renew' else 'rekey'} {d['cn']}"
                if not d["sha256"]:
                    policy.deny_device(self.paths, d["cn"])
                    self._kill({d["cn"]}, True, partial)
            elif o["kind"] == "server-request":
                self.reg.db.execute("UPDATE ca_requests SET state='cancelled' WHERE operation=?", (op_id,))
                nxt = "vpnctl ca renew-server"
            elif o["kind"] == "network":
                self._converge(partial)
            elif o["kind"] == "ca-import":
                if data.get("kill"):
                    self._kill(set(data["kill"]), True, partial)
                nxt = "vpnctl ca sign" if self.ca.kind == "local" else "vpnctl ca import tego samego pliku"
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
            self._rules(partial)
            if partial:
                self.reg.finish(op_id, "failed", error=" ".join(partial)[:300])
                raise VpnctlError(" ".join(partial), 6, operation=op_id)
            self.reg.finish(op_id, "recovered")
            self.reg.audit("recover", o["target"], "ok", op_id)
        return {"operation": op_id, "status": "recovered", "next": nxt}


def pki_summary(paths):
    c = pki.inspect_crl((paths.certs / "crl.pem").read_bytes(), paths.certs / "ca.crt")
    return {"crl_number": c["number"], "crl_last_update": c["last_update"], "crl_next_update": c["next_update"], "revoked": len(c["revoked"])}
