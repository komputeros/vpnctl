"""I1 i I2 offline: rejestr, adresy, walidacja, operacje i przerwania. Bez roota, w katalogu tymczasowym."""
import ipaddress
import json
import re
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "runtime")]
import vpnctl_authd as authd  # noqa: E402
from vpnctl import VpnctlError, audit, ca, cli, config, credentials, monitor, network, pki, policy, profiles, registry, sessions, setup  # noqa: E402
from vpnctl.operations import Operations  # noqa: E402

PW = "poprawne-hasło-1"
HASH = credentials.hash_password(PW, n=2 ** 14, p=1)
SECRET = credentials.new_totp_secret()
CREDS = {"password_hash": HASH, "totp": (SECRET, 1)}
CAPW = "hasło-urzędu-testowe"
ca.ITERATIONS = 1000  # testy nie mierzą kosztu hasła


class Crash(BaseException):
    """Udaje nagłe zabicie procesu: omija wszystkie except Exception."""


class FakeSessions:
    def __init__(self):
        self.live, self.down, self.calls = [], False, []

    def list(self):
        return self.live

    def kill(self, cns, halt, wait=8):
        if self.down:
            raise VpnctlError("Socket zarządzania OpenVPN jest niedostępny.", 5)
        self.calls.append((set(cns), halt))
        n = len([s for s in self.live if s["cn"] in cns])
        self.live = [s for s in self.live if s["cn"] not in cns]
        return n


class Base(unittest.TestCase):
    KIND = "local"

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.p = config.Paths(self.root)
        self.cfg = config.load(None)
        self.cfg.remote = "vpn.example.test"
        self.cfg.ca, self.s, self.at = self.KIND, FakeSessions(), None
        self.ca = ca.LocalCA(self.p.ca) if self.KIND == "local" else ca.SeparateCA()
        setup.init(self.cfg, self.p)
        self.reg = self.open()
        self.o = Operations(self.cfg, self.p, self.reg, self.ca, self.s, self.step)
        self.ready = setup.bootstrap(self.o, CAPW)
        self.auth = authd.Authenticator(self.p.policy, self.p.ccd, self.p.secrets, self.p.certs / "crl.pem", pam=lambda s, u, c: c == "123456", clock=lambda: 0)

    def open(self):
        r = registry.Registry(self.p.db, "tester")
        self.addCleanup(r.db.close)
        return r

    def step(self, name):
        if name == self.at:
            self.at = None
            raise Crash(name)

    def add(self, login="robert", dev="laptop", mode="cert", **kw):
        need = self.o.missing_factors(login, mode)
        return self.o.add(login, dev, mode, creds={k: v for k, v, n in (("password_hash", HASH, need[0]), ("totp", (SECRET, 1), need[1])) if n}, **kw)

    def allowed(self, cn, sha=None, user="", pw=""):
        """Decyzja prawdziwego authd na plikach wygenerowanych przez vpnctl."""
        if sha is None:
            r = self.reg.one("SELECT sha256 FROM certificates c JOIN devices d ON d.id=c.device_id WHERE d.cn=? ORDER BY c.id DESC", cn)
            sha = r["sha256"] if r else "0" * 64
        try:
            self.auth.decide({"common_name": cn, "tls_digest_sha256_0": sha, "username": user, "password": pw})
            return True
        except authd.Deny as e:
            return e.args[0]

    def fails(self, code, fn, *a, **kw):
        with self.assertRaises(VpnctlError) as c:
            fn(*a, **kw)
        self.assertEqual(c.exception.code, code, c.exception)
        return c.exception

    def findings(self):
        return sorted({f["code"] for f in audit.check(self.cfg, self.p, self.reg, self.ca, self.o.system)})


class Data(Base):
    def test_identifiers(self):
        for bad in ("", "Robert", "ółw", "a/b", "../x", "-x", "1a", "a b", "a\n", "default", "a..b", "a.", "x" * 33, "a\x00"):
            self.fails(2, self.o.plan_add, bad, "laptop", "cert", "auto", None)
        for bad in ("", "DEFAULT", "default", "a/b", "..", "-x", "a.b", "x" * 25, "a\n"):
            self.fails(2, self.o.plan_add, "robert", bad, "cert", "auto", None)

    def test_cn_collision(self):
        self.reg.insert("users", login="a_b", status="active", created="", updated="")
        self.add("ab", "c-d")
        self.fails(3, self.add, "ab", "c-d")

    def test_addresses(self):
        self.assertEqual(self.add()["ip"], "10.203.47.10")
        self.assertEqual(self.add(dev="b", ip="10.203.47.12")["ip"], "10.203.47.12")
        self.cfg.exclude = frozenset({ipaddress.IPv4Address("10.203.47.11")})
        self.assertEqual(self.add(dev="c")["ip"], "10.203.47.13")
        for ip, code in (("10.203.47.12", 3), ("10.203.47.11", 2), ("10.203.47.1", 2), ("10.203.47.0", 2), ("10.203.47.255", 2), ("10.0.0.5", 2), ("x", 2), ("010.203.47.20", 2)):
            self.fails(code, self.add, dev="z", ip=ip)
        (self.p.ccd / "obcy").write_text("ifconfig-push 10.203.47.14 255.255.255.0\n")
        self.fails(3, self.add, dev="z", ip="10.203.47.14")
        self.assertEqual(self.add(dev="d")["ip"], "10.203.47.15")

    def test_pool_full(self):
        self.cfg.pool = (ipaddress.IPv4Address("10.203.47.10"),) * 2
        self.add()
        self.fails(3, self.add, dev="b")
        self.assertEqual(len(self.ca.load()["issued"]), 2)  # serwer i jedno urządzenie, nic osieroconego

    def test_parallel_same_ip(self):
        res = []

        def one(n):
            o = Operations(self.cfg, self.p, registry.Registry(self.p.db, "t"), self.ca, self.s)
            try:
                res.append(o.add(f"u{n}", "x", "cert", "10.203.47.50")["ip"])
            except VpnctlError as e:
                res.append(e.code)
            o.reg.db.close()
        ts = [threading.Thread(target=one, args=(i,)) for i in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sorted(map(str, res)), ["10.203.47.50", "3", "3", "3"])
        self.assertEqual(len(self.reg.devices()), 1)

    def test_constraints(self):
        self.add()
        with self.assertRaises(sqlite3.IntegrityError):
            self.reg.db.execute("UPDATE devices SET mode='none'")
        with self.assertRaises(sqlite3.IntegrityError):
            self.reg.insert("devices", user_id=99, name="x", cn="x", mode="cert", status="active", created="", updated="")

    def test_migration_rollback(self):
        with self.assertRaises(sqlite3.Error):
            self.reg.migrate(2, [None, None, "CREATE TABLE nowa(x); INSERT INTO nie_ma VALUES(1)"])
        self.assertEqual(self.reg.db.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assertIsNone(self.reg.one("SELECT 1 FROM sqlite_master WHERE name='nowa'"))

    def test_locked_database(self):
        other = sqlite3.connect(self.p.db, isolation_level=None)
        self.addCleanup(other.close)
        other.execute("BEGIN IMMEDIATE")
        reg = registry.Registry(self.p.db, "t", timeout=0.1)
        self.addCleanup(reg.db.close)
        with self.assertRaises(VpnctlError) as c, reg.tx():
            pass
        self.assertEqual(c.exception.code, 3)

    def test_symlink_not_followed(self):
        victim = self.root / "cel"
        victim.write_text("nietknięty")
        (self.p.ccd / "robert-laptop").symlink_to(victim)
        self.add()
        self.assertEqual(victim.read_text(), "nietknięty")
        self.assertFalse((self.p.ccd / "robert-laptop").is_symlink())

    def test_config(self):
        f = self.root / "c.conf"
        for body in ("[auth]\ntoken_lifetime=4m", "[auth]\ntoken_lifetime=169h", "[auth]\ntoken_lifetime=0", "[server]\nremote=a b", "[network]\npool_start=1.2.3.4", "[x]\ny=1", "[server]\nport=0"):
            f.write_text(body)
            self.fails(2, config.load, f)

    def test_modes(self):
        self.assertEqual(self.p.db.stat().st_mode & 0o777, 0o600)
        r = self.add()
        self.assertEqual(os.stat(r["profile"]).st_mode & 0o777, 0o600)
        self.assertEqual(self.p.policy.joinpath("devices/robert-laptop.json").stat().st_mode & 0o777, 0o640)


class Life(Base):
    def test_four_modes_against_authd(self):
        code = "123456"
        for m, u, pw in (("cert", "", ""), ("cert-pass", "robert", PW), ("cert-totp", "robert", code)):
            self.add(dev=m, mode=m)
            self.assertIs(self.allowed(f"robert-{m}", user=u, pw=pw), True, m)
            self.assertIsNot(self.allowed(f"robert-{m}", user="robert", pw="zle"), True)
        self.assertEqual(self.findings(), [])

    def test_no_default_mode_and_dry_run(self):
        self.fails(2, self.o.plan_add, "robert", "laptop", None, "auto", None)
        self.o.plan_add("robert", "laptop", "cert", "auto", None)
        self.assertEqual((self.reg.devices(), len(self.ca.load()["issued"]), list(self.p.export.iterdir())), ([], 1, []))

    def test_missing_factor_rolls_back(self):
        self.fails(2, self.o.add, "robert", "laptop", "cert-pass-totp", creds={"password_hash": HASH})
        self.assertEqual(self.reg.all("SELECT * FROM users"), [])
        self.assertEqual(list((self.p.secrets / "passwords").iterdir()), [])
        self.assertEqual(self.findings(), [])

    def test_existing_factor_kept(self):
        self.add(mode="cert-pass")
        before = credentials.password_path(self.p, 1).read_text()
        self.assertEqual(self.o.missing_factors("robert", "cert-pass-totp"), (False, True))
        self.fails(3, self.o.add, "robert", "b", "cert-pass", creds={"password_hash": "inne"})
        self.add(dev="c", mode="cert-pass-totp")
        self.assertEqual(credentials.password_path(self.p, 1).read_text(), before)

    def test_disable_enable_independent(self):
        self.add(), self.add(dev="b")
        self.o.device_disable("robert-b")
        self.assertEqual(self.allowed("robert-b"), "device_disabled")
        self.o.user_disable("robert")
        self.assertEqual(self.allowed("robert-laptop"), "user_disabled")
        self.fails(3, self.add, dev="c")
        self.assertEqual(self.o.user_enable("robert")["disabled_devices"], ["robert-b"])
        self.assertIs(self.allowed("robert-laptop"), True)
        self.assertEqual(self.allowed("robert-b"), "device_disabled")
        self.o.device_enable("robert-b")
        self.assertIs(self.allowed("robert-b"), True)
        self.assertEqual(self.findings(), [])

    def test_socket_down_keeps_block(self):
        self.add()
        self.s.down = True
        e = self.fails(6, self.o.device_disable, "robert-laptop")
        self.assertEqual(self.allowed("robert-laptop"), "device_disabled")
        self.assertEqual(self.findings(), ["operation_incomplete"])
        self.fails(6, self.o.recover, e.data["operation"])
        self.s.down = False
        self.o.recover(e.data["operation"])
        self.assertEqual(self.findings(), [])

    def test_remove_and_address_history(self):
        a = self.add()
        sha = self.reg.device("robert-laptop")["sha256"]
        self.o.device_remove("robert-laptop")
        self.assertEqual(self.allowed("robert-laptop", sha), "device_unknown")
        self.assertIn(pki.norm(a["serial"]), pki.inspect_crl((self.p.certs / "crl.pem").read_bytes(), self.p.certs / "ca.crt")["revoked"])
        self.assertFalse(Path(a["profile"]).exists())
        self.assertNotEqual(self.add()["ip"], a["ip"])
        self.assertEqual(self.allowed("robert-laptop", sha), "certificate_not_approved")
        self.fails(3, self.add, dev="c", ip=a["ip"])
        self.fails(3, self.o.ip_release, "10.203.47.11")
        self.assertEqual(self.o.ip_release(a["ip"])["previous_cn"], "robert-laptop")
        self.assertEqual(self.reg.one("SELECT released_by FROM ip_reservations WHERE state='released'")["released_by"], "tester")
        self.assertEqual(self.add(dev="c", ip=a["ip"])["ip"], a["ip"])
        self.assertEqual(self.findings(), [])

    def test_without_ca_password(self):
        a = self.add()
        self.ca.password = None
        self.assertEqual(self.o.device_remove("robert-laptop")["revocation"], "pending")
        self.assertIsNot(self.allowed("robert-laptop"), True)
        self.assertEqual(self.findings(), [])
        self.fails(3, self.o.ip_release, a["ip"])
        self.assertEqual(self.add(dev="b")["status"], "waiting")
        self.assertEqual(self.allowed("robert-b", "0" * 64), "device_unknown")
        self.fails(4, self.o.ca_sign)
        self.fails(2, self.ca.unlock, "złe-hasło-urzędu")
        self.ca.unlock(CAPW)
        self.assertEqual([x["cn"] for x in self.o.ca_sign()["issued"]], ["robert-b"])
        self.assertIs(self.allowed("robert-b"), True)
        self.assertEqual(self.findings(), [])
        self.o.ip_release(a["ip"])

    def test_lost_and_renew(self):
        self.add()
        old = self.reg.device("robert-laptop")
        r = self.o.renew("robert-laptop")
        new = self.reg.device("robert-laptop")
        self.assertEqual((r["ip"], new["ip"], Path(r["profile"]).suffix), (old["ip"], old["ip"], ".crt"))
        self.assertEqual(self.allowed("robert-laptop", old["sha256"]), "certificate_not_approved")
        self.assertIs(self.allowed("robert-laptop"), True)
        pub = lambda pem: pki.run(["openssl", "x509", "-noout", "-pubkey"], pem)
        first, second = [c["cert"].encode() for c in self.ca.load()["issued"].values() if c["cn"] == "robert-laptop"]
        self.assertEqual(pub(first), pub(second))
        self.ca.password = None
        self.assertEqual(self.o.rekey("robert-laptop", lost=True)["status"], "waiting")
        self.assertIsNot(self.allowed("robert-laptop", new["sha256"]), True)
        self.ca.unlock(CAPW)
        self.o.ca_sign()
        self.assertIs(self.allowed("robert-laptop"), True)
        self.assertEqual(len(pki.inspect_crl((self.p.certs / "crl.pem").read_bytes(), self.p.certs / "ca.crt")["revoked"]), 2)
        self.assertEqual(self.findings(), [])

    def test_remote_totp(self):
        secret, fmt, body = credentials.totp_file("robert", "txt")
        need = self.o.missing_factors("robert", "cert-totp")
        self.assertEqual(need, (False, True))
        self.o.add("robert", "tel", "cert-totp", creds={"totp_file": (secret, fmt, body)})
        f = self.p.export / "robert-totp.txt"
        self.assertEqual((f.read_bytes(), f.stat().st_mode & 0o777, self.findings()), (body, 0o600, []))
        self.assertEqual(self.allowed("robert-tel", user="robert", pw="123456"), "totp_unavailable")
        self.assertEqual(self.o.missing_factors("robert", "cert-totp"), (False, False))
        self.fails(2, self.o.mfa_confirm, "robert", "000000" if credentials.confirm_totp(secret, "000000") is None else "111111")
        self.assertEqual(self.allowed("robert-tel", user="robert", pw="123456"), "totp_unavailable")
        self.o.mfa_confirm("robert", credentials.totp(secret, int(time.time()) // 30 - 3))
        self.assertIs(self.allowed("robert-tel", user="robert", pw="123456"), True)
        self.assertFalse(f.exists() or credentials.pending_path(self.p, 1).exists())
        self.assertNotIn(secret, "\n".join(self.reg.db.iterdump()))
        self.fails(3, self.o.mfa_offer, "robert", secret, fmt, body)
        self.o.mfa_drop("robert")
        self.o.mfa_offer("robert", secret, fmt, body)
        self.o.user_remove("robert")
        self.assertEqual((list(self.p.pending.iterdir()), f.exists()), ([], False))
        self.o.add("ewa", "tel", "cert-totp", creds={"totp_file": (secret, fmt, body)})
        waiting = next(self.p.pending.glob("*.totp"))
        self.o.clean_exports()
        self.assertTrue(waiting.exists())
        os.utime(waiting, (time.time() - 8 * 86400,) * 2)
        self.o.clean_exports()
        self.assertFalse(waiting.exists())
        self.assertNotEqual(self.findings(), [])

    def test_monitor(self):
        self.add()
        look = lambda **kw: monitor.collect(self.cfg, self.p, self.reg, self.ca, **{"active": lambda u: True, "failed": lambda u: False, "errors": dict} | kw)
        d = look()
        self.assertEqual((d["ok"], d["counts"]["devices"], d["crl_days_remaining"]), (True, 1, 179), d)
        for left, level in ((29, "warning"), (6, "critical"), (-1, "critical")):
            with unittest.mock.patch("vpnctl.monitor.pki.inspect_crl", return_value={"next_update": time.strftime(monitor.FMT, time.gmtime(time.time() + left * 86400 + 60))}):
                self.assertEqual([(p["code"], p["level"]) for p in look()["problems"]], [("crl_expiring", level)])
        self.assertEqual([p["code"] for p in look(active=lambda u: False, failed=lambda u: True)["problems"]], ["service_down"] * 2 + ["service_failed"] * 2)
        self.reg.db.execute("UPDATE certificates SET not_after=? WHERE state='active'", (time.strftime(monitor.FMT, time.gmtime(time.time() + 86400)),))
        self.assertEqual([p["code"] for p in look()["problems"]], ["client_expiring"])
        self.assertIn("Brak wyniku", monitor.warnings(self.p)[0])
        monitor.publish(self.p, look())
        self.assertIn("robert-laptop", monitor.warnings(self.p)[0])
        monitor.publish(self.p, look() | {"generated_at": "2020-01-01T00:00:00Z"})
        self.assertIn("nie działa", monitor.warnings(self.p)[0])

    def test_rekey(self):
        a = self.add()
        old = self.reg.device("robert-laptop")["sha256"]
        b = self.o.rekey("robert-laptop")
        self.assertEqual((a["cn"], a["ip"]), (b["cn"], b["ip"]))
        self.assertEqual(self.allowed("robert-laptop", old), "certificate_not_approved")
        self.assertIs(self.allowed("robert-laptop"), True)
        self.assertEqual(self.reg.one("SELECT COUNT(*) n FROM certificates WHERE state='active'")["n"], 1)
        self.assertEqual(self.findings(), [])

    def test_rekey_keeps_block(self):
        self.add()
        self.o.device_disable("robert-laptop")
        self.o.rekey("robert-laptop")
        self.assertEqual(self.allowed("robert-laptop"), "device_disabled")

    def test_auth_set(self):
        self.add()
        self.o.rekey("robert-laptop", mode="cert-pass", creds={"password_hash": HASH})
        self.assertEqual(self.allowed("robert-laptop"), "credentials_missing")
        self.assertIs(self.allowed("robert-laptop", user="robert", pw=PW), True)

    def test_password_and_mfa_reset(self):
        self.add(mode="cert-pass"), self.add(dev="tel", mode="cert-totp"), self.add(dev="probe")
        self.o.set_password("robert", credentials.hash_password("zupełnie-nowe-1", n=2 ** 14, p=1))
        self.assertEqual(self.s.calls[-1], ({"robert-laptop"}, False))
        self.assertEqual(self.allowed("robert-laptop", user="robert", pw=PW), "password_wrong")
        self.o.mfa_drop("robert")
        self.assertEqual(self.s.calls[-1], ({"robert-tel"}, False))
        self.assertEqual(self.allowed("robert-tel", user="robert", pw="123456"), "totp_unavailable")
        self.assertEqual(self.reg.device("robert-tel")["mode"], "cert-totp")
        self.fails(3, self.o.device_enable, "robert-tel")
        self.o.mfa_store("robert", SECRET, 5)
        self.assertIn('DISALLOW_REUSE 5\n', credentials.totp_path(self.p, 1).read_text())
        self.assertEqual(self.findings(), [])

    def test_user_remove(self):
        self.add(mode="cert-pass"), self.add(dev="b", mode="cert-totp")
        self.o.user_remove("robert")
        self.assertEqual([list((self.p.secrets / x).iterdir()) for x in ("passwords", "totp")], [[], []])
        self.assertEqual(self.reg.devices(), [])
        self.assertEqual(self.findings(), [])

    def test_token_setting(self):
        f = self.p.config
        f.write_text("# moja notatka\n" + f.read_text())
        self.o.set_token_lifetime("90m")
        self.assertIn("# moja notatka", f.read_text())
        self.assertEqual(config.load(f).token_seconds, 5400)
        self.assertEqual(self.auth.token_lifetime(), 5400)
        for bad in ("4m", "169h", "8", "-8h", "h", "8h; rm", "0h"):
            self.fails(2, self.o.set_token_lifetime, bad)
        self.assertEqual(self.auth.token_lifetime(), 5400)
        self.assertEqual(self.findings(), [])

    def test_audit_detects(self):
        self.add(), self.add(dev="b")
        (self.p.ccd / "robert-laptop").unlink()
        (self.p.ccd / "DEFAULT").write_text("ifconfig-push 10.203.47.99 255.255.255.0\n")
        (self.p.ccd / "obcy").write_text("ifconfig-push 10.203.47.11 255.255.255.0\n")
        f = policy.device_path(self.p, "robert-b")
        f.write_text(f.read_text().replace('"cert"', '"cert-pass"'))
        self.assertEqual(self.findings(), ["ccd_default", "ccd_missing", "ccd_unknown", "ip_conflict", "policy_mismatch"])
        self.assertEqual(self.allowed("robert-laptop"), "ccd_invalid")

    def test_file_of_parallel_command(self):
        """Plik roboczy innego polecenia nie przeszkadza w dodawaniu ani w audycie. Stara resztka po awarii jest widoczna."""
        tmp = self.p.ccd / ".vpnctl-abc"
        tmp.symlink_to(self.p.ccd / "znikl")  # jest na liście, a przy czytaniu już go nie ma
        self.add()
        self.assertEqual(self.findings(), [])
        tmp.unlink()
        tmp.write_bytes(b"\xff")
        self.add("ewa", "tel")
        self.assertEqual(self.findings(), [])
        tmp.write_text("")
        os.utime(tmp, (0, 0))
        self.assertEqual(self.findings(), ["ccd_unknown"])

    def test_exports_expire(self):
        a = self.add()
        self.assertEqual(self.o.clean_exports()["removed"], [])
        os.utime(a["profile"], (1, 1))
        self.assertEqual(self.o.clean_exports()["removed"], ["robert-laptop.ovpn"])

    def test_secrets_not_recorded(self):
        self.add(mode="cert-pass-totp")
        dump = "\n".join(self.reg.db.iterdump())
        for s in (PW, HASH, SECRET, CAPW, "PRIVATE KEY"):
            self.assertNotIn(s, dump)
        profile = (self.p.export / "robert-laptop.ovpn").read_text()
        for s in (PW, HASH, SECRET, CAPW, (self.ca.d / "ca.key").read_text(), (self.p.private / "tc2-server.key").read_text()):
            self.assertNotIn(s, profile)

    def test_profile_validation(self):
        self.add()
        text = (self.p.export / "robert-laptop.ovpn").read_text()
        for bad in (text + "up /bin/sh\n", text + "<ca>\n</ca>\n", text.replace("remote-cert-tls server\n", ""), text + "auth-user-pass\n"):
            self.fails(5, profiles.validate, bad, "cert")


class Routes(unittest.TestCase):
    def test_push(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "c"
            f.write_text("[ca]\nmode = local\n[network]\nroutes = 192.168.1.0/24, 172.16.0.0/16\n")
            s = profiles.server(config.load(f))
            self.assertIn('push "route 192.168.1.0 255.255.255.0"\npush "route 172.16.0.0 255.255.0.0"\n', s)
            for bad in ("192.168.1.5/24", "10.203.0.0/16", "x"):
                f.write_text(f"[ca]\nmode = local\n[network]\nroutes = {bad}\n")
                with self.assertRaises(VpnctlError):
                    config.load(f)
        self.assertNotIn("push", profiles.server(config.load(None)))


class FakeSystem(network.System):
    """Pliki i ustawienie przekazywania w katalogu testu, bez nft i systemd."""

    def __init__(self, paths):
        super().__init__(paths)
        self.forward.parent.mkdir(parents=True)
        self.forward.write_text("0\n")
        self.table, self.foreign, self.broken = None, {}, False
        self.routes = {"default": {"gateway": "10.0.0.1", "dev": "eth0"}}  # adres: odpowiedź ip route get, brak oznacza brak trasy

    LAN = {"dev": "eth1", "prefsrc": "10.20.0.2"}

    def run(self, *a, data=None, ok=False):
        if self.broken and a[0] == "nft" and "-f" in a:
            raise VpnctlError("nft: błąd", 5)
        if a[0] == "ip":
            r = self.routes.get(a[-1])
            return subprocess.CompletedProcess(a, 0 if r else 2, json.dumps([r]) if r else "", "")
        if a[:2] == ("systemctl", "restart") or a[:2] == ("nft", "-f"):
            self.table = self.nft.read_text()
            self.forward.write_text("1\n")
        elif a[:2] == ("nft", "delete"):
            self.table = None
        code = 1 if "table" in a and not self.table or a[:2] == ("systemctl", "is-active") and not (a[-1] == network.UNIT and self.table) else 0
        return subprocess.CompletedProcess(a, code, self.table if "table" in a else json.dumps(self.foreign), "")

    def forward_configured(self):
        return False


class Network(Base):
    def setUp(self):
        super().setUp()
        self.o.system = self.sys = FakeSystem(self.p)
        self.conf = self.root / "etc/openvpn/server/vpnctl.conf"
        self.conf.parent.mkdir(parents=True)
        self.conf.write_text(profiles.server(self.cfg))
        self.add()
        self.add("ewa", "tel")

    def ccd(self, cn="robert-laptop"):
        return (self.p.ccd / cn).read_text()

    def net(self, *x):
        return tuple(ipaddress.ip_network(i) if "/" in i else ipaddress.ip_address(i) for i in x)

    def test_defaults_unchanged(self):
        self.assertEqual(self.ccd(), "ifconfig-push 10.203.47.10 255.255.255.0\n")
        self.assertFalse(self.sys.nft.exists())
        for k in ("traffic", "dns", "domain", "nat"):
            self.assertNotIn(f"\n{k} =", self.p.config.read_text())

    def test_full_and_back(self):
        before = self.p.config.read_text()
        self.s.live = [{"cn": "robert-laptop"}]
        r = self.o.network_set(traffic="full", dns=self.net("10.20.0.53", "1.1.1.1"), domain="firma.lan", routes=self.net("10.20.0.0/16"))
        self.assertEqual((r["nat"], r["problems"], self.sys.forwarding(), r["reconnected"]), ("on", [], "1", 1))
        c = self.ccd()
        for x in ("dhcp-option DNS 10.20.0.53", "dhcp-option DOMAIN firma.lan", "route 1.1.1.1 255.255.255.255", "redirect-gateway def1 ipv6", "block-ipv6"):
            self.assertIn(f'push "{x}"\n', c)
        self.assertNotIn("route 10.20.0.53", c)
        self.assertIn('push "route 10.20.0.0 255.255.0.0"', self.conf.read_text())
        self.assertIs(self.allowed("robert-laptop"), True)
        self.assertEqual(self.findings(), [])
        t = self.sys.table
        self.assertLess(t.index("10.20.0.0/16"), t.index("169.254.0.0/16"))
        self.assertTrue(t.index('oifname "tun-vpnctl" reject') < t.index("ip saddr != 10.203.47.0/24 drop") < t.index("ip saddr vmap"))
        self.o.add("nowy", "tel", "cert")
        self.assertIn("redirect-gateway", self.ccd("nowy-tel"))
        self.o.network_set(routes=())
        self.o.network_set(reset=True)
        self.assertEqual((self.p.config.read_text(), self.ccd(), self.sys.table, self.sys.forwarding()), (before, "ifconfig-push 10.203.47.10 255.255.255.0\n", None, "0"))
        self.assertFalse(self.sys.nft.exists() or self.sys.sysctl.exists())

    def test_foreign_forwarding_stays(self):
        self.sys.forward.write_text("1\n")
        self.o.network_set(traffic="full")
        self.o.network_set(nat="on")
        self.o.network_set(reset=True)
        self.assertEqual(self.sys.forwarding(), "1")

    def test_device_override(self):
        self.s.live = [{"cn": "robert-laptop"}, {"cn": "ewa-tel"}]
        self.assertEqual(self.o.network_set(device="ewa-tel", own={"traffic": "full"})["reconnected"], 1)
        self.assertEqual(self.s.live, [{"cn": "robert-laptop"}])
        self.assertIn("redirect-gateway", self.ccd("ewa-tel"))
        self.assertNotIn("redirect-gateway", self.ccd())
        self.assertIn("\t\taccept\n", self.sys.table)
        self.o.device_remove("ewa-tel")
        self.assertNotIn("\t\taccept\n", self.sys.table)
        self.o.network_set(traffic="full")
        self.o.network_set(device="robert-laptop", own={"traffic": "split"})
        self.assertEqual(self.ccd(), "ifconfig-push 10.203.47.10 255.255.255.0\n")
        self.assertEqual(self.findings(), [])

    def reach(self, ip):
        """Reguły, przez które przechodzi ruch z adresu, według tablicy wczytanej do atrapy. None: adresu nie ma."""
        m = re.search(rf"{re.escape(ip)} : jump (p\d+)", self.sys.table)
        return m and re.search(rf"chain {m[1]} {{\n(.*?)\t}}", self.sys.table, re.S)[1]

    def test_three_kinds(self):
        """Jeden cały ruch, drugi sieć A, trzeci sieć B. Każdy ma w zaporze tylko swoje."""
        self.o.network_set(routes=self.net("10.20.0.0/16"), dns=self.net("10.20.0.53"))
        text = self.conf.read_text()
        self.add("jan", "pc", own={"routes": self.net("10.30.0.0/16"), "dns": self.net("10.30.0.53")})
        self.o.network_set(device="ewa-tel", own={"traffic": "full"})
        self.assertEqual(self.conf.read_text(), text)  # bez restartu serwera
        a, full, b = map(self.reach, ("10.203.47.10", "10.203.47.11", "10.203.47.12"))
        self.assertTrue("10.20.0.0/16" in a and "10.30" not in a and a.rstrip().endswith("admin-prohibited"))
        self.assertTrue("10.30.0.0/16" in b and "10.20" not in b and "\taccept\n" not in b)
        self.assertTrue(full.rstrip().endswith("\taccept") and "192.168.0.0/16" in full and "10.30.0.0/16" not in full)
        c = self.ccd("jan-pc")
        self.assertIn('push-remove "route 10.20.0.0 255.255.0.0"\npush "route 10.30.0.0 255.255.0.0"\npush "dhcp-option DNS 10.30.0.53"\n', c)
        self.assertNotIn("10.20.0.53", c)
        self.assertIs(self.allowed("jan-pc"), True)
        self.assertEqual(self.o.device_network("jan-pc")["own"], ["routes", "dns"])
        self.s.live = [{"cn": c} for c in ("robert-laptop", "ewa-tel", "jan-pc")]
        self.assertEqual(self.o.network_set(dns=self.net("10.20.0.54"))["reconnected"], 2)  # jan ma własny DNS
        self.o.network_set(device="jan-pc", own=dict.fromkeys(network.OWN))
        self.assertEqual(self.reach("10.203.47.12"), self.reach("10.203.47.10"))
        self.assertEqual((self.findings(), self.o.network_show()["devices"].keys()), ([], {"ewa-tel"}))

    def test_rules_follow_access(self):
        """Blokada, usunięcie i ponowne użycie adresu. Reguły ma tylko ten, kto ma dostęp."""
        self.o.network_set(routes=self.net("10.20.0.0/16"))
        self.o.network_set(device="robert-laptop", own={"traffic": "full"})
        ip = "10.203.47.10"
        for off, on in ((lambda: self.o.device_disable("robert-laptop"), lambda: self.o.device_enable("robert-laptop")), (lambda: self.o.user_disable("robert"), lambda: self.o.user_enable("robert")),
                        (lambda: self.o.rekey("robert-laptop", lost=True), lambda: None)):
            off()
            if on() is None:
                break
            self.assertIn("\taccept\n", self.reach(ip))
        self.o.device_disable("robert-laptop")
        self.assertIsNone(self.reach(ip))
        self.assertEqual(self.findings(), [])
        self.o.device_remove("robert-laptop")
        self.assertEqual(network.own(self.reg), {})
        self.o.ip_release(ip)
        self.add("nowy", "pc", ip=ip)
        self.assertNotIn("\taccept\n", self.reach(ip))
        self.assertEqual(self.ccd("nowy-pc"), f"ifconfig-push {ip} 255.255.255.0\n")

    def test_broken_firewall_gives_nothing(self):
        self.o.network_set(routes=self.net("10.20.0.0/16"))
        self.o.device_disable("ewa-tel")
        before, ccd = self.sys.table, self.ccd()
        self.sys.broken = True
        self.fails(5, self.o.network_set, device="robert-laptop", own={"traffic": "full"})
        self.fails(5, self.o.device_enable, "ewa-tel")
        self.assertEqual((self.sys.table, self.ccd()), (before, ccd))
        self.assertEqual(self.allowed("ewa-tel"), "device_disabled")
        self.fails(6, self.o.device_disable, "robert-laptop")  # odebranie dostępu działa mimo błędu zapory
        self.assertEqual(self.allowed("robert-laptop"), "device_disabled")
        self.assertIn("firewall", self.findings())
        self.sys.broken = False
        for o in self.reg.all("SELECT id FROM operations WHERE status='failed' ORDER BY started"):
            self.o.recover(o["id"])
        self.assertIsNone(self.reach("10.203.47.10"))
        self.assertEqual(self.findings(), [])

    def test_audit_sees_live_rules(self):
        self.o.network_set(routes=self.net("10.20.0.0/16"))
        good = self.sys.table
        self.sys.table = good.replace("10.20.0.0/16 } accept", "10.0.0.0/8 } accept")
        self.assertEqual(self.findings(), ["firewall"])
        self.sys.table = good
        self.reg.db.execute("INSERT INTO meta VALUES('traffic:999','full')")
        self.assertEqual(self.findings(), ["network_unknown"])

    def test_explicit_nat_off(self):
        self.o.network_set(nat="off")
        _, notes = self.o.network_plan(traffic="full")
        self.assertTrue(any("samodzielnie" in n for n in notes))
        self.assertEqual(self.o.network_set(traffic="full")["nat"], "off")
        self.assertIsNone(self.sys.table)

    def test_checks_without_own_nat(self):
        """nat=off: kontrola mówi o przekazywaniu, maskaradzie i trasach, ale niczego nie uznaje za błąd programu."""
        self.assertEqual(self.o.gateway_warnings(), [])
        self.assertIn("niepotrzebne", self.o.gateway_check()["gateway"][1][0])
        self.o.network_set(nat="off")
        self.sys.routes["10.20.0.1"] = self.sys.LAN
        r = self.o.network_set(routes=self.net("10.20.0.0/16"))
        self.assertEqual((r["problems"], len(r["warnings"])), ([], 1))
        self.assertIn("przekazywanie pakietów na serwerze jest wyłączone", r["warnings"][0])
        self.sys.forward.write_text("1\n")
        self.assertEqual(self.o.gateway_warnings(), [])
        self.assertIn("nie widać maskarady", self.o.gateway_check()["gateway"][1][1])
        self.sys.foreign = self.nat_rule("10.203.47.0/24")
        self.assertIn("robi tablica nat, łańcuch POSTROUTING", self.o.gateway_check()["gateway"][1][1])

    @staticmethod
    def nat_rule(src, dev="eth1"):
        a, n = src.split("/")
        return {"nftables": [{"chain": {"family": "ip", "table": "nat", "name": "POSTROUTING", "type": "nat", "hook": "postrouting", "policy": "accept"}},
                             {"rule": {"family": "ip", "table": "nat", "chain": "POSTROUTING", "expr": [
                                 {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": a, "len": int(n)}}}},
                                 {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": dev}}, {"counter": {"packets": 0, "bytes": 0}},
                                 {"xt": {"type": "target", "name": "MASQUERADE"}}]}}]}

    def test_no_second_masquerade(self):
        """Cudza maskarada dla VPN: nie dodajemy drugiej. Cudza dla innych adresów albo innego interfejsu się nie liczy."""
        self.sys.routes["10.20.0.1"] = self.sys.LAN
        net = {"routes": self.net("10.20.0.0/16")}
        for rule in (self.nat_rule("172.17.0.0/16"), self.nat_rule("10.203.47.0/24", "eth0"), self.nat_rule("10.203.47.0/25")):
            self.sys.foreign = rule
            self.o.network_set(**net)
            self.assertIn("masquerade", self.sys.table)
            self.o.network_set(reset=True, routes=())
            self.o.network_set(routes=())
        self.sys.foreign = self.nat_rule("10.0.0.0/8")
        _, notes = self.o.network_plan(**net)
        self.assertTrue(any("nie doda drugiej" in n for n in notes))
        _, notes = self.o.network_plan(fresh=net)
        self.assertTrue(any("nie doda drugiej" in n for n in notes))
        r = self.o.network_set(**net)
        self.assertEqual(r["problems"], [])
        self.assertNotIn("masquerade", self.sys.table)
        self.assertIn("ip saddr vmap", self.sys.table)  # dostępu nadal pilnuje vpnctl
        self.assertIn("nie dodaje drugiej", self.o.gateway_check()["gateway"][1][0])
        self.assertEqual(self.findings(), [])
        # nowy cel innym łączem: cudza reguła go nie obejmuje
        self.o.network_set(device="ewa-tel", own={"traffic": "full"})
        self.assertIn("masquerade", self.sys.table)
        self.o.network_set(device="ewa-tel", own={"traffic": None})
        self.assertNotIn("masquerade", self.sys.table)
        # cudza reguła znika
        self.sys.foreign = {}
        self.assertIn("zniknęła", self.o.gateway_problems()[0])
        self.assertEqual(self.o.network_apply()["problems"], [])
        self.assertIn("masquerade", self.sys.table)
        # i wraca
        self.sys.foreign = self.nat_rule("10.203.47.0/24")
        self.assertIn("własną usunie", self.o.gateway_check()["gateway"][1][1])
        self.o.network_apply()
        self.assertNotIn("masquerade", self.sys.table)
        # chwilowy brak tras nie zmienia decyzji
        del self.sys.routes["10.20.0.1"]
        self.assertEqual((self.o.network_apply()["problems"], "masquerade" in self.sys.table), ([], False))
        self.o.network_set(reset=True)
        self.assertIsNone(self.reg.one("SELECT 1 FROM meta WHERE key='masquerade'"))

    @staticmethod
    def firewalld(*policies, xt=False):
        """Łańcuch forward taki, jaki tworzy firewalld: silnik nftables albo iptables (xt). policies: reguły stref i polityk."""
        at = ("ip", "filter") if xt else ("inet", "firewalld")
        base, pol = ("FORWARD", "FORWARD_POLICIES") if xt else ("filter_FORWARD", "filter_FORWARD_POLICIES")
        no = {"xt": {"type": "target", "name": "REJECT"}} if xt else {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}
        state = {"xt": {"type": "match", "name": "conntrack"}} if xt else {"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": {"set": ["established", "related"]}}}
        rule = lambda chain, *e: {"rule": {"family": at[0], "table": at[1], "chain": chain, "expr": list(e)}}
        chain = lambda name, **x: {"chain": {"family": at[0], "table": at[1], "name": name, **x}}
        return {"nftables": [chain(base, type="filter", hook="forward", policy="accept"), chain(pol), chain("zgoda"),
                             rule(base, state, {"accept": None}), rule(base, {"jump": {"target": pol}}), rule(base, no),
                             *(rule(pol, *e) for e in policies), rule("zgoda", {"accept": None})]}

    def test_firewalld_warning(self):
        """firewalld odrzuca ruch mimo polityki accept: ostrzeżenie bez błędu, a po zgodzie cisza."""
        self.sys.routes["10.20.0.1"] = self.sys.LAN
        meta = lambda k, v: {"match": {"op": "==", "left": {"meta": {"key": k}}, "right": v}}
        to = lambda a, n: {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"prefix": {"addr": a, "len": n}}}}
        port, go, no = {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 443}}, {"jump": {"target": "zgoda"}}, {"reject": None}
        vpn, out, accept = meta("iifname", "tun-vpnctl"), meta("oifname", "eth1"), {"accept": None}
        net = {"routes": self.net("10.20.0.0/16")}
        self.sys.foreign = self.firewalld()
        # bez programu firewalld nikt nie pyta o reguły
        self.assertFalse(any("firewalld" in n for n in self.o.network_plan(**net)[1]))
        self.sys.firewalld.parent.mkdir(parents=True)
        self.sys.firewalld.touch()
        notes = [n for n in self.o.network_plan(**net)[1] if "firewalld" in n]
        self.assertEqual(len(notes), 1)
        for x in ("do 10.20.0.0/16,", "--zone=vpnctl --add-interface=tun-vpnctl", "--policy=vpnctl-sieci --set-target=ACCEPT", "firewall-cmd --reload", "--zone=vpnctl --add-service=ssh"):
            self.assertIn(x, notes[0])
        r = self.o.network_set(**net)
        self.assertEqual((r["problems"], r["warnings"]), ([], notes))
        data = monitor.collect(self.cfg, self.p, self.reg, self.ca, active=lambda u: True, failed=lambda u: False, errors=dict, gateway=self.o.gateway_problems, network=self.o.gateway_warnings)
        self.assertEqual([(p["level"], p["code"]) for p in data["problems"]], [("warning", "network")])
        for xt in (False, True):
            for blocked, *rules in ((True,), (True, [vpn, no], [out, go]), (True, [vpn, port, accept]), (True, [meta("iifname", "eth0"), accept]), (True, [to("10.30.0.0", 16), accept]),
                                    (False, [vpn, out, go]), (False, [vpn, go], [no]), (False, [out, accept]), (False, [meta("iifname", "tun*"), accept]), (False, [vpn, to("10.20.5.0", 24), accept]),
                                    (False, [vpn, port, no], [vpn, go])):
                self.sys.foreign = self.firewalld(*rules, xt=xt)
                self.assertEqual(bool(self.o.gateway_warnings()), blocked, (xt, rules))
        self.o.network_set(device="ewa-tel", own={"traffic": "full"})
        self.sys.foreign = self.firewalld([vpn, out, go])
        self.assertIn("do internetu,", self.o.gateway_warnings()[0])
        self.sys.foreign = {"nftables": []}  # zainstalowany, ale zatrzymany
        self.assertEqual(self.o.gateway_warnings(), [])
        self.sys.foreign = self.firewalld()
        self.assertFalse(any("firewalld" in w for w in self.o.network_set(nat="off")["warnings"]))

    def test_forwarding_stays_for_docker(self):
        self.o.network_set(traffic="full")
        self.sys.foreign = {"nftables": [{"chain": {"family": "ip", "table": "nat", "name": "DOCKER"}}]}
        self.o.network_set(reset=True)
        self.assertEqual(self.sys.forwarding(), "1")

    def test_routes_of_server(self):
        """Własne sieci urządzeń też się liczą. Zablokowane urządzenie już nie."""
        self.sys.routes["10.20.0.1"] = self.sys.LAN
        self.o.network_set(routes=self.net("10.20.0.0/16"), dns=self.net("10.20.0.53"))
        self.assertEqual(self.o.gateway_check()["routes"], ([], ["10.20.0.0/16 przez eth1"]))
        r = self.o.network_set(device="ewa-tel", own={"routes": self.net("10.30.0.0/16")})
        self.assertEqual((r["problems"], len(r["warnings"])), ([], 1))
        self.assertIn("nie ma trasy do 10.30.0.0/16", r["warnings"][0])
        data = monitor.collect(self.cfg, self.p, self.reg, self.ca, active=lambda u: True, failed=lambda u: False, errors=dict, gateway=self.o.gateway_problems, network=self.o.gateway_warnings)
        self.assertEqual([(p["level"], p["code"]) for p in data["problems"]], [("warning", "network")])
        self.sys.routes["10.30.0.1"] = {"gateway": "10.0.0.1", "dev": "eth0", "prefsrc": "10.0.0.5"}
        self.assertEqual(self.o.gateway_warnings(), [])
        self.assertIn("bramę domyślną", self.o.gateway_check()["routes"][1][1])
        self.sys.routes["10.30.0.1"]["prefsrc"] = "8.8.8.8"
        self.assertIn("prosto do internetu", self.o.gateway_warnings()[0])
        self.o.device_disable("ewa-tel")
        self.assertEqual(self.o.gateway_warnings(), [])

    def test_bad_values(self):
        for kw in ({"dns": self.net("127.0.0.1")}, {"dns": self.net("10.203.47.9")}, {"domain": 'x" y'}, {"domain": "a..b"}, {"routes": self.net("10.203.0.0/16")}, {"routes": self.net("0.0.0.0/0")}):
            self.fails(2, self.o.network_set, **kw)
        self.fails(2, self.o.network_set, device="nie-ma", own={"traffic": "full"})
        self.assertIsNone(self.sys.table)

    def test_interrupted(self):
        for at in ("saved", "forward-noted", "gateway", "ccd", "server-conf"):
            self.at = at
            with self.assertRaises(Crash):
                self.o.network_set(traffic="full", routes=self.net("10.20.0.0/16"))
            cfg = config.load(self.p.config)
            o = Operations(cfg, self.p, self.reg, self.ca, self.s)
            o.system = self.sys
            op = self.reg.one("SELECT id FROM operations WHERE status='running'")["id"]
            o.recover(op)
            self.assertEqual([], [f["code"] for f in audit.check(cfg, self.p, self.reg, self.ca, self.sys)], at)
            self.assertEqual((o.gateway_problems(), self.sys.forwarding()), ([], "1"), at)
            self.o.network_set(routes=())
            self.at = "gateway-off"
            with self.assertRaises(Crash):
                self.o.network_set(reset=True)
            self.o.recover(self.reg.one("SELECT id FROM operations WHERE status='running'")["id"])
            self.assertEqual((self.sys.forwarding(), self.sys.table), ("0", None), at)

    def test_blockers(self):
        chain = lambda **k: {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"} | k}
        rule = lambda key, *extra: {"rule": {"family": "ip", "table": "filter", "chain": "x", "expr": [{"match": {"op": "==", "left": {"meta": {"key": key}}, "right": "tun-vpnctl"}}, *extra, {"accept": None}]}}
        ufw, docker = {"chain": {"family": "ip", "table": "filter", "name": "ufw-user-forward"}}, {"chain": {"family": "ip", "table": "filter", "name": "DOCKER-USER"}}
        b = lambda *x: [c for _, c in network.blockers({"nftables": list(x)}, "tun-vpnctl")]
        self.assertEqual(b(chain(policy="accept")), [])
        self.assertEqual(b(chain(), ufw), [["sudo ufw route allow in on tun-vpnctl"]])
        self.assertEqual(b(chain(), ufw, rule("iifname")), [])
        self.assertIn("DOCKER-USER", b(chain(), docker, rule("iifname"))[0][0])
        self.assertEqual(b(chain(), docker, rule("iifname"), rule("oifname")), [])
        self.assertIn("nft insert rule", b(chain())[0][0])

    def test_ccd_cannot_change_address(self):
        f = self.p.ccd / "robert-laptop"
        good = f.read_text()
        for extra in ("ifconfig-push 10.203.47.99 255.255.255.0\n", 'push "ifconfig 10.203.47.99 255.255.255.0"\n', "iroute 10.0.0.0\n", "config /etc/x\n"):
            f.write_text(good + extra)
            self.assertEqual(self.allowed("robert-laptop"), "ccd_invalid", extra)


class Kill(unittest.TestCase):
    """Rozłączanie przez atrapę management: klient wraca od razu po zerwaniu."""

    def run_kill(self, halt):
        sent, live = [], [{"cn": "a", "cid": "1"}, {"cn": "b", "cid": "2"}, {"cn": "UNDEF", "cid": "3"}]

        class M:
            def __init__(self, path): pass
            def __enter__(self): return self
            def __exit__(self, *_): pass
            def clients(self): return list(live)

            def cmd(self, text):
                sent.append(text)
                cid = text.split()[1]
                live[:] = [c for c in live if c["cid"] != cid]
                if len(sent) == 1:
                    live.append({"cn": "a", "cid": "9"})
                    next(c for c in live if c["cid"] == "3")["cn"] = "a"  # połączenie sprzed zmiany rozpoznane dopiero teraz
        with unittest.mock.patch("vpnctl.sessions.Management", M):
            n = sessions.Sessions("x").kill({"a"}, halt)
        return n, sent, sorted(c["cid"] for c in live)

    def test_reconnected_session_survives(self):
        self.assertEqual(self.run_kill(False), (2, ["client-kill 1", "client-kill 3"], ["2", "9"]))

    def test_halt_ends_every_session(self):
        self.assertEqual(self.run_kill(True), (3, ["client-kill 1 HALT", "client-kill 3 HALT", "client-kill 9 HALT"], ["2"]))


class Separate(Base):
    """CA na osobnej maszynie: serwer ma tylko żądania i odpowiedzi."""
    KIND = "separate"

    def setUp(self):
        super().setUp()
        self.assertFalse(self.ready)
        self.fails(4, self.add)  # bez certyfikatu CA nic nie powstaje
        self.far = ca.CaStore(self.root / "inna-maszyna")
        self.far.create(CAPW)
        r = self.sign()
        self.fails(3, self.o.ca_import, r)  # pierwszy import wymaga potwierdzonego odcisku
        self.assertTrue(self.o.ca_import(r, ca.fingerprint(self.far.certificate()))["server_certificate"])

    def sign(self, **kw):
        return json.loads(json.dumps(self.far.process(json.loads(json.dumps(self.o.ca_export())), True, **kw)))

    def round(self):
        return self.o.ca_import(self.sign())

    def test_cycle(self):
        r = self.add(mode="cert-pass")
        self.assertEqual(r["status"], "waiting")
        self.assertIsNot(self.allowed("robert-laptop", "0" * 64, "robert", PW), True)
        out = self.round()
        self.assertEqual([x["cn"] for x in out["issued"]], ["robert-laptop"])
        self.assertIs(self.allowed("robert-laptop", user="robert", pw=PW), True)
        self.assertEqual(list(self.p.pending.iterdir()), [])  # klucz klienta znika po wydaniu profilu
        old = self.reg.device("robert-laptop")["sha256"]
        self.o.rekey("robert-laptop")
        self.assertIs(self.allowed("robert-laptop", old, "robert", PW), True)  # do importu działa stary profil
        self.round()
        self.assertEqual(self.allowed("robert-laptop", old, "robert", PW), "certificate_not_approved")
        self.assertIs(self.allowed("robert-laptop", user="robert", pw=PW), True)
        self.assertEqual(self.o.device_remove("robert-laptop")["revocation"], "pending")
        self.assertEqual(self.allowed("robert-laptop"), "device_unknown")
        self.assertEqual(len(self.o.ca_status()["revocations_waiting"]), 1)
        self.round()
        self.assertEqual(self.o.ca_status()["revocations_waiting"], [])
        self.assertEqual(self.findings(), [])
        self.assertFalse(self.p.ca.exists())

    def test_replay_and_foreign(self):
        self.add()
        a = self.sign()
        self.o.ca_import(a)
        self.o.ca_import(a)  # powtórzenie tego samego pliku nic nie psuje
        self.o.device_remove("robert-laptop")
        self.round()
        self.fails(6, self.o.ca_import, a)  # starsza odpowiedź nie cofa unieważnienia
        other = ca.CaStore(self.root / "obca")
        other.create(CAPW)
        self.add(dev="b")
        req = self.o.ca_export()
        self.fails(3, other.process, req)
        good = self.far.process(req)
        self.fails(3, self.o.ca_import, good | {"ca": other.certificate().decode()})
        self.fails(5, self.o.ca_import, good | {"crl": other.process(req | {"ca_sha256": None})["crl"]})
        self.fails(5, self.o.ca_import, good | {"certificates": [good["certificates"][0] | {"name": "nieznany"}]})
        self.fails(2, self.o.ca_import, {"schema": 1})
        self.add(dev="c")
        two = self.sign()["certificates"]
        swapped = [{"name": two[0]["name"], "cert": two[1]["cert"]}, {"name": two[1]["name"], "cert": two[0]["cert"]}]
        self.fails(5, self.o.ca_import, self.sign() | {"certificates": swapped})
        self.assertEqual([d["sha256"] for d in self.reg.devices()], [None, None])
        self.assertEqual(len(self.round()["issued"]), 2)
        self.assertEqual(self.findings(), [])

    def test_ca_refuses(self):
        self.add()
        req = self.o.ca_export()
        c = req["certificates"][0]
        w = self.root / "w"
        w.mkdir()
        rsa = pki.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", w / "k", "-subj", "/CN=robert-laptop"]).decode()
        for bad, code in (({"cn": "inny"}, 5), ({"csr": rsa}, 5), ({"csr": "x"}, 5), ({"kind": "server"}, 2), ({"kind": "ca"}, 2), ({"name": "../x"}, 2), ({"days": 99999}, 2), ({"cn": "a/b"}, 2)):
            self.fails(code, self.far.process, req | {"certificates": [c | bad]})
        self.assertEqual(len(self.far.load()["issued"]), 1)
        self.far.process(req)
        other = pki.new_key_and_csr(w, "robert-laptop")[1].decode()
        self.fails(3, self.far.process, req | {"certificates": [c | {"csr": other}]})

    def test_cancelled_request_is_revoked(self):
        self.add(), self.add(dev="b")
        r = self.sign()
        self.o.device_remove("robert-laptop")
        self.assertEqual([x["cn"] for x in self.o.ca_import(r)["issued"]], ["robert-b"])
        self.assertEqual(self.allowed("robert-laptop"), "device_unknown")
        self.assertEqual([x["cn"] for x in self.o.ca_status()["revocations_waiting"]], ["robert-laptop"])
        self.o.rekey("robert-b")
        r = self.sign()
        old = self.reg.device("robert-b")["sha256"]
        self.o.rekey("robert-b")  # drugie żądanie zastępuje pierwsze, już podpisane
        self.fails(6, self.o.ca_import, r)
        self.assertIs(self.allowed("robert-b", old), True)
        self.round()
        self.assertIs(self.allowed("robert-b"), True)
        self.assertEqual(self.findings(), [])

    def test_restored_ca_keeps_revocations(self):
        self.add()
        old = (self.far.d / "state.json").read_bytes()
        self.round()
        self.o.device_remove("robert-laptop")
        self.round()
        (self.far.d / "state.json").write_bytes(old)  # CA przywrócona ze starej kopii
        self.round()
        self.assertEqual(self.findings(), [])

    def test_expired_and_block_while_waiting(self):
        self.add()
        self.o.device_disable("robert-laptop")
        self.round()
        self.assertEqual(self.allowed("robert-laptop"), "device_disabled")
        self.o.device_enable("robert-laptop")
        self.assertIs(self.allowed("robert-laptop"), True)
        with unittest.mock.patch("vpnctl.operations.now", return_value="2099-01-01T00:00:00Z"):
            self.fails(5, self.round)
        self.o.request_server()
        self.assertTrue(self.round()["server_certificate"])
        self.assertEqual(self.findings(), [])


class CaCrash(unittest.TestCase):
    """CA przerwana przy dowolnym zapisie: następne użycie kończy pracę bez utraty certyfikatów i unieważnień."""

    def test_every_write(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            store, n = ca.CaStore(t / "ca"), 0
            (t / "w").mkdir()
            store.create(CAPW)
            real = ca.write_file
            for stop in range(1, 5):
                certs = [{"name": f"d{stop}-{i}", "cn": f"u{stop}-{i}", "kind": "client", "days": 30, "csr": pki.new_key_and_csr(t / "w", f"u{stop}-{i}")[1].decode()} for i in range(2)]
                req = {"schema": 1, "type": "vpnctl-ca-request", "id": "0" * 12, "crl_number": 0, "ca_sha256": None, "certificates": certs, "revocations": [{"serial": f"a{stop}", "cn": "x", "reason": "superseded"}]}
                calls = [0]

                def write(path, *a, **kw):
                    calls[0] += 1
                    if calls[0] == stop:
                        raise Crash
                    real(path, *a, **kw)
                with unittest.mock.patch("vpnctl.ca.write_file", write):
                    try:
                        store.process(req)
                    except Crash:
                        n += 1
                (store.d / "tmp-reszta").mkdir(exist_ok=True)
                r = store.process(req)
                self.assertEqual([c["name"] for c in r["certificates"]], [c["name"] for c in certs])
                self.assertEqual(store.process(req)["certificates"], r["certificates"])
                (t / "ca.crt").write_text(r["ca"])
                self.assertEqual(pki.inspect_crl(r["crl"].encode(), t / "ca.crt")["revoked"], {f"a{i}" for i in range(1, stop + 1)})
            self.assertEqual(n, 3)
            self.assertEqual(sorted(p.name for p in store.d.iterdir()), ["ca.crt", "ca.key", "state.json"])


class Interrupted(Base):
    """S03: proces ginie w wybranym miejscu, potem audit, recover i ponowny recover."""

    def crash(self, at, fn, *a, **kw):
        self.at = at
        with self.assertRaises(Crash):
            fn(*a, **kw)
        op = self.reg.one("SELECT id FROM operations WHERE status='running'")["id"]
        self.assertIn("operation_incomplete", self.findings())
        return op

    def recover(self, op):
        r = self.o.recover(op)
        self.assertEqual(self.findings(), [])
        self.assertEqual(self.o.recover(op)["status"], "recovered")
        return r

    IMPORT = ("verified", "crl", "signed", "profile", "switched", "published")

    def test_add(self):
        for at in ("reserved", "credentials", "key", "requested") + self.IMPORT:
            with self.subTest(at=at):
                login = "x" + at
                cn = f"{login}-laptop"
                op = self.crash(at, self.add, login, mode="cert-pass")
                self.assertEqual(self.allowed(cn, user=login, pw=PW) is True, at == "published")
                self.o.recover(op)
                if at in self.IMPORT:
                    self.o.ca_sign()
                else:
                    self.assertIsNone(self.reg.one("SELECT 1 FROM devices WHERE cn=?", cn))
                    self.add(login, mode="cert-pass")
                self.assertEqual(self.findings(), [])
                self.assertIs(self.allowed(cn, user=login, pw=PW), True)
                self.assertEqual(list(self.p.pending.iterdir()), [])

    def test_rekey(self):
        for at in ("key", "requested", *self.IMPORT[:4], "switch", *self.IMPORT[4:]):
            with self.subTest(at=at):
                dev, cn = "d" + at, f"robert-d{at}"
                self.add(dev=dev)
                old = self.reg.device(cn)["sha256"]
                op = self.crash(at, self.o.rekey, cn)
                self.assertEqual(self.allowed(cn, old) is True, at not in ("switch", "switched", "published"))
                self.o.recover(op)
                self.o.ca_sign() if at not in ("key", "requested") else self.o.rekey(cn)
                self.assertIsNot(self.allowed(cn, old), True)
                self.assertIs(self.allowed(cn), True)
                self.assertEqual(self.findings(), [])

    def test_remove(self):
        for at in ("denied", "revoked"):
            with self.subTest(at=at):
                self.add(dev="r")
                op = self.crash(at, self.o.device_remove, "robert-r")
                self.assertIsNot(self.allowed("robert-r"), True)
                self.recover(op)
                self.assertEqual([d for d in self.reg.devices() if d["name"] == "r"], [])

    def test_block_and_credentials(self):
        self.add(mode="cert-pass")
        self.recover(self.crash("denied", self.o.device_disable, "robert-laptop"))
        self.assertEqual(self.allowed("robert-laptop", user="robert", pw=PW), "device_disabled")
        self.crash_enable = self.crash("enabling", self.o.device_enable, "robert-laptop")
        self.recover(self.crash_enable)
        self.assertEqual(self.allowed("robert-laptop", user="robert", pw=PW), "device_disabled")
        self.o.device_enable("robert-laptop")
        self.recover(self.crash("credentials", self.o.set_password, "robert", credentials.hash_password("inne-hasło-123", n=2 ** 14, p=1)))
        self.assertEqual(self.allowed("robert-laptop", user="robert", pw=PW), "password_wrong")
        self.recover(self.crash("denied", self.o.user_disable, "robert"))
        self.assertEqual(self.allowed("robert-laptop", user="robert", pw="inne-hasło-123"), "user_disabled")


class Interface(Base):
    class Term(cli.Terminal):
        def __init__(self, answers):
            self.answers, self.said = list(answers), []

        def tell(self, text):
            self.said.append(text)

        def unlock(self, a, ca, optional=False):
            ca.password = CAPW  # wpisywanie hasła CA na terminalu sprawdza laboratorium

        def ask(self, prompt):
            if not self.answers:
                raise KeyboardInterrupt
            return self.answers.pop(0)

    def run_cli(self, *argv, answers=()):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.dispatch(list(argv), self.o, self.Term(answers))
        return code, out.getvalue(), err.getvalue()

    def test_cli(self):
        self.assertEqual(self.run_cli("add", "robert", "--device", "laptop")[0], 2)
        c, out, _ = self.run_cli("add", "robert", "--device", "laptop", "--auth", "cert", "--json")
        self.assertEqual((c, json.loads(out)["data"]["ip"]), (0, "10.203.47.10"))
        self.assertEqual(self.run_cli("add", "robert", "--device", "laptop", "--auth", "cert")[0], 3)
        for argv in (["list"], ["show", "robert"], ["devices", "robert"], ["ip", "list"], ["ip", "free"], ["expiry"], ["audit"], ["sessions"], ["ca", "status"], ["settings", "show"], ["mfa", "status", "robert"]):
            for extra in ([], ["--json"]):
                c, out, err = self.run_cli(*argv, *extra)
                self.assertEqual((c, err), (0, ""), argv)
                if extra:
                    self.assertTrue(json.loads(out)["ok"])
        self.assertEqual(self.run_cli("device", "remove", "robert-laptop")[0], 2)  # bez terminala wymaga --yes
        self.assertEqual(self.run_cli("device", "remove", "robert-laptop", "--dry-run")[0], 0)
        self.assertEqual(self.run_cli("device", "disable", "robert-laptop", "--yes")[0], 0)
        self.assertEqual(self.run_cli("nie-ma")[0], 2)
        self.assertEqual(self.run_cli("show", "nikt")[0], 2)
        self.assertEqual(self.run_cli("settings", "token-lifetime", "12h")[0], 0)
        self.assertEqual(self.run_cli("settings", "token-lifetime", "1h")[0], 2)  # skrócenie wymaga potwierdzenia
        self.assertEqual(self.run_cli("settings", "token-lifetime", "1h", "--yes")[0], 0)

    def test_device_network(self):
        self.o.system = FakeSystem(self.p)
        base = ("add", "ola", "--device", "pc", "--auth", "cert")
        self.assertEqual(self.run_cli(*base, "--traffic", "full")[0], 2)  # włączenie NAT wymaga potwierdzenia
        self.assertEqual(self.run_cli(*base, "--routes", "10.20.0.1/16", "--yes")[0], 2)
        self.assertEqual(self.reg.devices(), [])
        self.assertEqual(self.run_cli(*base, "--traffic", "full", "--dry-run")[0], 0)
        self.assertEqual(self.run_cli(*base, "--traffic", "full", "--dns", "1.1.1.1", "--yes")[0], 0)
        self.assertEqual(self.run_cli("add", "jan", "--device", "pc", "--auth", "cert", "--routes", "10.30.0.0/16")[0], 0)
        c, out, _ = self.run_cli("list")
        self.assertRegex(out, r"jan-pc .* 10\.30\.0\.0/16 \(własne\)")
        self.assertRegex(out, r"ola-pc .* cały ruch \(własne\)")
        self.assertIn("DNS: 1.1.1.1 (własne)", self.run_cli("show", "ola")[1])
        net = lambda *a: json.loads(self.run_cli("network", "device", "jan-pc", *a, "--json")[1])["data"]
        self.assertEqual((net()["routes"], net()["own"], net()["traffic"]), (["10.30.0.0/16"], ["routes"], "split"))
        self.assertEqual(net("--dns", "10.30.0.53", "--yes")["routes"], ["10.30.0.0/16"])
        self.assertEqual(self.run_cli("network", "device", "jan-pc", "default", "--dns", "1.1.1.1")[0], 2)
        self.assertEqual(net("default", "--yes")["own"], [])
        self.assertEqual(self.findings(), [])
        #                         sieć jednego urządzenia, jan-pc, wskazane sieci
        c, out, err = self.run_cli("menu", answers=["27", "1", "2", "10.40.0.0/16", "", "0"])
        self.assertEqual(net()["routes"], ["10.40.0.0/16"], out + err)
        c, out, err = self.run_cli("menu", answers=["1", "iza", "pc", "1", "", "", "3", "10.50.0.0/16", "none", "0"])
        self.assertIn('push "route 10.50.0.0 255.255.0.0"', (self.p.ccd / "iza-pc").read_text(), out + err)

    def test_menu(self):
        #                      dodaj, login, urządzenie, metoda, ip, dni; lista; token; koniec
        c, out, err = self.run_cli("menu", answers=["1", "ewa", "tel", "1", "", "", "1", "2", "24", "24h", "0"])
        self.assertEqual((c, err), (0, ""))
        self.assertIn("ewa-tel", out)
        self.assertEqual(self.cfg.token_seconds, 86400)
        self.run_cli("menu", answers=["1", "-x", "tel", "1", "", "", "1", "0"])
        self.run_cli("menu", answers=["1", "jan", "tel", "0", "0"])  # bez metody nic nie powstaje
        self.assertEqual(len(self.reg.devices()), 1)

    def test_hash_formats_agree(self):
        self.assertTrue(authd.check_password(credentials.hash_password(PW), PW))
        self.assertEqual({"cert": (False, False), "cert-pass": (True, False), "cert-totp": (False, True), "cert-pass-totp": (True, True)}, authd.MODES)
        self.assertEqual((config.NEEDS, config.TOKEN_MAX), (authd.MODES, authd.TOKEN_MAX))

    def test_password_rules(self):
        for bad in ("krótkie", "x" * 257, "SCRV1:aaaaaaaaaa", "tabulator\tw-haśle"):
            self.fails(2, credentials.check_password_rules, bad)

    def test_totp_confirm(self):
        clock = lambda: 3000
        self.assertEqual(credentials.confirm_totp(SECRET, credentials.totp(SECRET, 100), clock), 100)
        self.assertIsNone(credentials.confirm_totp(SECRET, credentials.totp(SECRET, 90), clock))
        self.assertEqual(credentials.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1), "287082")  # RFC 6238


if __name__ == "__main__":
    unittest.main()
