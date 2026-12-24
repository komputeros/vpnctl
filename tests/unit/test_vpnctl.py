"""I1 i I2 offline: rejestr, adresy, walidacja, operacje i przerwania. Bez roota, w katalogu tymczasowym."""
import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "runtime")]
import vpnctl_authd as authd  # noqa: E402
from vpnctl import VpnctlError, audit, cli, config, credentials, pki, policy, profiles, registry, sessions, setup  # noqa: E402
from vpnctl.operations import Operations  # noqa: E402

PW = "poprawne-hasło-1"
HASH = credentials.hash_password(PW, n=2 ** 14, p=1)
SECRET = credentials.new_totp_secret()
CREDS = {"password_hash": HASH, "totp": (SECRET, 1)}


class Crash(BaseException):
    """Udaje nagłe zabicie procesu: omija wszystkie except Exception."""


class FakeCA:
    """Prawdziwe certyfikaty z openssl, bez Easy-RSA. CRL bez numeru, tak jak robi to Easy-RSA."""

    def __init__(self, d):
        self.d, self.on, self.n = d, True, 0
        d.mkdir()
        (d / "index.txt").touch()
        (d / "c.cnf").write_text(f"[ca]\ndefault_ca=d\n[d]\ndatabase={d}/index.txt\nnew_certs_dir={d}\ncertificate={d}/ca.crt\nprivate_key={d}/ca.key\n"
                                 f"default_md=sha256\ndefault_crl_days=30\nrand_serial=yes\nunique_subject=no\npolicy=p\n[p]\ncommonName=supplied\n"
                                 "[client]\nextendedKeyUsage=clientAuth\n[server]\nextendedKeyUsage=serverAuth\n[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE\n")
        pki.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", d / "ca.key", "-out", d / "ca.crt",
                 "-days", "30", "-subj", "/CN=test", "-config", d / "c.cnf", "-extensions", "v3"])

    def available(self):
        return self.on

    def certificate(self):
        return (self.d / "ca.crt").read_bytes()

    def issued(self, n):
        p = self.d / f"{n}.crt"
        return p.read_bytes() if p.exists() else None

    def sign(self, n, csr, days, kind="client"):
        (self.d / "r.csr").write_bytes(csr)
        self.n += 1
        pki.run(["openssl", "ca", "-batch", "-notext", "-config", self.d / "c.cnf", "-in", self.d / "r.csr", "-out", self.d / f"{n}.crt", "-extensions", kind, "-days", str(days)])
        return self.issued(n)

    def revoke(self, n, reason):
        serial = pki.norm(pki.inspect(self.issued(n))["serial"])
        if {pki.norm(k): v for k, v in self.index().items()}[serial] != "R":
            pki.run(["openssl", "ca", "-config", self.d / "c.cnf", "-revoke", self.d / f"{n}.crt"])

    index = pki.EasyRsaCA.index

    def adopt(self):
        pass

    @property
    def pki(self):
        return self.d

    def crl(self):
        pki.run(["openssl", "ca", "-config", self.d / "c.cnf", "-gencrl", "-out", self.d / "crl.pem"])
        return (self.d / "crl.pem").read_bytes()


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
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.p = config.Paths(self.root)
        self.cfg = config.load(None)
        self.cfg.remote = "vpn.example.test"
        self.ca, self.s, self.at = FakeCA(self.root / "fakeca"), FakeSessions(), None
        setup.init(self.cfg, self.p, self.ca, True)
        # init pomija istniejącą CA, a klucze serwera wystawia przez adapter
        self.reg = self.open()
        self.o = Operations(self.cfg, self.p, self.reg, self.ca, self.s, self.step)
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
        return sorted({f["code"] for f in audit.check(self.cfg, self.p, self.reg, self.ca)})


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
        self.assertEqual(self.ca.n, 2)  # serwer i jedno urządzenie, nic osieroconego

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
            self.reg.migrate(1, [None, "CREATE TABLE nowa(x); INSERT INTO nie_ma VALUES(1)"])
        self.assertEqual(self.reg.db.execute("PRAGMA user_version").fetchone()[0], 1)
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
        n = self.ca.n
        self.o.plan_add("robert", "laptop", "cert", "auto", None)
        self.assertEqual((self.reg.devices(), self.ca.n, list(self.p.export.iterdir())), ([], n, []))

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

    def test_remove_without_ca(self):
        a = self.add()
        self.ca.on = False
        self.fails(6, self.o.device_remove, "robert-laptop")
        self.assertIsNot(self.allowed("robert-laptop"), True)
        self.assertIn("revocation_pending", self.findings())
        self.fails(3, self.o.ip_release, a["ip"])
        self.fails(4, self.add, dev="b")
        self.ca.on = True
        self.o.crl_update()
        self.assertEqual(self.findings(), [])
        self.o.ip_release(a["ip"])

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

    def test_exports_expire(self):
        a = self.add()
        self.assertEqual(self.o.clean_exports()["removed"], [])
        os.utime(a["profile"], (1, 1))
        self.assertEqual(self.o.clean_exports()["removed"], ["robert-laptop.ovpn"])

    def test_secrets_not_recorded(self):
        self.add(mode="cert-pass-totp")
        dump = "\n".join(self.reg.db.iterdump())
        for s in (PW, HASH, SECRET, "PRIVATE KEY"):
            self.assertNotIn(s, dump)
        profile = (self.p.export / "robert-laptop.ovpn").read_text()
        for s in (PW, HASH, SECRET, (self.ca.d / "ca.key").read_text(), (self.p.private / "tc2-server.key").read_text()):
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
            f.write_text("[network]\nroutes = 192.168.1.0/24, 172.16.0.0/16\n")
            s = profiles.server(config.load(f))
            self.assertIn('push "route 192.168.1.0 255.255.255.0"\npush "route 172.16.0.0 255.255.0.0"\n', s)
            for bad in ("192.168.1.5/24", "10.203.0.0/16", "x"):
                f.write_text(f"[network]\nroutes = {bad}\n")
                with self.assertRaises(VpnctlError):
                    config.load(f)
        self.assertNotIn("push", profiles.server(config.load(None)))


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


class StaleLock(unittest.TestCase):
    def test_dead_and_live_owner(self):
        with tempfile.TemporaryDirectory() as t, unittest.mock.patch("vpnctl.pki.run") as run:
            ca, f = pki.EasyRsaCA(Path(t) / "ca"), Path(t) / "ca/lock.file"
            f.parent.mkdir()
            f.write_text("999999999\n")
            ca.cmd("help")
            self.assertFalse(f.exists())
            f.write_text(f"{os.getpid()}\n")
            with unittest.mock.patch("vpnctl.pki.alive", return_value=True):
                ca.cmd("help")
            self.assertTrue(f.exists())  # działający proces: niech Easy-RSA sama odmówi
            self.assertEqual(run.call_count, 2)

    def test_orphan_keeps_lock(self):
        with tempfile.TemporaryDirectory() as t:
            o = Operations(None, config.Paths(Path(t)), None, None, None)
            with o.lock():
                p = subprocess.Popen(["sleep", "1"], pass_fds=tuple(pki.HELD))
            with self.assertRaises(VpnctlError):
                with o.lock(timeout=0.2):
                    pass
            p.wait()
            with o.lock(timeout=0.2):
                pass
            self.assertEqual(pki.HELD, [])


class TornCA(unittest.TestCase):
    """Baza CA przerwana w każdym punkcie podmiany plików przez openssl ca. Układ katalogu jak w Easy-RSA."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Path(t.name) / "ca"
        for x in ("reqs", "issued", "certs_by_serial", "private"):
            (self.d / x).mkdir(parents=True)
        d = self.d
        (d / "index.txt").touch()
        (d / "serial").write_text("01\n")
        (d / "c.cnf").write_text(f"[ca]\ndefault_ca=d\n[d]\ndatabase={d}/index.txt\nserial={d}/serial\nnew_certs_dir={d}/certs_by_serial\ncertificate={d}/ca.crt\n"
                                 f"private_key={d}/private/ca.key\ndefault_md=sha256\ndefault_days=5\nunique_subject=no\npolicy=p\n[p]\ncommonName=supplied\n[req]\ndistinguished_name=dn\n[dn]\n")
        pki.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", d / "private/ca.key", "-out", d / "ca.crt",
                 "-subj", "/CN=test", "-config", d / "c.cnf"])
        self.sign("d1-1-aa", "a-x", True)
        self.before = {n: (d / n).read_bytes() for n in ("index.txt", "index.txt.attr", "serial")}
        self.sign("d2-1-bb", "b-x", False)
        self.after = {n: (d / n).read_bytes() for n in self.before}

    def sign(self, name, cn, issued):
        d, w = self.d, self.d / "w"
        w.mkdir(exist_ok=True)
        (d / f"reqs/{name}.req").write_bytes(pki.new_key_and_csr(w, cn)[1])
        pki.run(["openssl", "ca", "-batch", "-notext", "-config", d / "c.cnf", "-in", d / f"reqs/{name}.req", "-out", d / f"issued/{name}.crt"])
        if not issued:
            (d / f"issued/{name}.crt").unlink()

    def test_every_point(self):
        order = ("serial", "index.txt", "index.txt.attr")
        # Każdy plik: stary jest na miejscu, zniknął albo jest już nowy. Podmiana idzie po kolei.
        for i in range(3):
            for state in ("old", "gone"):
                with self.subTest(file=order[i], state=state):
                    for j, n in enumerate(order):
                        f, new = self.d / n, self.d / f"{n}.new"
                        f.unlink(missing_ok=True), new.unlink(missing_ok=True)
                        (f if j < i else new).write_bytes(self.after[n])
                        if j > i or j == i and state == "old":
                            f.write_bytes(self.before[n])
                    (self.d / "issued/d2-1-bb.crt").unlink(missing_ok=True)
                    ca = pki.EasyRsaCA(self.d)
                    self.assertTrue(ca.available())
                    ca.adopt()
                    ca.adopt()
                    self.assertEqual((self.d / "index.txt").read_bytes(), self.after["index.txt"])
                    self.assertTrue(all((self.d / n).exists() for n in order))
                    self.assertEqual(pki.inspect(ca.issued("d2-1-bb"))["cn"], "b-x")

    def test_unfinished_new_index_is_ignored(self):
        for body in (self.before["index.txt"] + b"V\t2712", self.before["index.txt"] + b"V\t271224211216Z\t\t7777\tunknown\t/CN=z\n"):
            (self.d / "index.txt.new").write_bytes(body)
            pki.EasyRsaCA(self.d).repair()
            self.assertEqual((self.d / "index.txt").read_bytes(), self.after["index.txt"])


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

    def test_add(self):
        for at in ("reserved", "credentials", "before-sign", "signed", "profile", "published"):
            with self.subTest(at=at):
                login = "x" + at.replace("-", "")
                op = self.crash(at, self.add, login, mode="cert-pass")
                self.assertIsNot(self.allowed(f"{login}-laptop", user=login, pw=PW), True)
                self.recover(op)
                self.assertIsNot(self.allowed(f"{login}-laptop", user=login, pw=PW), True)
                self.assertLessEqual(self.reg.one("SELECT COUNT(*) n FROM certificates WHERE state='active' AND device_id IN (SELECT id FROM devices WHERE cn=?)", f"{login}-laptop")["n"], 1)
                if at in ("reserved", "credentials", "before-sign"):
                    self.add(login, mode="cert-pass")
                else:
                    ip = self.reg.device(f"{login}-laptop")["ip"]
                    self.assertEqual(self.o.rekey(f"{login}-laptop")["ip"], ip)
                    self.assertEqual(self.allowed(f"{login}-laptop", user=login, pw=PW), "device_disabled")
                    self.o.device_enable(f"{login}-laptop")
                self.assertIs(self.allowed(f"{login}-laptop", user=login, pw=PW), True)

    def test_rekey(self):
        for at, works in (("before-sign", True), ("signed", True), ("profile", True), ("switch", False), ("switched", False), ("ca-revoked", False)):
            with self.subTest(at=at):
                dev = "d" + at.replace("-", "")
                self.add(dev=dev)
                old = self.reg.device(f"robert-{dev}")["sha256"]
                op = self.crash(at, self.o.rekey, f"robert-{dev}")
                self.assertEqual(self.allowed(f"robert-{dev}", old) is True, works)
                self.recover(op)
                self.assertEqual(self.allowed(f"robert-{dev}", old) is True, works)
                self.o.rekey(f"robert-{dev}")
                self.o.device_enable(f"robert-{dev}")
                self.assertIs(self.allowed(f"robert-{dev}"), True)

    def test_remove(self):
        for at in ("denied", "ca-revoked", "revoked"):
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
        for argv in (["list"], ["show", "robert"], ["devices", "robert"], ["ip", "list"], ["ip", "free"], ["expiry"], ["audit"], ["sessions"], ["settings", "show"], ["mfa", "status", "robert"]):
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

    def test_menu(self):
        #                      dodaj, login, urządzenie, metoda, ip, dni; lista; token; koniec
        c, out, err = self.run_cli("menu", answers=["1", "ewa", "tel", "1", "", "", "2", "19", "24h", "0"])
        self.assertEqual((c, err), (0, ""))
        self.assertIn("ewa-tel", out)
        self.assertEqual(self.cfg.token_seconds, 86400)
        self.run_cli("menu", answers=["1", "-x", "tel", "1", "", "", "0"])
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
