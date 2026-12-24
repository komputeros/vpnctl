"""Wdrożenie vpnctl w kontenerze serwera i narzędzia testów I2."""
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import server
from authlab import AUTHD, totp
from vpnlab import REPO, LabError

OLD = """systemctl disable --now openvpn-server@vpnctl vpnctl-authd.socket vpnctl-authd.service vpnctl-export-clean.timer 2>/dev/null || true
getent passwd vpn-svc >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin vpn-svc
getent passwd vpn-auth >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin vpn-auth
rm -rf /etc/vpnctl /var/lib/vpnctl /run/vpnctl /var/lib/vpn-auth /opt/vpnctl /etc/openvpn/ccd /etc/openvpn/certificates /etc/openvpn/private /etc/openvpn/vpnctl-policy
install -d -m 0755 /opt/vpnctl /opt/vpnctl/lib /opt/vpnctl/lib/vpnctl /usr/local/libexec/vpnctl /etc/systemd/system/openvpn-server@vpnctl.service.d
"""


class User:
    def __init__(self, login, pw=None):
        self.login, self.pw, self.secret, self.used, self.lock = login, pw, None, set(), threading.Lock()

    def code(self):
        while True:
            now = int(time.time()) // 30
            with self.lock:
                for s in (now, now + 1):  # kod z poprzedniego kroku mógłby wygasnąć w drodze
                    if s not in self.used:
                        self.used.add(s)
                        return totp(self.secret, s)
            time.sleep(1)

    def creds(self, mode):
        c = {"username": self.login}
        if mode == "cert":
            return {}
        if mode == "cert-totp":
            return c | {"password": self.code()}
        return c | {"password": self.pw} | ({"otp": self.code()} if mode == "cert-pass-totp" else {})


class I2Lab:
    def __init__(self, lab):
        self.lab, self.srv = lab, lab.ip("srv")
        self.results, self.errors, self.out_lock = [], [], threading.Lock()

    def deploy(self, extra=""):
        lab, rt = self.lab, REPO / "runtime"
        lab.packages("srv")
        lab.sh("srv", "set -e\n" + OLD)
        root = lambda p, m=0o644: (p.read_text(), "root", "root", m)
        f = {f"/opt/vpnctl/lib/vpnctl/{p.name}": root(p) for p in (REPO / "src/vpnctl").glob("*.py")}
        f |= {f"/etc/systemd/system/{n}": root(rt / "system" / n) for n in ("vpnctl-authd.socket", "vpnctl-authd.service", "vpnctl-export-clean.service", "vpnctl-export-clean.timer")}
        f |= {"/usr/local/sbin/vpnctl": root(rt / "vpnctl", 0o755), "/usr/local/libexec/vpnctl/vpnctl-auth-helper": root(rt / "vpnctl-auth-helper", 0o755),
              "/usr/local/libexec/vpnctl/vpnctl_authd.py": root(rt / "vpnctl_authd.py"),
              "/etc/systemd/system/openvpn-server@vpnctl.service.d/vpnctl.conf": root(rt / "system/openvpn-dropin.conf"),
              "/etc/tmpfiles.d/vpnctl.conf": root(rt / "system/tmpfiles.conf"), "/etc/pam.d/vpnctl-totp": root(rt / "system/pam-vpnctl-totp"),
              "/usr/local/sbin/ptydrive": root(REPO / "lab/ptydrive.py", 0o755)}
        lab.push("srv", f)
        for r in ("c1", "c2"):
            lab.push(r, {"/usr/local/sbin/labclient": root(REPO / "lab/labclient.py", 0o755)})
            lab.sh(r, "rm -f /run/vpnctl-stop-*")
        # Administrator ustawia tylko adres serwera, resztę tworzy init
        lab.sh("srv", f"""set -e
systemd-tmpfiles --create /etc/tmpfiles.d/vpnctl.conf; systemctl daemon-reload
vpnctl init --local-ca >/dev/null
sed -i 's/^remote =.*/remote = {self.srv}/' /etc/vpnctl/vpnctl.conf
systemctl enable --now vpnctl-authd.socket vpnctl-export-clean.timer 2>/dev/null
systemctl enable openvpn-server@vpnctl 2>/dev/null""")
        # status co 1 s służy tylko testom
        server.start(lab, lab.out("srv", "vpnctl server-config") + "status /run/openvpn-server/vpnctl.status 1\n" + extra)

    # --- vpnctl -----------------------------------------------------------------
    def v(self, *args, code=0, data=None):
        """vpnctl --json. Zwraca dane, a przy oczekiwanym błędzie cały obiekt błędu."""
        p = self.lab.sh("srv", 'exec vpnctl "$@"'.replace('"$@"', " ".join(map(quote, [*args, "--json"]))), check=False, data=data, timeout=90)
        try:
            r = json.loads(p.stdout.decode().strip().splitlines()[-1])
        except (IndexError, ValueError):
            raise LabError(f"vpnctl {' '.join(args)}: kod {p.returncode}, brak JSON: {p.stderr.decode()[-300:]}")
        if code is not None and p.returncode != code:
            raise LabError(f"vpnctl {' '.join(args)}: kod {p.returncode} zamiast {code}: {json.dumps(r, ensure_ascii=False)[:400]}")
        return r["data"] if r["ok"] else r

    def tty(self, user, *argv, code=0, pw=None, **kw):
        """vpnctl na pseudoterminalu. Nowe hasło i sekret TOTP zapamiętuje w user."""
        r = json.loads(self.lab.sh("srv", "exec /usr/local/sbin/ptydrive", data=json.dumps({"argv": argv, "password": pw or user.pw, **kw}).encode(), timeout=90).stdout)
        if code is not None and r["code"] != code:
            raise LabError(f"vpnctl {' '.join(argv)}: kod {r['code']} zamiast {code}: {r['out'][-400:]}")
        if r["secret"] and r["code"] == 0:
            user.secret, user.used = r["secret"], {r["step"]}
        if pw and r["code"] == 0:
            user.pw = pw
        return r

    def profile(self, cn):
        return self.lab.out("srv", f"cat /run/vpnctl/export/{cn}.ovpn")

    def findings(self, code=6):
        return [(f["code"], f["target"]) for f in self.v("audit", code=code).get("findings", [])]

    # --- klient -----------------------------------------------------------------
    def decisions(self, cur, cn):
        for _ in range(10):
            d = re.findall(rf"decision=\w+ reason=(\S+) cn={re.escape(cn)} ", server.journal(self.lab, cur, AUTHD))
            if d:
                return d
            time.sleep(0.2)
        return []

    def gone(self, *cns, timeout=15):
        end = time.time() + timeout
        while set(cns) & set(server.sessions(self.lab)):
            if time.time() > end:
                return False
            time.sleep(0.3)
        return True

    def connect(self, role, cn, prof, creds, **req):
        """Zwraca (wynik klienta, przyczyny z dziennika authd, dziennik OpenVPN)."""
        self.gone(cn)
        cur = server.cursor(self.lab)
        r = server.client(self.lab, role, {"profile": prof, "timeout": 12, **creds, **req})
        # Bez rozmowy z authd (odrzucenie w TLS) brak wpisu jest oczekiwany
        return r, self.decisions(cur, cn), server.journal(self.lab, cur)

    def record(self, tid, ok, what, evidence=""):
        with self.out_lock:
            self.results.append({"id": tid, "status": "PASS" if ok else "FAIL", "test": what, "evidence": str(evidence)})
            print(f"{'PASS' if ok else 'FAIL'}  {tid:<6} {what}" + (f" | {evidence}" if evidence != "" else ""), flush=True)
        return ok

    def allowed(self, tid, what, cn, prof, creds, ip, role="c1", **kw):
        r, d, _ = self.connect(role, cn, prof, creds, **kw)
        return self.record(tid, r["state"] == "connected" and r["ip"] == ip and r["ping"] and d[-1:] == ["ok"], what, f"{r['state']} {r['ip']} {','.join(d)}")

    def denied(self, tid, what, cn, prof, creds, reason, role="c1", **kw):
        """reason: kod z authd albo 'revoked', gdy odrzuca już TLS."""
        r, d, j = self.connect(role, cn, prof, creds, **kw)
        good = f"certificate revoked: " in j and cn in j and not d if reason == "revoked" else set(d) == {reason}
        return self.record(tid, r["state"] not in ("connected", "ended") and r["ip"] is None and good, what,
                           f"{r['state']} {','.join(d) or ('certificate revoked' if reason == 'revoked' and good else 'brak wpisu')}")

    def hold(self, role, cn, prof, creds, *, answers=(), seconds=90, **req):
        return Held(self, role, cn, prof, creds, answers, seconds, req)

    def run(self, groups, workers=6):
        def one(g):
            try:
                g()
            except Exception as e:  # błąd narzędzia albo nieoczekiwany kod vpnctl
                with self.out_lock:
                    self.errors.append(f"{getattr(g, '__name__', g)}: {type(e).__name__}: {e}"[:600])
                    print("BŁĄD ", self.errors[-1], flush=True)
        with ThreadPoolExecutor(workers) as ex:
            list(ex.map(one, groups))


class Held:
    """Trwająca sesja prawdziwego klienta, kończona przez stop()."""
    n = 0

    def __init__(self, il, role, cn, prof, creds, answers, seconds, req):
        Held.n += 1
        self.il, self.role, self.cn, self.flag, self.cur = il, role, cn, f"/run/vpnctl-stop-{Held.n}", server.cursor(il.lab)
        body = {"profile": prof, "timeout": 20, "hold": seconds, "retry_max": 5, "stop_file": self.flag, "answers": list(answers), **creds, **req}
        self.box, self.th = {}, threading.Thread(target=lambda: self.box.update(server.client(il.lab, role, body)))
        self.th.start()
        for _ in range(60):
            if cn in server.sessions(il.lab):
                return
            time.sleep(0.3)
        raise LabError(f"sesja {cn} nie powstała: {self.stop()}")

    def reasons(self):
        return self.il.decisions(self.cur, self.cn)

    def wait_reason(self, reason, timeout=20):
        for _ in range(timeout * 2):
            if reason in self.reasons():
                return True
            time.sleep(0.5)
        return False

    def stop(self):
        self.il.lab.sh(self.role, f"touch {self.flag}")
        self.th.join()
        self.il.lab.sh(self.role, f"rm -f {self.flag}")
        return self.box


def quote(s):
    return "'" + str(s).replace("'", "'\\''") + "'"
