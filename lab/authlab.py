"""Syntetyczni użytkownicy i wdrożenie prototypu autoryzacji w kontenerze serwera."""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import sys
import threading
import time

import server
from vpnlab import NET, REPO, SERVER_CN, parallel

sys.path.insert(0, str(REPO / "runtime"))
import vpnctl_authd  # noqa: E402

AUTHD = "vpnctl-authd.service"
HELPER = "/usr/local/libexec/vpnctl/vpnctl-auth-helper"
AUTH_CONF = f"""script-security 2
auth-user-pass-verify {HELPER} via-file
auth-user-pass-optional
tmp-dir /run/vpnctl-tmp
"""
TOKENS = "auth-gen-token 28800 external-auth\n"


def totp(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


class AuthLab:
    """devices: {cn: (login, tryb)}. Dane logowania powstają na nowo przy każdym uruchomieniu."""

    def __init__(self, lab, devices):
        self.lab, self.devices, self.srv = lab, devices, lab.ip("srv")
        self.users = {u: {"id": f"u{i}", "pw": "Zażółć " + secrets.token_urlsafe(12), "totp": base64.b32encode(secrets.token_bytes(20)).decode(), "used": set()}
                      for i, u in enumerate(dict.fromkeys(u for u, _ in devices.values()), 1)}
        self.pki = lab.pki.init()
        self.pki.issue("server", SERVER_CN, "server")
        for cn in devices:  # openssl ca prowadzi wspólną bazę, więc kolejno
            self.pki.issue(cn, cn)
        self.host = {cn: i for i, cn in enumerate(devices, 10)}
        self.lock = threading.Lock()

    def device_file(self, cn, **kw):
        u, mode = self.devices[cn]
        return json.dumps({"schema": 1, "cn": cn, "user_id": self.users[u]["id"], "mode": mode, "sha256": self.pki.info(cn)["sha256"],
                           "ip": f"{NET}.{self.host[cn]}", "netmask": "255.255.255.0", "enabled": True, "version": 1, **kw})

    def put_device(self, cn, **kw):
        self.lab.push("srv", {f"/etc/openvpn/vpnctl-policy/devices/{cn}.json": (self.device_file(cn, **kw), "root", "vpn-auth", 0o640)})

    def user_file(self, u, **kw):
        return json.dumps({"schema": 1, "id": self.users[u]["id"], "login": u, "enabled": True, "version": 1, **kw})

    def deploy(self, extra=""):
        lab, sysd = self.lab, REPO / "runtime/system"
        server.prepare(lab)
        lab.sh("srv", """set -e
systemctl stop openvpn-server@vpnctl vpnctl-authd.socket vpnctl-authd.service 2>/dev/null || true
getent passwd vpn-auth >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin vpn-auth
rm -rf /etc/openvpn/vpnctl-policy /var/lib/vpn-auth
install -d -o root -g vpn-auth -m 0750 /etc/openvpn/vpnctl-policy /etc/openvpn/vpnctl-policy/devices /etc/openvpn/vpnctl-policy/users /var/lib/vpn-auth /var/lib/vpn-auth/passwords
install -d -o vpn-auth -g vpn-auth -m 0700 /var/lib/vpn-auth/totp
install -d -m 0755 /usr/local/libexec/vpnctl /etc/systemd/system/openvpn-server@vpnctl.service.d""")
        rd = lambda p: p.read_text()
        f = server.base_files(lab, self.host)
        f |= {HELPER: (rd(REPO / "runtime/vpnctl-auth-helper"), "root", "root", 0o755),
              "/usr/local/libexec/vpnctl/vpnctl_authd.py": (rd(REPO / "runtime/vpnctl_authd.py"), "root", "root", 0o644),
              "/etc/systemd/system/vpnctl-authd.socket": (rd(sysd / "vpnctl-authd.socket"), "root", "root", 0o644),
              "/etc/systemd/system/vpnctl-authd.service": (rd(sysd / "vpnctl-authd.service"), "root", "root", 0o644),
              "/etc/systemd/system/openvpn-server@vpnctl.service.d/vpnctl.conf": (rd(sysd / "openvpn-dropin.conf"), "root", "root", 0o644),
              "/etc/tmpfiles.d/vpnctl.conf": (rd(sysd / "tmpfiles.conf"), "root", "root", 0o644),
              "/etc/pam.d/vpnctl-totp": (rd(sysd / "pam-vpnctl-totp"), "root", "root", 0o644)}
        hashes = parallel(lambda u: vpnctl_authd.hash_password(u["pw"]), self.users.values())
        for (login, u), h in zip(self.users.items(), hashes):
            f[f"/etc/openvpn/vpnctl-policy/users/{u['id']}.json"] = (self.user_file(login), "root", "vpn-auth", 0o640)
            f[f"/var/lib/vpn-auth/passwords/{u['id']}"] = (h, "root", "vpn-auth", 0o640)
            # bez kodów ratunkowych; reset wykonuje administrator
            f[f"/var/lib/vpn-auth/totp/{u['id']}"] = (f"{u['totp']}\n\" RATE_LIMIT 3 30\n\" WINDOW_SIZE 3\n\" DISALLOW_REUSE\n\" TOTP_AUTH\n",
                                                     "vpn-auth", "vpn-auth", 0o600)
        f["/etc/openvpn/vpnctl-policy/settings.json"] = (json.dumps({"schema": 1, "token_lifetime_seconds": 28800}), "root", "vpn-auth", 0o640)
        for cn in self.devices:
            f[f"/etc/openvpn/vpnctl-policy/devices/{cn}.json"] = (self.device_file(cn), "root", "vpn-auth", 0o640)
        lab.push("srv", f)
        lab.sh("srv", "systemd-tmpfiles --create /etc/tmpfiles.d/vpnctl.conf; systemctl daemon-reload; systemctl start vpnctl-authd.socket")
        server.start(lab, server.BASE_CONF + AUTH_CONF + extra)

    def code(self, login):
        """Świeży, nieużyty kod. Okno 3 dopuszcza następny krok, więc rzadko trzeba czekać."""
        u = self.users[login]
        while True:
            now = int(time.time()) // 30
            with self.lock:
                for s in (now, now + 1):  # kod z poprzedniego kroku mógłby wygasnąć w drodze
                    if s not in u["used"]:
                        u["used"].add(s)
                        return totp(u["totp"], s)
            time.sleep(1)

    def creds(self, cn, kind):
        u = self.users[self.devices[cn][0]]
        c = {"username": self.devices[cn][0]}
        if kind == "none":
            return {}
        if kind == "pass":
            return c | {"password": u["pw"]}
        if kind == "totp":
            return c | {"password": self.code(c["username"])}
        return c | {"password": u["pw"], "otp": self.code(c["username"])}

    RIGHT = {"cert": "none", "cert-pass": "pass", "cert-totp": "totp", "cert-pass-totp": "both"}

    def connect(self, role, cn, creds, *, tag=None, profile=None, **req):
        prof = profile or self.pki.profile(tag or cn, self.srv, login=bool(creds), challenge="otp" in creds)
        return server.client(self.lab, role, {"profile": prof, "timeout": 20, **creds, **req})
