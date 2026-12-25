"""Kompletny profil .ovpn oraz konfiguracja serwera."""
import re

from . import VpnctlError
from .config import NEEDS, TOKEN_MAX

ALLOWED = {"client", "dev", "proto", "remote", "nobind", "persist-tun", "remote-cert-tls", "verify-x509-name", "tls-version-min",
           "data-ciphers", "auth-nocache", "explicit-exit-notify", "verb", "auth-user-pass", "static-challenge"}
MARK = "# Wygenerowane przez vpnctl"
INLINE = ("ca", "cert", "key", "tls-crypt-v2")


def client(cfg, mode, ca, cert, key, tc2):
    if not cfg.remote:
        raise VpnctlError("Ustaw server.remote w konfiguracji: publiczny adres serwera dla profili.", 2)
    pw, otp = NEEDS[mode]
    lines = ["client", "dev tun", "proto udp4", f"remote {cfg.remote} {cfg.port}", "nobind", "persist-tun", "remote-cert-tls server",
             f"verify-x509-name {cfg.server_name} name", "tls-version-min 1.2", "data-ciphers AES-256-GCM:CHACHA20-POLY1305",
             "auth-nocache", "explicit-exit-notify 1", "verb 3"]
    if pw or otp:
        lines.append("auth-user-pass")
    if pw and otp:
        lines.append('static-challenge "Kod TOTP" 0')
    text = "\n".join(lines) + "\n"
    for name, body in zip(INLINE, (ca, cert, key, tc2)):
        text += f"<{name}>\n{body.decode().strip()}\n</{name}>\n"
    validate(text, mode)
    return text


def validate(text, mode):
    """Tylko znane dyrektywy i dokładnie jeden komplet materiału klienta."""
    outside, inline = [], None
    count = dict.fromkeys(INLINE, 0)
    for line in text.splitlines():
        if inline:
            inline = None if line == f"</{inline}>" else inline
        elif m := re.fullmatch(r"<([a-z0-9-]+)>", line):
            inline = m[1]
            if inline not in count:
                raise VpnctlError("Niedozwolony blok w profilu.", 5)
            count[inline] += 1
        else:
            outside.append(line.split(" ")[0])
    pw, otp = NEEDS[mode]
    if (inline or set(count.values()) != {1} or not set(outside) <= ALLOWED or ("auth-user-pass" in outside) != (pw or otp)
            or ("static-challenge" in outside) != (pw and otp) or "remote-cert-tls" not in outside or "verify-x509-name" not in outside
            or text.count("PRIVATE KEY-----") != 2 or "tls-crypt-v2 server key" in text):
        raise VpnctlError("Profil nie przeszedł kontroli zawartości.", 5)


def server(cfg):
    routes = "".join(f'push "route {r.network_address} {r.netmask}"\n' for r in cfg.routes)
    return f"""{MARK}. Ustawienia zmieniaj w /etc/vpnctl/vpnctl.conf.
proto udp4
port {cfg.port}
dev tun-{cfg.instance[:11]}
dev-type tun
topology subnet
server {cfg.subnet.network_address} {cfg.subnet.netmask} nopool
verify-client-cert require
remote-cert-tls client
tls-version-min 1.2
dh none
data-ciphers AES-256-GCM:CHACHA20-POLY1305
allow-compression no
ca /etc/openvpn/certificates/ca.crt
cert /etc/openvpn/certificates/server.crt
key /etc/openvpn/private/server.key
tls-crypt-v2 /etc/openvpn/private/tc2-server.key
crl-verify /etc/openvpn/certificates/crl.pem
client-config-dir /etc/openvpn/ccd
ccd-exclusive
user vpn-svc
group vpn-svc
persist-key
persist-tun
keepalive 10 60
status /run/openvpn-server/{cfg.instance}.status 10
status-version 2
management /run/openvpn-server/{cfg.instance}.sock unix
management-client-user root
script-security 2
auth-user-pass-verify /usr/local/libexec/vpnctl/vpnctl-auth-helper via-file
auth-user-pass-optional
tmp-dir /run/vpnctl-tmp
# Górna granica. Właściwą ważność (vpnctl settings token-lifetime) sprawdza vpnctl-authd.
auth-gen-token {TOKEN_MAX} external-auth
{routes}verb 3
"""
