"""Konfiguracja serwera OpenVPN w kontenerze labu oraz odczyt dowodów po stronie serwera."""
import json

from vpnlab import NET, REPO, SERVER_CN

BASE_CONF = f"""# Wygenerowane przez lab/. Tylko laboratorium.
proto udp4
port 1194
dev tun-vpnlab
dev-type tun
topology subnet
server {NET}.0 255.255.255.0 nopool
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
keepalive 5 20
hand-window 15
status /run/openvpn-server/vpnctl.status 1
status-version 2
management /run/openvpn-server/vpnctl.sock unix
management-client-user root
verb 3
"""
UNIT = "openvpn-server@vpnctl.service"


def ccd(host):
    return f"ifconfig-push {NET}.{host} 255.255.255.0\n"


def base_files(lab, ccds):
    p = lab.pki
    f = {
        "/etc/openvpn/certificates/ca.crt": (p.read("ca.crt"), "root", "vpn-svc", 0o640),
        "/etc/openvpn/certificates/server.crt": (p.read("server.crt"), "root", "vpn-svc", 0o640),
        "/etc/openvpn/certificates/crl.pem": (p.read("crl.pem"), "root", "vpn-svc", 0o640),
        "/etc/openvpn/private/server.key": (p.read("server.key"), "root", "root", 0o600),
        "/etc/openvpn/private/tc2-server.key": (p.read("tc2-server.key"), "root", "root", 0o600),
    }
    for cn, host in ccds.items():
        f[f"/etc/openvpn/ccd/{cn}"] = (ccd(host), "root", "vpn-svc", 0o640)
    return f


def prepare(lab):
    lab.sh("srv", """set -e
getent passwd vpn-svc >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin vpn-svc
install -d -o root -g vpn-svc -m 0750 /etc/openvpn/certificates /etc/openvpn/ccd
install -d -o root -g root -m 0700 /etc/openvpn/private
rm -f /etc/openvpn/ccd/*""")
    for r in ("c1", "c2"):
        lab.push(r, {"/usr/local/sbin/labclient": ((REPO / "lab/labclient.py").read_text(), "root", "root", 0o755)})


def start(lab, conf):
    lab.push("srv", {"/etc/openvpn/server/vpnctl.conf": (conf, "root", "root", 0o600)})
    lab.sh("srv", f"""systemctl reset-failed {UNIT} 2>/dev/null; systemctl restart {UNIT}
for i in $(seq 50); do journalctl -u {UNIT} _SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value {UNIT}) -o cat | grep -q 'Initialization Sequence Completed' && exit 0; sleep .1; done
journalctl -u {UNIT} -o cat -n 25 >&2; exit 1""")


def cursor(lab):
    return lab.out("srv", "journalctl -n0 --show-cursor -q | sed -n 's/^-- cursor: //p'").strip()


def journal(lab, cur, unit=UNIT):
    return lab.out("srv", f"journalctl --after-cursor='{cur}' -u {unit} -o cat -q")


def sessions(lab):
    """{CN: IP} dla sesji z przydzielonym adresem."""
    o = lab.out("srv", "cat /run/openvpn-server/vpnctl.status")
    return {f[1]: f[3] for f in (l.split(",") for l in o.splitlines()) if f[0] == "CLIENT_LIST" and f[3]}


def client(lab, role, req):
    t = req.get("timeout", 20) + req.get("hold", 0) + 30
    return json.loads(lab.sh(role, "exec /usr/local/sbin/labclient", data=json.dumps(req).encode(), timeout=t).stdout)
