"""vpnctl init: katalogi, rejestr, a z --local-ca także CA i klucze serwera. Pełny instalator należy do I4."""
import grp
import os
import pwd

from . import VpnctlError, pki, policy, profiles
from .config import format_lifetime, write_file
from .registry import Registry

LAYOUT = (("etc/vpnctl", 0o700, "root", "root"), ("var/lib/vpnctl", 0o700, "root", "root"),
          ("etc/openvpn/ccd", 0o750, "root", "vpn-svc"), ("etc/openvpn/certificates", 0o750, "root", "vpn-svc"),
          ("etc/openvpn/private", 0o700, "root", "root"), ("etc/openvpn/vpnctl-policy", 0o750, "root", "vpn-auth"),
          ("etc/openvpn/vpnctl-policy/devices", 0o750, "root", "vpn-auth"), ("etc/openvpn/vpnctl-policy/users", 0o750, "root", "vpn-auth"),
          ("var/lib/vpn-auth", 0o750, "root", "vpn-auth"), ("var/lib/vpn-auth/passwords", 0o750, "root", "vpn-auth"),
          ("var/lib/vpn-auth/totp", 0o700, "vpn-auth", "vpn-auth"), ("run/vpnctl", 0o700, "root", "root"),
          ("run/vpnctl/export", 0o700, "root", "root"), ("run/vpnctl/work", 0o700, "root", "root"))

TEMPLATE = """# Ustawienia vpnctl. Po zmianie [network] lub [server] wygeneruj konfigurację: vpnctl server-config
[network]
subnet = {c.subnet}
server_ip = {c.server_ip}
pool_start = {c.pool[0]}
pool_end = {c.pool[1]}
# Adresy, których nie wolno przydzielać, po spacji
exclude =
# Sieci dostępne przez VPN, np. 192.168.1.0/24. Klient dostaje tylko trasę, ruch i NAT ustawia administrator
routes = {routes}

[server]
instance = {c.instance}
# Publiczny adres lub nazwa serwera wpisywana do profili
remote = {c.remote}
port = {c.port}
name = {c.server_name}

[auth]
# Zmieniaj przez: vpnctl settings token-lifetime 8h
token_lifetime = {life}

[certificates]
days = {c.days}
warn_days = {c.warn_days}

[export]
ttl_minutes = {c.ttl_minutes}
"""


def template(cfg):
    return TEMPLATE.format(c=cfg, routes=" ".join(map(str, cfg.routes)), life=format_lifetime(cfg.token_seconds))


def layout(paths):
    for rel, mode, user, group in LAYOUT:
        p = paths.root / rel
        p.mkdir(parents=True, exist_ok=True)
        if p.is_symlink():
            raise VpnctlError(f"{p} jest dowiązaniem symbolicznym. Przerywam.", 5)
        os.chmod(p, mode)
        if os.geteuid() == 0:
            os.chown(p, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)


def init(cfg, paths, ca, local_ca, actor="system", release="dev"):
    """Powtarzalne: niczego istniejącego nie nadpisuje."""
    if os.geteuid() == 0:
        for u in ("vpn-svc", "vpn-auth"):
            try:
                pwd.getpwnam(u)
            except KeyError:
                raise VpnctlError(f"Brak konta systemowego {u}. Tworzy je instalator.", 4)
    layout(paths)
    done = []
    if not paths.config.exists():
        write_file(paths.config, template(cfg))
        done.append("konfiguracja")
    if not paths.db.exists():
        done.append("rejestr")
    os.umask(0o077)
    Registry(paths.db, actor, release, create=True).db.close()
    policy.put_settings(paths, cfg.token_seconds)
    if local_ca and not ca.available():
        if paths.ca.exists():
            raise VpnctlError("Katalog CA istnieje, ale jest niekompletny. Nie nadpisuję go.", 5)
        ca.init("vpnctl CA")
        done.append("CA")
    if local_ca and not (paths.private / "server.key").exists():
        work = paths.work / "server"
        work.mkdir(mode=0o700, exist_ok=True)
        key, csr = pki.new_key_and_csr(work, cfg.server_name)
        cert = ca.sign("server", csr, 825, "server")
        write_file(paths.certs / "ca.crt", ca.certificate(), 0o640, "root", "vpn-svc")
        write_file(paths.certs / "crl.pem", ca.crl(), 0o640, "root", "vpn-svc")
        write_file(paths.certs / "server.crt", cert, 0o640, "root", "vpn-svc")
        pki.run(["openvpn", "--genkey", "tls-crypt-v2-server", work / "tc2"])
        write_file(paths.private / "tc2-server.key", (work / "tc2").read_bytes())
        write_file(paths.private / "server.key", key)
        for f in work.iterdir():
            f.unlink()
        work.rmdir()
        done.append("certyfikat serwera")
    return {"created": done, "server_config": profiles.server(cfg)}
