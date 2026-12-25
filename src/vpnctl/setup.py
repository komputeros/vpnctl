"""Pierwsze przygotowanie: katalogi, rejestr i klucze, które powstają na serwerze. Wywołuje je instalator."""
import grp
import os
import pwd

from . import VpnctlError, pki, policy
from .config import format_lifetime, write_file
from .registry import Registry

LAYOUT = (("etc/vpnctl", 0o700, "root", "root"), ("var/lib/vpnctl", 0o700, "root", "root"),
          ("var/lib/vpnctl/pending", 0o700, "root", "root"),
          ("etc/openvpn/ccd", 0o750, "root", "vpn-svc"), ("etc/openvpn/certificates", 0o750, "root", "vpn-svc"),
          ("etc/openvpn/private", 0o700, "root", "root"), ("etc/openvpn/vpnctl-policy", 0o750, "root", "vpn-auth"),
          ("etc/openvpn/vpnctl-policy/devices", 0o750, "root", "vpn-auth"), ("etc/openvpn/vpnctl-policy/users", 0o750, "root", "vpn-auth"),
          ("var/lib/vpn-auth", 0o750, "root", "vpn-auth"), ("var/lib/vpn-auth/passwords", 0o750, "root", "vpn-auth"),
          ("var/lib/vpn-auth/totp", 0o700, "vpn-auth", "vpn-auth"), ("run/vpnctl", 0o700, "root", "root"),
          ("run/vpnctl/export", 0o700, "root", "root"), ("run/vpnctl/work", 0o700, "root", "root"))

TEMPLATE = """# Ustawienia vpnctl. Po ręcznej zmianie: vpnctl network apply (może rozłączyć klientów)
[network]
subnet = {c.subnet}
server_ip = {c.server_ip}
pool_start = {c.pool[0]}
pool_end = {c.pool[1]}
# Adresy, których nie wolno przydzielać, po spacji
exclude =
# Sieci firmowe dostępne przez VPN. To i dns, domain, traffic, nat zmieniaj przez: vpnctl network set
routes = {routes}
{network}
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

[ca]
# local: CA na tym serwerze. separate: CA na osobnej maszynie.
# Nie zmieniaj ręcznie. Przejście wymaga nowej CA i nowych profili, opisuje je docs/WDROZENIE.md
mode = {c.ca}
"""


def template(cfg):
    # Wartości domyślnych nie wpisujemy, żeby plik rozumiała też wersja 0.4.0
    extra = (("traffic", cfg.traffic if cfg.traffic != "split" else ""), ("dns", " ".join(map(str, cfg.dns))), ("domain", cfg.domain), ("nat", cfg.nat))
    return TEMPLATE.format(network="".join(f"{k} = {v}\n" for k, v in extra if v), c=cfg, routes=" ".join(map(str, cfg.routes)), life=format_lifetime(cfg.token_seconds))


def layout(paths):
    for rel, mode, user, group in LAYOUT:
        p = paths.root / rel
        p.mkdir(parents=True, exist_ok=True)
        if p.is_symlink():
            raise VpnctlError(f"{p} jest dowiązaniem symbolicznym. Przerywam.", 5)
        os.chmod(p, mode)
        if os.geteuid() == 0:
            os.chown(p, pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid)


def init(cfg, paths, actor="system", release="dev"):
    """Powtarzalne: niczego istniejącego nie nadpisuje. Zwraca listę utworzonych elementów."""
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
    if not (paths.private / "tc2-server.key").exists():
        out = paths.work / "tc2"
        out.unlink(missing_ok=True)
        pki.run(["openvpn", "--genkey", "tls-crypt-v2-server", out])
        write_file(paths.private / "tc2-server.key", out.read_bytes())
        out.unlink()
        done.append("klucz tls-crypt-v2")
    return done


def bootstrap(ops, ca_password=None):
    """Certyfikat serwera. Lokalna CA podpisuje od razu, osobna dostaje żądanie. True, gdy serwer może ruszyć."""
    if ops.ca.kind == "local" and not ops.ca.exists():
        ops.ca.create(ca_password)
    if not (ops.paths.certs / "server.crt").exists():
        if not ops.reg.one("SELECT 1 FROM ca_requests WHERE kind='server' AND state='waiting'"):
            ops.request_server()
        if ops.ca.ready():
            ops.ca_sign()
    return (ops.paths.certs / "server.crt").exists()
