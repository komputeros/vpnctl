"""Ustawienia i ścieżki. Plik INI: /etc/vpnctl/vpnctl.conf (root, 0600)."""
import configparser
import grp
import ipaddress
import os
import pwd
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import VpnctlError

MODES = ("cert", "cert-pass", "cert-totp", "cert-pass-totp")
NEEDS = {"cert": (False, False), "cert-pass": (True, False), "cert-totp": (False, True), "cert-pass-totp": (True, True)}

DEFAULTS = {
    "network": {"subnet": "10.203.47.0/24", "server_ip": "10.203.47.1", "pool_start": "10.203.47.10",
                "pool_end": "10.203.47.250", "exclude": "", "routes": "",
                "traffic": "split", "dns": "", "domain": "", "nat": ""},
    "server": {"instance": "vpnctl", "remote": "", "port": "1194", "name": "vpnctl-server"},
    "auth": {"token_lifetime": "8h"},
    "certificates": {"days": "365", "warn_days": "30"},
    "export": {"ttl_minutes": "30"},
    "ca": {"mode": ""},
}


@dataclass
class Paths:
    """Wszystkie ścieżki względem root, żeby testy działały w katalogu tymczasowym."""
    root: Path = Path("/")

    def __getattr__(self, name):
        table = {
            "config": "etc/vpnctl/vpnctl.conf", "state": "var/lib/vpnctl", "db": "var/lib/vpnctl/vpnctl.db", "ca": "var/lib/vpnctl/ca",
            "pending": "var/lib/vpnctl/pending", "monitor": "run/vpnctl-monitor",
            "ccd": "etc/openvpn/ccd", "certs": "etc/openvpn/certificates", "private": "etc/openvpn/private",
            "policy": "etc/openvpn/vpnctl-policy", "secrets": "var/lib/vpn-auth", "run": "run/vpnctl",
            "export": "run/vpnctl/export", "work": "run/vpnctl/work", "lock": "run/vpnctl/lock", "mgmt": "run/openvpn-server",
            "network_nft": "etc/vpnctl/network.nft", "network_sysctl": "etc/vpnctl/network.sysctl", "network_live": "var/lib/vpnctl/network.live",
        }
        if name not in table:
            raise AttributeError(name)
        return self.root / table[name]


@dataclass
class Config:
    subnet: ipaddress.IPv4Network
    server_ip: ipaddress.IPv4Address
    pool: tuple
    exclude: frozenset
    instance: str
    remote: str
    port: int
    server_name: str
    token_seconds: int
    days: int
    warn_days: int
    ttl_minutes: int
    routes: tuple = ()
    ca: str = ""
    traffic: str = "split"
    dns: tuple = ()
    domain: str = ""
    nat: str = ""
    raw: dict = field(default_factory=dict, repr=False)


TOKEN_MIN, TOKEN_MAX = 300, 168 * 3600


def parse_lifetime(text):
    """'8h' albo '90m'. Zwraca sekundy."""
    m = re.fullmatch(r"([0-9]{1,5})([hm])", str(text).strip().lower())
    v = int(m[1]) * (3600 if m[2] == "h" else 60) if m else 0
    if not TOKEN_MIN <= v <= TOKEN_MAX:
        raise ValueError("ważność tokenu podaj jako np. 8h albo 90m, w zakresie od 5m do 168h")
    return v


def format_lifetime(seconds):
    return f"{seconds // 3600}h" if seconds % 3600 == 0 else f"{seconds // 60}m"


def set_option(path, section, key, value):
    set_options(path, section, {key: value})


def set_options(path, section, values):
    """Zmienia wartości jednym zapisem, zachowując komentarze administratora. None usuwa ustawienie."""
    text = path.read_text(encoding="utf-8")
    for key, value in values.items():
        text = _set(text, section, key, value)
    write_file(path, text, 0o600)


def _set(text, section, key, value):
    lines, out, here, done = text.splitlines(), [], None, value is None
    for line in lines:
        if m := re.fullmatch(r"\s*\[([^]]+)\]\s*", line):
            if here == section and not done:
                out.append(f"{key} = {value}")
                done = True
            here = m[1]
        elif here == section and re.match(rf"\s*{re.escape(key)}\s*[=:]", line):
            if done:
                continue
            line, done = f"{key} = {value}", True
        out.append(line)
    if not done:
        out += ([] if here == section else [f"[{section}]"]) + [f"{key} = {value}"]
    return "\n".join(out) + "\n"


def load(path):
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_dict(DEFAULTS)
    if path is not None:
        try:
            with open(path, encoding="utf-8") as f:
                cp.read_file(f)
        except FileNotFoundError:
            raise VpnctlError(f"Brak konfiguracji {path}.", 4)
        except (OSError, configparser.Error) as e:
            raise VpnctlError(f"Nie można odczytać konfiguracji {path}: {type(e).__name__}.", 4)
    unknown = [f"{s}.{k}" for s in cp.sections() for k in cp[s] if k not in DEFAULTS.get(s, {})]
    if unknown:
        raise VpnctlError(f"Nieznane ustawienia: {', '.join(unknown)}.", 2)
    try:
        n, s = cp["network"], cp["server"]
        net = ipaddress.IPv4Network(n["subnet"])
        a, b, srv = (ipaddress.IPv4Address(n[k]) for k in ("pool_start", "pool_end", "server_ip"))
        exc = frozenset(ipaddress.IPv4Address(x) for x in n["exclude"].replace(",", " ").split())
        if not (a in net and b in net and srv in net and a <= b):
            raise ValueError("pula lub adres serwera poza podsiecią")
        c = Config(net, srv, (a, b), exc, s["instance"], s["remote"], int(s["port"]), s["name"],
                   parse_lifetime(cp["auth"]["token_lifetime"]), int(cp["certificates"]["days"]), int(cp["certificates"]["warn_days"]),
                   int(cp["export"]["ttl_minutes"]), tuple(ipaddress.IPv4Network(x) for x in n["routes"].replace(",", " ").split()),
                   cp["ca"]["mode"], n["traffic"], tuple(ipaddress.IPv4Address(x) for x in n["dns"].replace(",", " ").split()), n["domain"], n["nat"])
        check_network(c)
        if path is not None and c.ca not in ("local", "separate"):
            raise ValueError("ca.mode musi mieć wartość local albo separate")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", c.instance) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}", c.server_name):
            raise ValueError("nazwa instancji lub serwera")
        if c.remote and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", c.remote):
            raise ValueError("server.remote")
        for name, v, lo, hi in (("port", c.port, 1, 65535), ("days", c.days, 1, 3650), ("warn_days", c.warn_days, 1, 365), ("ttl_minutes", c.ttl_minutes, 1, 1440)):
            if not lo <= v <= hi:
                raise ValueError(f"{name} musi być w zakresie {lo}–{hi}")
    except (KeyError, ValueError) as e:
        raise VpnctlError(f"Błędna konfiguracja: {e}.", 2)
    return c


def check_network(c):
    if c.traffic not in ("split", "full"):
        raise ValueError("network.traffic musi mieć wartość split albo full")
    if c.nat not in ("", "on", "off"):
        raise ValueError("network.nat musi mieć wartość on albo off")
    if len(c.dns) > 4 or len(set(c.dns)) != len(c.dns) or any(d.is_loopback or d.is_link_local or d.is_multicast or d.is_unspecified or d in c.subnet and d != c.server_ip for d in c.dns):
        raise ValueError("network.dns: do czterech różnych adresów IPv4 serwerów DNS, dostępnych z serwera VPN")
    if c.domain and not (len(c.domain) <= 200 and re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", c.domain)):
        raise ValueError("network.domain: nazwa domeny małymi literami, np. firma.lan")
    if any(r.prefixlen == 0 for r in c.routes):
        raise ValueError("network.routes: cały ruch włącza traffic = full, nie trasa 0.0.0.0/0")
    if any(r.overlaps(c.subnet) for r in c.routes):
        raise ValueError("network.routes nakłada się na podsieć VPN")


def write_file(path, body, mode=0o600, owner="root", group="root"):
    """Atomowa podmiana w tym samym katalogu, z fsync pliku i katalogu. Nie podąża za dowiązaniem."""
    path = Path(path)
    body = body.encode() if isinstance(body, str) else body
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".vpnctl-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            os.fchmod(f.fileno(), mode)
            if os.geteuid() == 0:
                os.fchown(f.fileno(), pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    d = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def remove_file(path):
    Path(path).unlink(missing_ok=True)
