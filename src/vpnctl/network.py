"""DNS i tryb ruchu klientów oraz brama: przekazywanie pakietów i NAT we własnej tablicy nftables.

Klient dostaje ustawienia z serwera przy łączeniu, z pliku CCD swojego urządzenia, więc profile się nie zmieniają.
Brama działa tylko po włączeniu (nat = on). Zmienia wyłącznie tablicę inet vpnctl, pliki /etc/vpnctl/network.* i ip_forward.
"""
import ipaddress
import json
import re
import subprocess
from pathlib import Path

from . import VpnctlError
from .config import remove_file, write_file

UNIT = "vpnctl-network.service"
# Adres jest ten sam u wszystkich i donikąd nie prowadzi: serwer nie obsługuje IPv6, a klient odrzuca je u siebie
IPV6 = "fd76:706e:6374::2/64 fd76:706e:6374::1"
BLOCKED = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3"
HOME = tuple(map(ipaddress.IPv4Network, ("192.168.0.0/23", "192.168.2.0/24", "192.168.8.0/24", "192.168.10.0/24", "192.168.18.0/24", "192.168.50.0/24", "192.168.88.0/24",
                                         "192.168.100.0/24", "192.168.178.0/24", "10.0.0.0/23", "10.1.1.0/24", "172.17.0.0/16")))


def tun(cfg):
    return f"tun-{cfg.instance[:11]}"


def override(reg, device_id):
    r = reg.one("SELECT value FROM meta WHERE key=?", f"traffic:{device_id}")
    return r["value"] if r else None


def is_full(cfg, reg, device_id):
    return (override(reg, device_id) or cfg.traffic) == "full"


def any_full(cfg, reg):
    return cfg.traffic == "full" or bool(reg.one("SELECT 1 FROM meta WHERE key LIKE 'traffic:%' AND value='full'"))


def needs_gateway(cfg, full=False):
    return bool(full or cfg.traffic == "full" or cfg.routes or any(d != cfg.server_ip for d in cfg.dns))


def pushes(cfg, full):
    """Opcje wysyłane klientowi. DNS zawsze idzie przez tunel, także w trybie split."""
    out = [f"dhcp-option DNS {d}" for d in cfg.dns] + ([f"dhcp-option DOMAIN {cfg.domain}"] if cfg.domain else [])
    out += [f"route {d} 255.255.255.255" for d in cfg.dns if d not in cfg.subnet and not any(d in r for r in cfg.routes)]
    if full:
        out += ["redirect-gateway def1 ipv6", f"ifconfig-ipv6 {IPV6}", "block-ipv6"] + (["block-outside-dns"] if cfg.dns else [])
    return out


def ruleset(cfg, internet):
    """Tablica ładowana atomowo. Dotyczy tylko ruchu przechodzącego z i do interfejsu VPN, nigdy ruchu do samego serwera."""
    t, allow = tun(cfg), []
    if cfg.routes:
        allow.append(f"ip daddr {{ {', '.join(map(str, ipaddress.collapse_addresses(cfg.routes)))} }} accept")
    if dns := [str(d) for d in cfg.dns if d != cfg.server_ip]:
        allow.append(f"ip daddr {{ {', '.join(dns)} }} meta l4proto {{ tcp, udp }} th dport 53 accept")
    allow.append(f"ip daddr {{ {BLOCKED} }} reject with icmpx type admin-prohibited")
    if internet:
        allow.append("accept")
    rules = "\n\t\t".join(allow)
    return f"""# Wygenerowane przez vpnctl. Ustawienia zmienia vpnctl network set
table inet vpnctl
delete table inet vpnctl
table inet vpnctl {{
	chain forward {{
		type filter hook forward priority filter; policy accept;
		iifname "{t}" jump from_vpn
		oifname "{t}" jump to_vpn
	}}
	chain from_vpn {{
		oifname "{t}" reject with icmpx type admin-prohibited
		meta nfproto ipv6 reject with icmpx type admin-prohibited
		ip saddr != {cfg.subnet} drop
		{rules}
		reject with icmpx type admin-prohibited
	}}
	chain to_vpn {{
		ct state established,related accept
		drop
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr {cfg.subnet} ip daddr != {cfg.subnet} oifname != "{t}" masquerade
	}}
}}
"""


def home_conflicts(routes):
    return [str(r) for r in routes if any(r.overlaps(h) for h in HOME)]


def blockers(ruleset_json, t):
    """Cudze łańcuchy forward z polityką drop, które nie przepuszczają ruchu VPN. Zwraca [(opis, polecenia)].

    Zgoda w naszej tablicy nie znosi drop w innej, więc regułę musi dodać administrator w swoim narzędziu.
    """
    items = ruleset_json.get("nftables", [])
    chains, out = [i["chain"] for i in items if "chain" in i], []
    for c in chains:
        if c.get("hook") != "forward" or c.get("policy") != "drop" or c["family"] not in ("ip", "inet") or c["table"] == "vpnctl":
            continue
        same = lambda x: (x["family"], x["table"]) == (c["family"], c["table"])
        names = {x["name"] for x in chains if same(x)}
        ok = set()
        for r in (i["rule"] for i in items if "rule" in i):
            e = r.get("expr", [])
            if same(r) and any("accept" in x for x in e):
                ok |= {m["left"]["meta"]["key"] for m in (x["match"] for x in e if "match" in x)
                       if m.get("right") == t and isinstance(m.get("left"), dict) and "meta" in m["left"]}
        if "ufw-user-forward" in names:
            if "iifname" not in ok:
                out.append(("ufw blokuje ruch przechodzący przez serwer.", [f"sudo ufw route allow in on {t}"]))
        elif not {"iifname", "oifname"} <= ok:
            docker = "DOCKER-USER" in names
            cmds = ([f"sudo iptables -I DOCKER-USER -i {t} -j ACCEPT", f"sudo iptables -I DOCKER-USER -o {t} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"] if docker else
                    [f"sudo nft insert rule {c['family']} {c['table']} {c['name']} iifname {t} accept", f"sudo nft insert rule {c['family']} {c['table']} {c['name']} oifname {t} ct state established,related accept"])
            out.append((f"{'Docker' if docker else 'Inna zapora'} blokuje ruch przechodzący (tablica {c['table']}, łańcuch {c['name']}). Dodaj reguły i zapisz je na stałe w swojej zaporze.", cmds))
    return out


class System:
    """Zmiany w systemie. Testy bez roota podstawiają własną wersję."""

    def __init__(self, paths):
        self.nft, self.sysctl = paths.network_nft, paths.network_sysctl
        self.forward = paths.root / "proc/sys/net/ipv4/ip_forward"

    @staticmethod
    def run(*a, data=None, ok=False):
        try:
            p = subprocess.run(a, input=data, stdin=None if data else subprocess.DEVNULL, capture_output=True, text=True)
        except FileNotFoundError:
            raise VpnctlError(f"Brak programu {a[0]}." + (" Zainstaluj: apt install nftables" if a[0] == "nft" else ""), 4)
        if p.returncode and not ok:
            raise VpnctlError(f"{' '.join(a[:3])}: {p.stderr.strip()[-300:]}", 5)
        return p

    def forwarding(self):
        return self.forward.read_text().strip()

    def check(self, text):
        self.run("nft", "-c", "-f", "-", data=text)

    def enable(self, text):
        """Najpierw reguły, potem przekazywanie. Jednostka robi to samo przy starcie systemu."""
        write_file(self.nft, text)
        write_file(self.sysctl, "# Wygenerowane przez vpnctl\nnet.ipv4.ip_forward = 1\n")
        self.run("systemctl", "enable", UNIT)
        self.run("systemctl", "restart", UNIT)

    def disable(self, restore):
        """Usuwa wyłącznie własne elementy. Zwraca True, gdy przekazywanie wróciło do stanu wyłączonego."""
        restore = restore and not self.forward_configured() and self.forwarding() == "1"
        if restore:
            self.forward.write_text("0\n")
        self.run("systemctl", "disable", "--now", UNIT, ok=True)
        if self.present():
            self.run("nft", "delete", "table", "inet", "vpnctl")
        remove_file(self.nft)
        remove_file(self.sysctl)
        return restore

    def present(self):
        return self.run("nft", "list", "table", "inet", "vpnctl", ok=True).returncode == 0

    def forward_configured(self):
        """Czy ktoś inny włącza przekazywanie w plikach sysctl."""
        files = [Path("/etc/sysctl.conf"), Path("/etc/ufw/sysctl.conf"), *(f for d in ("/etc", "/run", "/usr/local/lib", "/usr/lib") for f in Path(d, "sysctl.d").glob("*.conf"))]
        rx = re.compile(r"^\s*-?net[./]ipv4[./](ip_forward|conf[./]all[./]forwarding)\s*=\s*1", re.M)
        return any(rx.search(f.read_text(errors="replace")) for f in files if f.is_file())

    def blockers(self, t):
        p = self.run("nft", "-j", "list", "ruleset", ok=True)
        try:
            return blockers(json.loads(p.stdout), t)
        except ValueError:
            return [("Nie można odczytać reguł nftables.", ["sudo nft list ruleset"])]

    def problems(self, text, t):
        """Co przeszkadza włączonej bramie. Pusta lista oznacza, że działa."""
        out = []
        if not self.nft.exists() or self.nft.read_text() != text or not self.present():
            out.append("Brak reguł bramy VPN albo są nieaktualne. sudo systemctl restart " + UNIT if self.nft.exists() and self.nft.read_text() == text else
                       "Plik reguł bramy VPN różni się od ustawień. sudo vpnctl network apply")
        if self.forwarding() != "1":
            out.append(f"Przekazywanie pakietów jest wyłączone. sudo systemctl restart {UNIT}")
        if self.run("systemctl", "is-enabled", "--quiet", UNIT, ok=True).returncode:
            out.append(f"Brama nie włączy się po restarcie systemu. sudo systemctl enable {UNIT}")
        return out + [f"{d} {' ; '.join(c)}" for d, c in self.blockers(t)]

    def restart_server(self, instance):
        """True, gdy serwer działał i został uruchomiony ponownie."""
        unit = f"openvpn-server@{instance}.service"
        if self.run("systemctl", "is-active", "--quiet", unit, ok=True).returncode:
            return False
        self.run("systemctl", "restart", unit)
        return True
