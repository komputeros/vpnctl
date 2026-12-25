"""DNS, sieci i tryb ruchu klientów oraz brama: przekazywanie pakietów i NAT we własnej tablicy nftables.

Klient dostaje ustawienia z serwera przy łączeniu, z pliku CCD swojego urządzenia, więc profile się nie zmieniają.
Każde urządzenie może mieć własne ustawienia, a brama pilnuje ich po stałym adresie IP. Kogo nie ma w regułach, ten nigdzie nie dotrze.
Brama działa tylko po włączeniu (nat = on). Zmienia wyłącznie tablicę inet vpnctl, pliki /etc/vpnctl/network.* i ip_forward.
"""
import copy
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


def addresses(kind, text):
    return tuple(kind(x) for x in text.replace(",", " ").split())


OWN = {"traffic": str, "routes": lambda t: addresses(ipaddress.IPv4Network, t), "dns": lambda t: addresses(ipaddress.IPv4Address, t), "domain": str}


def own(reg):
    """Własne ustawienia urządzeń: {id: {nazwa: wartość}}. Czego tu nie ma, to obowiązuje domyślne."""
    out = {}
    for r in reg.all("SELECT key, value FROM meta WHERE key LIKE '%:%'"):
        name, _, i = r["key"].partition(":")
        if name in OWN:
            out.setdefault(int(i), {})[name] = OWN[name](r["value"])
    return out


def text(value):
    return value if isinstance(value, str) else " ".join(map(str, value))


def effective(cfg, mine):
    c = copy.copy(cfg)
    for k, v in mine.items():
        setattr(c, k, v)
    return c


def describe(cfg, mine):
    c = effective(cfg, mine)
    return {"traffic": c.traffic, "routes": [str(x) for x in c.routes], "dns": [str(x) for x in c.dns], "domain": c.domain, "own": [k for k in OWN if k in mine]}


def needs_gateway(cfg):
    return bool(cfg.traffic == "full" or cfg.routes or any(d != cfg.server_ip for d in cfg.dns))


def targets(cfg, devices, own):
    """Dokąd serwer ma przekazywać ruch: (czy w ogóle ma, sieci i serwery DNS spoza VPN, czy ktoś wysyła cały ruch). Domyślne ustawienia i aktywne urządzenia."""
    every = [cfg] + [effective(cfg, own.get(d["id"], {})) for d in devices if d["ip"] and d["status"] == d["user_status"] == "active"]
    nets = {r for c in every for r in c.routes}
    nets |= {ipaddress.IPv4Network(d) for c in every for d in c.dns if d not in c.subnet and not any(d in r for r in nets)}
    return any(map(needs_gateway, every)), sorted(nets), any(c.traffic == "full" for c in every)


def own_masquerade(reg):
    """Czy maskaradę ma robić vpnctl. Nie, gdy przy ostatnim zapisie reguł robiła ją już cudza zapora."""
    return not reg.one("SELECT 1 FROM meta WHERE key='masquerade' AND value='foreign'")


def client_options(cfg, mine):
    """Wiersze CCD po adresie. DNS zawsze idzie przez tunel, także w trybie split.

    Wspólne sieci wysyła konfiguracja serwera, więc urządzenie z własną listą najpierw usuwa te, których nie ma mieć.
    """
    c, route = effective(cfg, mine), lambda r: f"route {r.network_address} {r.netmask}"
    out = [f'push-remove "{route(r)}"' for r in cfg.routes if r not in c.routes]
    push = [route(r) for r in c.routes if r not in cfg.routes]
    push += [f"dhcp-option DNS {d}" for d in c.dns] + ([f"dhcp-option DOMAIN {c.domain}"] if c.domain else [])
    push += [f"route {d} 255.255.255.255" for d in c.dns if d not in c.subnet and not any(d in r for r in c.routes)]
    if c.traffic == "full":
        push += ["redirect-gateway def1 ipv6", f"ifconfig-ipv6 {IPV6}", "block-ipv6"] + (["block-outside-dns"] if c.dns else [])
    return out + [f'push "{x}"' for x in push]


REJECT = "reject with icmpx type admin-prohibited"


def access(c):
    """Dokąd wolno urządzeniu z ustawieniami c. Ostatnia reguła zawsze rozstrzyga."""
    out = []
    if c.routes:
        out.append(f"ip daddr {{ {', '.join(map(str, ipaddress.collapse_addresses(c.routes)))} }} accept")
    if dns := [str(d) for d in c.dns if d != c.server_ip]:
        out.append(f"ip daddr {{ {', '.join(dns)} }} meta l4proto {{ tcp, udp }} th dport 53 accept")
    if c.traffic == "full":
        out += [f"ip daddr {{ {BLOCKED} }} {REJECT}", "accept"]
    return (*out, *([] if c.traffic == "full" else [REJECT]))


def ruleset(cfg, devices, own, masquerade=True):
    """masquerade=False: NAT klientów robi już ktoś inny, zostaje sama kontrola dostępu.

    Tablica ładowana atomowo. Dotyczy tylko ruchu przechodzącego z i do interfejsu VPN, nigdy ruchu do samego serwera."""
    t, groups = tun(cfg), {}
    for d in devices:
        if d["ip"] and d["sha256"] and d["status"] == d["user_status"] == "active":
            groups.setdefault(access(effective(cfg, own.get(d["id"], {}))), []).append(d["ip"])
    chains = "".join(f"\tchain p{n} {{\n" + "".join(f"\t\t{r}\n" for r in rules) + "\t}\n" for n, rules in enumerate(groups, 1))
    who = ",\n".join(f"\t\t\t{ip} : jump p{n}" for n, ips in enumerate(groups.values(), 1) for ip in ips)
    who = f"\t\tip saddr vmap {{\n{who}\n\t\t}}\n" if who else ""
    nat = f"""	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr {cfg.subnet} ip daddr != {cfg.subnet} oifname != "{t}" masquerade
	}}
""" if masquerade else ""
    return f"""# Wygenerowane przez vpnctl. Ustawienia zmienia vpnctl network set
table inet vpnctl
delete table inet vpnctl
table inet vpnctl {{
{chains}	chain from_vpn {{
		oifname "{t}" {REJECT}
		meta nfproto ipv6 {REJECT}
		ip saddr != {cfg.subnet} drop
{who}		{REJECT}
	}}
	chain to_vpn {{
		ct state established,related accept
		drop
	}}
	chain forward {{
		type filter hook forward priority filter; policy accept;
		iifname "{t}" jump from_vpn
		oifname "{t}" jump to_vpn
	}}
{nat}}}
"""


def normal(listing):
    """Wynik nft list bez różnic w odstępach i kolejności elementów zbiorów."""
    return " ".join(re.sub(r"\{([^{}]*)\}", lambda m: "{" + ", ".join(sorted(x.strip() for x in m[1].split(","))) + "}", listing).split())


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


NAT = ("MASQUERADE", "SNAT")


def _is_nat(x):
    return "masquerade" in x or "snat" in x or isinstance(x.get("xt"), dict) and x["xt"].get("name") in NAT


def _networks(v):
    """Adresy z reguły w zapisie nft -j. None, gdy to nazwany zbiór albo coś nieznanego."""
    if isinstance(v, dict) and "set" in v:
        parts = [_networks(x) for x in v["set"]]
        return None if None in parts else [n for x in parts for n in x]
    try:
        if isinstance(v, dict) and "prefix" in v:
            return [ipaddress.IPv4Network(f"{v['prefix']['addr']}/{v['prefix']['len']}")]
        if isinstance(v, dict) and "range" in v:
            return list(ipaddress.summarize_address_range(*map(ipaddress.IPv4Address, v["range"])))
        return [ipaddress.IPv4Network(v)] if isinstance(v, str) else None
    except (ValueError, TypeError):
        return None


def _matches(m, subnet, t, net, dev):
    """Czy warunek reguły spełnia ruch z podsieci VPN do sieci net przez interfejs dev: True, False albo None, gdy nie wiadomo albo tylko część."""
    left, right = m.get("left"), m.get("right")
    if not isinstance(left, dict) or m.get("op") not in ("==", "!=", "in"):
        return None
    yes = None
    if (p := left.get("payload")) in ({"protocol": "ip", "field": "saddr"}, {"protocol": "ip", "field": "daddr"}):
        nets, what = _networks(right), subnet if p["field"] == "saddr" else net
        if nets is not None:
            nets = list(ipaddress.collapse_addresses(nets))
            if p["field"] == "daddr" and all(n.subnet_of(subnet) for n in nets):
                yes = False  # do samej podsieci VPN nic tędy nie wychodzi
            else:
                yes = True if any(what.subnet_of(n) for n in nets) else None if any(what.overlaps(n) for n in nets) else False
    elif (key := (left.get("meta") or {}).get("key")) in ("oifname", "oif", "iifname", "iif"):
        names, have = right["set"] if isinstance(right, dict) and "set" in right else [right], dev if key[0] == "o" else t
        if all(isinstance(n, str) and not n.startswith("@") for n in names):
            yes = any(have.startswith(n[:-1]) if n.endswith("*") else have == n for n in names)
    elif key in ("nfproto", "protocol") and isinstance(right, str):
        yes = right in ("ipv4", "ip")
    return yes if yes is None or m["op"] != "!=" else not yes


def foreign_masquerade(ruleset_json, subnet, t, targets):
    """Cudze łańcuchy nftables (także iptables-nft, ufw, firewalld), które na pewno robią NAT całego ruchu z VPN do każdego celu (sieć, interfejs).

    Pusta lista, gdy choć jeden cel nie jest objęty albo nie ma pewności. Własna maskarada obok cudzej nie szkodzi, a jej brak odcina klientów.
    """
    items = ruleset_json.get("nftables", [])
    rules = {}
    for r in (i["rule"] for i in items if "rule" in i):
        rules.setdefault((r["family"], r["table"], r["chain"]), []).append(r.get("expr", []))

    def walk(chain, net, dev, depth=0):
        """"nat", "stop" (inne rozstrzygnięcie albo niepewność) lub None, gdy łańcuch niczego nie rozstrzyga."""
        for expr in rules.get(chain, []) if depth < 16 else [[{"accept": None}]]:
            sure = True
            for x in expr:
                if "match" in x or isinstance(x.get("xt", 0), dict) and x["xt"].get("type") == "match" and x["xt"].get("name") != "comment" or "limit" in x:
                    r = _matches(x["match"], subnet, t, net, dev) if "match" in x else None
                    if r is False:
                        break
                    sure = sure and r is True
                elif _is_nat(x):
                    return "nat" if sure else "stop"
                elif "jump" in x or "goto" in x:
                    r = walk((*chain[:2], (x.get("jump") or x.get("goto"))["target"]), net, dev, depth + 1)
                    if r or "goto" in x:
                        return r if sure else "stop"
                elif "return" in x and sure:
                    return None
                elif {"accept", "drop", "reject", "return", "queue", "vmap"} & x.keys() or x.get("xt", 0) is None or isinstance(x.get("xt"), dict) and x["xt"].get("type") == "target":
                    return "stop"
        return None

    bases = [(c["family"], c["table"], c["name"]) for c in (i["chain"] for i in items if "chain" in i)
             if c.get("type") == "nat" and c.get("hook") == "postrouting" and c["family"] in ("ip", "inet") and c["table"] != "vpnctl"]
    found = []
    for net, dev in targets:
        if not (hit := [b for b in bases if walk(b, net, dev) == "nat"]):
            return []
        found += [b for b in hit if b not in found]
    return [f"tablica {b[1]}, łańcuch {b[2]}" for b in found]


ADDRESS = ("oifname", "oif", "iifname", "iif")


def firewalld_blocks(ruleset_json, subnet, t, targets):
    """Cele (sieć, interfejs), do których firewalld nie przepuści nowych połączeń z VPN. Rozumie oba jego silniki, nftables i iptables.

    Zgoda dotycząca tylko części adresów to świadoma decyzja administratora, więc jej nie zgłaszamy. Zgoda na wybrane porty lub stany nie wystarcza.
    """
    items = ruleset_json.get("nftables", [])
    chains = {(c["family"], c["table"], c["name"]) for c in (i["chain"] for i in items if "chain" in i)}
    if ("inet", "firewalld", "filter_FORWARD") in chains:
        base = "inet", "firewalld", "filter_FORWARD"
    elif ("ip", "filter", "FORWARD_POLICIES") in chains:
        base = "ip", "filter", "FORWARD"
    else:
        return []
    rules = {}
    for r in (i["rule"] for i in items if "rule" in i):
        rules.setdefault((r["family"], r["table"], r["chain"]), []).append(r.get("expr", []))

    def walk(chain, net, dev, depth=0):
        """True: przepuszcza, False: odrzuca, None: łańcuch niczego nie rozstrzyga."""
        for expr in rules.get(chain, []) if depth < 16 else []:
            other = part = False  # warunek nieznany albo spełniony tylko dla części adresów
            for x in expr:
                xt = x.get("xt") if isinstance(x.get("xt"), dict) else {}
                if "match" in x or xt.get("type") == "match" and xt.get("name") != "comment" or "limit" in x:
                    r = _matches(x["match"], subnet, t, net, dev) if "match" in x else None
                    if r is False:
                        break
                    left = x["match"].get("left") if "match" in x else None
                    where = isinstance(left, dict) and ((left.get("payload") or {}).get("field") in ("saddr", "daddr") or (left.get("meta") or {}).get("key") in ADDRESS)
                    part, other = part or r is None and where, other or r is None and not where
                    continue
                if "jump" in x or "goto" in x:
                    r = walk((*chain[:2], (x.get("jump") or x.get("goto"))["target"]), net, dev, depth + 1)
                elif "return" in x:
                    if not (part or other):
                        return None
                    break
                else:
                    r = True if "accept" in x else False if {"drop", "reject"} & x.keys() or xt.get("name") == "REJECT" else None
                if r is True and not other or r is False and not (part or other):
                    return r
                if "goto" in x and not (part or other):
                    return None
        return None

    return [x for x in targets if walk(base, *x) is False]


def firewalld_commands(t):
    p = "sudo firewall-cmd --permanent"
    return [f"{p} --new-zone=vpnctl", f"{p} --zone=vpnctl --add-interface={t}", f"{p} --new-policy=vpnctl-sieci", f"{p} --policy=vpnctl-sieci --set-target=ACCEPT",
            f"{p} --policy=vpnctl-sieci --add-ingress-zone=vpnctl", f"{p} --policy=vpnctl-sieci --add-egress-zone=ANY", "sudo firewall-cmd --reload"]


class System:
    """Zmiany w systemie. Testy bez roota podstawiają własną wersję."""

    def __init__(self, paths):
        self.nft, self.sysctl, self.live = paths.network_nft, paths.network_sysctl, paths.network_live
        self.forward = paths.root / "proc/sys/net/ipv4/ip_forward"
        self.firewalld = paths.root / "usr/sbin/firewalld"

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
        self.check(text)
        write_file(self.nft, text)
        write_file(self.sysctl, "# Wygenerowane przez vpnctl\nnet.ipv4.ip_forward = 1\n")
        self.run("systemctl", "enable", UNIT)
        if self.forwarding() == "1" and self.run("systemctl", "is-active", "--quiet", UNIT, ok=True).returncode == 0:
            self.run("nft", "-f", str(self.nft))  # bez restartu: systemd ogranicza ich liczbę w krótkim czasie
        else:
            self.run("systemctl", "restart", UNIT)
        write_file(self.live, json.dumps(self.loaded()))

    def disable(self, restore):
        """Usuwa wyłącznie własne elementy. Zwraca True, gdy przekazywanie wróciło do stanu wyłączonego."""
        restore = restore and not self.forward_configured() and self.forwarding() == "1" and not self.forward_users()
        if restore:
            self.forward.write_text("0\n")
        self.run("systemctl", "disable", "--now", UNIT, ok=True)
        if self.present():
            self.run("nft", "delete", "table", "inet", "vpnctl")
        remove_file(self.nft)
        remove_file(self.sysctl)
        remove_file(self.live)
        return restore

    def listing(self):
        p = self.run("nft", "-s", "list", "table", "inet", "vpnctl", ok=True)
        return None if p.returncode else normal(p.stdout)

    def present(self):
        return self.listing() is not None

    def loaded(self):
        """Tablica tak, jak widzi ją jądro. Zapis nft zależy od jego wersji, więc zapamiętujemy obie."""
        return {"nft": self.run("nft", "--version").stdout.strip(), "table": self.listing()}

    def rules_problem(self, text):
        """Różnica między ustawieniami, plikiem i załadowaną tablicą albo None."""
        if not self.nft.exists() or self.nft.read_text() != text:
            return "Plik reguł bramy VPN różni się od ustawień. sudo vpnctl network apply"
        try:
            want = json.loads(self.live.read_text())
        except (OSError, ValueError):
            want = None
        have = self.loaded()
        if not have["table"]:
            return f"Brak załadowanych reguł bramy VPN. sudo systemctl restart {UNIT}"
        if not want or want["nft"] == have["nft"] and want != have:
            return "Załadowane reguły bramy VPN różnią się od ustawień. sudo vpnctl network apply"
        return None

    def forward_configured(self):
        """Czy ktoś inny włącza przekazywanie w plikach sysctl."""
        files = [Path("/etc/sysctl.conf"), Path("/etc/ufw/sysctl.conf"), *(f for d in ("/etc", "/run", "/usr/local/lib", "/usr/lib") for f in Path(d, "sysctl.d").glob("*.conf"))]
        rx = re.compile(r"^\s*-?net[./]ipv4[./](ip_forward|conf[./]all[./]forwarding)\s*=\s*1", re.M)
        return any(rx.search(f.read_text(errors="replace")) for f in files if f.is_file())

    def forward_users(self):
        """Czy działa coś, co samo potrzebuje przekazywania, choćby pojawiło się po włączeniu bramy: Docker, Podman, libvirt, LXD, Kubernetes."""
        p = self.run("nft", "-j", "list", "ruleset", ok=True)
        try:
            chains = [i["chain"] for i in json.loads(p.stdout).get("nftables", []) if "chain" in i]
        except ValueError:
            return True
        return any(re.match(r"DOCKER|NETAVARK|CNI-|LIBVIRT|libvirt|KUBE|lxd|incus", x) for c in chains for x in (c["name"], c["table"]))

    def foreign_masquerade(self, cfg, nets, full):
        """Opis cudzej maskarady obejmującej wszystko, dokąd idą klienci. [] gdy jej nie ma, None gdy teraz nie da się tego ustalić."""
        if not (targets := self.exits(nets, full)):
            return None
        try:
            rules = json.loads(self.run("nft", "-j", "list", "ruleset").stdout)
        except (VpnctlError, ValueError):
            return None
        return foreign_masquerade(rules, cfg.subnet, tun(cfg), targets)

    def exits(self, nets, full):
        """Którędy ruch klientów wychodzi z serwera: [(sieć, interfejs)]. Bez sieci, do których nie ma trasy."""
        out = [(n, r["dev"]) for n in nets if (r := self.route_to(n)).get("dev")]
        if full and (r := self.route("show", "default")).get("dev"):
            out.append((ipaddress.IPv4Network("0.0.0.0/0"), r["dev"]))
        return [x for x in out if x[1] != "lo"]

    def firewalld_warning(self, cfg, nets, full):
        """[ostrzeżenie], gdy firewalld działa i zatrzyma ruch klientów. Tylko czyta, bez firewalld nie uruchamia żadnego programu."""
        if not self.firewalld.exists():
            return []
        try:
            rules = json.loads(self.run("nft", "-j", "list", "ruleset", ok=True).stdout)
        except (VpnctlError, ValueError):
            return []  # nieczytelne reguły zgłasza już blockers
        hit = firewalld_blocks(rules, cfg.subnet, tun(cfg), self.exits(nets, full))
        where = ", ".join("internetu" if not n.prefixlen else str(n) for n, _ in hit)
        return [f"firewalld nie przepuszcza ruchu z VPN do {where}, więc klienci tam nie dotrą. Pozwól na niego: {' ; '.join(firewalld_commands(tun(cfg)))}. "
                "Łączysz się przez VPN z samym serwerem, np. przez SSH? Przed --reload dodaj: sudo firewall-cmd --permanent --zone=vpnctl --add-service=ssh"] if hit else []

    def route(self, *a):
        p = self.run("ip", "-j", "-4", "route", *a, ok=True)
        try:
            return json.loads(p.stdout)[0] if p.returncode == 0 else {}
        except (ValueError, LookupError):
            return {}

    def route_to(self, net):
        """Trasa do pierwszego adresu sieci, a gdy to adres samego serwera, do następnego."""
        r = {}
        for i in (1, 2) if net.num_addresses > 2 else (0,):
            r = self.route("get", str(net[i]))
            if r.get("dev") != "lo":
                break
        return r

    def blockers(self, t):
        p = self.run("nft", "-j", "list", "ruleset", ok=True)
        try:
            return blockers(json.loads(p.stdout), t)
        except ValueError:
            return [("Nie można odczytać reguł nftables.", ["sudo nft list ruleset"])]

    def problems(self, text, t):
        """Co przeszkadza włączonej bramie. Pusta lista oznacza, że działa."""
        out = []
        if p := self.rules_problem(text):
            out.append(p)
        if self.forwarding() != "1":
            out.append(f"Przekazywanie pakietów jest wyłączone. sudo systemctl restart {UNIT}")
        if self.run("systemctl", "is-enabled", "--quiet", UNIT, ok=True).returncode:
            out.append(f"Brama nie włączy się po restarcie systemu. sudo systemctl enable {UNIT}")
        return out + [f"{d} {' ; '.join(c)}" for d, c in self.blockers(t)]

    def outside(self, cfg, nets, full):
        """Brama prowadzona przez administratora (nat inny niż on), a klienci mają sieci: (ostrzeżenia, opis)."""
        warn = [] if self.forwarding() == "1" else [
            "Klienci mają mieć dostęp do sieci, ale przekazywanie pakietów na serwerze jest wyłączone. Najprościej: sudo vpnctl network set --nat on"]
        try:
            rules = json.loads(self.run("nft", "-j", "list", "ruleset").stdout)
        except (VpnctlError, ValueError):
            return warn, ["nie udało się odczytać reguł nftables, więc maskarada jest niesprawdzona"]
        found = self.foreign_masquerade(cfg, nets, full)
        info = ["NAT w vpnctl jest wyłączony", f"maskaradę klientów VPN robi {' i '.join(found)}" if found else
                f"nie widać maskarady, która na pewno obejmuje klientów VPN, więc router firmowy musi znać trasę do {cfg.subnet} przez ten serwer"]
        return warn, info + [f"sprawdź swoją zaporę: tablica {c['table']}, łańcuch {c['name']} domyślnie odrzuca przekazywany ruch" for c in
                             (i["chain"] for i in rules.get("nftables", []) if "chain" in i) if c.get("hook") == "forward" and c.get("policy") == "drop"]

    def reachable(self, nets):
        """Czy serwer ma trasę do każdej sieci: (ostrzeżenia, opis). Sprawdza tablicę tras i pierwszy adres sieci, niczego nie wysyła."""
        warn, info, default = [], [], self.route("show", "default").get("gateway")
        for n in nets:
            r = self.route_to(n)
            if not r.get("dev"):
                warn.append(f"Serwer nie ma trasy do {n}, więc klienci VPN też tam nie dotrą. Sprawdź: ip route get {n[1] if n.num_addresses > 1 else n[0]}")
            elif r.get("gateway") and r["gateway"] == default and n.is_private:
                if ipaddress.ip_address(r.get("prefsrc", "0.0.0.0")).is_global:
                    warn.append(f"Serwer wysyła ruch do sieci prywatnej {n} prosto do internetu ({default}). Bez połączenia z firmą klienci tam nie dotrą.")
                else:
                    info.append(f"{n} przez bramę domyślną {default}, która musi znać tę sieć")
            else:
                info.append(f"{n} przez {r['dev']}")
        return warn, info

    def restart_server(self, instance):
        """True, gdy serwer działał i został uruchomiony ponownie."""
        unit = f"openvpn-server@{instance}.service"
        if self.run("systemctl", "is-active", "--quiet", unit, ok=True).returncode:
            return False
        self.run("systemctl", "restart", unit)
        return True
