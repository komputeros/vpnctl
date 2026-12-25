#!/usr/bin/env python3
"""DNS, cały ruch przez VPN, brama z NAT i izolacja, na prawdziwym serwerze i klientach OpenVPN.

Firma i internet to przestrzeń sieciowa wewnątrz kontenera srv, bez trasy do podsieci VPN: odpowiedzi wracają tylko dzięki NAT.
Nic nie zmienia się na hoście ani w sieci LXD.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import server
from i2lab import CA_PASS, OLD, I2Lab
from vpnlab import BASE, REPO, Lab, LabError, parallel, run

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--id")
ap.add_argument("--part", choices=("all", "base", "devices", "nat", "zapory"), default="all", help="base: ustawienia wspólne, devices: trzech różnych klientów naraz, nat: cudza maskarada i doctor, zapory: firewalld i Docker, doinstalowuje pakiety")
args = ap.parse_args()
lab, t_start = Lab.pick(args.id).exclusive(), time.time()
VERSION = re.search(r'__version__ = "(.+)"', (REPO / "src/vpnctl/__init__.py").read_text())[1]
OLD_REV, OLD_VERSION = "698324b", "0.4.0"
MID_REV, MID_VERSION = "5df919b", "0.5.0"
PREV_REV, PREV_VERSION = "884e891", "0.6.0"
BRANCH, BRANCH_DNS = "10.30.0.10", "10.30.0.53"  # sieć B, a sieć A to OFFICE
OFFICE, OFFICE_DNS, OTHER, INTERNET, METADATA = "10.20.0.10", "10.20.0.53", "192.168.77.2", "203.0.113.10", "169.254.169.254"
V6 = f"2001:db8:{lab.id[:4]}:99::1"

# Odpowiada adresem, z którego przyszło połączenie. DNS zna jedną nazwę.
WORLD = f'''
import socket, threading
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 80)); s.listen()
    while True:
        c, a = s.accept(); c.sendall(a[0].encode()); c.close()
threading.Thread(target=tcp).start()
def dns(server, answer):
  u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((server, 53))
  while True:
    q, a = u.recvfrom(512)
    end = q.index(b"\\0", 12) + 5
    known, is_a = b"\\3www\\5firma\\3lan" in q.lower(), q[end-4:end-2] == b"\\0\\1"
    ans = b"\\xc0\\x0c\\0\\1\\0\\1\\0\\0\\0\\5\\0\\4" + socket.inet_aton(answer) if known and is_a else b""
    u.sendto(q[:2] + (b"\\x81\\x80" if known else b"\\x81\\x83") + b"\\0\\1" + (b"\\0\\1" if ans else b"\\0\\0") + b"\\0\\0\\0\\0" + q[12:end] + ans, a)
for pair in (("{OFFICE_DNS}", "{OFFICE}"), ("{BRANCH_DNS}", "{BRANCH}")):
    threading.Thread(target=dns, args=pair).start()
'''
WORLD_UP = f"""set -e
[ -f /run/world.pid ] && kill $(cat /run/world.pid) 2>/dev/null || true
ip link del off0 2>/dev/null || true
unshare -n sleep infinity & echo $! > /run/world.pid
sleep .3; P=$(cat /run/world.pid)
ip link add off0 type veth peer name off1 netns $P
for a in 10.20.0.1/16 10.30.0.1/16 192.168.77.1/24 203.0.113.1/24 169.254.169.1/24; do ip addr add $a dev off0; done
ip link set off0 up
for a in {OFFICE}/16 {OFFICE_DNS}/16 {BRANCH}/16 {BRANCH_DNS}/16 {OTHER}/24 {INTERNET}/24 {METADATA}/24; do nsenter -t $P -n ip addr add $a dev off1; done
nsenter -t $P -n ip link set off1 up; nsenter -t $P -n ip link set lo up
nsenter -t $P -n python3 /root/world.py >/dev/null 2>&1 &
sleep .5"""


def package(tmp, rev, bump=None):
    """Podpisana paczka z podanej wersji repozytorium."""
    env = os.environ | {"VPNCTL_RELEASE_DIR": f"{tmp}/key", "VPNCTL_RELEASE_PASS": f"{tmp}/pass"}
    src = Path(tmp, "src")
    if not src.exists():
        Path(tmp, "pass").write_text("hasło klucza wydań\n")
        run(["git", "clone", "-q", REPO, src])
        subprocess.run(["./release.sh", "key"], cwd=src, env=env, check=True, capture_output=True)
    run(["git", "-C", src, "checkout", "-q", rev])
    subprocess.run(["./release.sh"], cwd=src, env=env, check=True, capture_output=True)
    v = re.search(r'__version__ = "(.+)"', (src / "src/vpnctl/__init__.py").read_text())[1]
    p = src / f"dist/vpnctl-{v}.tar.gz"
    return p.name, p.read_bytes(), Path(f"{p}.sig").read_bytes()


def put(role, path, body, mode=0o600):
    lab.push(role, {path: (body, "root", "root", mode)})


def rec(tid, ok, what, ev=""):
    return il.record(tid, ok, what, ev)


def fetch(role, ip, port=80, timeout=2):
    """Adres, z którego cel zobaczył klienta, albo rodzaj błędu."""
    return lab.out(role, f"""python3 - <<'X'
import socket
try:
    s = socket.create_connection(("{ip}", {port}), {timeout}); print(s.recv(64).decode() or "pusto")
except OSError as e: print(type(e).__name__)
X""").strip()


def dns(role, name="www.firma.lan", server=OFFICE_DNS):
    return lab.out(role, f"""python3 - <<'X'
import socket
q = b"\\x12\\x34\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0" + b"".join(bytes([len(x)]) + x.encode() for x in "{name}".split(".")) + b"\\0\\0\\1\\0\\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
try: s.sendto(q, ("{server}", 53)); print(socket.inet_ntoa(s.recv(512)[-4:]))
except OSError as e: print(type(e).__name__)
X""").strip()


def ping(role, ip, six=False):
    return lab.sh(role, f"ping {'-6 ' if six else ''}-c2 -i0.3 -W1 {ip} >/dev/null 2>&1", check=False).returncode == 0


def dev(role, ip):
    m = re.search(r"dev (\S+)", lab.out(role, f"ip route get {ip} 2>&1", check=False))
    return m[1] if m else "brak"


def back(cn, since, timeout=30):
    """Czeka, aż sesja powstanie po chwili since. Klient sam łączy się ponownie."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            if any(s["cn"] == cn and s["since"] >= since for s in il.v("sessions")):
                time.sleep(2)  # trasy po stronie klienta
                return True
        except LabError:
            pass
        time.sleep(0.5)
    return False


def change(cn, *argv, **kw):
    t = int(lab.out("srv", "date +%s"))
    r = il.v("network", *argv, "--yes", **kw)
    return r, back(cn, t)


def foreign():
    """Reguły innych właścicieli, bez liczników i naszej tablicy."""
    t = lab.out("srv", "nft -s list ruleset")
    return re.sub(r"table inet vpnctl \{.*?\n\}\n", "", t, flags=re.S)


def own():
    return (lab.sh("srv", "nft list table inet vpnctl", check=False).returncode == 0, lab.out("srv", "cat /proc/sys/net/ipv4/ip_forward").strip(),
            lab.out("srv", "ls /etc/vpnctl/network.* 2>/dev/null", check=False).split(), lab.out("srv", "systemctl is-enabled vpnctl-network.service", check=False).strip())


OFF = (False, "0", [], "disabled")


def inst(cmd, code=0, tree="/opt/vpnctl/current"):
    p = lab.sh("srv", f"python3 -I {tree}/install.py {cmd}", check=False, timeout=120)
    if code is not None and p.returncode != code:
        raise LabError(f"install.py {cmd}: kod {p.returncode} zamiast {code}: {(p.stdout + p.stderr).decode()[-600:]}")
    return p.returncode, (p.stdout + p.stderr).decode()


def setup():
    roles = BASE if args.part in ("base", "nat", "zapory") else (*BASE, "c3")
    parallel(lab.launch, roles)
    parallel(lab.packages, roles)
    lab.sh("srv", "command -v ufw >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -qy install ufw >/dev/null; ufw --force reset >/dev/null; ufw --force disable >/dev/null", timeout=200)
    lab.sh("srv", "set -e\n" + OLD + "nft flush ruleset; echo 0 > /proc/sys/net/ipv4/ip_forward; systemctl disable --now nftables 2>/dev/null || true; rm -rf /root/*.gz /root/*.sig")
    for r in roles[1:]:
        put(r, "/usr/local/sbin/labclient", (REPO / "lab/labclient.py").read_text(), 0o755)
        lab.sh(r, "rm -f /run/vpnctl-stop-*; sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0")
    put("srv", "/root/world.py", WORLD), put("srv", "/root/ca.pass", CA_PASS + "\n"), put("srv", "/root/release.pub", pub)
    lab.sh("srv", WORLD_UP)
    # Obce reguły, które muszą zostać nietknięte
    lab.sh("srv", "nft add table inet obca; nft add chain inet obca wejscie '{ type filter hook input priority 10; policy accept; }'; nft add rule inet obca wejscie tcp dport 2222 accept; nft add table ip obcynat; nft add chain ip obcynat post '{ type nat hook postrouting priority 110; policy accept; }'; nft add rule ip obcynat post ip saddr 172.31.0.0/16 masquerade")
    # IPv6 poza tunelem: c1 dociera do adresu na c2 przez bramę, jak do internetu
    ll = lab.out("c2", "ip -6 -o addr show dev eth0 scope link | awk '{split($4,a,\"/\"); print a[1]; exit}'").strip()
    g = f"2001:db8:{lab.id[:4]}:1::"
    lab.sh("c2", f"ip -6 addr replace {V6}/128 dev lo; ip -6 addr replace {g}2/64 dev eth0 nodad")
    lab.sh("c1", f"ip -6 addr replace {g}1/64 dev eth0 nodad; ip -6 route replace 2000::/3 via {ll} dev eth0 metric 5")
    for n, b, s in rel.values():
        put("srv", f"/root/{n}", b), put("srv", f"/root/{n}.sig", s)
    for k, v in (("old", OLD_VERSION), ("mid", MID_VERSION), ("prev", PREV_VERSION), ("new", VERSION)):
        lab.sh("srv", f"cd /root && rm -rf vpnctl-{v} && tar --no-same-owner -xzf {rel[k][0]}")


def g_upgrade():
    inst(f"install --remote {il.srv} --ca local --ca-pass-file /root/ca.pass --release-key /root/release.pub --route 10.20.0.0/16", 0, f"/root/vpnctl-{OLD_VERSION}")
    for u, d in (("anna", "laptop"), ("ewa", "tel")):
        il.v("add", u, f"--device={d}", "--auth=cert")
        prof[f"{u}-{d}"] = il.profile(f"{u}-{d}")
    db = "sqlite3" and "python3 -c \"import sqlite3;d=sqlite3.connect('/var/lib/vpnctl/vpnctl.db');print([list(map(tuple,d.execute('SELECT * FROM '+t))) for t in ('users','devices','certificates','ip_reservations')])\""
    il.v("device", "disable", "ewa-tel", "--yes")
    was = lab.out("srv", db), lab.out("srv", "cat /etc/vpnctl/vpnctl.conf /etc/openvpn/ccd/* /etc/openvpn/server/vpnctl.conf")
    c, o = inst(f"upgrade /root/{rel['new'][0]}")
    now = lab.out("srv", db), lab.out("srv", "cat /etc/vpnctl/vpnctl.conf /etc/openvpn/ccd/* /etc/openvpn/server/vpnctl.conf")
    s = il.v("network", "show")
    rec("N01", was == now and lab.out("srv", "vpnctl --version").split()[-1] == VERSION, f"aktualizacja {OLD_VERSION} → {VERSION}: dane, ustawienia i pliki klientów bez zmian, blokada zostaje")
    rec("N01", s["traffic"] == "split" and s["nat"] == "off" and own() == OFF, "po aktualizacji nadal split, bez NAT i przekazywania", own())
    il.v("device", "enable", "ewa-tel")
    h = il.hold("c1", "anna-laptop", prof["anna-laptop"], {}, seconds=600)
    rec("N02", dev("c1", OFFICE).startswith("tun") and dev("c1", INTERNET) == "eth0", "split: przez VPN idzie tylko sieć firmowa", f"{dev('c1', OFFICE)}, {dev('c1', INTERNET)}")
    return h


def g_split_dns(h):
    before = foreign()
    r, ok = change("anna-laptop", "set", "--dns", OFFICE_DNS, "--domain=firma.lan")
    rec("N03", ok and r["nat"] == "on" and not r["problems"], "network set: połączony klient sam wraca, ten sam profil", r)
    rec("N03", fetch("c1", OFFICE) == "10.20.0.1", "sieć firmowa działa bez trasy powrotnej, przez NAT", fetch("c1", OFFICE))
    rec("N03", dns("c1") == OFFICE and dns("c2") != OFFICE, "firmowy DNS odpowiada przez VPN, a bez VPN jest niedostępny", f"{dns('c1')}, {dns('c2')}")
    rec("N03", fetch("c1", OTHER) != "192.168.77.1" and dev("c1", INTERNET) == "eth0", "split z DNS: internet nadal poza VPN")
    rec("N10", foreign() == before, "cudze reguły nftables bez zmian po włączeniu bramy")
    system_dns("split")
    return before


def system_dns(mode):
    v = lab.out("c1", "openvpn --version | head -1").split()[1]
    if tuple(map(int, v.split(".")[:2])) >= (2, 7):
        a = lab.out("c1", "getent ahostsv4 www.firma.lan | head -1; getent ahostsv4 www | head -1; resolvectl dns; cat /etc/resolv.conf | grep -v '^#'", check=False)
        rec("N04", a.count(OFFICE + " ") == 2, f"{mode}: klient {v} sam ustawia DNS i domenę w systemie", a.replace("\n", " ; ")[:300])
    else:
        print(f"NOTE  N04    klient {v} na Linuksie sam nie ustawia DNS, robi to dopiero skrypt albo NetworkManager")


def g_full(h):
    six = ping("c1", V6, True)
    r, ok = change("anna-laptop", "set", "--traffic=full")
    routes = [dev("c1", x) for x in (INTERNET, "8.8.8.8", "200.1.1.1")]
    rec("N05", ok and all(x.startswith("tun") for x in routes) and fetch("c1", INTERNET) == "203.0.113.1", "full: internet przez serwer, z adresu serwera", f"{routes} {fetch('c1', INTERNET)}")
    rec("N05", dns("c1") == OFFICE and fetch("c1", OFFICE) == "10.20.0.1", "full: sieć firmowa i DNS działają")
    rec("N06", six and not ping("c1", V6, True) and dev("c1", V6).startswith("tun"), "full: IPv6 działał poza VPN, a z VPN jest zatrzymany", dev("c1", V6))
    rec("N07", [fetch("c1", x) for x in (OTHER, METADATA)].count("192.168.77.1") == 0 and all(not re.match(r"\d", fetch("c1", x)) for x in (OTHER, METADATA)),
        "full: inna sieć prywatna i 169.254.169.254 zablokowane", f"{fetch('c1', OTHER)}, {fetch('c1', METADATA)}")
    rec("N07", lab.sh("srv", f"python3 -c \"import socket;print(socket.create_connection(('{OTHER}',80),2).recv(20))\"", check=False).returncode == 0, "sam serwer nadal ma do nich dostęp")
    lab.sh("srv", "nohup python3 -m http.server 8022 >/dev/null 2>&1 & sleep 1")
    try:
        rec("N08", all(lab.sh(x, f"python3 -c \"import urllib.request as u;u.urlopen('http://{ip}:8022/world.py',timeout=3)\"", check=False).returncode == 0 for x, ip in (("c2", il.srv), ("c1", "10.203.47.1"))),
            "połączenia do samego serwera działają, z zewnątrz i z VPN")
    finally:
        lab.sh("srv", "pkill -f 'http.server 8022'", check=False)
    system_dns("full")
    d = il.hold("c2", "ewa-tel", prof["ewa-tel"], {}, seconds=600)
    ips = {x["cn"]: x["ip"] for x in il.v("list")}
    rec("N09", ping("c1", "10.203.47.1") and ping("c2", "10.203.47.1") and not ping("c1", ips["ewa-tel"]) and not ping("c2", ips["anna-laptop"]), "klienci VPN nie widzą siebie nawzajem")
    t = int(lab.out("srv", "date +%s"))
    il.v("network", "device", "ewa-tel", "split", "--yes")
    rec("N11", back("ewa-tel", t) and dev("c2", INTERNET) == "eth0" and dev("c1", INTERNET).startswith("tun"), "wyjątek dla urządzenia: jedno split, reszta full")
    push = d.stop().get("push", [])
    rec("N11", not any("redirect" in x or "ipv6" in x for x in push) and f"dhcp-option DNS {OFFICE_DNS}" in push, "urządzenie split nie dostaje opcji full", push)
    rec("N12", il.v("audit") is not None and il.v("doctor") is not None, "audit i doctor bez uwag przy włączonej bramie")


def g_firewalls(h):
    lab.sh("srv", "nft list ruleset > /root/przed.nft; systemctl restart nftables", timeout=60)
    time.sleep(1)
    o = own()
    rec("N13", o[0] and fetch("c1", INTERNET) == "203.0.113.1", "restart nftables.service czyści reguły, brama wraca sama", o)
    lab.sh("srv", "systemctl reload nftables"), time.sleep(1)
    rec("N13", own()[0], "reload nftables.service też")
    lab.sh("srv", "ufw allow 22/tcp >/dev/null; ufw allow 1194/udp >/dev/null; ufw --force enable", timeout=60)
    e = il.v("doctor", code=4)
    msg = next(c["info"] for c in e["checks"] if c["check"].startswith("przekazywanie"))
    rec("N14", "sudo ufw route allow in on tun-vpnctl" in msg and not re.match(r"\d", fetch("c1", INTERNET)), "ufw blokuje przekazywanie, doctor podaje dokładne polecenie", msg)
    rec("N14", "ufw route allow" in " ".join(il.v("network", "show")["problems"]), "network show też to pokazuje")
    lab.sh("srv", "ufw route allow in on tun-vpnctl")
    rec("N14", il.v("doctor") is not None and fetch("c1", INTERNET) == "203.0.113.1" and fetch("c1", OFFICE) == "10.20.0.1", "po tym poleceniu ruch działa z włączonym ufw")
    rec("N14", not re.match(r"\d", fetch("c1", OTHER)), "blokada innych sieci prywatnych działa mimo zgody w ufw")


def g_reboot(h):
    h.stop()
    run(["lxc", "restart", f"local:{lab.name('srv')}"], timeout=120)
    lab.wait_net("srv", 90)
    for _ in range(60):
        if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock && systemctl is-active -q vpnctl-network", check=False).returncode == 0:
            break
        time.sleep(0.5)
    lab.sh("srv", WORLD_UP)
    h = il.hold("c1", "anna-laptop", prof["anna-laptop"], {}, seconds=600)
    time.sleep(2)
    rec("N15", own()[:2] == (True, "1") and fetch("c1", INTERNET) == "203.0.113.1" and il.v("doctor") is not None, "po restarcie serwera wszystko działa samo, z ufw", own())
    lab.sh("srv", "ufw --force disable; ufw --force reset >/dev/null")
    return h


def g_off(h):
    r, ok = change("anna-laptop", "set", "--traffic=split")
    rec("N16", ok and dev("c1", INTERNET) == "eth0" and fetch("c1", OFFICE) == "10.20.0.1" and ping("c1", V6, True), "powrót do split: internet i IPv6 znów bezpośrednio, sieć firmowa działa")
    il.v("network", "set", "--traffic=full", "--yes"), time.sleep(8)
    c, o = inst("rollback", 3)
    rec("N17", "network reset" in o, f"wycofanie do {OLD_VERSION} odmawia, dopóki działają nowe ustawienia, i podaje polecenie", o.strip()[:160])
    before = foreign()
    r, ok = change("anna-laptop", "reset")
    rec("N16", own() == OFF and foreign() == before, "network reset: bez tablicy, plików i przekazywania, cudze reguły zostają", own())
    rec("N16", dev("c1", INTERNET) == "eth0" and lab.out("srv", "cat /etc/openvpn/ccd/anna-laptop").count("\n") == 1, "klient wraca do trybu bez VPN dla internetu")
    inst("rollback")
    rec("N17", lab.out("srv", "vpnctl --version").split()[-1] == OLD_VERSION and il.v("audit") is not None, f"po reset wycofanie do {OLD_VERSION} działa")
    inst(f"upgrade /root/{rel['new'][0]}")
    lab.sh("srv", "echo 1 > /proc/sys/net/ipv4/ip_forward")
    il.v("network", "set", "--traffic=full", "--yes"), il.v("network", "reset", "--yes")
    rec("N18", own() == (False, "1", [], "disabled"), "przekazywanie włączone wcześniej przez kogoś innego zostaje", own())
    lab.sh("srv", "echo 0 > /proc/sys/net/ipv4/ip_forward")
    h.stop()


def g_no_ipv6():
    il.v("network", "set", "--traffic=full", "--yes")
    lab.sh("c2", "sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    r, _, _ = il.connect("c2", "ewa-tel", 'pull-filter ignore "ifconfig-ipv6"\n' + prof["ewa-tel"], {})
    rec("N19", r["state"] == "connected" and r["ping"], "full bez IPv6 w systemie klienta: działa z pull-filter z instrukcji", r["state"])
    r, _, _ = il.connect("c2", "ewa-tel", prof["ewa-tel"], {})
    print(f"NOTE  N19    klient Linux z całkiem wyłączonym IPv6 w trybie full: {r['state']} {' / '.join(r.get('log_tail', []))[-300:]}")
    lab.sh("c2", "sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0")


def g_fresh():
    """Czysta instalacja od razu z full, DNS i siecią firmową."""
    lab.sh("srv", "vpnctl network reset --yes; nft flush ruleset; echo 0 > /proc/sys/net/ipv4/ip_forward\n" + OLD)
    n = rel["new"][0]
    lab.sh("srv", f"cd /root && rm -rf vpnctl-{VERSION} && tar --no-same-owner -xzf {n}")
    inst(f"install --remote {il.srv} --ca local --ca-pass-file /root/ca.pass --release-key /root/release.pub --route 10.20.0.0/16 --traffic full --dns {OFFICE_DNS} --domain firma.lan", 0, f"/root/vpnctl-{VERSION}")
    il.v("add", "jan", "--device=pc", "--auth=cert")
    h = il.hold("c1", "jan-pc", il.profile("jan-pc"), {}, seconds=60)
    time.sleep(2)
    rec("N20", fetch("c1", INTERNET) == "203.0.113.1" and dns("c1") == OFFICE and il.v("doctor") is not None and il.v("audit") is not None, "czysta instalacja z --traffic full --dns --route działa od razu")
    h.stop()
    il.v("network", "reset", "--yes")


def since():
    return {s["cn"]: s["since"] for s in il.v("sessions")}


def reached(role, *targets, force=False):
    """Do których celów klient dociera przez VPN. force: użytkownik sam dodał trasy do tunelu."""
    tun = dev(role, "10.203.47.1")
    if force:
        lab.sh(role, "; ".join(f"ip route replace {x} dev {tun} metric 1" for x in targets))
    out = "".join(n for n, x in zip("ABI", targets) if re.match(r"\d", fetch(role, x)))
    if force:
        lab.sh(role, "; ".join(f"ip route del {x} dev {tun} metric 1" for x in targets))
    return out


WHERE = (OFFICE, BRANCH, INTERNET)


def matrix(tid, what):
    """anna: sieć A, ewa: cały ruch, jan: sieć B. Najpierw zwykłe trasy, potem ręcznie dodane."""
    got = {r: (reached(r, *WHERE), reached(r, *WHERE, force=True)) for r in ("c1", "c2", "c3")}
    return rec(tid, got == {"c1": ("A", "A"), "c2": ("AI", "AI"), "c3": ("B", "B")}, what, got)


def g_devices():
    """Trzy różne urządzenia naraz, zaczynając od aktualizacji z 0.5.0."""
    lab.sh("srv", "vpnctl network reset --yes 2>/dev/null; nft flush ruleset; echo 0 > /proc/sys/net/ipv4/ip_forward\n" + OLD)
    inst(f"install --remote {il.srv} --ca local --ca-pass-file /root/ca.pass --release-key /root/release.pub --route 10.20.0.0/16 --dns {OFFICE_DNS}", 0, f"/root/vpnctl-{MID_VERSION}")
    for u, d in (("anna", "laptop"), ("ewa", "tel")):
        il.v("add", u, f"--device={d}", "--auth=cert")
        prof[f"{u}-{d}"] = il.profile(f"{u}-{d}")
    il.v("network", "device", "ewa-tel", "full", "--yes")
    a = il.hold("c1", "anna-laptop", prof["anna-laptop"], {}, seconds=900)
    e = il.hold("c2", "ewa-tel", prof["ewa-tel"], {}, seconds=900)
    time.sleep(2)
    leak = reached("c1", *WHERE, force=True)
    files = "cat /etc/vpnctl/vpnctl.conf /etc/openvpn/ccd/* /etc/openvpn/server/vpnctl.conf"
    was = lab.out("srv", files), since()
    c, o = inst(f"upgrade /root/{rel['new'][0]}")
    rec("D01", (lab.out("srv", files), since()) == was and "restart" not in o, f"aktualizacja {MID_VERSION} → {VERSION}: ustawienia i pliki bez zmian, sesje trwają")
    rec("D01", (reached("c1", *WHERE), reached("c2", *WHERE)) == ("A", "AI") and il.v("audit") is not None and il.v("doctor") is not None, "po aktualizacji dostęp jak wcześniej, audit i doctor bez uwag")
    rec("D01", leak == "AI" and reached("c1", *WHERE, force=True) == "A", "ręczna trasa split do internetu: w 0.5.0 przechodziła, teraz jest odrzucana", leak)

    il.v("add", "jan", "--device=pc", "--auth=cert", "--routes=10.30.0.0/16", f"--dns={BRANCH_DNS}")
    prof["jan-pc"] = il.profile("jan-pc")
    pid = lab.out("srv", "systemctl show -P MainPID openvpn-server@vpnctl")
    j = il.hold("c3", "jan-pc", prof["jan-pc"], {}, seconds=900)
    time.sleep(2)
    n = {d["cn"]: d["network"] for d in il.v("list")}
    rec("D02", (n["anna-laptop"]["own"], n["ewa-tel"]["own"], n["jan-pc"]["own"], n["jan-pc"]["routes"]) == ([], ["traffic"], ["routes", "dns"], ["10.30.0.0/16"]), "sieci i DNS podane przy add, list pokazuje co własne, a co domyślne")
    matrix("D03", "trzy sesje naraz: sieć A, cały ruch, sieć B. Ręczne trasy nic nie dają")
    rec("D03", dev("c1", INTERNET) == dev("c3", INTERNET) == "eth0" and dev("c3", OFFICE) == "eth0" and dev("c2", INTERNET).startswith("tun"), "klient B nie dostaje tras sieci A, split zostawia internet poza VPN", f"{dev('c3', OFFICE)}, {dev('c2', INTERNET)}")
    tun = dev("c3", "10.203.47.1")
    lab.sh("c3", f"ip route replace {OFFICE_DNS} dev {tun}")
    other = dns("c3")
    lab.sh("c3", f"ip route del {OFFICE_DNS} dev {tun}")
    rec("D04", dns("c1") == OFFICE and dns("c3", server=BRANCH_DNS) == BRANCH and other not in (OFFICE, BRANCH), "każdy ma swój DNS, cudzy jest zablokowany", other)
    ips = {x["cn"]: x["ip"] for x in il.v("list")}
    rec("D04", not any(ping(r, ips[cn]) for r, cn in (("c1", "ewa-tel"), ("c2", "jan-pc"), ("c3", "anna-laptop"))), "urządzenia nie widzą siebie nawzajem")

    before = since()
    t = int(lab.out("srv", "date +%s"))
    il.v("network", "device", "jan-pc", "--routes=10.20.0.0/16 10.30.0.0/16", "--yes")
    ok, now = back("jan-pc", t), since()
    same = lambda: pid == lab.out("srv", "systemctl show -P MainPID openvpn-server@vpnctl")
    rec("D05", ok and reached("c3", *WHERE) == "AB" and all(now[x] == before[x] for x in ("anna-laptop", "ewa-tel")) and same(), "zmiana sieci jednego urządzenia: ten sam profil, pozostałe sesje i serwer bez przerwy")
    t = int(lab.out("srv", "date +%s"))
    il.v("network", "device", "jan-pc", "full", "--yes")
    ok = back("jan-pc", t) and reached("c3", *WHERE) == "ABI"
    t = int(lab.out("srv", "date +%s"))
    il.v("network", "device", "jan-pc", "split", "--routes=10.30.0.0/16", "--yes")
    rec("D05", ok and back("jan-pc", t) and since()["anna-laptop"] == before["anna-laptop"] and same(), "przełączenie na cały ruch i z powrotem")
    matrix("D05", "po zmianach każdy nadal ma tylko swoje")

    lab.sh("srv", "nft insert rule inet vpnctl p1 accept")
    f = il.findings()
    il.v("network", "apply")
    rec("D06", f == [("firewall", "network.nft")] and il.v("audit") is not None, "audit wykrywa ręczną zmianę załadowanych reguł, network apply ją usuwa", f)
    table = lambda: lab.out("srv", "nft list table inet vpnctl")
    good = table()
    lab.sh("srv", "mv /usr/sbin/nft /usr/sbin/nft.lab; printf '#!/bin/sh\ncase \"$1\" in -f) echo awaria >&2; exit 1;; esac\nexec /usr/sbin/nft.lab \"$@\"\n' > /usr/sbin/nft; chmod 755 /usr/sbin/nft")
    try:
        r = il.v("network", "device", "anna-laptop", "full", "--yes", code=5)
        ccd = lab.out("srv", "cat /etc/openvpn/ccd/anna-laptop")
    finally:
        lab.sh("srv", "mv /usr/sbin/nft.lab /usr/sbin/nft")
    rec("D07", table() == good and "redirect" not in ccd and reached("c1", *WHERE, force=True) == "A", "błąd zapory: stare reguły zostają, dostęp się nie poszerza", r["error"][:80])
    t = int(lab.out("srv", "date +%s"))
    il.v("recover", "--operation", r["operation"])
    ok = back("anna-laptop", t) and reached("c1", *WHERE) == "AI"
    t = int(lab.out("srv", "date +%s"))
    il.v("network", "device", "anna-laptop", "default", "--yes")
    rec("D07", ok and back("anna-laptop", t) and il.v("audit") is not None, "recover kończy przerwaną zmianę, default przywraca ustawienia wspólne")

    il.v("device", "disable", "jan-pc", "--yes")
    gone = ips["jan-pc"] not in table()
    j.stop()
    il.v("device", "enable", "jan-pc")
    rec("D08", gone and ips["jan-pc"] in table(), "blokada usuwa adres z zapory, odblokowanie go przywraca")
    j = il.hold("c3", "jan-pc", prof["jan-pc"], {}, seconds=900)
    il.v("device", "remove", "ewa-tel", "--yes"), e.stop()
    gone = ips["ewa-tel"] not in table()
    il.v("ip", "release", ips["ewa-tel"], "--yes")
    il.v("add", "ola", "--device=tel", "--auth=cert", f"--ip={ips['ewa-tel']}")
    e = il.hold("c2", "ola-tel", il.profile("ola-tel"), {}, seconds=900)
    time.sleep(2)
    got = reached("c2", *WHERE), reached("c2", *WHERE, force=True)
    rec("D09", gone and got == ("A", "A"), "nowe urządzenie z adresem po urządzeniu full nie dziedziczy internetu", got)
    t = int(lab.out("srv", "date +%s"))
    il.v("network", "device", "ola-tel", "full", "--yes"), back("ola-tel", t)

    for h in (a, e, j):
        h.stop()
    run(["lxc", "restart", f"local:{lab.name('srv')}"], timeout=120)
    lab.wait_net("srv", 90)
    for _ in range(60):
        if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock && systemctl is-active -q vpnctl-network", check=False).returncode == 0:
            break
        time.sleep(0.5)
    lab.sh("srv", WORLD_UP)
    prof["ola-tel"] = lab.out("srv", "cat /run/vpnctl/export/ola-tel.ovpn", check=False) or None
    if not prof["ola-tel"]:  # /run znika przy restarcie
        il.v("rekey", "ola-tel", "--yes")
        prof["ola-tel"] = il.profile("ola-tel")
    held = [il.hold(r, cn, prof[cn], {}, seconds=900) for r, cn in (("c1", "anna-laptop"), ("c2", "ola-tel"), ("c3", "jan-pc"))]
    time.sleep(2)
    matrix("D10", "po restarcie serwera każdy ma to samo co wcześniej")
    rec("D10", il.v("audit") is not None and il.v("doctor") is not None, "audit i doctor po restarcie bez uwag")

    c, o = inst("rollback", 3)
    rec("D11", "network device" in o, f"wycofanie do {MID_VERSION} odmawia, dopóki są własne sieci urządzeń", o.strip()[:160])
    il.v("network", "device", "jan-pc", "default", "--yes")
    inst("rollback")
    ok = lab.out("srv", "vpnctl --version").split()[-1] == MID_VERSION and il.v("audit") is not None and il.v("doctor") is not None
    inst(f"upgrade /root/{rel['new'][0]}")
    rec("D11", ok and il.v("audit") is not None and il.v("network", "show")["devices"]["ola-tel"]["traffic"] == "full", f"po przywróceniu domyślnych wycofanie do {MID_VERSION} i ponowna aktualizacja działają")
    for h in held:
        h.stop()
    il.v("network", "reset", "--yes")
    rec("D12", own() == OFF, "network reset usuwa wszystko", own())


# --- cudza maskarada i doctor ----------------------------------------------------

SUB, LAN = "10.203.47.0/24", "10.20.0.0/16"
IPT = "iptables -t nat -{} POSTROUTING -s " + SUB + " -o off0 -j MASQUERADE"
NFT = ("nft add table ip admin; nft add chain ip admin post '{ type nat hook postrouting priority srcnat; policy accept; }'; nft add rule ip admin post ip saddr " + SUB + " oifname off0 masquerade", "nft delete table ip admin")


def second():
    """Czy tablica vpnctl ma własną maskaradę. None, gdy tablicy nie ma."""
    p = lab.sh("srv", "nft list table inet vpnctl", check=False)
    return None if p.returncode else b"masquerade" in p.stdout


def doctor(part="przekazywanie", code=None):
    """(kod wyjścia, wiersz z doctor) tak, jak widzi je administrator."""
    p = lab.sh("srv", "vpnctl doctor 2>&1", check=False)
    line = next((x for x in p.stdout.decode().splitlines() if part in x), "")
    print(f"      doctor, kod {p.returncode}: {line}", flush=True)
    return p.returncode, line


def monitored():
    p = lab.sh("srv", "vpnctl monitor --json", check=False).stdout.decode()
    return re.findall(r'"code": ?"(\w+)"', p)


def works():
    """Klient dociera do firmy z adresu serwera, a inna sieć prywatna jest zablokowana, także z ręczną trasą."""
    return fetch("c1", OFFICE) == "10.20.0.1" and reached("c1", OFFICE, OTHER, force=True) == "A"


def clean():
    return lab.out("srv", "vpnctl audit >/dev/null 2>&1; echo $?").strip() == "0"


def case(tid, what, on, off, own_nat, extra="", good=None):
    """Cudza reguła, potem network set: notatka, brak albo obecność własnej maskarady, klient, doctor i audit."""
    lab.sh("srv", on, timeout=60)
    before = foreign()
    notes = lab.sh("srv", f"vpnctl network set --routes {LAN} --dry-run").stdout.decode()
    r, ok = change("anna-laptop", "set", f"--routes={LAN}")
    if extra:
        lab.sh("srv", extra, timeout=60)
    code, line = doctor()
    ev = {"własna": second(), "notatka": "nie doda drugiej" in notes, "wróciła sesja": ok, "ruch": works(), "doctor": code, "audit": clean(), "cudze bez zmian": foreign() == before if not extra else "–"}
    rec(tid, ev == {"własna": own_nat, "notatka": not own_nat, "wróciła sesja": True, "ruch": True, "doctor": 0, "audit": True, "cudze bez zmian": True if not extra else "–"}
        and ("nie dodaje drugiej" in line) != own_nat, what, ev)
    change("anna-laptop", "set", "--routes=none"), il.v("network", "reset", "--yes")
    if off:
        lab.sh("srv", off, timeout=60)


def fresh_start(version, *opts):
    lab.sh("srv", "vpnctl network reset --yes 2>/dev/null; nft flush ruleset; echo 0 > /proc/sys/net/ipv4/ip_forward\n" + OLD)
    return lambda: inst(f"install --remote {il.srv} --ca local --ca-pass-file /root/ca.pass --release-key /root/release.pub {' '.join(opts)}", 0, f"/root/vpnctl-{version}")[1]


def forward():
    return lab.out("srv", "cat /proc/sys/net/ipv4/ip_forward").strip()


def settle():
    """Czeka, aż klient po ponownym połączeniu ma trasę do firmy przez VPN."""
    for _ in range(120):
        if dev("c1", OFFICE).startswith("tun"):
            return True
        time.sleep(0.5)
    return False


def session(cn="anna-laptop"):
    prof[cn] = il.profile(cn)
    h = il.hold("c1", cn, prof[cn], {}, seconds=1500)
    time.sleep(2)
    return h


def g_foreign_nat():
    lab.sh("srv", "command -v iptables >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -qy install iptables >/dev/null", timeout=200)
    print("      ", lab.out("srv", "nft --version; iptables --version").replace("\n", " | "))
    # 0.6.0 z cudzą maskaradą, aktualizacja i wycofanie
    go = fresh_start(PREV_VERSION, f"--route {LAN}")
    lab.sh("srv", IPT.format("A"))
    go()
    il.v("add", "anna", "--device=laptop", "--auth=cert")
    h = session()
    a = second(), works()
    inst(f"upgrade /root/{rel['new'][0]}")
    b = second(), works(), doctor()[0], clean()
    inst("rollback")
    c = second(), works(), lab.out("srv", "vpnctl --version").split()[-1], il.v("doctor") is not None, clean()
    inst(f"upgrade /root/{rel['new'][0]}")
    d = second(), works(), clean()
    rec("F08", (a, b, c, d) == ((True, True), (False, True, 0, True), (True, True, PREV_VERSION, True, True), (False, True, True)), f"cudza maskarada: {PREV_VERSION} → {VERSION} → {PREV_VERSION} → {VERSION}, klient działa cały czas", (a, b, c, d))
    il.v("network", "set", "--nat=off", "--yes")
    lab.sh("srv", IPT.format("D") + "; echo 0 > /proc/sys/net/ipv4/ip_forward")

    # doctor przy nat=off
    code, line = doctor()
    rec("F09", code == 0 and line.startswith("UWAGA") and "wyłączone" in line and "network" in monitored(), "nat=off, przekazywanie wyłączone: UWAGA, kod 0, wpis w monitorze")
    inst(f"upgrade /root/{rel['new'][0]}")
    inst("rollback"), inst(f"upgrade /root/{rel['new'][0]}")
    rec("F09", lab.out("srv", "vpnctl --version").split()[-1] == VERSION, "ostrzeżenia nie cofają aktualizacji ani wycofania")
    lab.sh("srv", "echo 1 > /proc/sys/net/ipv4/ip_forward")
    code, line = doctor()
    rec("F10", code == 0 and line.startswith("OK") and "nie widać maskarady" in line, "nat=off, przekazywanie włączone, bez maskarady")
    for name, on, off, found in (("iptables", IPT.format("A"), IPT.format("D"), True), ("nft", *NFT, True), ("tylko 172.17.0.0/16", IPT.format("A").replace(SUB, "172.17.0.0/16"), IPT.format("D").replace(SUB, "172.17.0.0/16"), False)):
        lab.sh("srv", on)
        code, line = doctor()
        rec("F10", code == 0 and line.startswith("OK") and ("maskaradę klientów VPN robi" in line) == found and (not found or works_plain()), f"nat=off, maskarada: {name}")
        lab.sh("srv", off)
    lab.sh("srv", "ip route add unreachable 10.40.0.0/16")
    il.v("network", "set", f"--routes={LAN} 10.40.0.0/16", "--yes")
    code, line = doctor("trasy")
    rec("F11", code == 0 and line.startswith("UWAGA") and "nie ma trasy do 10.40.0.0/16" in line and "network" in monitored(), "sieć bez trasy: UWAGA, kod 0, wpis w monitorze")
    lab.sh("srv", "ip route del unreachable 10.40.0.0/16; echo 0 > /proc/sys/net/ipv4/ip_forward")
    change("anna-laptop", "set", "--routes=none"), il.v("network", "reset", "--yes")

    # cudza maskarada obejmuje klientów
    case("F01", "maskarada z iptables: bez drugiej", IPT.format("A"), IPT.format("D"), False)
    case("F01", "maskarada z nft: bez drugiej", *NFT, False)
    rules = f"*nat\\n:POSTROUTING ACCEPT [0:0]\\n-A POSTROUTING -s {SUB} -o off0 -j MASQUERADE\\nCOMMIT\\n"
    case("F01", "maskarada z ufw (before.rules): bez drugiej",
         f"cp -p /etc/ufw/before.rules /root/before.rules; printf '{rules}' | cat - /root/before.rules > /etc/ufw/before.rules; ufw allow 22/tcp >/dev/null; ufw allow 1194/udp >/dev/null; ufw route allow in on tun-vpnctl >/dev/null; ufw --force enable",
         "ufw --force disable; cp -p /root/before.rules /etc/ufw/before.rules; ufw --force reset >/dev/null; iptables -t nat -F; echo 0 > /proc/sys/net/ipv4/ip_forward", False)
    # nie obejmuje
    for name, rule in (("tylko 172.17.0.0/16", IPT.replace(SUB, "172.17.0.0/16")), ("tylko inny interfejs", IPT.replace("off0", "eth0")), ("tylko tcp", IPT.replace("-j", "-p tcp -j"))):
        case("F02", f"maskarada {name}: vpnctl dodaje własną", rule.format("A"), rule.format("D"), True)

    # reguła znika i wraca
    lab.sh("srv", IPT.format("A"))
    change("anna-laptop", "set", f"--routes={LAN}")
    start = second(), works()
    lab.sh("srv", IPT.format("D"))
    code, line = doctor()
    gone = code, line.startswith("BŁĄD") and "network apply" in line, "gateway" in monitored(), fetch("c1", OFFICE) != "10.20.0.1"
    il.v("network", "apply")
    fixed = second(), works(), doctor()[0], clean()
    lab.sh("srv", IPT.format("A"))
    code, line = doctor()
    both = code, "własną usunie" in line, works()
    il.v("network", "apply")
    rec("F04", (start, gone, fixed, both, second(), works(), clean()) == ((False, True), (4, True, True, True), (True, True, 0, True), (0, True, True), False, True, True), "cudza reguła znika: BŁĄD i monitor, apply dodaje własną; wraca: apply usuwa własną", (start, gone, fixed, both))

    # nowy cel innym łączem
    il.v("add", "ewa", "--device=tel", "--auth=cert", "--traffic=full")
    rec("F05", second() is True and works() and doctor()[0] == 0, "urządzenie full, a cudza reguła tylko dla sieci firmowej: vpnctl dodaje własną")
    il.v("device", "remove", "ewa-tel", "--yes")
    rec("F05", second() is False and works(), "po usunięciu tego urządzenia własna maskarada znika")

    # restart z trwałą cudzą regułą
    lab.sh("srv", IPT.format("D") + "; cp -p /etc/nftables.conf /root/nftables.conf; printf 'table ip admin {\\n chain post {\\n type nat hook postrouting priority srcnat; policy accept;\\n ip saddr %s oifname off0 masquerade\\n }\\n}\\n' '" + SUB + "' >> /etc/nftables.conf; systemctl enable nftables; systemctl restart nftables", timeout=60)
    il.v("network", "apply")
    h.stop()
    run(["lxc", "restart", f"local:{lab.name('srv')}"], timeout=120)
    lab.wait_net("srv", 90)
    for _ in range(60):
        if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock && systemctl is-active -q vpnctl-network", check=False).returncode == 0:
            break
        time.sleep(0.5)
    early = second(), forward()
    lab.sh("srv", WORLD_UP)
    h = il.hold("c1", "anna-laptop", prof["anna-laptop"], {}, seconds=1500)
    time.sleep(2)
    rec("F07", early == (False, "1") and works() and doctor()[0] == 0 and clean() and second() is False, "restart z trwałą cudzą maskaradą: działa, bez drugiej", early)
    lab.sh("srv", "cp -p /root/nftables.conf /etc/nftables.conf; systemctl disable nftables; nft delete table ip admin; vpnctl network apply")

    # przekazywanie po wyłączeniu
    h.stop()
    seen = []
    for before, extra in (("1", ""), ("0", ""), ("0", "iptables -t nat -N DOCKER")):
        go = fresh_start(VERSION, f"--route {LAN}")
        lab.sh("srv", f"echo {before} > /proc/sys/net/ipv4/ip_forward")
        go()
        lab.sh("srv", extra or "true")
        on = forward()
        il.v("network", "reset", "--yes")
        seen.append((on, forward()))
        lab.sh("srv", "iptables -t nat -X DOCKER 2>/dev/null; true")
    rec("F06", seen == [("1", "1"), ("1", "0"), ("1", "1")], "network reset: przekazywanie włączone wcześniej zostaje, wyłączone wraca, z Dockerem zostaje", seen)
    lab.sh("srv", "nft flush ruleset; echo 0 > /proc/sys/net/ipv4/ip_forward")


def restart_srv():
    """Prawdziwy restart kontenera serwera. Firma w osobnej przestrzeni sieciowej wraca przez WORLD_UP."""
    run(["lxc", "restart", f"local:{lab.name('srv')}"], timeout=120)
    lab.wait_net("srv", 90)
    for _ in range(60):
        if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock && systemctl is-active -q vpnctl-network", check=False).returncode == 0:
            break
        time.sleep(0.5)


def ssh_open():
    """Czy klient łączy się przez VPN z usługą na samym serwerze (port 22)."""
    return fetch("c1", "10.203.47.1", 22).startswith("SSH")


def package_in(name):
    return lab.sh("srv", f"DEBIAN_FRONTEND=noninteractive apt-get -qy -o DPkg::Lock::Timeout=300 install {name} >/dev/null 2>&1", check=False, timeout=580).returncode == 0


def no_firewalld():
    lab.sh("srv", "systemctl disable --now firewalld 2>/dev/null; DEBIAN_FRONTEND=noninteractive apt-get -qy purge firewalld >/dev/null 2>&1; rm -rf /etc/firewalld", check=False, timeout=200)


def g_firewalld():
    no_firewalld()  # po przerwanym przebiegu zostałaby stara zgoda
    # Ubuntu 24.04: cloud-init i firewalld czekają na siebie przy starcie, a systemd pomija losowo jedno z nich, także bez vpnctl
    lab.sh("srv", "[ ! -d /etc/cloud ] || touch /etc/cloud/cloud-init.disabled")
    go = fresh_start(PREV_VERSION, f"--route {LAN}")
    if not package_in("firewalld"):
        print("NOTE  F03    firewalld się nie instaluje, NOT RUN")
        return
    lab.sh("srv", "command -v sshd >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get -qy install openssh-server >/dev/null 2>&1; systemctl start ssh", timeout=300)
    lab.sh("srv", "firewall-cmd -q --permanent --add-port=1194/udp; firewall-cmd -q --permanent --zone=external --change-interface=off0; firewall-cmd -q --reload", timeout=60)
    blocked = lambda x: "UWAGA" in x and "firewalld nie przepuszcza" in x
    # 0.6.0 pod blokadą firewalld: nowe ostrzeżenie nie może cofnąć aktualizacji
    go()
    inst(f"upgrade /root/{rel['new'][0]}")
    code, line = doctor()
    now = lab.out("srv", "vpnctl --version").split()[-1]
    inst("rollback")
    back_to = lab.out("srv", "vpnctl --version").split()[-1]
    rec("F12", (now, code, blocked(line), back_to) == (VERSION, 0, True, PREV_VERSION), f"blokada firewalld nie cofa aktualizacji {PREV_VERSION} → {VERSION} ani wycofania", (now, code, back_to))

    go = fresh_start(VERSION)
    lab.sh("srv", "firewall-cmd -q --reload", timeout=60)  # fresh_start czyści też tablicę firewalld
    code, o = inst(f"check --remote {il.srv} --ca local --ca-pass-file /root/ca.pass --release-key /root/release.pub --route {LAN}", None, f"/root/vpnctl-{VERSION}")
    rec("F12", code == 0 and blocked(o), "install.py check: UWAGA o firewalld przed instalacją", (code, o.strip()[-200:]))
    go()
    il.v("add", "anna", "--device=laptop", "--auth=cert")
    h = session()
    before = foreign()
    notes = lab.sh("srv", f"vpnctl network set --routes {LAN} --dry-run").stdout.decode()
    change("anna-laptop", "set", f"--routes={LAN}")
    settle()
    a = second(), foreign() == before, clean()
    code, line = doctor()
    rec("F03", a == (False, True, True), "firewalld z maskaradą w strefie: vpnctl nie dodaje drugiej, cudze reguły bez zmian", a)
    b = "firewalld nie przepuszcza" in notes, code, blocked(line), fetch("c1", OFFICE) != "10.20.0.1", monitored()
    rec("F12", b == (True, 0, True, True, ["network"]), "przed zgodą: klient nie dociera do firmy, notatka, doctor UWAGA (kod 0), monitor network", b)
    print("NOTE  F12    SSH na serwer przez VPN przed zgodą:", ssh_open())
    line = line.partition(" Łączysz się")[0].rstrip(".")
    cmds = re.findall(r"sudo (firewall-cmd [^;|]+?)(?= ;| \||$)", line)
    lab.sh("srv", "set -e\n" + "\n".join(cmds), timeout=60)
    code, line = doctor()
    c = len(cmds), works(), second(), code, line.startswith("OK"), monitored(), clean()
    rec("F12", c == (7, True, False, 0, True, [], True), "po poleceniach z doctor: klient dociera do firmy, inna sieć nadal zablokowana, OK", c)
    print("NOTE  F12    SSH na serwer przez VPN po zgodzie:", ssh_open())
    lab.sh("srv", "firewall-cmd -q --permanent --zone=vpnctl --add-service=ssh; firewall-cmd -q --reload", timeout=60)
    rec("F12", ssh_open() and works(), "SSH na serwer przez VPN działa po --zone=vpnctl --add-service=ssh")

    h.stop()
    restart_srv()
    lab.sh("srv", WORLD_UP)
    h = il.hold("c1", "anna-laptop", prof["anna-laptop"], {}, seconds=1500)
    time.sleep(2)
    settle()
    code, line = doctor()
    d = works(), code, line.startswith("OK"), second()
    rec("F12", d == (True, 0, True, False), "po restarcie serwera zgoda działa, doctor OK", d)
    lab.sh("srv", "firewall-cmd -q --permanent --zone=external --remove-masquerade; firewall-cmd -q --reload", timeout=60)
    code, line = doctor()
    il.v("network", "apply")
    rec("F03", code == 4 and "zniknęła" in line and second() is True and works(), "maskarada w strefie wyłączona: BŁĄD, apply dodaje własną, klient dociera")
    lab.sh("srv", "systemctl stop firewalld")
    code, line = doctor()
    rec("F12", code == 0 and line.startswith("OK") and works(), "firewalld zatrzymany: bez ostrzeżenia, klient dociera")
    h.stop()
    no_firewalld()


def g_docker():
    go = fresh_start(VERSION)
    ok = package_in("docker.io") and lab.sh("srv", "systemctl restart docker; sleep 3; systemctl is-active docker && nft list table ip nat | grep -q 172.17", check=False, timeout=90).returncode == 0
    if not ok:
        print("NOTE  F03    Docker nie działa w kontenerze, łańcuchy odtworzone ręcznie:", lab.out("srv", "journalctl -u docker -o cat -n 40 | grep -iE 'fail|error' | tail -2", check=False).strip()[-300:])
        lab.sh("srv", "systemctl disable --now docker docker.socket containerd 2>/dev/null; nft flush ruleset; echo 1 > /proc/sys/net/ipv4/ip_forward; iptables -P FORWARD DROP; iptables -N DOCKER; iptables -N DOCKER-USER; iptables -A FORWARD -j DOCKER-USER; iptables -t nat -N DOCKER; iptables -t nat -A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE")
    go()
    il.v("add", "anna", "--device=laptop", "--auth=cert")
    h = session()
    before = foreign()
    change("anna-laptop", "set", f"--routes={LAN}")
    settle()
    code, line = doctor()
    a = second(), foreign() == before, code
    blocked = fetch("c1", OFFICE) != "10.20.0.1"
    for c in re.findall(r"sudo (iptables -I DOCKER-USER .*?)(?: ;|$)", line):
        lab.sh("srv", c)
    b = works(), doctor()[0], clean()
    rec("F03", (a, blocked, b) == ((True, True, 4), True, (True, 0, True)), f"Docker ({'prawdziwy' if ok else 'łańcuchy'}): własna maskarada, doctor podaje polecenia i po nich klient dociera", (a, blocked, b))
    h.stop()
    il.v("network", "reset", "--yes")
    rec("F06", forward() == "1", f"Docker ({'prawdziwy' if ok else 'łańcuchy'}): network reset zostawia przekazywanie")
    lab.sh("srv", "systemctl disable --now docker docker.socket 2>/dev/null; DEBIAN_FRONTEND=noninteractive apt-get -qy purge docker.io containerd runc >/dev/null 2>&1; nft flush ruleset; iptables -P FORWARD ACCEPT; echo 0 > /proc/sys/net/ipv4/ip_forward", check=False, timeout=200)


def works_plain():
    """Przy nat=off dostępu pilnuje administrator, więc sprawdzamy tylko drogę do firmy."""
    return fetch("c1", OFFICE) == "10.20.0.1"


prof = {}
with tempfile.TemporaryDirectory(prefix="vpnctl-net-") as tmp:
    rel = {"old": package(tmp, OLD_REV), "mid": package(tmp, MID_REV), "prev": package(tmp, PREV_REV), "new": package(tmp, "origin/HEAD")}
    pub = Path(tmp, "key/release.pub").read_text()
    parallel(lab.launch, BASE)
    il = I2Lab(lab)
    try:
        setup()
        il.srv = lab.ip("srv")
        print("system:", lab.out("srv", ". /etc/os-release; echo $PRETTY_NAME").strip(), "|", lab.out("c1", "openvpn --version | head -1").strip()[:20], f"| przygotowanie {time.time() - t_start:.0f} s", flush=True)
        if args.part in ("all", "base"):
            h = g_upgrade()
            g_split_dns(h)
            g_full(h)
            g_firewalls(h)
            h = g_reboot(h)
            g_off(h)
            g_no_ipv6()
            g_fresh()
        if args.part in ("all", "devices"):
            g_devices()
        if args.part in ("all", "nat"):
            g_foreign_nat()
        if args.part == "zapory":
            g_firewalld()
            g_docker()
        lab.sh("srv", "ip link del off0; kill $(cat /run/world.pid)", check=False)
    except (LabError, subprocess.SubprocessError, KeyError, StopIteration) as e:
        il.errors.append(str(e))
        print("BŁĄD ", type(e).__name__, str(e)[:900], flush=True)
    lab.sh("c1", f"ip -6 route del 2000::/3 dev eth0 metric 5; touch $(ls /run/vpnctl-stop-* 2>/dev/null)", check=False)
n = {s: sum(r["status"] == s for r in il.results) for s in ("PASS", "FAIL")}
print(f"\n{n}, błędy narzędzia: {len(il.errors)}, czas {time.time() - t_start:.0f} s", flush=True)
os._exit(1 if n["FAIL"] or il.errors else 0)
