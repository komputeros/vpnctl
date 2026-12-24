#!/usr/bin/python3 -I
"""Minimalny instalator vpnctl. Uruchamiaj jako root z rozpakowanego wydania.

check    sprawdza system, niczego nie zmienia
install  instaluje program i usługi; ponownie uruchomiony wymienia tylko program, dane zostają
"""
import argparse
import ipaddress
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE / "src"))
from vpnctl import VpnctlError, __version__, config, pki, profiles, setup  # noqa: E402

TESTED = {("debian", "13"), ("ubuntu", "24.04"), ("ubuntu", "26.04")}
PACKAGES = ("openvpn", "easy-rsa", "openssl", "python3", "libpam-google-authenticator", "qrencode")
LIBEXEC, UNITS = Path("/usr/local/libexec/vpnctl"), Path("/etc/systemd/system")
OPT, CONF = Path("/opt/vpnctl"), Path("/etc/openvpn/server/vpnctl.conf")
FILES = {"runtime/vpnctl": (Path("/usr/local/sbin/vpnctl"), 0o755), "runtime/vpnctl-auth-helper": (LIBEXEC / "vpnctl-auth-helper", 0o755),
         "runtime/vpnctl_authd.py": (LIBEXEC / "vpnctl_authd.py", 0o644), "runtime/system/pam-vpnctl-totp": (Path("/etc/pam.d/vpnctl-totp"), 0o644),
         "runtime/system/tmpfiles.conf": (Path("/etc/tmpfiles.d/vpnctl.conf"), 0o644),
         "runtime/system/openvpn-dropin.conf": (UNITS / "openvpn-server@vpnctl.service.d/vpnctl.conf", 0o644)}
TIMERS = ("vpnctl-export-clean", "vpnctl-crl-update")
FILES |= {f"runtime/system/{u}": (UNITS / u, 0o644) for u in
          ("vpnctl-authd.socket", "vpnctl-authd.service", *(f"{t}.{x}" for t in TIMERS for x in ("service", "timer")))}
SERVER, MARK = "openvpn-server@vpnctl.service", "# Wygenerowane przez vpnctl"


def sh(*a, ok=False):
    p = subprocess.run(a, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if p.returncode and not ok:
        raise VpnctlError(f"{' '.join(a[:3])}: {p.stderr.strip()[-300:]}", 5)
    return p


def problems(a, paths):
    """[(poziom, opis)]: BŁĄD zatrzymuje instalację, UWAGA nie."""
    out, bad, warn = [], lambda t: out.append(("BŁĄD", t)), lambda t: out.append(("UWAGA", t))
    osr = dict(x.rstrip().replace('"', "").split("=", 1) for x in open("/etc/os-release") if "=" in x)
    here = (osr.get("ID"), osr.get("VERSION_ID"))
    if here not in TESTED:
        warn(f"System {here[0]} {here[1]} nie był testowany. Sprawdzone: Debian 13, Ubuntu 24.04 i 26.04.")
    if not Path("/run/systemd/system").is_dir():
        bad("systemd nie działa.")
    missing = [x for x in PACKAGES if "ok installed" not in sh("dpkg-query", "-W", "-f", "${Status}", x, ok=True).stdout]
    if missing:
        bad(f"Brak pakietów: apt install {' '.join(missing)}")
    if not os.path.exists("/dev/net/tun"):
        bad("Brak /dev/net/tun.")
    for d in (HERE, *(p for p in HERE.rglob("*"))):
        st = d.lstat()
        if st.st_uid != 0 or st.st_mode & 0o022 or d.is_symlink():
            bad(f"{d} nie należy do roota albo może to zmienić ktoś inny. Rozpakuj wydanie jako root.")
            break
    for u in ("vpn-svc", "vpn-auth"):
        try:
            e = pwd.getpwnam(u)
            if e.pw_uid == 0 or not e.pw_shell.endswith(("nologin", "false")):
                bad(f"Konto {u} już istnieje i ma powłokę. To nie jest konto usługi vpnctl.")
        except KeyError:
            pass
    if CONF.exists() and not CONF.read_text().startswith(MARK):
        bad(f"{CONF} istnieje i nie pochodzi z vpnctl.")
    if paths.config.exists():
        config.load(paths.config)
        return out
    # Pierwsza instalacja
    try:
        cfg = wanted(a)
    except (VpnctlError, ValueError) as e:
        bad(str(e))
        return out
    if not a.remote:
        bad("Podaj --remote: publiczny adres lub nazwę serwera, z którą łączą się klienci.")
    if not a.local_ca:
        bad("Podaj --local-ca. Klucz CA powstanie na tym serwerze, osobna CA nie jest jeszcze obsługiwana.")
    for line in sh("ip", "-4", "route", "show", "table", "main", ok=True).stdout.splitlines():
        try:
            net = ipaddress.IPv4Network(line.split()[0])
        except (ValueError, IndexError):
            continue
        if net.prefixlen and net.overlaps(cfg.subnet):
            bad(f"Podsieć VPN {cfg.subnet} koliduje z trasą {net}. Wybierz inną przez --subnet.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind(("", cfg.port))
        except OSError:
            bad(f"Port UDP {cfg.port} jest zajęty.")
    return out


def wanted(a):
    c = config.load(None)
    net = ipaddress.IPv4Network(a.subnet)
    if not 16 <= net.prefixlen <= 27 or not net.is_private:
        raise VpnctlError("--subnet: prywatna podsieć od /16 do /27.", 2)
    c.subnet, c.server_ip, c.pool = net, net[1], (net[10], net[-6])
    c.remote, c.port, c.routes = a.remote, a.port, tuple(ipaddress.IPv4Network(r) for r in a.route)
    if not 1 <= a.port <= 65535 or any(r.overlaps(net) for r in c.routes):
        raise VpnctlError("Nieprawidłowy --port albo --route nakłada się na podsieć VPN.", 2)
    return c


def program():
    """Program podmieniany w całości. Poprzednia wersja zostaje w /opt/vpnctl/lib.old."""
    new, lib, old = OPT / "lib.new", OPT / "lib", OPT / "lib.old"
    OPT.mkdir(exist_ok=True)
    os.chmod(OPT, 0o755)
    shutil.rmtree(new, ignore_errors=True)
    (new / "vpnctl").mkdir(parents=True)
    for d in (new, new / "vpnctl"):
        os.chmod(d, 0o755)
    for f in sorted((HERE / "src/vpnctl").glob("*.py")):
        config.write_file(new / "vpnctl" / f.name, f.read_bytes(), 0o644)
    if lib.exists():
        shutil.rmtree(old, ignore_errors=True)
        os.rename(lib, old)
    os.rename(new, lib)
    for src, (dst, mode) in FILES.items():
        if not dst.parent.exists():
            dst.parent.mkdir(parents=True)
            os.chmod(dst.parent, 0o755)
        config.write_file(dst, (HERE / src).read_bytes(), mode)


def install(a, paths):
    first = not paths.config.exists()
    for u in ("vpn-svc", "vpn-auth"):
        if sh("getent", "passwd", u, ok=True).returncode:
            sh("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", u)
    program()
    os.umask(0o077)
    if first:
        paths.config.parent.mkdir(mode=0o700, exist_ok=True)
        config.write_file(paths.config, setup.template(wanted(a)))
    cfg = config.load(paths.config)
    made = setup.init(cfg, paths, pki.EasyRsaCA(paths.ca), first and a.local_ca, os.environ.get("SUDO_USER") or "root", __version__)["created"]
    text = profiles.server(cfg)
    changed = not CONF.exists() or CONF.read_text() != text
    config.write_file(CONF, text)
    sh("systemd-tmpfiles", "--create", "/etc/tmpfiles.d/vpnctl.conf")
    sh("systemctl", "daemon-reload")
    sh("systemctl", "enable", "--now", "vpnctl-authd.socket", *(f"{t}.timer" for t in TIMERS))
    sh("systemctl", "try-restart", "vpnctl-authd.service")
    running = sh("systemctl", "is-active", "--quiet", SERVER, ok=True).returncode == 0
    sh("systemctl", "enable", "--now", SERVER)
    for _ in range(50):
        if (paths.mgmt / "vpnctl.sock").exists():
            break
        time.sleep(0.2)
    print(f"vpnctl {__version__} zainstalowany." + (f" Utworzono: {', '.join(made)}." if made else " Dane bez zmian."))
    if running and changed:
        print(f"UWAGA: konfiguracja OpenVPN się zmieniła. Zastosuj ją, gdy możesz rozłączyć sesje: systemctl restart {SERVER}")
    print(flush=True)
    return subprocess.run(["/usr/local/sbin/vpnctl", "doctor"]).returncode


def main():
    p = argparse.ArgumentParser(prog="install.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=("check", "install"))
    p.add_argument("--remote", default="", help="publiczny adres lub nazwa serwera")
    p.add_argument("--port", type=int, default=1194)
    p.add_argument("--subnet", default="10.203.47.0/24", help="podsieć VPN, domyślnie %(default)s")
    p.add_argument("--route", action="append", default=[], metavar="SIEĆ", help="sieć dostępna przez VPN, można powtórzyć")
    p.add_argument("--local-ca", action="store_true", help="utwórz CA na tym serwerze")
    a = p.parse_args()
    if os.geteuid():
        print("BŁĄD   Uruchom jako root, np. przez sudo.", file=sys.stderr)
        return 4
    paths = config.Paths()
    try:
        found = problems(a, paths)
        for level, text in found:
            print(f"{level:<6} {text}")
        if any(level == "BŁĄD" for level, _ in found):
            print("Niczego nie zmieniono.")
            return 4
        if a.command == "check":
            print("OK     Można instalować.")
            return 0
        return install(a, paths)
    except (VpnctlError, OSError) as e:
        print(f"BŁĄD   {e}", file=sys.stderr)
        return getattr(e, "code", 5)


sys.exit(main())
