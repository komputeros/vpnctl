#!/usr/bin/python3 -I
"""Instalator vpnctl. Uruchamiaj jako root.

check     sprawdza system, niczego nie zmienia
install   pierwsza instalacja; ta sama wersja uruchomiona ponownie naprawia program, dane zostają
upgrade   sprawdza podpis nowej paczki i przechodzi na nią, przy błędzie sam wraca
rollback  wraca do poprzedniego programu; użytkownicy, blokady i unieważnienia zostają bez zmian
"""
import argparse
import fcntl
import getpass
import ipaddress
import os
import pwd
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE / "src"))
from vpnctl import VpnctlError, __version__, cli, config, network, pki, profiles, setup  # noqa: E402
from vpnctl.ca import LocalCA, SeparateCA  # noqa: E402
from vpnctl.operations import Operations  # noqa: E402
from vpnctl.registry import MIGRATIONS, Registry  # noqa: E402
from vpnctl.sessions import Sessions  # noqa: E402

TESTED = {("debian", "13"), ("ubuntu", "24.04"), ("ubuntu", "26.04")}
PACKAGES = ("openvpn", "openssl", "python3", "libpam-google-authenticator", "qrencode")
LIBEXEC, UNITS = Path("/usr/local/libexec/vpnctl"), Path("/etc/systemd/system")
OPT, CONF = Path("/opt/vpnctl"), Path("/etc/openvpn/server/vpnctl.conf")
RELEASES, KEY = OPT / "releases", Path("/etc/vpnctl/release.pub")
CONTENT = ("install.py", "vpnctl-ca", "README.md", "src/vpnctl/*.py", "runtime/*", "runtime/system/*", "docs/*.md")
FILES = {"runtime/vpnctl": (Path("/usr/local/sbin/vpnctl"), 0o755), "runtime/vpnctl-auth-helper": (LIBEXEC / "vpnctl-auth-helper", 0o755),
         "runtime/vpnctl_authd.py": (LIBEXEC / "vpnctl_authd.py", 0o644), "runtime/system/pam-vpnctl-totp": (Path("/etc/pam.d/vpnctl-totp"), 0o644),
         "runtime/system/tmpfiles.conf": (Path("/etc/tmpfiles.d/vpnctl.conf"), 0o644),
         "runtime/system/openvpn-dropin.conf": (UNITS / "openvpn-server@vpnctl.service.d/vpnctl.conf", 0o644)}
TIMERS = ("vpnctl-export-clean", "vpnctl-monitor")
FILES |= {f"runtime/system/{u}": (UNITS / u, 0o644) for u in
          ("vpnctl-authd.socket", "vpnctl-authd.service", network.UNIT, *(f"{t}.{x}" for t in TIMERS for x in ("service", "timer")))}
AUTHD = ("runtime/vpnctl_authd.py", "runtime/system/vpnctl-authd.service", "runtime/system/vpnctl-authd.socket")  # zmiana wymaga restartu usługi
SERVER, MARK = "openvpn-server@vpnctl.service", profiles.MARK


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
    if (OPT / "lib").exists():
        bad("Jest tu wersja 0.3.0, próbna, z kluczem CA bez hasła. Nie da się jej zaktualizować: potrzebna jest czysta instalacja z nową CA.")
        return out
    if paths.config.exists():
        config.load(paths.config)
        if version(OPT / "current") not in (None, __version__):
            bad(f"Zainstalowana jest wersja {version(OPT / 'current')}. Zmień ją przez: sudo {OPT}/current/install.py upgrade PACZKA")
        return out
    # Pierwsza instalacja
    try:
        cfg = wanted(a)
    except (VpnctlError, ValueError) as e:
        bad(str(e))
        return out
    if cfg.nat == "on":
        if not shutil.which("nft"):
            bad("Brak pakietu: apt install nftables")
        else:
            for text, cmds in network.System(paths).blockers(network.tun(cfg)):
                warn(f"{text} Potrzebne polecenie: {' ; '.join(cmds)}")
            for text in network.System(paths).firewalld_warning(cfg, *network.targets(cfg, [], {})[1:]):
                warn(text)
    if x := network.home_conflicts(cfg.routes):
        warn(f"Sieć {', '.join(x)} jest częsta w domach. Klient z taką samą siecią w domu może nie dotrzeć do firmowej.")
    if not a.remote:
        bad("Podaj --remote: publiczny adres lub nazwę serwera, z którą łączą się klienci.")
    if not a.ca:
        bad("Podaj --ca separate (CA na osobnej maszynie, zalecane) albo --ca local (CA na tym serwerze).")
    if not a.release_key:
        bad("Podaj --release-key: plik z kluczem publicznym wydań. Nim serwer sprawdzi podpis każdej aktualizacji.")
    elif b"ED25519 Public-Key" not in subprocess.run(["openssl", "pkey", "-pubin", "-in", a.release_key, "-noout", "-text"], capture_output=True).stdout:
        bad(f"{a.release_key} nie jest kluczem publicznym Ed25519.")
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
    c.ca = a.ca
    c.remote, c.port, c.routes = a.remote, a.port, tuple(ipaddress.IPv4Network(r) for r in a.route)
    if not 1 <= a.port <= 65535 or any(r.overlaps(net) for r in c.routes):
        raise VpnctlError("Nieprawidłowy --port albo --route nakłada się na podsieć VPN.", 2)
    c.traffic, c.dns, c.domain = a.traffic, tuple(map(ipaddress.IPv4Address, a.dns)), a.domain.lower()
    c.nat = a.nat or ("on" if network.needs_gateway(c) else "")
    config.check_network(c)
    return c


def version(d):
    try:
        return re.search(r'^__version__ = "(\d+\.\d+\.\d+)"$', (d / "src/vpnctl/__init__.py").read_text(), re.M)[1]
    except (OSError, TypeError):
        return None


def number(v):
    return tuple(map(int, v.split(".")))


def link(name, target):
    new = OPT / f".{name}.new"
    new.unlink(missing_ok=True)
    new.symlink_to(f"releases/{target}")
    os.replace(new, OPT / name)


def store():
    """Kopia tego wydania w /opt/vpnctl/releases. Zwraca katalog."""
    final = RELEASES / __version__
    if HERE == final:
        return final
    new, old = RELEASES / f".{__version__}.new", RELEASES / f".{__version__}.old"
    for d in (OPT, RELEASES):
        d.mkdir(exist_ok=True)
        os.chmod(d, 0o755)
    for d in (new, old):
        shutil.rmtree(d, ignore_errors=True)
    os.umask(0o022)
    for f in sorted({f for g in CONTENT for f in HERE.glob(g) if f.is_file()}):
        dst = new / f.relative_to(HERE)
        dst.parent.mkdir(parents=True, exist_ok=True)
        config.write_file(dst, f.read_bytes(), 0o755 if f.name in ("install.py", "vpnctl-ca") else 0o644)
    if final.exists():
        os.rename(final, old)
    os.rename(new, final)
    shutil.rmtree(old, ignore_errors=True)
    return final


def switch(a, paths):
    """Przełącza system na wydanie, z którego działa ten plik. Powtórzenie po przerwaniu jest bezpieczne."""
    was = version(OPT / "current")
    stale = [f for f in AUTHD if not FILES[f][0].exists() or FILES[f][0].read_bytes() != (HERE / f).read_bytes()]
    dropin, drop_mode = FILES["runtime/system/openvpn-dropin.conf"]
    notice = dropin.exists() and dropin.read_bytes() != (HERE / "runtime/system/openvpn-dropin.conf").read_bytes()
    os.umask(0o022)  # konta usług muszą wejść do katalogów programu, także do nowo utworzonych nadrzędnych
    for src, (dst, mode) in FILES.items():
        dst.parent.mkdir(parents=True, exist_ok=True)
        config.write_file(dst, (HERE / src).read_bytes(), mode)
    os.umask(0o077)
    if was and was != __version__:
        link("previous", was)
    link("current", __version__)
    cfg = config.load(paths.config)
    made = setup.init(cfg, paths, os.environ.get("SUDO_USER") or "root", __version__)
    text = profiles.server(cfg)
    notice = notice or CONF.exists() and CONF.read_text() != text
    config.write_file(CONF, text)
    sh("systemd-tmpfiles", "--create", "/etc/tmpfiles.d/vpnctl.conf")
    sh("systemctl", "daemon-reload")
    if stale or was == __version__:
        sh("systemctl", "stop", "vpnctl-authd.service", ok=True)
        sh("systemctl", "restart", "vpnctl-authd.socket")
    timers = [f"{t}.timer" for t in TIMERS]
    sh("systemctl", "enable", "--now", "vpnctl-authd.socket", *timers)
    sh("systemctl", "restart", *timers)
    if cfg.nat == "on":  # reguły tej wersji, także po aktualizacji i wycofaniu
        ops = Operations(cfg, paths, Registry(paths.db, os.environ.get("SUDO_USER") or "root", __version__), None, Sessions(paths.mgmt / f"{cfg.instance}.sock"))
        with ops.lock():
            ops._gateway()
        ops.reg.db.close()
    if notice and sh("systemctl", "is-active", "--quiet", SERVER, ok=True).returncode == 0:
        print(f"UWAGA: konfiguracja OpenVPN się zmieniła. Zastosuj ją, gdy możesz rozłączyć sesje: systemctl restart {SERVER}")
    return cfg, made


def start_server(paths):
    sh("systemctl", "enable", SERVER)
    sh("systemctl", "reset-failed", SERVER, ok=True)
    sh("systemctl", "start", SERVER)
    for _ in range(50):
        if (paths.mgmt / "vpnctl.sock").exists():
            return
        time.sleep(0.2)


def doctor():
    return subprocess.run(["/usr/local/sbin/vpnctl", "doctor"], stdin=subprocess.DEVNULL, capture_output=True, text=True)


def install(a, paths):
    cfg = config.load(paths.config) if paths.config.exists() else wanted(a)
    ca = LocalCA(paths.ca) if cfg.ca == "local" else SeparateCA()
    password = None
    if ca.kind == "local" and not (paths.certs / "server.crt").exists():  # pytanie przed pierwszą zmianą
        term = cli.Terminal()
        if a.ca_pass_file:
            password = cli.pass_file(a.ca_pass_file)
            ca.unlock(password) if ca.exists() else cli.check_password(password)
        elif ca.exists():
            term.unlock(a, ca)
        else:
            password = term.new_ca_password()
    for u in ("vpn-svc", "vpn-auth"):
        if sh("getent", "passwd", u, ok=True).returncode:
            sh("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", u)
    if sh("getent", "group", "vpnctl-monitor", ok=True).returncode:
        sh("groupadd", "--system", "vpnctl-monitor")
    store()
    os.umask(0o077)
    paths.config.parent.mkdir(mode=0o700, exist_ok=True)
    if a.release_key and not KEY.exists():
        config.write_file(KEY, Path(a.release_key).read_bytes(), 0o644)
    if not paths.config.exists():
        config.write_file(paths.config, setup.template(cfg))
    cfg, made = switch(a, paths)
    ops = Operations(cfg, paths, Registry(paths.db, os.environ.get("SUDO_USER") or "root", __version__), ca, Sessions(paths.mgmt / f"{cfg.instance}.sock"))
    ready = setup.bootstrap(ops, password)
    ops.reg.db.close()
    start_server(paths) if ready else sh("systemctl", "enable", SERVER)
    print(f"vpnctl {__version__} zainstalowany. " + (f"Utworzono: {', '.join(made)}." if made else "Dane bez zmian."))
    if not ready:
        print("""
Serwer VPN czeka na certyfikat z osobnej CA. Dalej:
  1. SERWER:     sudo vpnctl ca export > zadanie.json
  2. MASZYNA CA: ./vpnctl-ca sign zadanie.json --out odpowiedz.json --allow-server
  3. SERWER:     sudo vpnctl ca import odpowiedz.json""")
        return 0
    sh("systemctl", "start", "vpnctl-monitor.service", ok=True)
    print(flush=True)
    return subprocess.run(["/usr/local/sbin/vpnctl", "doctor"]).returncode


def schema(paths):
    db = sqlite3.connect(f"file:{paths.db}?mode=ro", uri=True)
    try:
        return db.execute("PRAGMA user_version").fetchone()[0]
    finally:
        db.close()


def supports(release):
    return int(sh("python3", "-I", str(release / "install.py"), "schema").stdout)


def unpack(a, work):
    """Podpis sprawdzany na prywatnej kopii, przed otwarciem archiwum. Zwraca katalog wydania."""
    pack, sig = work / "pack.tar.gz", work / "pack.sig"
    shutil.copyfile(a.package, pack)
    shutil.copyfile(f"{a.package}.sig", sig)
    if not KEY.exists():
        raise VpnctlError(f"Brak klucza publicznego wydań {KEY}.", 4)
    if sh("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(KEY), "-rawin", "-in", str(pack), "-sigfile", str(sig), ok=True).returncode:
        raise VpnctlError("Podpis paczki jest nieprawidłowy. Niczego nie zmieniono.", 5)
    out = work / "tree"
    out.mkdir()
    with tarfile.open(pack) as t:
        for m in t:
            if not (m.isreg() or m.isdir()) or m.name.startswith("/") or ".." in Path(m.name).parts or m.size > 2 ** 24:
                raise VpnctlError(f"Niedozwolony element paczki: {m.name}.", 5)
        t.extractall(out, filter="data")
    top = list(out.iterdir())
    if len(top) != 1 or top[0].name != f"vpnctl-{version(top[0])}":
        raise VpnctlError("Paczka ma nieoczekiwany układ.", 5)
    return top[0]


def backup(paths):
    """Kopia bazy sprzed zmiany, zostaje pięć ostatnich. Służy do wyjaśniania problemów, nigdy nie jest przywracana sama."""
    d = paths.db.parent / "backup"
    d.mkdir(mode=0o700, exist_ok=True)
    f = d / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.db"
    f.touch(mode=0o600)
    src, dst = sqlite3.connect(paths.db), sqlite3.connect(f)
    with dst:
        src.backup(dst)
    src.close(), dst.close()
    for old in sorted(d.glob("*.db"))[:-5]:
        old.unlink()
    return f


def move(target, paths, what):
    """Uruchamia switch z wydania docelowego i sprawdza wynik. Przy błędzie wraca do obecnego, jeśli baza na to pozwala."""
    was = RELEASES / version(OPT / "current")
    p = subprocess.run(["python3", "-I", str(target / "install.py"), "switch"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    d = doctor() if p.returncode == 0 else p
    if d.returncode == 0:
        print(p.stdout, end="")
        print(f"{what} zakończone: vpnctl {version(target)}. Użytkownicy, blokady i unieważnienia bez zmian.")
        return 0
    print((d.stdout + d.stderr).strip()[-1500:], file=sys.stderr)
    if was == target or supports(was) < schema(paths):
        raise VpnctlError(f"Wersja {version(target)} zgłasza problem, a powrót nie jest możliwy, bo baza ma już nowy format. Dostęp użytkowników się nie zmienił. Sprawdź vpnctl doctor.", 6)
    back = subprocess.run(["python3", "-I", str(was / "install.py"), "switch"], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    ok = back.returncode == 0 and doctor().returncode == 0
    raise VpnctlError(f"Wersja {version(target)} nie działa poprawnie. " + (f"Wrócono do {version(was)}." if ok else f"Powrót do {version(was)} też zgłasza problem, sprawdź vpnctl doctor."), 5)


def upgrade(a, paths):
    now = version(OPT / "current")
    for old in OPT.glob(".upgrade-*"):
        shutil.rmtree(old)
    work = Path(tempfile.mkdtemp(prefix=".upgrade-", dir=OPT))
    try:
        tree = unpack(a, work)
        new = version(tree)
        if number(new) < number(now):
            raise VpnctlError(f"Paczka {new} jest starsza niż zainstalowana {now}. Do poprzedniej wersji wraca rollback.", 3)
        if new != now and (d := doctor()).returncode:
            print(d.stdout.strip()[-1500:], file=sys.stderr)
            raise VpnctlError("Najpierw usuń problemy zgłoszone przez vpnctl doctor. Niczego nie zmieniono.", 6)
        saved = backup(paths)
        shutil.copyfile(saved, work / "trial.db")
        sh("python3", "-I", str(tree / "install.py"), "trial", str(work / "trial.db"))
        sh("python3", "-I", str(tree / "install.py"), "store")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    rc = move(RELEASES / new, paths, "Przejście")
    keep = {version(OPT / "current"), version(OPT / "previous")}
    for d in RELEASES.iterdir():
        if d.name not in keep:
            shutil.rmtree(d)
    return rc


def rollback(a, paths):
    old = version(OPT / "previous")
    if not old or old == version(OPT / "current"):
        raise VpnctlError("Nie ma poprzedniej wersji.", 3)
    target = RELEASES / old
    db = sqlite3.connect(f"file:{paths.db}?mode=ro", uri=True)
    own = {k.split(":")[0] for k, in db.execute("SELECT key FROM meta WHERE key LIKE '%:%'")}
    db.close()
    if number(old) < (0, 6, 0) and own - {"traffic"}:
        raise VpnctlError(f"Wersja {old} nie zna własnych sieci i DNS urządzeń. Pokaże je vpnctl network show, a przywróci domyślne vpnctl network device URZĄDZENIE default. Niczego nie zmieniono.", 3)
    if number(old) < (0, 5, 0):
        c = config.load(paths.config)
        if c.traffic != "split" or c.dns or c.domain or c.nat or own:
            raise VpnctlError(f"Wersja {old} nie zna ustawień DNS, trybu ruchu i NAT. Najpierw przywróć domyślne: vpnctl network reset. Niczego nie zmieniono.", 3)
    if supports(target) < schema(paths):
        raise VpnctlError(f"Wersja {old} nie zna obecnego formatu bazy, a starszej bazy nie przywracam, bo cofnęłoby to blokady. Niczego nie zmieniono.", 3)
    backup(paths)
    return move(target, paths, "Wycofanie")


def trial(a, paths):
    """Migracja próbna na kopii bazy."""
    db = Registry(Path(a.package), "upgrade", __version__, create=True).db
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or db.execute("PRAGMA foreign_key_check").fetchone():
        raise VpnctlError("Kopia bazy po migracji jest niespójna.", 5)
    return 0


def main():
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    p = argparse.ArgumentParser(prog="install.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    # switch, store, schema i trial wywołuje sam instalator
    p.add_argument("command", choices=("check", "install", "upgrade", "rollback", "switch", "store", "schema", "trial"), metavar="{check,install,upgrade,rollback}")
    p.add_argument("package", nargs="?", help="paczka dla upgrade, obok niej podpis .sig")
    p.add_argument("--remote", default="", help="publiczny adres lub nazwa serwera")
    p.add_argument("--port", type=int, default=1194)
    p.add_argument("--subnet", default="10.203.47.0/24", help="podsieć VPN, domyślnie %(default)s")
    p.add_argument("--route", action="append", default=[], metavar="SIEĆ", help="sieć dostępna przez VPN, można powtórzyć")
    p.add_argument("--traffic", choices=("split", "full"), default="split", help="full: cały ruch klientów przez VPN")
    p.add_argument("--dns", action="append", default=[], metavar="ADRES", help="serwer DNS dla klientów, można powtórzyć")
    p.add_argument("--domain", default="", help="domena wyszukiwania dla klientów, np. firma.lan")
    p.add_argument("--nat", choices=("on", "off"), help="przekazywanie i NAT robi vpnctl; domyślnie on, gdy podasz --traffic full, --route albo --dns")
    p.add_argument("--ca", choices=("separate", "local"), help="separate: CA na osobnej maszynie, zalecane; local: na tym serwerze")
    p.add_argument("--ca-pass-file", metavar="PLIK", help="hasło lokalnej CA z pliku roota zamiast z terminala")
    p.add_argument("--release-key", metavar="PLIK", help="klucz publiczny wydań")
    a = p.parse_args()
    if a.command == "schema":
        print(len(MIGRATIONS))
        return 0
    if (a.command in ("upgrade", "trial")) != bool(a.package):
        p.error("upgrade wymaga podania paczki")
    if os.geteuid():
        print("BŁĄD   Uruchom jako root, np. przez sudo.", file=sys.stderr)
        return 4
    paths = config.Paths()
    try:
        if a.command in ("switch", "store", "trial"):
            globals()[a.command](a, paths) if a.command != "store" else store()
            return 0
        if a.command in ("upgrade", "rollback"):
            if version(OPT / "current") is None:
                raise VpnctlError("vpnctl nie jest zainstalowany.", 4)
            lock = open(OPT / "lock", "w")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return globals()[a.command](a, paths)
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
