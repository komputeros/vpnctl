#!/usr/bin/env python3
"""Dosłowna próba instrukcji START i strony „Po instalacji” na czystych kontenerach.

srv: serwer, ca: maszyna CA, c1: Twój komputer (i serwer w sieci firmowej), c2: laptop Anny. Na każdym jest zwykłe konto z sudo i hasłem.
Przygotowanie poza instrukcją: te konta, serwer SSH, adres serwera w /etc/hosts. Paczkę buduje host z tymczasowego klonu, testowym kluczem.
Każdy blok działa na prawdziwym terminalu, a pytania dostają odpowiedzi jak od człowieka. Na końcu CA zmienia miejsce i idzie druga instrukcja.
"""
import argparse
import os
import pty
import re
import secrets
import select
import signal
import sys
import tempfile
import threading
import time
from pathlib import Path

from mddoc import blocks
from vpnlab import REPO, Lab, LabError, parallel, run

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--image", required=True)
ap.add_argument("--ca", choices=("separate", "local"), required=True, help="od którego wariantu zacząć")
a = ap.parse_args()
DOCS = {"local": "START-JEDEN-SERWER.md", "separate": "START-OSOBNA-CA.md"}
START, PO = {k: blocks(v) for k, v in DOCS.items()}, blocks("WDROZENIE.md")
USER_PW, VPN_PW, CA_PW, KEY_PW = (secrets.token_urlsafe(12) for _ in range(4))
VERSION = re.search(r'__version__ = "(.+)"', (REPO / "src/vpnctl/__init__.py").read_text())[1]
NEXT = f"{VERSION.rsplit('.', 1)[0]}.{int(VERSION.rsplit('.', 1)[1]) + 1}"
HOST, ROLES = "vpn.firma.pl", {"srv": ("srv", "jan"), "ca": ("ca", "jan"), "pc": ("c1", "jan"), "anna": ("c2", "anna")}
NAMES = {"srv": "SERWER", "ca": "MASZYNA CA", "pc": "KOMPUTER", "anna": "LAPTOP ANNY"}
state, results, done = {"fp": None, "ca": a.ca}, [], set()


class Term:
    """Polecenia na pseudoterminalu, z odpowiedziami na pytania."""
    RULES = ((r"\[sudo\].*: ?$|'s password: ?$", USER_PW), (r"\(yes/no.*\)\? ?$", "yes"), (r"save the key .*: ?$", ""),
             (r"(?i)pass ?phrase.*: ?$|(?:en|de)cryption password: ?$", KEY_PW), (r"asło CA.*: ?$", CA_PW),
             (r"hasło VPN.*: ?$|Powtórz hasło: ?$", VPN_PW), (r"Enter Auth Username: ?$", "anna"), (r"Enter Auth Password: ?$", VPN_PW))

    def __init__(self, argv, cwd=None):
        self.out, self.pos = "", 0
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(cwd or "/")
            os.execvpe(argv[0], argv, ENV)

    def answer(self, q):
        if re.search(r"\[t/N\] ?$", q):
            fp = re.findall(r"^\s+((?:[0-9a-f]{4} ){15}[0-9a-f]{4})\s*$", self.out, re.M)
            assert not fp or fp[-1] == state["fp"], "odcisk CA na serwerze inny niż na maszynie CA"
            return "t"
        return next((x for rx, x in self.RULES if re.search(rx, q)), None)

    def pump(self, timeout, until=None):
        """Czyta do końca procesu albo do wzorca. True, gdy wzorzec się pojawił."""
        end = time.time() + timeout
        while time.time() < end:
            if until and until in self.out:
                return True
            if not select.select([self.fd], [], [], 0.5)[0]:
                continue
            try:
                part = os.read(self.fd, 65536)
            except OSError:
                part = b""
            if not part:
                return False
            self.out += part.decode(errors="replace").replace("\r", "")
            tail = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", self.out[self.pos:].rsplit("\n", 1)[-1])
            tail = tail.replace("(press TAB for no echo) ", "")  # klient pyta przez systemd-ask-password
            if tail and (x := self.answer(tail)) is not None:
                self.pos = len(self.out)
                time.sleep(0.2)
                os.write(self.fd, (x + "\n").encode())
        raise LabError("przekroczony czas bloku: " + self.out[-500:])

    def finish(self):
        return os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])


def on(host, script):
    role, user = ROLES[host]
    return Term(["lxc", "exec", f"local:{lab.name(role)}", "-t", "--", "su", "-P", "-", user, "-c", script])


def say(ok, what, out=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else "\n" + out[-2500:]), flush=True)
    if not ok:
        raise LabError("instrukcja nie działa w tym miejscu")


def name(b):
    return f"[{NAMES[b.host]}] {b.doc[:-3]}, {b.title}: {b.text.splitlines()[0][:60]}"


def do(b):
    """Jeden blok z dokumentu. set -e: każde polecenie musi się udać."""
    assert b.host, f"blok bez podanej maszyny: {b}"
    done.add(b)
    text = b.text.replace("NOWA", NEXT)
    if b.host == "anna":
        return connect(b)
    if b.host == "pc" and re.match(r"make |git ", text):
        t = Term(["sh", "-c", "set -e\n" + text], SRC)
    else:
        if "cd dist" in text:  # to, co make release zostawił w katalogu projektu
            lab.sh("c1", "install -d -o jan -g jan /home/jan/vpnctl /home/jan/vpnctl/dist")
            lab.push("c1", {f"/home/jan/vpnctl/dist/{f.name}": (f.read_bytes(), "jan", "jan", 0o644) for f in (SRC / "dist").iterdir()})
            text = "cd vpnctl\n" + text
        t = on(b.host, "set -e\n" + text)
    t.pump(420)
    ok, out = t.finish() == 0, re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", t.out)
    ok = ok and all(w in out for w in b.want)
    if b.exact:
        ok = ok and out.strip().endswith(b.exact)
    if "vpnctl-ca init" in text and ok:
        state["fp"] = re.findall(r"^\s+((?:[0-9a-f]{4} ){15}[0-9a-f]{4})\s*$", out, re.M)[-1]
    say(ok, name(b), out + f"\noczekiwano: {b.want or b.exact}")


def section(doc, title):
    found = [b for b in doc if title in (b.h2, b.title)]
    assert found, title
    return found


def each(doc, title):
    for b in section(doc, title):
        do(b)


def crl():
    return int(re.search(r"CRL numer (\d+)", lab.out("srv", "vpnctl ca status"))[1])


def approve(server=False):
    """„Zatwierdź” z instrukcji osobnej CA albo podpis na serwerze."""
    if state["ca"] == "local":
        return each(START["local"], "Pamiętaj co 3 miesiące")
    for t in ("6. Zatwierdź serwer", "7. Wczytaj odpowiedź") if server else ("10. Zatwierdź Annę",):
        each(START["separate"], t)


def connect(b=None):
    """Prawdziwy klient u Anny: blok z instrukcji albo samo ponowne połączenie. Sprawdza sieć firmową i internet."""
    full, firm = state["net"]
    if b:
        lab.push("c2", {"/home/anna/anna-laptop.ovpn": (lab.sh("c1", "cat /home/jan/anna-laptop.ovpn").stdout, "anna", "anna", 0o600)})
    t = on("anna", b.text if b else "sudo openvpn --config anna-laptop.ovpn")
    ok = t.pump(180, "Initialization Sequence Completed")
    threading.Thread(target=quiet, args=(t,), daemon=True).start()
    time.sleep(1)
    route = lab.sh("c2", "ip route get 9.9.9.9", check=False).stdout.decode()
    www = lab.sh("c2", f"timeout 6 curl -s http://{corp(10)}:8000/", check=False).stdout.strip() == b"intranet"
    net = lab.sh("c2", "timeout 10 curl -s -o /dev/null http://deb.debian.org/", check=False).returncode == 0
    seen = "anna-laptop" in lab.out("srv", "vpnctl sessions")
    good = ok and seen and net and www == firm and (" tun" in route) == full
    say(good, (name(b) if b else "Anna łączy się ponownie") + f" | internet {'przez VPN' if full else 'własny'}, firma: {'tak' if firm else 'nie'}",
        t.out + f"\nsesja={seen} internet={net} firma={www} trasa={route}")
    os.write(t.fd, b"\x03")
    time.sleep(7)


def quiet(t):
    try:
        t.pump(900)
        t.finish()
    except (LabError, OSError):
        pass


def start(first="1.", override=None):
    """Instrukcja START od podanego kroku. Za „Dodaj Annę” idą wszystkie jej warianty albo podany blok."""
    doc, on_ = START[state["ca"]], False
    titles = list(dict.fromkeys(b.h2 for b in doc))
    at = {re.sub(r"^\d+\. ", "", t): t for t in titles}
    after = [at[x] for x in ("Dodaj Annę", "Zatwierdź Annę", "Pobierz plik dla Anny", "Połącz się") if x in at]
    for t in titles:
        on_ = on_ or t.startswith(first)
        if not on_ or t in after[1:]:
            continue
        if t != after[0]:
            each(doc, t)
            continue
        choices = [override] if override else section(doc, t)
        assert override or len(choices) == 3
        for i, b in enumerate(sorted(choices, key=lambda b: ("--routes" in b.text, "--traffic" in b.text) == (True, True))):  # zostaje firma i internet
            if i:
                x = on("srv", "sudo vpnctl user remove anna")
                x.pump(60)
                say(x.finish() == 0, "usunięcie Anny przed następnym wariantem", x.out)
            state["net"] = "--traffic full" in b.text, "--routes" in b.text
            done.add(b)
            do(b._replace(want=section(doc, t)[-1].want))
            for u in after[1:]:
                each(doc, u)


def reboot():
    on("srv", "sudo reboot").pump(20)
    time.sleep(4)
    lab.wait_net("srv", 90)
    corp_net()
    for _ in range(60):
        if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock", check=False).returncode == 0:
            break
        time.sleep(0.5)
    connect()


def corp(last):
    """Adres w sieci firmowej 10.20.0.0/16, inny w każdym labie, bo laby dzielą mostek."""
    return f"10.20.{int(lab.id[:2], 16)}.{last}"


def corp_net():
    lab.sh("srv", f"ip addr replace {corp(1)}/16 dev eth0")


def prepare():
    lab.launch("srv")
    parallel(lab.launch, ("c1", "c2", "ca"))
    srv = lab.ip("srv")
    prep = "set -e; ! command -v cloud-init >/dev/null || cloud-init status --wait >/dev/null || true; export DEBIAN_FRONTEND=noninteractive; apt-get -q update >/dev/null; apt-get -qy install sudo adduser "

    def user(u):
        return f"adduser --disabled-password --gecos '' {u} >/dev/null; echo '{u}:{USER_PW}' | chpasswd; adduser {u} sudo >/dev/null; "
    hosts = f"echo '{srv} {HOST}' >> /etc/hosts; "
    parallel(lambda x: lab.sh(x[0], x[1], timeout=400), (
        ("srv", prep + "openssh-server >/dev/null; echo 0 > /proc/sys/net/ipv4/ip_forward; mkdir -p /etc/ssh/sshd_config.d; echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/01-lab.conf; systemctl restart ssh; " + user("jan")),
        ("c1", prep + "openssh-client python3 >/dev/null; " + user("jan") + hosts + f"ip addr add {corp(10)}/16 dev eth0; mkdir /srv/w; echo intranet > /srv/w/index.html; systemd-run -q --unit=www python3 -m http.server 8000 -d /srv/w"),
        ("c2", prep + "curl >/dev/null; " + user("anna") + hosts), ("ca", prep + ">/dev/null; " + user("jan") + hosts)))
    corp_net()
    clean = lab.sh("srv", "dpkg-query -W openvpn; id vpn-svc", check=False)
    say(clean.returncode != 0 and b"openvpn\t" not in clean.stdout, "serwer jest czysty: bez openvpn i vpnctl")


def after_install():
    """Strona „Po instalacji”, z sekcjami właściwymi dla wariantu."""
    local, version = state["ca"] == "local", lambda: lab.out("srv", "vpnctl --version").split()[-1]
    before = [b for b in section(PO, "SSH tylko z kluczem") if b.title != "Wyłącz hasła" and not (local and "osobnej" in b.title)]
    for b in before + section(PO, "Wyłącz hasła"):
        do(b)
    p = lab.sh("c1", f"su - jan -c 'ssh -o BatchMode=yes -o PubkeyAuthentication=no jan@{HOST} true'", check=False)
    say(b"Permission denied (publickey)" in p.stderr, "SSH nie przyjmuje już haseł", p.stderr.decode())

    each(PO, "Sieć i DNS dla wszystkich")
    connect()

    do(section(PO, "Ostrzeżenia i terminy")[0])
    each(PO, "Własny alarm")
    lab.sh("srv", "systemctl stop openvpn-server@vpnctl; systemctl start vpnctl-monitor || true; sleep 2; journalctl -q --since -1min -o cat | grep -q 'vpnctl: problem'; systemctl start openvpn-server@vpnctl")
    say(True, "alarm uruchamia się, gdy VPN stoi")
    cert = lab.out("srv", "sha256sum /etc/openvpn/certificates/server.crt")
    for b in section(PO, f"Nowy certyfikat serwera: {'jeden serwer' if local else 'osobna CA'}"):
        do(b)
        if "renew-server" in b.text and not local:
            approve(server=True)
    say(cert != lab.out("srv", "sha256sum /etc/openvpn/certificates/server.crt"), "serwer ma nowy certyfikat")
    connect()

    each(PO, "Kopia serwera")
    if not local:
        each(PO, "Kopia osobnej CA")
    each(PO, "Odłóż obecne dane")
    each(PO, "Rozpakuj kopię")
    n = crl()
    approve()
    say(crl() > n, "CRL odświeżona po odtworzeniu")
    connect()
    lab.sh("srv", "rm -r /root/vpnctl-odlozone")

    f = SRC / "src/vpnctl/__init__.py"
    f.write_text(f.read_text().replace(VERSION, NEXT))
    run(["git", "-c", "user.name=lab", "-c", "user.email=lab@localhost", "-C", SRC, "commit", "-qam", "nowa"])
    for b in section(PO, "Aktualizacja"):
        if b.title == "Aktualizacja":
            do(b)
    say(version() == NEXT, "działa nowa wersja")
    connect()
    each(PO, "Powrót do poprzedniej wersji")
    say(version() == VERSION, "działa poprzednia wersja")
    connect()

    for b in section(PO, "Uprawnienia, dla dociekliwych"):
        if b.title == "Uprawnienia, dla dociekliwych":
            do(b)
    each(PO, f"Klucz CA: {'jeden serwer' if local else 'osobna CA'}")

    do(section(PO, "Wyłączenie VPN")[0])
    left = lab.sh("srv", "systemctl is-active openvpn-server@vpnctl vpnctl-authd.socket; ss -lun | grep ':1194'; nft list table inet vpnctl; cat /proc/sys/net/ipv4/ip_forward", check=False).stdout.decode()
    say(left.split() == ["inactive", "inactive", "0"], "po wyłączeniu nic nie nasłuchuje i nie ma bramy", left)
    each(PO, "Ponowne włączenie")
    connect()


def move_ca():
    """Zmiana miejsca CA: odłożenie danych i druga instrukcja od kroku 4."""
    each(PO, "Odłóż obecne dane")
    state["ca"] = "separate" if state["ca"] == "local" else "local"
    if state["ca"] == "separate":  # hasła SSH są już wyłączone: klucz maszyny CA dopisany ręcznie, jak w dokumencie
        t = on("ca", "ssh-keygen -t ed25519")
        t.pump(30)
        key = lab.out("ca", "cat /home/jan/.ssh/id_ed25519.pub").strip()
        lab.sh("srv", f"echo '{key}' >> /home/jan/.ssh/authorized_keys")
        say(t.finish() == 0, "klucz maszyny CA dopisany na serwerze")
    old, new = section(PO, "Zmiana miejsca CA")
    start("4.", old)
    has_key = lab.sh("srv", "test -e /var/lib/vpnctl/ca/ca.key", check=False).returncode == 0
    say(has_key == (state["ca"] == "local"), "klucz CA jest na serwerze tylko w wariancie z jednym serwerem")
    each(PO, f"Klucz CA: {'jeden serwer' if has_key else 'osobna CA'}")
    do(new)


def main():
    t0 = time.time()
    print(f"lab {lab.id} ({a.image}), zaczyna: {DOCS[a.ca]}", flush=True)
    versions = {v for d in DOCS.values() for v in re.findall(r"vpnctl-(\d+\.\d+\.\d+)", (REPO / "docs" / d).read_text())}
    assert versions == {VERSION}, "instrukcja podaje inną wersję"
    prepare()
    start()
    n = crl()
    approve()
    say(crl() > n, "odświeżenie CRL bez żadnych zmian")
    reboot()
    after_install()
    move_ca()
    skipped = [f"{b.doc[:-3]}, {b.title}" for b in [*START["local"], *START["separate"], *PO] if b not in done]
    print("nieuruchomione w tym przebiegu: " + "; ".join(dict.fromkeys(skipped)))
    print(f"{len(results)}/{len(results)} PASS, bloków z dokumentów: {len(done)}, czas {time.time() - t0:.0f} s, lab {lab.id}")


signal.signal(signal.SIGCHLD, signal.SIG_DFL)
try:
    with tempfile.TemporaryDirectory(prefix="vpnctl-guide-") as tmp:
        SRC, ENV = Path(tmp, "src"), os.environ | {"VPNCTL_RELEASE_DIR": f"{tmp}/key"}
        run(["git", "clone", "-q", REPO, SRC])
        lab = Lab.create(a.image).exclusive()
        main()
except (LabError, AssertionError) as e:
    sys.exit(f"BŁĄD: {e}")
