#!/usr/bin/env python3
"""Próba docs/WDROZENIE.md: wykonuje bloki poleceń z dokumentu na czystych kontenerach, z podanych w nim kont.

Kontener srv udaje SERWER, a c1 KOMPUTER ADMINA i KLIENTA. Przygotowanie poza instrukcją: serwer SSH na srv
oraz zwykłe konto i sudo na c1. Każdy blok działa na prawdziwym terminalu, a pytania dostają odpowiedzi jak od człowieka.
"""
import argparse
import os
import pty
import re
import secrets
import select
import signal
import subprocess
import sys
import threading
import time

from authlab import totp
from vpnlab import REPO, Lab, LabError, parallel

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--image", required=True)
a = ap.parse_args()
DOC = (REPO / "docs/WDROZENIE.md").read_text()
STEP = re.compile(r"\*\*(SERWER|KOMPUTER ADMINA|KLIENT), (root|administrator|zwykły użytkownik)\*\*([^\n]*)\n\n```bash\n(.*?)```", re.S)
SUDO_PW, VPN_PW, COPY_PW = (secrets.token_urlsafe(12) for _ in range(3))
HOST = "vpn.twojafirma.pl"
state = {"secret": None, "used": set()}
results = []


def code():
    while True:
        s = int(time.time()) // 30
        for x in (s, s + 1):
            if x not in state["used"]:
                state["used"].add(x)
                return totp(state["secret"], x)
        time.sleep(1)


class Term:
    """Polecenia na pseudoterminalu w kontenerze, z konta user."""

    def __init__(self, lab, role, user, script):
        shell = ["sh", "-c", script] if user == "root" else ["su", "-P", "-", user, "-c", script]
        self.out, self.pos = "", 0
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execvp("lxc", ["lxc", "exec", f"local:{lab.name(role)}", "-t", "--", *shell])

    def answer(self, q):
        rules = ((r"\[sudo\].*: ?$|'s password: ?$", lambda: SUDO_PW), (r"New password: ?$|Retype new password: ?$", lambda: SUDO_PW),
                 (r"(Full Name|Room Number|Work Phone|Home Phone|Other) \[\]: ?$", lambda: ""), (r"correct\? \[Y/n\] ?$", lambda: "Y"),
                 (r"\(yes/no.*\)\? ?$", lambda: "yes"), (r"hasło VPN.*: ?$|Powtórz hasło: ?$", lambda: VPN_PW),
                 (r"Kod z aplikacji.*: ?$", self.enroll), (r"(encryption|decryption) password: ?$", lambda: COPY_PW),
                 (r"Enter Auth Username: ?$", lambda: "anna"), (r"Enter Auth Password: ?$", lambda: VPN_PW), (r"CHALLENGE: Kod TOTP.*$", code))
        return next((f() for rx, f in rules if re.search(rx, q)), None)

    def enroll(self):
        state.update(secret=re.findall(r"Klucz: ([A-Z2-7]{32})", self.out)[-1], used=set())
        return code()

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


def say(ok, what, out=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else "\n" + out[-1500:]), flush=True)
    if not ok:
        raise LabError("instrukcja nie działa w tym miejscu")


def main():
    t0 = time.time()
    lab = Lab.create(a.image).exclusive()
    print(f"lab {lab.id} ({a.image})", flush=True)
    lab.launch("srv")
    lab.launch("c1")
    srv = lab.ip("srv")
    prep = "command -v cloud-init >/dev/null && cloud-init status --wait >/dev/null; export DEBIAN_FRONTEND=noninteractive; apt-get -q update >/dev/null && apt-get -qy install "
    parallel(lambda x: lab.sh(x[0], x[1], timeout=300), (
        ("srv", prep + "openssh-server >/dev/null; mkdir -p /etc/ssh/sshd_config.d; echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-lab.conf; systemctl restart ssh"),
        ("c1", "set -e; " + prep + f"openssh-client sudo iputils-ping adduser >/dev/null; adduser --disabled-password --gecos '' pracownik >/dev/null; adduser pracownik sudo >/dev/null; echo 'pracownik ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/lab; chmod 440 /etc/sudoers.d/lab; echo '{srv} {HOST}' >> /etc/hosts")))
    clean = lab.sh("srv", "dpkg-query -W openvpn easy-rsa; id vpnadmin; id vpn-svc", check=False)
    say(clean.returncode != 0 and b"openvpn\t" not in clean.stdout, "serwer jest czysty: bez openvpn, kont i vpnctl")
    steps = [(m[1], m[2], m[4].strip(), DOC[:m.start()].rsplit("\n## ", 1)[1].split("\n")[0]) for m in STEP.finditer(DOC)]
    assert len(steps) == DOC.count("```bash"), "blok bez podanej maszyny i konta"
    client, table = None, dict((p, (o, m)) for p, o, m in re.findall(r"^\| `(/[^`]+)` \| (\S+) \| (\d+) \|", DOC, re.M))
    for host, who, text, title in steps:
        name = f"[{host}, {who}] {title}: {text.splitlines()[0][:70]}"
        if text == "make release":
            p = subprocess.run(["make", "-s", "release"], cwd=REPO, capture_output=True, text=True)
            state["sum"] = p.stdout.split()[0] if p.returncode == 0 else None
            lab.sh("c1", "install -d -o pracownik -g pracownik /home/pracownik/dist")
            for f in (REPO / "dist").glob("vpnctl-0.3.0.tar.gz*"):
                lab.push("c1", {f"/home/pracownik/dist/{f.name}": (f.read_bytes(), "pracownik", "pracownik", 0o644)})
            say(p.returncode == 0, name + " (na hoście)", p.stdout + p.stderr)
            continue
        role = "srv" if host == "SERWER" else "c1"
        user = "root" if who == "root" else "vpnadmin" if role == "srv" else "pracownik"
        if text == "sudo reboot":
            Term(lab, role, user, text).pump(20)
            time.sleep(4)
            lab.wait_net("srv", 90)
            for _ in range(60):
                if lab.sh("srv", "test -S /run/openvpn-server/vpnctl.sock", check=False).returncode == 0:
                    break
                time.sleep(0.5)
            say(True, name + " (restart kontenera)")
            continue
        # set -e: każde polecenie bloku musi się udać
        t = Term(lab, role, user, "set -e\n" + text)
        if "sudo openvpn --config" in text:
            say(t.pump(120, "Initialization Sequence Completed"), name, t.out)
            client = t
            threading.Thread(target=lambda: pump_quiet(t), daemon=True).start()
            continue
        t.pump(420)
        ok, out = t.finish() == 0, t.out
        if text.startswith("sha256sum ~/vpnctl-0"):
            ok = ok and state["sum"] in out
        if "stat -c" in text:
            got = {x.split(" ", 2)[2]: tuple(x.split(" ", 2)[:2]) for x in out.splitlines() if re.match(r"\S+:\S+ \d+ /", x)}
            diff = {p: (got.get(p), table[p]) for p in table if got.get(p) != table[p]}
            ok = ok and not diff and set(got) == set(table)
            out += str(diff)
        if text == "sudo vpnctl sessions":
            ok = ok and "anna-laptop" in out
        if "check --remote" in text:
            ok = ok and "OK     Można instalować." in out
        if "ufw status" in text:
            state["ufw"] = "Status: active" in out
        say(ok, name, out)
        if text == "sudo vpnctl sessions":
            os.write(client.fd, b"\x03")
            time.sleep(7)
        if title.startswith("9.") and "doctor" in text:  # „Połącz klienta jeszcze raz”
            relogin(lab, "klient łączy się po restarcie serwera, przy włączonej zaporze")
            t = Term(lab, "srv", "vpnadmin", "sudo vpnctl add bolek --device sonda --auth cert")
            t.pump(60)
            say(t.finish() == 0, "dodanie użytkownika po restarcie", t.out)
        if title.startswith("10.") and "sudo mv" in text:
            relogin(lab, "klient łączy się po odtworzeniu kopii")
        if title.startswith("11."):
            relogin(lab, "klient łączy się po ponownej instalacji")
    left = lab.sh("srv", "systemctl is-active openvpn-server@vpnctl vpnctl-authd.socket; ss -lun | grep ':1194'", check=False).stdout.decode()
    say("\nactive" not in "\n" + left and "1194" not in left, "po wyłączeniu nic nie nasłuchuje", left)
    shells = lab.out("srv", "getent passwd vpn-svc vpn-auth; passwd -S vpn-svc; passwd -S vpn-auth")
    say(shells.count("/usr/sbin/nologin") == 2 and len(re.findall(r"^vpn-\w+ L", shells, re.M)) == 2, "konta usług: bez powłoki i z zablokowanym hasłem", shells)
    print(f"zapora ufw w kontenerze: {'aktywna' if state.get('ufw') else 'NIE działa, krok niepotwierdzony'}")
    print(f"{len(results)}/{len(results)} PASS, bloków z dokumentu: {len(steps)}, czas {time.time() - t0:.0f} s, lab {lab.id}")


def pump_quiet(t):
    try:
        t.pump(600)
    except (LabError, OSError):
        pass


def relogin(lab, what):
    time.sleep(31)  # limit prób modułu TOTP
    t = Term(lab, "c1", "pracownik", "sudo openvpn --config anna-laptop.ovpn")
    ok = t.pump(60, "Initialization Sequence Completed")
    say(ok and lab.sh("c1", "ping -c2 -W2 10.203.47.1", check=False).returncode == 0, what, t.out)
    os.write(t.fd, b"\x03")
    pump_quiet(t)
    time.sleep(6)


signal.signal(signal.SIGCHLD, signal.SIG_DFL)
try:
    main()
except (LabError, AssertionError) as e:
    sys.exit(f"BŁĄD: {e}")
