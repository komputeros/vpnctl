"""Wspólne funkcje laboratorium: LXD, stan labu, PKI testowa.

Działa na hoście bez roota. Stan i klucze syntetyczne leżą poza repozytorium,
w $XDG_STATE_HOME/vpnctl-lab/<id>/ (0700). Zmieniane są wyłącznie kontenery,
których nazwa i oznaczenie właściciela zgadzają się z zapisanym stanem.
"""
import concurrent.futures
import fcntl
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "vpnctl-lab"
BASE = ("srv", "c1", "c2")
ROLES = (*BASE, "c3", "ca")  # c3: trzeci klient dla lab-net; ca: osobna maszyna CA dla lab-i3 i lab-guide
NET = "10.203.47"
SERVER_CN = "vpnctl-lab-server"
PACKAGES = {
    "srv": ["openvpn", "openssl", "python3", "libpam-google-authenticator", "qrencode", "nftables", "iputils-ping"],
    "ca": ["openssl", "python3"],
    "client": ["openvpn", "python3", "iputils-ping"],
}


class LabError(RuntimeError):
    pass


def run(args, *, data=None, timeout=60, check=True):
    # lxc launch czyta konfigurację ze stdin, więc bez danych stdin musi być puste
    p = subprocess.run(args, input=data if data is not None else b"", capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise LabError(f"{' '.join(map(str, args[:6]))}: kod {p.returncode}: {p.stderr.decode(errors='replace')[-600:]}")
    return p


def parallel(fn, items):
    items = list(items)
    with concurrent.futures.ThreadPoolExecutor(max(1, len(items))) as ex:
        return list(ex.map(fn, items))


class Lab:
    def __init__(self, lab_id):
        if not re.fullmatch(r"[0-9a-f]{6}", lab_id or ""):
            raise LabError("nieprawidłowy identyfikator labu")
        self.id = lab_id
        self.dir = STATE / lab_id
        self.meta = json.loads((self.dir / "lab.json").read_text())

    # --- tożsamość -----------------------------------------------------------
    @staticmethod
    def list_ids():
        return sorted(p.parent.name for p in STATE.glob("*/lab.json")) if STATE.exists() else []

    @classmethod
    def pick(cls, lab_id=None):
        ids = cls.list_ids()
        if lab_id:
            return cls(lab_id)
        if len(ids) != 1:
            raise LabError(f"podaj --id, dostępne laby: {', '.join(ids) or 'brak'}")
        return cls(ids[0])

    @classmethod
    def create(cls, image):
        lab_id = secrets.token_hex(3)
        d = STATE / lab_id
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        d.mkdir(mode=0o700)
        meta = {"id": lab_id, "owner": secrets.token_hex(16), "image": image,
                "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        (d / "lab.json").write_text(json.dumps(meta, indent=1))
        return cls(lab_id)

    def exclusive(self):
        """Drugi przebieg na tym samym labie fałszowałby wyniki obu."""
        self.lock = open(self.dir / "lock", "w")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LabError(f"na labie {self.id} trwa inny test")
        return self

    def name(self, role):
        if role not in ROLES:
            raise LabError(f"nieznana rola {role}")
        return f"vpnctl-lab-{self.id}-{role}"

    def exists(self, role):
        out = run(["lxc", "list", "local:", "-f", "json", f"^{self.name(role)}$"]).stdout
        return any(c["name"] == self.name(role) for c in json.loads(out))

    def verify(self, role):
        """Odmów pracy na kontenerze, który nie jest nasz."""
        got = run(["lxc", "config", "get", f"local:{self.name(role)}", "user.vpnctl-lab-owner"]).stdout.decode().strip()
        if got != self.meta["owner"]:
            raise LabError(f"{self.name(role)}: oznaczenie właściciela się nie zgadza, przerywam")

    # --- kontenery -----------------------------------------------------------
    def launch(self, role):
        if self.exists(role):
            self.verify(role)
            run(["lxc", "start", f"local:{self.name(role)}"], check=False)
        else:
            run(["lxc", "launch", self.meta["image"], f"local:{self.name(role)}",
                 "-c", "limits.cpu=2", "-c", "limits.memory=1GiB",
                 "-c", f"user.vpnctl-lab-owner={self.meta['owner']}"], timeout=580)
        self.wait_net(role)

    def wait_net(self, role, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            if self.sh(role, "getent ahostsv4 archive.ubuntu.com >/dev/null || getent ahostsv4 deb.debian.org >/dev/null",
                       check=False).returncode == 0:
                return
            time.sleep(1)
        raise LabError(f"{self.name(role)}: brak sieci")

    def packages(self, role):
        pk = " ".join(PACKAGES.get(role) or PACKAGES["client"])
        self.sh(role, f"""set -e
export DEBIAN_FRONTEND=noninteractive
if [ "$(dpkg-query -W -f '${{db:Status-Abbrev}}\n' {pk} 2>/dev/null | grep -c '^ii')" != {len(pk.split())} ]; then
  command -v cloud-init >/dev/null && cloud-init status --wait >/dev/null || true
  apt-get -q -o DPkg::Lock::Timeout=300 update
  apt-get -q -y -o DPkg::Lock::Timeout=300 install --no-install-recommends {pk}
fi""", timeout=580)

    def sh(self, role, script, *, data=None, timeout=60, check=True):
        return run(["lxc", "exec", f"local:{self.name(role)}", "-T", "--", "sh", "-c", script],
                   data=data, timeout=timeout, check=check)

    def out(self, role, script, **kw):
        return self.sh(role, script, **kw).stdout.decode(errors="replace")

    def ip(self, role):
        return self.out(role, "ip -4 -o addr show dev eth0 | awk '{split($4,a,\"/\"); print a[1]; exit}'").strip()

    def push(self, role, files):
        """files: {ścieżka: (treść, właściciel, grupa, tryb)}. Sekrety idą przez stdin, nie argv."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for path, (body, user, group, mode) in files.items():
                body = body.encode() if isinstance(body, str) else body
                i = tarfile.TarInfo(path.lstrip("/"))
                i.size, i.mode, i.uname, i.gname, i.mtime = len(body), mode, user, group, int(time.time())
                i.uid = i.gid = 0
                t.addfile(i, io.BytesIO(body))
        self.sh(role, "tar -C / --no-overwrite-dir --same-owner -xpf -", data=buf.getvalue())

    def destroy(self):
        roles = [r for r in ROLES if self.exists(r)]
        for role in roles:  # najpierw wszystkie, żeby niezgodność nie zostawiła labu w połowie
            self.verify(role)
        for role in roles:
            run(["lxc", "delete", "--force", f"local:{self.name(role)}"], timeout=120)
        shutil.rmtree(self.dir)

    @property
    def pki(self):
        return PKI(self.dir / "pki")


class PKI:
    """Jednorazowa testowa CA na hoście dla L1 i L2, niezależna od kodu vpnctl."""

    def __init__(self, d):
        self.d = Path(d)

    def ossl(self, *a):
        return run(["openssl", *map(str, a)]).stdout.decode()

    def init(self, name="vpnctl lab CA"):
        if (self.d / "ca.crt").exists():
            return self
        self.d.mkdir(mode=0o700, parents=True)
        os.umask(0o077)
        (self.d / "index.txt").write_text("")
        (self.d / "crlnumber").write_text("01\n")
        (self.d / "ca.cnf").write_text(f"""[ca]
default_ca=d
[d]
database={self.d}/index.txt
new_certs_dir={self.d}
certificate={self.d}/ca.crt
private_key={self.d}/ca.key
crlnumber={self.d}/crlnumber
default_md=sha256
default_crl_days=30
rand_serial=yes
unique_subject=no
policy=p
[p]
commonName=supplied
[client]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
[server]
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
[req]
distinguished_name=dn
[dn]
[v3ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
""")
        self.ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                  "-keyout", self.d / "ca.key", "-out", self.d / "ca.crt", "-days", "60",
                  "-subj", f"/CN={name}", "-config", self.d / "ca.cnf", "-extensions", "v3ca")
        run(["openvpn", "--genkey", "tls-crypt-v2-server", str(self.d / "tc2-server.key")])
        self.crl()
        return self

    def issue(self, tag, cn, role="client", expired=False):
        """Wystawia certyfikat; tag to nazwa plików, CN może się powtarzać (test A02)."""
        k, c, r = (self.d / f"{tag}.{x}" for x in ("key", "crt", "csr"))
        if c.exists():
            return self.info(tag)
        self.ossl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                  "-keyout", k, "-out", r, "-subj", f"/CN={cn}", "-config", self.d / "ca.cnf")
        now = datetime.now(timezone.utc)
        a, b = (now - timedelta(days=3), now - timedelta(days=1)) if expired else (now - timedelta(minutes=5), now + timedelta(days=30))
        f = "%Y%m%d%H%M%SZ"
        self.ossl("ca", "-batch", "-notext", "-config", self.d / "ca.cnf", "-in", r, "-out", c,
                  "-extensions", role, "-startdate", a.strftime(f), "-enddate", b.strftime(f))
        if role == "client":
            run(["openvpn", "--tls-crypt-v2", str(self.d / "tc2-server.key"), "--genkey", "tls-crypt-v2-client",
                 str(self.d / f"{tag}.tc2")])
        return self.info(tag)

    def info(self, tag):
        o = self.ossl("x509", "-in", self.d / f"{tag}.crt", "-noout", "-serial", "-fingerprint", "-sha256")
        g = dict(line.split("=", 1) for line in o.strip().splitlines())
        fp = next(v for k, v in g.items() if "ingerprint" in k)
        return {"serial": g["serial"].lower(), "sha256": fp.replace(":", "").lower()}

    def revoke(self, tag):
        self.ossl("ca", "-config", self.d / "ca.cnf", "-revoke", self.d / f"{tag}.crt")
        self.crl()

    def crl(self):
        self.ossl("ca", "-config", self.d / "ca.cnf", "-gencrl", "-out", self.d / "crl.pem")

    def read(self, name):
        return (self.d / name).read_text()

    def profile(self, tag, remote, *, login=False, challenge=False, with_cert=True, extra="", tc2_from=None, ca=None):
        """Kompletny .ovpn. Sekret TOTP, hasło i klucze serwera nigdy tu nie trafiają."""
        head = f"""client
dev tun
proto udp4
remote {remote} 1194
nobind
remote-cert-tls server
verify-x509-name {SERVER_CN} name
tls-version-min 1.2
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth-nocache
explicit-exit-notify 1
verb 3
"""
        if login or challenge:
            head += "auth-user-pass\n"
        if challenge:
            head += 'static-challenge "Kod TOTP" 0\n'
        blocks = [("ca", (ca or self).read("ca.crt"))]
        if with_cert:
            blocks += [("cert", self.read(f"{tag}.crt")), ("key", self.read(f"{tag}.key"))]
        blocks.append(("tls-crypt-v2", tc2_from or self.read(f"{tag}.tc2")))
        return head + extra + "".join(f"<{n}>\n{b.strip()}\n</{n}>\n" for n, b in blocks)
