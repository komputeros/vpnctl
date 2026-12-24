"""Adapter CA oraz sprawdzanie certyfikatów. Pełny cykl (zewnętrzna CA, renew) należy do etapu I3.

Interfejs CA: name, available(), certificate(), issued(ca_name), sign(ca_name, csr, days), revoke(ca_name, reason), crl().
"""
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import VpnctlError
from .config import remove_file, write_file

EASYRSA = "/usr/share/easy-rsa"
# Deskryptor blokady vpnctl dziedziczą procesy CA: osierocone podpisywanie trzyma ją do końca
HELD = []
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def run(args, data=None, timeout=30, env=None, cwd="/"):
    try:
        p = subprocess.run([str(a) for a in args], input=data if data is not None else b"", capture_output=True, timeout=timeout,
                           env=env or ENV, cwd=cwd, pass_fds=tuple(HELD))
    except FileNotFoundError:
        raise VpnctlError(f"Brak programu {args[0]}.", 4)
    except subprocess.TimeoutExpired:
        raise VpnctlError(f"Przekroczony czas: {Path(str(args[0])).name}.", 5)
    if p.returncode:
        raise VpnctlError(f"{Path(str(args[0])).name} zakończył się błędem {p.returncode}.", 5,
                          detail=p.stderr.decode(errors="replace").strip()[-300:])
    return p.stdout


def alive(pid):
    try:
        return b"easyrsa" in Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except (OSError, ValueError):
        return False


def new_key_and_csr(workdir, cn):
    key, csr = workdir / "client.key", workdir / "client.csr"
    run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key])
    os.chmod(key, 0o600)
    run(["openssl", "req", "-new", "-key", key, "-subj", f"/CN={cn}", "-out", csr])
    return key.read_bytes(), csr.read_bytes()


def _date(s):
    return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def inspect(pem):
    o = run(["openssl", "x509", "-noout", "-subject", "-issuer", "-serial", "-fingerprint", "-sha256", "-startdate", "-enddate",
             "-nameopt", "RFC2253"], pem).decode()
    d = {}
    for line in o.splitlines():
        k, _, v = line.partition("=")
        d["fp" if "ingerprint" in k else k.strip()] = v.strip()
    return {"cn": d["subject"].removeprefix("CN="), "issuer": d["issuer"], "serial": d["serial"].lower(),
            "sha256": d["fp"].replace(":", "").lower(), "not_before": _date(d["notBefore"]), "not_after": _date(d["notAfter"])}


def verify_issued(pem, ca_pem, key_pem, cn, workdir):
    """Łańcuch, przeznaczenie, CN i zgodność z kluczem, zanim certyfikat trafi do polityki."""
    c, a = workdir / "check.crt", workdir / "check-ca.crt"
    c.write_bytes(pem)
    a.write_bytes(ca_pem)
    try:
        run(["openssl", "verify", "-CAfile", a, "-purpose", "sslclient", c])
        pub = run(["openssl", "x509", "-noout", "-pubkey"], pem)
        if pub != run(["openssl", "pkey", "-pubout"], key_pem):
            raise VpnctlError("Certyfikat nie pasuje do klucza.", 5)
        info = inspect(pem)
        if info["cn"] != cn:
            raise VpnctlError("Certyfikat ma inny CN niż zamówiony.", 5)
        return info
    finally:
        remove_file(c)
        remove_file(a)


def tls_crypt_client(server_key, workdir):
    out = workdir / "client.tc2"
    run(["openvpn", "--tls-crypt-v2", server_key, "--genkey", "tls-crypt-v2-client", out])
    return out.read_bytes()


class EasyRsaCA:
    """CA w lokalnym katalogu roota. W produkcji miejsce klucza CA wymaga osobnej decyzji (I3)."""

    def __init__(self, pki):
        self.pki = Path(pki)

    def _env(self):
        return ENV | {"EASYRSA": EASYRSA, "EASYRSA_PKI": str(self.pki), "EASYRSA_ALGO": "ec", "EASYRSA_CURVE": "prime256v1",
                      "EASYRSA_DIGEST": "sha256", "EASYRSA_CRL_DAYS": "30", "EASYRSA_BATCH": "1", "HOME": str(self.pki.parent)}

    def cmd(self, *a, **env):
        # Easy-RSA 3.2 po nagłym przerwaniu zostawia lock.file z PID i odmawia dalszej pracy
        lock = self.pki / "lock.file"
        if lock.exists() and not alive(lock.read_text().strip()):
            remove_file(lock)
        self.repair()
        return run([f"{EASYRSA}/easyrsa", "--batch", *a], env=self._env() | env, cwd=self.pki.parent, timeout=60)

    def init(self, name, days=3650):
        self.cmd("init-pki")
        self.cmd("build-ca", "nopass", EASYRSA_REQ_CN=name, EASYRSA_CA_EXPIRE=str(days))
        os.chmod(self.pki, 0o700)

    def available(self):
        return os.access(self.pki / "private/ca.key", os.R_OK) and any(os.access(self.pki / f, os.W_OK) for f in ("index.txt", "index.txt.new"))

    def repair(self):
        """Dokańcza podmianę bazy CA przerwaną w środku openssl ca. Wywołuj pod blokadą vpnctl.

        OpenSSL zapisuje najpierw serial.new, index.txt.new i certyfikat, a dopiero potem podmienia pliki.
        """
        idx, new = self.pki / "index.txt", self.pki / "index.txt.new"
        if new.exists():
            old, nxt = idx.read_bytes() if idx.exists() else b"", new.read_bytes()
            extra = nxt[len(old):].decode(errors="replace").splitlines() if nxt.startswith(old) else []
            complete = nxt.endswith(b"\n") and all((self.pki / "certs_by_serial" / f"{line.split(chr(9))[3]}.pem").exists() for line in extra)
            if not idx.exists() or extra and complete:
                os.replace(new, idx)
        for name in ("index.txt.attr", "serial"):
            for src in (f"{name}.new", f"{name}.old"):
                if not (self.pki / name).exists() and (self.pki / src).exists():
                    os.replace(self.pki / src, self.pki / name)

    def adopt(self):
        """Certyfikat podpisany tuż przed przerwaniem wraca do issued/, żeby recover mógł go odwołać."""
        self.repair()
        rows = [line.split("\t") for line in (self.pki / "index.txt").read_text().splitlines()]
        for req in sorted((self.pki / "reqs").glob("d*.req")):
            out = self.pki / "issued" / f"{req.stem}.crt"
            if out.exists():
                continue
            cn = run(["openssl", "req", "-in", req, "-noout", "-subject", "-nameopt", "RFC2253"]).decode().strip().partition("CN=")[2]
            pub = run(["openssl", "req", "-in", req, "-noout", "-pubkey"])
            for f in rows:
                pem = self.pki / "certs_by_serial" / f"{f[3]}.pem"
                if f[0] == "V" and f[5] == f"/CN={cn}" and pem.exists() and run(["openssl", "x509", "-in", pem, "-noout", "-pubkey"]) == pub:
                    write_file(out, pem.read_bytes())

    def certificate(self):
        return (self.pki / "ca.crt").read_bytes()

    def issued(self, ca_name):
        p = self.pki / "issued" / f"{ca_name}.crt"
        return self._pem(p) if p.exists() else None

    @staticmethod
    def _pem(p):
        m = re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", p.read_bytes(), re.S)
        if not m:
            raise VpnctlError("CA zwróciła nieprawidłowy certyfikat.", 5)
        return m[0]

    def sign(self, ca_name, csr, days, kind="client"):
        if not re.fullmatch(r"[a-z0-9-]{1,64}", ca_name):
            raise VpnctlError("Nieprawidłowa nazwa żądania CA.", 5)
        req = self.pki / "reqs" / f"{ca_name}.req"
        if req.exists() or (self.pki / "issued" / f"{ca_name}.crt").exists():
            raise VpnctlError(f"CA ma już żądanie {ca_name}.", 3)
        req.write_bytes(csr)
        self.cmd("sign-req", kind, ca_name, EASYRSA_CERT_EXPIRE=str(days))
        return self.issued(ca_name)

    def revoke(self, ca_name, reason):
        if not (self.pki / "issued" / f"{ca_name}.crt").exists():
            return  # już odwołany: Easy-RSA przenosi plik do revoked/
        if self.index().get(inspect(self.issued(ca_name))["serial"]) == "R":
            return  # przerwane między odwołaniem a przeniesieniem pliku
        verb = "revoke-issued" if b"revoke-issued" in self.cmd("help") else "revoke"
        self.cmd(verb, ca_name, reason)

    def index(self):
        """{numer seryjny: stan V/R/E} z bazy CA, tylko do odczytu."""
        out = {}
        for line in (self.pki / "index.txt").read_text().splitlines():
            f = line.split("\t")
            out[f[3].lower()] = f[0]
        return out

    def crl(self):
        self.cmd("gen-crl")
        return (self.pki / "crl.pem").read_bytes()


def norm(serial):
    return serial.lower().lstrip("0") or "0"


def inspect_crl(pem, ca_path):
    """Weryfikuje podpis i zwraca numer, terminy oraz odwołane numery seryjne."""
    p = subprocess.run(["openssl", "crl", "-noout", "-CAfile", str(ca_path)], input=pem, capture_output=True, env=ENV, timeout=10)
    if p.returncode or b"verify OK" not in p.stderr + p.stdout:
        raise VpnctlError("CRL ma nieprawidłowy podpis lub format.", 5)
    t = run(["openssl", "crl", "-noout", "-text", "-lastupdate", "-nextupdate"], pem).decode()
    num = re.search(r"CRL Number:\s*\n?\s*(0x[0-9A-Fa-f]+|\d+)", t)
    # Easy-RSA nie numeruje CRL, wtedy number to None
    return {"number": int(num[1], 0) if num else None, "last_update": _date(re.search(r"^lastUpdate=(.*)$", t, re.M)[1]), "next_update": _date(re.search(r"^nextUpdate=(.*)$", t, re.M)[1]),
            "revoked": {norm(s) for s in re.findall(r"Serial Number: ([0-9A-Fa-f]+)", t)}}
