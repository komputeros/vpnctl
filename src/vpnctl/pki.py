"""Wywołania openssl i openvpn: klucze, CSR oraz kontrola certyfikatów i CRL."""
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import VpnctlError

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


def run(args, data=None, timeout=30, password=None, pass_arg="-passin", both=False):
    """password trafia do openssl potokiem. both dołącza stderr, na który openssl pisze wyniki kontroli."""
    args, fds = [str(a) for a in args], ()
    if password is not None:
        r, w = os.pipe()
        os.write(w, password.encode() + b"\n")
        os.close(w)
        args, fds = args + [pass_arg, f"fd:{r}"], (r,)
    try:
        p = subprocess.run(args, input=data if data is not None else b"", capture_output=True, timeout=timeout, env=ENV, cwd="/", pass_fds=fds)
    except FileNotFoundError:
        raise VpnctlError(f"Brak programu {args[0]}.", 4)
    except subprocess.TimeoutExpired:
        raise VpnctlError(f"Przekroczony czas: {Path(args[0]).name}.", 5)
    finally:
        for f in fds:
            os.close(f)
    if p.returncode:
        raise VpnctlError(f"{Path(args[0]).name} zakończył się błędem {p.returncode}.", 5,
                          detail=p.stderr.decode(errors="replace").strip()[-300:])
    return p.stdout + p.stderr if both else p.stdout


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


def verify_issued(pem, ca_pem, pub, cn, kind, workdir):
    """Łańcuch, przeznaczenie, CN, terminy i zgodność z zamówionym kluczem, zanim certyfikat zostanie użyty."""
    if pem.count(b"-----BEGIN ") != 1:
        raise VpnctlError(f"{cn}: odpowiedź nie zawiera dokładnie jednego certyfikatu.", 5)
    c, a = workdir / "check.crt", workdir / "check-ca.crt"
    c.write_bytes(pem)
    a.write_bytes(ca_pem)
    info = inspect(pem)
    if info["not_before"] > datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"):
        raise VpnctlError(f"{cn}: certyfikat jest ważny dopiero od {info['not_before']}. Sprawdź zegar maszyny CA i serwera.", 5)
    run(["openssl", "verify", "-x509_strict", "-CAfile", a, "-purpose", "sslserver" if kind == "server" else "sslclient", c])
    if run(["openssl", "x509", "-noout", "-pubkey"], pem) != pub:
        raise VpnctlError(f"{cn}: certyfikat nie pasuje do zamówionego klucza.", 5)
    if info["cn"] != cn:
        raise VpnctlError(f"Certyfikat ma inny CN niż zamówiony ({cn}).", 5)
    return info


def tls_crypt_client(server_key, workdir):
    out = workdir / "client.tc2"
    run(["openvpn", "--tls-crypt-v2", server_key, "--genkey", "tls-crypt-v2-client", out])
    return out.read_bytes()


def norm(serial):
    return serial.lower().lstrip("0") or "0"


def inspect_crl(pem, ca_path):
    """Weryfikuje podpis i zwraca numer, terminy oraz odwołane numery seryjne."""
    p = subprocess.run(["openssl", "crl", "-noout", "-CAfile", str(ca_path)], input=pem, capture_output=True, env=ENV, timeout=10)
    if p.returncode or b"verify OK" not in p.stderr + p.stdout:
        raise VpnctlError("CRL ma nieprawidłowy podpis lub format.", 5)
    t = run(["openssl", "crl", "-noout", "-text", "-lastupdate", "-nextupdate"], pem).decode()
    num = re.search(r"CRL Number:\s*\n?\s*(0x[0-9A-Fa-f]+|\d+)", t)
    return {"number": int(num[1], 0) if num else None, "last_update": _date(re.search(r"^lastUpdate=(.*)$", t, re.M)[1]), "next_update": _date(re.search(r"^nextUpdate=(.*)$", t, re.M)[1]),
            "revoked": {norm(s) for s in re.findall(r"Serial Number: ([0-9A-Fa-f]+)", t)}}
