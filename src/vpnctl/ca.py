"""Urząd certyfikacji: jeden katalog, ten sam kod dla CA na serwerze i na osobnej maszynie.

Żądanie i odpowiedź to pliki JSON bez sekretów. Cały stan leży w state.json i jest podmieniany atomowo,
więc przerwanie w dowolnej chwili nie psuje CA, a powtórzone żądanie dostaje ten sam certyfikat.
Klucz jest zawsze zaszyfrowany hasłem. Hasło trafia do openssl potokiem, nigdy przez argumenty ani środowisko.
"""
import argparse
import fcntl
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import VpnctlError, __version__, pki
from .config import write_file

CRL_DAYS, CA_DAYS, SERVER_DAYS, MIN_PASSWORD = 180, 3650, 825, 14
ITERATIONS = 600_000  # PBKDF2 chroniące hasło klucza
REASONS = ("unspecified", "keyCompromise", "superseded", "cessationOfOperation")
NAME, CN, SERIAL = re.compile(r"[a-z0-9-]{1,64}"), re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}"), re.compile(r"[0-9a-f]{1,40}")
MAX_FILE = 8 * 2 ** 20
CNF = """[req]
distinguished_name=dn
[dn]
[v3]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[ca]
default_ca=d
[d]
database={w}/index.txt
crlnumber={w}/crlnumber
certificate={d}/ca.crt
private_key={d}/ca.key
default_md=sha256
crl_extensions=crl
[crl]
authorityKeyIdentifier=keyid
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
"""


def check_password(pw):
    if len(pw) < MIN_PASSWORD or not pw.isprintable() or len(pw.encode()) > 512:
        raise VpnctlError(f"Hasło CA musi mieć co najmniej {MIN_PASSWORD} drukowalnych znaków.", 2)
    return pw


def fingerprint(pem):
    return pki.inspect(pem)["sha256"]


def pretty(fp):
    return " ".join(fp[i:i + 4] for i in range(0, len(fp), 4))


def check_request(r):
    """Ścisła kontrola typów i nazw. Żądanie pochodzi z serwera, któremu CA nie ufa bezwarunkowo."""
    try:
        assert r["schema"] == 1 and r["type"] == "vpnctl-ca-request" and re.fullmatch(r"[0-9a-f]{12}", r["id"])
        assert type(r["crl_number"]) is int and 0 <= r["crl_number"] < 2 ** 60
        assert r["ca_sha256"] is None or re.fullmatch(r"[0-9a-f]{64}", r["ca_sha256"])
        for c in r["certificates"]:
            assert NAME.fullmatch(c["name"]) and CN.fullmatch(c["cn"]) and c["kind"] in ("client", "server")
            assert type(c["days"]) is int and 1 <= c["days"] <= 3650 and isinstance(c["csr"], str) and len(c["csr"]) < 8192
        for c in r["revocations"]:
            assert SERIAL.fullmatch(c["serial"]) and CN.fullmatch(c["cn"]) and c["reason"] in REASONS
        assert len({c["name"] for c in r["certificates"]}) == len(r["certificates"])
    except (AssertionError, KeyError, TypeError):
        raise VpnctlError("To nie jest prawidłowe żądanie vpnctl.", 2)
    return r


def check_csr(csr, cn):
    """Podpis CSR, dokładny podmiot i typ klucza. Zwraca klucz publiczny."""
    text = pki.run(["openssl", "req", "-verify", "-noout", "-subject", "-nameopt", "RFC2253"], csr, both=True).decode(errors="replace")
    if "verify OK" not in text or f"CN={cn}" not in [x.partition("=")[2].strip() for x in text.splitlines() if x.startswith("subject")]:
        raise VpnctlError(f"CSR dla {cn} ma zły podpis albo inny podmiot.", 5)
    pub = pki.run(["openssl", "req", "-noout", "-pubkey"], csr)
    if b"prime256v1" not in pki.run(["openssl", "pkey", "-pubin", "-noout", "-text"], pub):
        raise VpnctlError(f"CSR dla {cn} ma niedozwolony typ klucza.", 5)
    return pub


class CaStore:
    def __init__(self, d):
        self.d, self.password = Path(d), None

    def exists(self):
        return (self.d / "ca.key").exists()

    def certificate(self):
        return (self.d / "ca.crt").read_bytes()

    def load(self):
        try:
            return json.loads((self.d / "state.json").read_text())
        except (OSError, ValueError):
            raise VpnctlError(f"Nie można odczytać stanu CA w {self.d}.", 5)

    @contextmanager
    def work(self):
        """Blokada i prywatny katalog roboczy. Pozostałości po przerwaniu znikają przy następnym użyciu."""
        fd = os.open(self.d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            for old in (*self.d.glob("tmp-*"), *self.d.glob(".vpnctl-*")):
                shutil.rmtree(old) if old.is_dir() else old.unlink()
            w = Path(tempfile.mkdtemp(prefix="tmp-", dir=self.d))
            try:
                (w / "cnf").write_text(CNF.format(w=w, d=self.d))
                yield w
            finally:
                shutil.rmtree(w, ignore_errors=True)
        finally:
            os.close(fd)

    def create(self, password, name=None, days=CA_DAYS):
        check_password(password)
        if self.exists():
            raise VpnctlError(f"CA w {self.d} już istnieje.", 3)
        self.d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.d, 0o700)
        name = name or f"vpnctl CA {datetime.now(timezone.utc):%Y-%m-%d} {secrets.token_hex(3)}"
        with self.work() as w:
            plain = pki.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
            key = pki.run(["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256", "-iter", str(ITERATIONS)], plain, password=password, pass_arg="-passout")
            write_file(w / "ca.key", key)
            write_file(self.d / "ca.crt", pki.run(["openssl", "req", "-x509", "-new", "-key", w / "ca.key", "-subj", f"/CN={name}", "-days", str(days), "-sha256",
                                                   "-config", w / "cnf", "-extensions", "v3"], password=password))
            write_file(self.d / "state.json", json.dumps({"schema": 1, "crl_number": 0, "issued": {}, "revoked": {}}))
            write_file(self.d / "ca.key", key)  # na końcu: dopiero klucz oznacza gotową CA
        self.password = password

    def unlock(self, password):
        try:
            pki.run(["openssl", "pkey", "-in", self.d / "ca.key", "-noout"], password=password)
        except VpnctlError:
            raise VpnctlError("Nieprawidłowe hasło CA.", 2)
        self.password = password

    def new(self, req):
        """Co przybędzie po podpisaniu: (certyfikaty, unieważnienia)."""
        st = self.load()
        return ([c for c in req["certificates"] if c["name"] not in st["issued"]],
                [r for r in req["revocations"] if pki.norm(r["serial"]) not in st["revoked"]])

    def process(self, req, allow_server=False, crl_days=CRL_DAYS):
        """Podpisuje, unieważnia i wydaje CRL. Zwraca odpowiedź dla serwera."""
        check_request(req)
        mine = fingerprint(self.certificate())
        if req["ca_sha256"] not in (None, mine):
            raise VpnctlError("Żądanie dotyczy innej CA.", 3)
        fresh, _ = self.new(req)
        if any(c["kind"] == "server" for c in fresh) and not allow_server:
            raise VpnctlError("Żądanie zawiera certyfikat SERWERA. Jeśli to zamierzone, dodaj --allow-server.", 2)
        pubs = {c["name"]: check_csr(c["csr"].encode(), c["cn"]) for c in req["certificates"]}
        left = (datetime.strptime(pki.inspect(self.certificate())["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days - 1
        if left < 1:
            raise VpnctlError("CA wygasła albo wygasa dzisiaj.", 4)
        with self.work() as w:
            st = self.load()
            for c in req["certificates"]:
                old = st["issued"].get(c["name"])
                if old:
                    if pki.run(["openssl", "x509", "-noout", "-pubkey"], old["cert"].encode()) != pubs[c["name"]] or (old["cn"], old["kind"]) != (c["cn"], c["kind"]):
                        raise VpnctlError(f"Żądanie {c['name']} było już podpisane z innym kluczem.", 3)
                    continue
                serial = secrets.randbits(126) | 1 << 126
                (w / "csr").write_text(c["csr"])
                pem = pki.run(["openssl", "x509", "-req", "-in", w / "csr", "-CA", self.d / "ca.crt", "-CAkey", self.d / "ca.key", "-set_serial", hex(serial),
                               "-days", str(min(c["days"], left)), "-sha256", "-extfile", w / "cnf", "-extensions", c["kind"]], password=self.password)
                st["issued"][c["name"]] = {"cn": c["cn"], "kind": c["kind"], "serial": f"{serial:x}", "cert": pem.decode()}
                write_file(self.d / "state.json", json.dumps(st))
            for r in req["revocations"]:
                st["revoked"].setdefault(pki.norm(r["serial"]), {"date": datetime.now(timezone.utc).strftime("%y%m%d%H%M%SZ"), "reason": r["reason"]})
            st["crl_number"] = max(st["crl_number"], req["crl_number"]) + 1
            even = lambda h: (h if len(h) % 2 == 0 else "0" + h).upper()
            (w / "index.txt").write_text("".join(f"R\t491231235959Z\t{r['date']},{r['reason']}\t{even(s)}\tunknown\t/CN=x\n" for s, r in st["revoked"].items()))
            (w / "crlnumber").write_text(even(f"{st['crl_number']:x}") + "\n")
            crl = pki.run(["openssl", "ca", "-gencrl", "-config", w / "cnf", "-crldays", str(min(crl_days, left))], password=self.password)
            write_file(self.d / "state.json", json.dumps(st))
        alive = [c["name"] for c in req["certificates"] if pki.norm(st["issued"][c["name"]]["serial"]) not in st["revoked"]]
        return {"schema": 1, "type": "vpnctl-ca-response", "request_id": req["id"], "ca": self.certificate().decode(),
                "certificates": [{"name": n, "cert": st["issued"][n]["cert"]} for n in alive], "crl": crl.decode()}


class LocalCA(CaStore):
    """CA na serwerze VPN. Podpisuje tylko wtedy, gdy administrator podał hasło."""
    kind = "local"

    def ready(self):
        return self.password is not None and self.exists()

    def info(self):
        return "na tym serwerze, klucz zaszyfrowany hasłem"


class SeparateCA:
    """CA na osobnej maszynie. Serwer tylko przygotowuje żądania i importuje odpowiedzi."""
    kind, password = "separate", None

    def ready(self):
        return False

    def info(self):
        return "na osobnej maszynie"


def read_json(path):
    """Zwykły plik o rozsądnym rozmiarze. Zwraca (dane, suma SHA-256)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            if not os.path.isfile(f"/proc/self/fd/{fd}"):
                raise VpnctlError(f"{path} nie jest zwykłym plikiem.", 2)
            body = f.read(MAX_FILE + 1)
        if len(body) > MAX_FILE:
            raise VpnctlError(f"{path} jest za duży.", 2)
        return json.loads(body), hashlib.sha256(body).hexdigest()
    except OSError as e:
        raise VpnctlError(f"Nie można odczytać {path}: {e.strerror}.", 2)
    except ValueError:
        raise VpnctlError(f"{path} nie zawiera prawidłowych danych JSON.", 2)


# --- vpnctl-ca: program na osobnej maszynie --------------------------------------
def say(text=""):
    print(text, flush=True)


def ask_new_password():
    for _ in range(3):
        pw = getpass.getpass("Nowe hasło CA: ")
        try:
            check_password(pw)
        except VpnctlError as e:
            say(str(e))
            continue
        if getpass.getpass("Powtórz hasło CA: ") == pw:
            return pw
        say("Hasła są różne.")
    raise VpnctlError("Nie ustawiono hasła CA.", 2)


def show_ca(ca):
    say("Odcisk CA (SHA-256), porównaj go na serwerze:")
    say(f"  {pretty(fingerprint(ca.certificate()))}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="vpnctl-ca", description="CA vpnctl na osobnej maszynie. Uruchamiaj ze zwykłego konta, bez roota.")
    p.add_argument("--version", action="version", version=f"vpnctl-ca {__version__}")
    p.add_argument("--dir", default=str(Path.home() / "vpnctl-ca"), help="katalog CA, domyślnie ~/vpnctl-ca")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="POLECENIE")
    sub.add_parser("init", help="utwórz nową CA")
    q = sub.add_parser("sign", help="podpisz żądanie z serwera")
    q.add_argument("request", metavar="ŻĄDANIE")
    q.add_argument("--out", required=True, metavar="ODPOWIEDŹ")
    q.add_argument("--allow-server", action="store_true", help="zezwól na certyfikat serwera")
    q.add_argument("--crl-days", type=int, default=CRL_DAYS, help="ważność CRL w dniach, domyślnie %(default)s")
    sub.add_parser("status", help="stan CA")
    sub.add_parser("passwd", help="zmień hasło klucza CA")
    a = p.parse_args(argv)
    os.umask(0o077)
    ca = CaStore(a.dir)
    try:
        if os.geteuid() == 0:
            raise VpnctlError("Nie uruchamiaj jako root. Użyj zwykłego konta przeznaczonego dla CA.", 4)
        if a.cmd == "init":
            if ca.exists():
                raise VpnctlError(f"CA w {a.dir} już istnieje.", 3)
            ca.create(ask_new_password())
            say(f"\nUtworzono CA w {a.dir}. Zrób kopię tego katalogu na zaszyfrowanym nośniku. Hasło przechowuj osobno.")
            show_ca(ca)
            return 0
        if not ca.exists():
            raise VpnctlError(f"Nie ma CA w {a.dir}. Utwórz ją: vpnctl-ca init", 4)
        if a.cmd == "status":
            st, info = ca.load(), pki.inspect(ca.certificate())
            say(f"{info['issuer'].removeprefix('CN=')}\nWażna do: {info['not_after'][:10]}\nWydane certyfikaty: {len(st['issued'])}\nUnieważnione: {len(st['revoked'])}\nNumer CRL: {st['crl_number']}")
            show_ca(ca)
            return 0
        if a.cmd == "passwd":
            ca.unlock(getpass.getpass("Obecne hasło CA: "))
            new = ask_new_password()
            plain = pki.run(["openssl", "pkey", "-in", ca.d / "ca.key"], password=ca.password)
            write_file(ca.d / "ca.key", pki.run(["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256", "-iter", str(ITERATIONS)], plain, password=new, pass_arg="-passout"))
            say("Hasło zmienione. Stare kopie klucza nadal otwiera stare hasło.")
            return 0
        if not 7 <= a.crl_days <= 397:
            raise VpnctlError("--crl-days: od 7 do 397.", 2)
        if os.path.exists(a.out):
            raise VpnctlError(f"{a.out} już istnieje. Podaj inną nazwę.", 3)
        req, digest = read_json(a.request)
        check_request(req)
        certs, revs = ca.new(req)
        say(f"Suma żądania: {digest[:16]}  Zegar tej maszyny (UTC): {datetime.now(timezone.utc):%Y-%m-%d %H:%M}")
        say(f"Nowe certyfikaty: {len(certs)}")
        for c in certs:
            say(f"  {'SERWER ' if c['kind'] == 'server' else ''}{c['cn']}  na {c['days']} dni")
        say(f"Nowe unieważnienia: {len(revs)}")
        for r in revs:
            say(f"  {r['cn']}  {r['reason']}  {r['serial'][:16]}…")
        say(f"Nowa CRL na {a.crl_days} dni.")
        if input("Zgadza się z tym, co zlecasz? [t/N] ").strip().lower() not in ("t", "tak"):
            raise VpnctlError("Anulowano. Niczego nie podpisano.", 2)
        ca.unlock(getpass.getpass("Hasło CA: "))
        resp = ca.process(req, a.allow_server, a.crl_days)
        write_file(a.out, json.dumps(resp))
        say(f"Zapisano {a.out}. Przenieś go na serwer i uruchom: sudo vpnctl ca import")
        show_ca(ca)
        return 0
    except VpnctlError as e:
        print(f"Błąd: {e}", file=sys.stderr)
        return e.code
    except (KeyboardInterrupt, EOFError):
        print("\nPrzerwano.", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"Błąd: {e.strerror}: {e.filename}", file=sys.stderr)
        return 5
