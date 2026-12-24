"""Hasła VPN i rejestracja TOTP. Sekrety nie trafiają do argv, środowiska, rejestru ani dziennika."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import shutil
import struct
import subprocess
import time
from urllib.parse import quote

from . import VpnctlError
from .config import remove_file, write_file
from .policy import uid

MIN_PASSWORD, MAX_PASSWORD = 12, 256
STEP = 30
FORMATS = ("png", "svg", "txt")


def check_password_rules(pw):
    if len(pw) < MIN_PASSWORD:
        raise VpnctlError(f"Hasło musi mieć co najmniej {MIN_PASSWORD} znaków.", 2)
    if len(pw.encode()) > MAX_PASSWORD or not pw.isprintable():
        raise VpnctlError(f"Hasło może mieć najwyżej {MAX_PASSWORD} bajtów i tylko znaki drukowalne.", 2)
    if pw.startswith(("SCRV1:", "CRV1:", "SESS_ID_")):
        raise VpnctlError("Hasło nie może zaczynać się od zastrzeżonego prefiksu OpenVPN.", 2)


def hash_password(pw, n=2 ** 15, r=8, p=3):
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r, dklen=32)
    return f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def password_path(paths, user_id):
    return paths.secrets / "passwords" / uid(user_id)


def totp_path(paths, user_id):
    return paths.secrets / "totp" / uid(user_id)


def pending_path(paths, user_id):
    """Sekret przekazany użytkownikowi, jeszcze niepotwierdzony. vpnctl-authd go nie widzi."""
    return paths.pending / f"{uid(user_id)}.totp"


def store_password(paths, user_id, hashed):
    write_file(password_path(paths, user_id), hashed + "\n", 0o640, "root", "vpn-auth")


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


def confirm_totp(secret, code, clock=time.time, past=1):
    """Krok czasu potwierdzonego kodu albo None. Dotyczy tylko sekretu, który nie jest jeszcze aktywny."""
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    t = int(clock()) // STEP
    return next((s for s in (t, *range(t - 1, t - past - 1, -1), t + 1) if hmac.compare_digest(totp(secret, s), code)), None)


def store_totp(paths, user_id, secret, used_step):
    # Kod użyty do potwierdzenia jest od razu oznaczony jako zużyty. Bez kodów ratunkowych.
    write_file(totp_path(paths, user_id),
               f'{secret}\n" RATE_LIMIT 3 30\n" WINDOW_SIZE 3\n" DISALLOW_REUSE {used_step}\n" TOTP_AUTH\n', 0o600, "vpn-auth", "vpn-auth")


def drop_totp(paths, user_id):
    remove_file(totp_path(paths, user_id))


def drop_password(paths, user_id):
    remove_file(password_path(paths, user_id))


def otpauth(login, secret):
    return f"otpauth://totp/{quote('VPN:' + login)}?secret={secret}&issuer=VPN&algorithm=SHA1&digits=6&period=30"


def qr(uri):
    """QR generowany lokalnie, dane przez stdin. Bez qrencode zostaje klucz do wpisania ręcznie."""
    if not shutil.which("qrencode"):
        return None
    p = subprocess.run(["qrencode", "-t", "ANSIUTF8", "-o", "-"], input=uri.encode(), capture_output=True, timeout=10)
    return p.stdout.decode() if p.returncode == 0 else None


def totp_file(login, fmt):
    """(sekret, format, treść pliku) dla użytkownika zdalnego. Obraz powstaje lokalnie, sekret idzie przez stdin."""
    secret = new_totp_secret()
    if fmt == "txt":
        return secret, fmt, f"TOTP dla konta VPN: {login}\nKlucz: {secret}\nTyp: oparty na czasie, 6 cyfr, 30 sekund\n".encode()
    if not shutil.which("qrencode"):
        raise VpnctlError("Brak programu qrencode. Zainstaluj go albo użyj formatu txt.", 4)
    p = subprocess.run(["qrencode", "-t", fmt.upper(), "-s", "8", "-o", "-"], input=otpauth(login, secret).encode(), capture_output=True, timeout=10)
    if p.returncode or not p.stdout:
        raise VpnctlError("qrencode nie utworzył obrazu.", 5)
    return secret, fmt, p.stdout
