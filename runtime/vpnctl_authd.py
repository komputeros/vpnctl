#!/usr/bin/python3 -I
"""vpnctl-authd: decyzja o dopuszczeniu urządzenia. Działa jako vpn-auth, bez komend administracyjnych.

Tożsamość pochodzi wyłącznie z certyfikatu sprawdzonego przez OpenVPN. Domyślnie odmowa:
ALLOW powstaje w jednym miejscu, po przejściu wszystkich kontroli. Dziennik zawiera kod
przyczyny, CN i login z polityki. Nigdy nie zawiera danych wpisanych przez klienta.
"""
import base64
import binascii
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import pwd
import re
import socket
import struct
import sys
import threading
import time
from pathlib import Path

POLICY = Path("/etc/openvpn/vpnctl-policy")
CCD = Path("/etc/openvpn/ccd")
PUSH = re.compile(r'push "(?!ifconfig )[a-z][A-Za-z0-9 .:/-]*"|push-remove "route [0-9. ]+"')
SECRETS = Path("/var/lib/vpn-auth")
CRL = Path("/etc/openvpn/certificates/crl.pem")
PAM_SERVICE = "vpnctl-totp"
MODES = {"cert": (False, False), "cert-pass": (True, False), "cert-totp": (False, True), "cert-pass-totp": (True, True)}
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
UID = re.compile(r"u[0-9]{1,9}")
MAX_PASSWORD = 256
LIMIT_WINDOW, LIMIT_DEVICE, LIMIT_USER = 30, 3, 10
TOKEN_MAX = 168 * 3600
SCRYPT_MAX = {"n": 2 ** 17, "r": 8, "p": 4}


class Deny(Exception):
    """args[0] to stabilny kod przyczyny."""


# --- hasła: hashlib.scrypt (OpenSSL), format scrypt$n$r$p$sól$skrót ----------------
_hash_slots = threading.BoundedSemaphore(2)


def hash_password(password, n=2 ** 15, r=8, p=3):
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r, dklen=32)
    return "scrypt${}${}${}${}${}".format(n, r, p, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def check_password(stored, password):
    try:
        kind, n, r, p, salt, want = stored.strip().split("$")
        n, r, p = int(n), int(r), int(p)
        salt, want = base64.b64decode(salt, validate=True), base64.b64decode(want, validate=True)
    except (ValueError, binascii.Error):
        raise Deny("password_hash_invalid")
    if kind != "scrypt" or not (2 ** 14 <= n <= SCRYPT_MAX["n"] and r == SCRYPT_MAX["r"] and 1 <= p <= SCRYPT_MAX["p"]) \
            or len(salt) < 16 or len(want) != 32:
        raise Deny("password_hash_invalid")
    with _hash_slots:
        got = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r, dklen=32)
    return hmac.compare_digest(got, want)


# --- TOTP: libpam-google-authenticator przez dedykowaną usługę PAM -----------------
class _Msg(ctypes.Structure):
    _fields_ = [("style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class _Resp(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_void_p), ("retcode", ctypes.c_int)]


_CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(_Msg)),
                         ctypes.POINTER(ctypes.POINTER(_Resp)), ctypes.c_void_p)


class _Conv(ctypes.Structure):
    _fields_ = [("conv", _CONV), ("data", ctypes.c_void_p)]


def pam_check(service, user, code):
    # Bez pliku usługi PAM po cichu użyłby "other"; to ma być jawna awaria.
    if not Path("/etc/pam.d", service).is_file():
        raise Deny("pam_unavailable")
    libc = ctypes.CDLL(None)
    libc.calloc.restype = libc.strdup.restype = ctypes.c_void_p
    libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
    libc.strdup.argtypes = [ctypes.c_char_p]
    pam = ctypes.CDLL("libpam.so.0")
    pam.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(_Conv), ctypes.POINTER(ctypes.c_void_p)]
    for f in (pam.pam_authenticate, pam.pam_acct_mgmt, pam.pam_end):
        f.argtypes = [ctypes.c_void_p, ctypes.c_int]

    @_CONV
    def conv(n, msgs, resp, _):
        arr = libc.calloc(n, ctypes.sizeof(_Resp))
        if not arr:
            return 5  # PAM_BUF_ERR
        out = ctypes.cast(arr, ctypes.POINTER(_Resp))
        for i in range(n):
            if msgs[i].contents.style in (1, 2):  # PROMPT_ECHO_OFF / ON
                out[i].resp = libc.strdup(code.encode())
        resp[0] = out
        return 0

    h = ctypes.c_void_p()
    if pam.pam_start(service.encode(), user.encode(), ctypes.byref(_Conv(conv, None)), ctypes.byref(h)) != 0:
        raise Deny("pam_unavailable")
    rc = pam.pam_authenticate(h, 0)
    if rc == 0:
        rc = pam.pam_acct_mgmt(h, 0)
    pam.pam_end(h, rc)
    return rc == 0


# --- ograniczanie prób i blokady na użytkownika ------------------------------------
class Limiter:
    """Liczy nieudane próby danych logowania. Próba w trakcie limitu nie wydłuża limitu."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.lock, self.fails = clock, threading.Lock(), {}

    def _recent(self, key):
        now = self.clock()
        self.fails[key] = [t for t in self.fails.get(key, []) if now - t < LIMIT_WINDOW]
        return len(self.fails[key])

    def check(self, dev, user):
        with self.lock:
            if self._recent(("d", dev)) >= LIMIT_DEVICE or self._recent(("u", user)) >= LIMIT_USER:
                raise Deny("rate_limited")

    def fail(self, dev, user):
        with self.lock:
            for k in (("d", dev), ("u", user)):
                self.fails.setdefault(k, []).append(self.clock())


class Authenticator:
    def __init__(self, policy=POLICY, ccd=CCD, secrets=SECRETS, crl=CRL, pam=pam_check, clock=lambda: time.clock_gettime(time.CLOCK_BOOTTIME)):
        self.policy, self.ccd, self.secrets, self.pam = Path(policy), Path(ccd), Path(secrets), pam
        self.crl = Path(crl)
        self.clock = clock  # liczy też czas uśpienia, więc token nie „zatrzymuje się” razem z serwerem
        self.limiter, self.locks, self.guard = Limiter(clock), {}, threading.Lock()
        self.tokens = {}  # session_id -> (odcisk decyzji, czas zalogowania); tylko z auth-gen-token external-auth

    def _user_lock(self, uid):
        with self.guard:
            return self.locks.setdefault(uid, threading.Lock())

    def _load(self, path, missing):
        try:
            v = json.loads(path.read_text())
        except FileNotFoundError:
            raise Deny(missing)
        except (OSError, ValueError):
            raise Deny("policy_unreadable")
        if not isinstance(v, dict):
            raise Deny("policy_unreadable")
        return v

    def identify(self, req):
        """Urządzenie i właściciel wyłącznie na podstawie certyfikatu."""
        # Gdy pliku brakuje, OpenVPN dalej używa starej listy z pamięci. Podpis i termin sprawdza OpenVPN.
        try:
            crl = self.crl.read_bytes().strip()
        except OSError:
            raise Deny("crl_unavailable")
        if not crl.startswith(b"-----BEGIN X509 CRL-----") or not crl.endswith(b"-----END X509 CRL-----"):
            raise Deny("crl_unavailable")
        cn = req.get("common_name")
        if not isinstance(cn, str) or not NAME.fullmatch(cn):
            raise Deny("identity_missing")
        fp = str(req.get("tls_digest_sha256_0") or "").replace(":", "").lower()
        if not re.fullmatch(r"[0-9a-f]{64}", fp):
            raise Deny("identity_missing")
        dev = self._load(self.policy / "devices" / f"{cn}.json", "device_unknown")
        if dev.get("schema") != 1 or dev.get("cn") != cn:
            raise Deny("policy_unreadable")
        if dev.get("enabled") is not True:
            raise Deny("device_disabled")
        if not isinstance(dev.get("sha256"), str) or not hmac.compare_digest(dev["sha256"].encode(), fp.encode()):
            raise Deny("certificate_not_approved")
        if dev.get("mode") not in MODES:
            raise Deny("mode_unknown")
        uid = dev.get("user_id")
        if not isinstance(uid, str) or not UID.fullmatch(uid):
            raise Deny("policy_unreadable")
        user = self._load(self.policy / "users" / f"{uid}.json", "user_unknown")
        if user.get("schema") != 1 or user.get("id") != uid or not NAME.fullmatch(str(user.get("login"))):
            raise Deny("policy_unreadable")
        if user.get("enabled") is not True:
            raise Deny("user_disabled")
        try:
            ccd = (self.ccd / cn).read_text().splitlines()
        except OSError:
            raise Deny("ccd_invalid")
        # Dalsze wiersze mogą tylko wysyłać opcje do klienta, nie zmieniać adresu
        if ccd[:1] != [f"ifconfig-push {dev.get('ip')} {dev.get('netmask')}"] or not all(PUSH.fullmatch(x) for x in ccd[1:]):
            raise Deny("ccd_invalid")
        return dev, user

    @staticmethod
    def split_factors(mode, username, password, login):
        """Zwraca (hasło, kod). Wymaga dokładnie tych pól, które przewiduje polityka."""
        need_pw, need_otp = MODES[mode]
        if not need_pw and not need_otp:
            if username or password:
                raise Deny("unexpected_credentials")
            return None, None
        if not username or not password:
            raise Deny("credentials_missing")
        if not hmac.compare_digest(username.encode(), login.encode()):
            raise Deny("login_mismatch")
        otp = None
        if need_pw and need_otp:
            parts = password.split(":")
            if len(parts) != 3 or parts[0] != "SCRV1":
                raise Deny("challenge_format")
            try:
                password, otp = (base64.b64decode(x, validate=True).decode("utf-8") for x in parts[1:])
            except (ValueError, binascii.Error):
                raise Deny("challenge_format")
            if not password or not otp:
                raise Deny("credentials_missing")
        elif password.startswith(("SCRV1:", "CRV1:")):
            raise Deny("challenge_format")
        elif need_otp:
            password, otp = None, password
        if password is not None and (len(password.encode()) > MAX_PASSWORD or not password.isprintable()):
            raise Deny("password_format")
        # Dokładnie 6 cyfr ASCII: wyklucza kody ratunkowe (8 cyfr).
        if otp is not None and not re.fullmatch(r"[0-9]{6}", otp):
            raise Deny("otp_format")
        return password, otp

    def token_lifetime(self):
        """Czytane przy każdym użyciu tokenu, więc zmiana działa od razu, także dla wydanych wcześniej."""
        v = self._load(self.policy / "settings.json", "settings_missing").get("token_lifetime_seconds")
        if type(v) is not int or not 0 < v <= TOKEN_MAX:
            raise Deny("settings_invalid")
        return v

    def verify_factors(self, dev, user, password, otp, slow):
        uid = user["id"]
        with self._user_lock(uid):  # równoległe użycie jednego kodu nie może przejść dwa razy
            self.limiter.check(dev["cn"], uid)
            if password is not None:
                try:
                    stored = (self.secrets / "passwords" / uid).read_text()
                except OSError:
                    raise Deny("password_unavailable")
                slow()
                if not check_password(stored, password):
                    self.limiter.fail(dev["cn"], uid)
                    raise Deny("password_wrong")
            if otp is not None:
                f = self.secrets / "totp" / uid
                try:
                    st = f.stat()
                except OSError:
                    raise Deny("totp_unavailable")
                if st.st_uid != os.geteuid() or st.st_mode & 0o077:
                    raise Deny("totp_permissions")
                if not self.pam(PAM_SERVICE, uid, otp):
                    self.limiter.fail(dev["cn"], uid)
                    raise Deny("totp_rejected")

    def decide(self, req, slow=lambda: None):
        """Zwraca (dev, user) albo zgłasza Deny. slow() zapowiada liczenie skrótu hasła."""
        dev, user = self.identify(req)
        username, password = req.get("username"), req.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            raise Deny("request_invalid")
        state, sid = req.get("session_state"), req.get("session_id")
        need_pw, need_otp = MODES[dev["mode"]]
        bind = (dev["cn"], dev["sha256"], dev["mode"], dev.get("version"), user["id"], user.get("version"),
                need_pw and user.get("password_version"), need_otp and user.get("totp_version"))
        if state in ("Authenticated", "AuthenticatedEmptyUser"):
            # Token nie zastępuje polityki: musi należeć do tej samej, niezmienionej tożsamości.
            known, since = self.tokens.get(sid, (None, 0))
            if not sid or known != bind:
                raise Deny("token_not_bound")
            # Tryb cert nie ma o co zapytać ponownie, a politykę i tak sprawdzamy przy każdej renegocjacji
            if (need_pw or need_otp) and self.clock() - since >= self.token_lifetime():
                raise Deny("token_expired")
            if state == "Authenticated" and MODES[dev["mode"]] != (False, False) and username != user["login"]:
                raise Deny("login_mismatch")
            return dev, user
        if state not in (None, "Initial"):
            raise Deny("token_invalid")
        pw, otp = self.split_factors(dev["mode"], username, password, user["login"])
        if pw is not None or otp is not None:
            self.verify_factors(dev, user, pw, otp, slow)
        if sid:
            with self.guard:
                while len(self.tokens) >= 4096:
                    self.tokens.pop(next(iter(self.tokens)))
                self.tokens[sid] = (bind, self.clock())
        return dev, user


# --- serwer ------------------------------------------------------------------------
def handle(conn, auth, peer_uid):
    t0, cn, login, mode, state = time.monotonic(), "-", "-", "-", "-"
    allow, reason = False, "internal_error"
    try:
        conn.settimeout(5)
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != peer_uid:
            raise Deny("peer_not_allowed")
        raw = b""
        while part := conn.recv(8192):
            raw += part
            if len(raw) > 16384:
                raise Deny("request_invalid")
        req = json.loads(raw)
        if not isinstance(req, dict):
            raise Deny("request_invalid")
        if NAME.fullmatch(str(req.get("common_name"))):
            cn = req["common_name"]
        if re.fullmatch(r"[A-Za-z]{1,32}", str(req.get("session_state"))):
            state = req["session_state"]
        dev, user = auth.decide(req, slow=lambda: conn.sendall(b"WAIT\n"))
        login, mode = user["login"], dev["mode"]
        allow, reason = True, "ok"
    except Deny as e:
        reason = e.args[0]
    except Exception as e:  # nigdy nie zapisuj treści wyjątku, mogłaby zawierać dane klienta
        reason = f"internal_error:{type(e).__name__}"
    try:
        conn.sendall(json.dumps({"allow": allow}).encode())
    except OSError:
        pass
    conn.close()
    print(f"decision={'allow' if allow else 'deny'} reason={reason} cn={cn} user={login} mode={mode} "
          f"session={state} ms={(time.monotonic() - t0) * 1000:.0f}", flush=True)


def main():
    if os.environ.get("LISTEN_FDS") != "1" or os.geteuid() == 0:
        sys.exit("uruchamiaj przez vpnctl-authd.socket jako vpn-auth")
    srv = socket.socket(fileno=3)
    auth, peer = Authenticator(), pwd.getpwnam("vpn-svc").pw_uid
    slots = threading.BoundedSemaphore(16)

    def work(c):
        try:
            handle(c, auth, peer)
        finally:
            slots.release()

    while True:
        slots.acquire()
        conn, _ = srv.accept()
        threading.Thread(target=work, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
