import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "runtime"))
import vpnctl_authd as a  # noqa: E402

FP = "ab" * 32
PW, OTP = "długie hasło 1", "123456"


def scrv1(p, o):
    b = lambda x: base64.b64encode(x.encode()).decode()
    return f"SCRV1:{b(p)}:{b(o)}"


CRL = "-----BEGIN X509 CRL-----\nx\n-----END X509 CRL-----\n"


class Decide(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d, self.now, self.pam_ok = Path(t.name), 0.0, True
        for x in ("devices", "users", "ccd", "passwords", "totp"):
            (self.d / x).mkdir()
        self.w("users/u1.json", {"schema": 1, "id": "u1", "login": "robert", "enabled": True, "version": 1})
        (self.d / "passwords/u1").write_text(a.hash_password(PW, n=2 ** 14, p=1))
        (self.d / "totp/u1").write_text("x")
        os.chmod(self.d / "totp/u1", 0o600)
        self.w("settings.json", {"schema": 1, "token_lifetime_seconds": 28800})
        (self.d / "crl.pem").write_text(CRL)
        for m in a.MODES:
            self.dev(m)
        self.auth = a.Authenticator(self.d, self.d / "ccd", self.d, self.d / "crl.pem", pam=lambda s, u, c: self.pam_ok and c == OTP, clock=lambda: self.now)

    def w(self, p, v):
        (self.d / p).write_text(json.dumps(v))

    def dev(self, _name, **kw):
        cn = "d-" + _name
        self.w(f"devices/{cn}.json", {"schema": 1, "cn": cn, "user_id": "u1", "mode": _name, "sha256": FP, "ip": "10.0.0.9",
                                      "netmask": "255.255.255.0", "enabled": True, "version": 1, **kw})
        (self.d / "ccd" / cn).write_text("ifconfig-push 10.0.0.9 255.255.255.0\n")

    def go(self, mode, user="", pw="", **kw):
        req = {"common_name": "d-" + mode, "tls_digest_sha256_0": ":".join([FP[i:i + 2] for i in range(0, 64, 2)]),
               "username": user, "password": pw, **kw}
        try:
            self.auth.decide(req)
            return "ok"
        except a.Deny as e:
            return e.args[0]

    def test_crl_file_required(self):
        for body in ("", "zepsute", CRL[:30], None):
            (self.d / "crl.pem").unlink(missing_ok=True) if body is None else (self.d / "crl.pem").write_text(body)
            self.assertEqual(self.go("cert"), "crl_unavailable")
        (self.d / "crl.pem").write_text(CRL)
        self.assertEqual(self.go("cert"), "ok")

    def test_matrix(self):
        inputs = [("", ""), ("robert", PW), ("robert", OTP), ("robert", scrv1(PW, OTP))]
        for i, mode in enumerate(a.MODES):
            for j, (u, p) in enumerate(inputs):
                with self.subTest(mode=mode, input=j):
                    self.assertEqual(self.go(mode, u, p) == "ok", i == j)

    def test_identity(self):
        self.assertEqual(self.go("cert", tls_digest_sha256_0="cd" * 32), "certificate_not_approved")
        self.assertEqual(self.go("cert", tls_digest_sha256_0=None), "identity_missing")
        self.assertEqual(self.go("cert", common_name="../users/u1"), "identity_missing")
        self.assertEqual(self.go("brak"), "device_unknown")

    def test_policy_failures(self):
        for kw, why in (({"mode": "none"}, "mode_unknown"), ({"mode": None}, "mode_unknown"), ({"enabled": 1}, "device_disabled"),
                        ({"schema": 2}, "policy_unreadable"), ({"user_id": "../u1"}, "policy_unreadable"),
                        ({"user_id": "u2"}, "user_unknown"), ({"ip": "10.0.0.8"}, "ccd_invalid"), ({"sha256": None}, "certificate_not_approved")):
            self.dev("cert", **kw)
            self.assertEqual(self.go("cert"), why, kw)
        (self.d / "devices/d-cert.json").write_text("{")
        self.assertEqual(self.go("cert"), "policy_unreadable")

    def test_user_disabled(self):
        self.w("users/u1.json", {"schema": 1, "id": "u1", "login": "robert", "enabled": False})
        self.assertEqual(self.go("cert"), "user_disabled")

    def test_challenge_format(self):
        good = base64.b64encode(PW.encode()).decode()
        for p in ("SCRV1:", "SCRV1::", "SCRV1:%s" % good, f"SCRV1:{good}:!!", f"SCRV1:{good}:MTIzNDU2:x", f"scrv1:{good}:MTIzNDU2",
                  f"SCRV1:{good}:", f"SCRV1:/w==:MTIzNDU2", PW + OTP):
            self.assertIn(self.go("cert-pass-totp", "robert", p), ("challenge_format", "credentials_missing"), p)

    def test_login_and_scratch_code(self):
        self.assertEqual(self.go("cert-pass", "adam", PW), "login_mismatch")
        self.assertEqual(self.go("cert-pass", "", PW), "credentials_missing")
        self.assertEqual(self.go("cert-totp", "robert", "12345678"), "otp_format")
        self.assertEqual(self.go("cert-totp", "robert", "１２３４５６"), "otp_format")

    def test_hash_format(self):
        for h in ("", PW, "$6$x$y", "md5$1$8$1$AAAA$AAAA", "scrypt$2$8$1$AAAA$AAAA"):
            (self.d / "passwords/u1").write_text(h)
            self.assertEqual(self.go("cert-pass", "robert", PW), "password_hash_invalid")
        (self.d / "passwords/u1").unlink()
        self.assertEqual(self.go("cert-pass", "robert", PW), "password_unavailable")

    def test_totp_storage(self):
        os.chmod(self.d / "totp/u1", 0o640)
        self.assertEqual(self.go("cert-totp", "robert", OTP), "totp_permissions")
        (self.d / "totp/u1").unlink()
        self.assertEqual(self.go("cert-totp", "robert", OTP), "totp_unavailable")

    def test_pam_service_missing(self):
        with self.assertRaises(a.Deny):
            a.pam_check("vpnctl-nie-istnieje", "u1", OTP)

    def test_limit(self):
        for _ in range(3):
            self.assertEqual(self.go("cert-pass", "robert", "zle"), "password_wrong")
        self.assertEqual(self.go("cert-pass", "robert", PW), "rate_limited")
        self.assertEqual(self.go("cert-totp", "robert", OTP), "ok")  # inne urządzenie
        self.now = 31
        self.assertEqual(self.go("cert-pass", "robert", PW), "ok")

    def test_token_binding(self):
        self.assertEqual(self.go("cert-totp", "robert", OTP, session_id="s", session_state="Initial"), "ok")
        tok = dict(user="robert", pw="SESS_ID_AT_x", session_id="s", session_state="Authenticated")
        self.assertEqual(self.go("cert-totp", **tok), "ok")
        self.assertEqual(self.go("cert-pass-totp", **tok), "token_not_bound")
        self.assertEqual(self.go("cert-totp", **{**tok, "session_id": "t"}), "token_not_bound")
        for s in ("Expired", "Invalid", "ExpiredEmptyUser", "cokolwiek"):
            self.assertEqual(self.go("cert-totp", **{**tok, "session_state": s}), "token_invalid")
        self.now = 28799
        self.assertEqual(self.go("cert-totp", **tok), "ok")
        self.now = 28800
        self.assertEqual(self.go("cert-totp", **tok), "token_expired")
        self.assertEqual(self.go("cert", session_id="c", session_state="Initial"), "ok")
        self.now += 10 ** 6  # tryb cert nie ma składników do ponownego podania
        self.assertEqual(self.go("cert", user="", pw="SESS_ID_AT_x", session_id="c", session_state="AuthenticatedEmptyUser"), "ok")
        self.now = 28800
        self.w("settings.json", {"schema": 1, "token_lifetime_seconds": 86400})  # wydłużenie działa na wydany token
        self.assertEqual(self.go("cert-totp", **tok), "ok")
        self.w("settings.json", {"schema": 1, "token_lifetime_seconds": 0})
        self.assertEqual(self.go("cert-totp", **tok), "settings_invalid")
        self.w("settings.json", {"schema": 1, "token_lifetime_seconds": 86400})
        user = {"schema": 1, "id": "u1", "login": "robert", "enabled": True, "version": 1}
        self.w("users/u1.json", {**user, "password_version": 2})  # zmiana hasła nie dotyczy trybu cert-totp
        self.assertEqual(self.go("cert-totp", **tok), "ok")
        self.w("users/u1.json", {**user, "totp_version": 2})
        self.assertEqual(self.go("cert-totp", **tok), "token_not_bound")
        self.w("users/u1.json", user)
        self.dev("cert-totp", version=2)
        self.assertEqual(self.go("cert-totp", **tok), "token_not_bound")


if __name__ == "__main__":
    unittest.main()
