"""Kontrola zgodności rejestru, plików, CA i CRL. Tylko odczyt."""
import grp
import json
import os
import stat

from . import VpnctlError, credentials, ipam, pki, policy
from .config import NEEDS
from .registry import now


def check(cfg, paths, reg, ca):
    out = []
    add = lambda code, target, text: out.append({"code": code, "target": target, "message": text})
    devs, users = reg.devices(), {u["id"]: u for u in reg.all("SELECT * FROM users WHERE status!='removed'")}

    for o in reg.all("SELECT * FROM operations WHERE status IN('running','failed') ORDER BY started"):
        if o["status"] == "failed" and o["kind"] != "crl-update" and not _open(reg, o):
            continue
        add("operation_incomplete", o["id"], f"{o['kind']} {o['target']} zatrzymane na etapie {o['phase']}. vpnctl recover --operation {o['id']}")

    def read(path):
        try:
            return path.read_text()
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError):
            return ""

    def compare(path, want, code, target):
        got = read(path)
        if got is None:
            return add(code + "_missing", target, f"Brak pliku {path.name}.")
        try:
            got = json.loads(got) if isinstance(want, dict) else got
        except ValueError:
            got = None
        if got != want:
            add(code + "_mismatch", target, f"Plik {path.name} różni się od rejestru.")

    for d in devs:
        if d["status"] == "pending" or d["status"] == "disabled" and not d["sha256"]:
            continue  # po recover czeka na rekey, dostępu nie ma
        if not d["sha256"]:
            add("certificate_missing", d["cn"], "Urządzenie bez aktywnego certyfikatu.")
        else:
            compare(policy.device_path(paths, d["cn"]), policy.device_doc(cfg, d, d["sha256"], d["status"] == "active"), "policy", d["cn"])
            if d["not_after"] <= now():
                add("certificate_expired", d["cn"], f"Certyfikat wygasł {d['not_after']}.")
        compare(paths.ccd / d["cn"], policy.ccd_text(cfg, d["ip"]), "ccd", d["cn"])
        for need, p, what in zip(NEEDS[d["mode"]], (credentials.password_path(paths, d["user_id"]), credentials.totp_path(paths, d["user_id"])), ("hasła", "TOTP")):
            if need and not p.exists():
                add("credential_missing", d["cn"], f"Użytkownik {d['login']} nie ma {what}.")
    for u in users.values():
        compare(policy.user_path(paths, u["id"]), policy.user_doc(u, u["status"] == "active"), "user_policy", u["login"])

    compare(paths.policy / "settings.json", {"schema": 1, "token_lifetime_seconds": cfg.token_seconds}, "settings", "token-lifetime")

    known = {d["cn"] for d in devs}
    seen = {}
    for f in sorted(paths.ccd.iterdir()):
        if f.name == "DEFAULT":
            add("ccd_default", f.name, "CCD DEFAULT jest niedozwolony.")
        elif f.name not in known:
            add("ccd_unknown", f.name, "Plik CCD bez urządzenia w rejestrze.")
    try:
        addresses = ipam.ccd_addresses(paths.ccd)
        for f in sorted(paths.ccd.iterdir()):
            for w in (line.split() for line in f.read_text().splitlines()):
                if w[:1] == ["ifconfig-push"] and len(w) > 1:
                    if w[1] in seen:
                        add("ip_conflict", w[1], f"Ten sam adres w CCD {seen[w[1]]} i {f.name}.")
                    seen[w[1]] = f.name
        del addresses
    except (VpnctlError, OSError, UnicodeDecodeError):
        add("ccd_unreadable", "ccd", "Nie można odczytać wszystkich plików CCD.")
    for f in sorted((paths.policy / "devices").iterdir()):
        if f.name.removesuffix(".json") not in known:
            add("policy_unknown", f.name, "Polityka bez urządzenia w rejestrze.")

    try:
        crl = pki.inspect_crl((paths.certs / "crl.pem").read_bytes(), paths.certs / "ca.crt")
        if crl["next_update"] <= now():
            add("crl_expired", "crl", f"CRL wygasła {crl['next_update']}. Nowe połączenia są odrzucane.")
        for c in reg.all("SELECT * FROM certificates WHERE state='revoked'"):
            if pki.norm(c["serial"]) not in crl["revoked"]:
                add("crl_incomplete", c["serial"], "Odwołany certyfikat nie występuje w CRL.")
    except (VpnctlError, OSError):
        add("crl_invalid", "crl", "CRL nie istnieje albo jest nieprawidłowa.")
    for c in reg.all("SELECT * FROM certificates WHERE state='revocation-pending'"):
        add("revocation_pending", c["serial"], "Odwołanie czeka na CA. vpnctl crl update")
    if ca.available():
        idx, rows = {pki.norm(k): v for k, v in ca.index().items()}, reg.all("SELECT * FROM certificates")
        for c in rows:
            s = idx.get(pki.norm(c["serial"]))
            if s is None:
                add("ca_missing", c["serial"], "CA nie zna certyfikatu z rejestru.")
            elif (s == "R") != (c["state"] == "revoked") and c["state"] != "revocation-pending":
                add("ca_mismatch", c["serial"], f"Stan w CA ({s}) różni się od rejestru ({c['state']}).")
        extra = set(idx) - {pki.norm(c["serial"]) for c in rows}
        for s in sorted(extra):
            pem = next((p for p in (paths.certs / "server.crt",) if p.exists() and pki.norm(pki.inspect(p.read_bytes())["serial"]) == s), None)
            if not pem and idx[s] == "V":
                add("ca_unknown", s, "Ważny certyfikat z CA, którego nie ma w rejestrze.")

    try:
        st = os.stat(paths.certs / "crl.pem")
        if os.geteuid() == 0 and (st.st_gid != grp.getgrnam("vpn-svc").gr_gid or not st.st_mode & stat.S_IRGRP):
            add("permissions", "crl.pem", "Serwer VPN nie może odczytać CRL. vpnctl crl update")
    except (OSError, KeyError):
        pass
    for p, mode in ((paths.state, 0o700), (paths.db, 0o600), (paths.private, 0o700), (paths.secrets / "totp", 0o700), (paths.export, 0o700)):
        if p.exists() and stat.S_IMODE(os.lstat(p).st_mode) & ~mode:
            add("permissions", str(p), f"Zbyt szerokie prawa, oczekiwane {mode:o}.")
    return out


def _open(reg, o):
    """Nieudana operacja wymaga uwagi tylko wtedy, gdy zostawiła ślad."""
    if o["phase"] in ("switch", "signed", "published") or (o["error"] or "").find("Sprawdź ręcznie") >= 0 or "CA niedost" in (o["error"] or ""):
        return True
    data = json.loads(o["data"])
    if o["kind"] == "add":
        return bool(reg.one("SELECT 1 FROM devices WHERE id=? AND status='pending'", data.get("device_id", 0)))
    return o["kind"] in ("device-remove", "user-remove", "device-disable", "user-disable")
