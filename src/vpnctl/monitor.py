"""Stan dla monitoringu: status.json i lista ostrzeżeń. Bez sekretów."""
import collections
import grp
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone

from . import VpnctlError, pki
from .config import write_file
from .registry import now

STALE = 3600  # po godzinie bez odświeżenia sam brak kontroli jest ostrzeżeniem
FMT = "%Y-%m-%dT%H:%M:%SZ"


def days_left(stamp):
    return (datetime.strptime(stamp, FMT).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).total_seconds() / 86400


def systemctl(*args):
    return subprocess.run(["systemctl", *args], capture_output=True).returncode == 0


def auth_errors():
    """Odmowy z ostatniej godziny według przyczyny."""
    p = subprocess.run(["journalctl", "-q", "-u", "vpnctl-authd.service", "--since", "-1h", "-o", "cat"], capture_output=True, text=True)
    return dict(collections.Counter(re.findall(r"^decision=deny reason=([a-z_]+)", p.stdout, re.M)))


def collect(cfg, paths, reg, ca, active=lambda u: systemctl("is-active", "--quiet", u), failed=lambda u: systemctl("is-failed", "--quiet", u), errors=auth_errors, gateway=lambda: [], network=lambda: []):
    out, problems = {"schema": 1, "generated_at": now()}, []
    add = lambda level, code, text: problems.append({"level": level, "code": code, "message": text})

    def expiry(name, label, read, warn, fix):
        try:
            left = days_left(read())
        except (VpnctlError, OSError):
            out[f"{name}_days_remaining"] = None
            return add("critical", f"{name}_unreadable", f"{label}: brak albo nie można odczytać.")
        out[f"{name}_days_remaining"] = int(left)
        if left <= warn:
            add("critical" if left <= 7 else "warning", f"{name}_expiring", f"{label}: " + (f"zostało {int(left)} dni." if left > 0 else "termin minął.") + f" {fix}")

    pem = lambda f: lambda: pki.inspect((paths.certs / f).read_bytes())["not_after"]
    sign = "Uruchom vpnctl ca sign." if ca.kind == "local" else "Zrób vpnctl ca export, podpisz na maszynie CA i zaimportuj."
    expiry("crl", "Lista CRL", lambda: pki.inspect_crl((paths.certs / "crl.pem").read_bytes(), paths.certs / "ca.crt")["next_update"], 30, sign + " Po terminie serwer odrzuci wszystkich.")
    out["crl_readable"] = out["crl_days_remaining"] is not None
    expiry("ca", "Certyfikat CA", pem("ca.crt"), 180, "Zaplanuj nową CA i nowe profile.")
    expiry("server", "Certyfikat serwera", pem("server.crt"), 30, "Uruchom vpnctl ca renew-server.")

    devs = [d for d in reg.devices() if d["not_after"]]
    limit = lambda n: (datetime.now(timezone.utc) + timedelta(days=n)).strftime(FMT)
    for n in (7, 30):
        out[f"certificates_expiring_{n}d"] = sorted(d["cn"] for d in devs if d["not_after"] <= limit(n))
    if out["certificates_expiring_7d"]:
        add("warning", "client_expiring", f"Certyfikaty wygasające w ciągu 7 dni: {', '.join(out['certificates_expiring_7d'])}. vpnctl rekey")

    one = lambda sql, *a: reg.one(sql, *a)["n"]
    out["counts"] = {"users": one("SELECT COUNT(*) n FROM users WHERE status='active'"), "devices": one("SELECT COUNT(*) n FROM devices WHERE status='active'"),
                     "blocked_devices": one("SELECT COUNT(*) n FROM devices WHERE status='disabled'")}
    waiting = one("SELECT COUNT(*) n FROM ca_requests WHERE state='waiting'")
    revoking = one("SELECT COUNT(*) n FROM certificates WHERE state='revocation-pending'")
    out["pending_operations"] = {"interrupted": one("SELECT COUNT(*) n FROM operations WHERE status='running' AND started<?", limit(-1 / 24)),
                                 "ca_requests": waiting, "revocations": revoking}
    if out["pending_operations"]["interrupted"]:
        add("warning", "operation_interrupted", "Przerwana operacja. Sprawdź vpnctl audit.")
    if one("SELECT COUNT(*) n FROM ca_requests WHERE state='waiting' AND created<?", limit(-3)):
        add("warning", "ca_requests_waiting", f"Żądania czekają na podpis CA ponad 3 dni: {waiting}. {sign}")
    if one("SELECT COUNT(*) n FROM certificates c JOIN devices d ON d.id=c.device_id WHERE c.state='revocation-pending' AND d.updated<?", limit(-7)):
        add("warning", "revocations_waiting", f"Unieważnienia czekają na CA ponad 7 dni: {revoking}. Dostęp jest już zablokowany. {sign}")

    for u in (f"openvpn-server@{cfg.instance}.service", "vpnctl-authd.socket"):
        if not active(u):
            add("critical", "service_down", f"Usługa {u} nie działa.")
    for u in ("vpnctl-export-clean.service", "vpnctl-authd.service"):
        if failed(u):
            add("critical", "service_failed", f"Usługa {u} zakończyła się błędem. journalctl -u {u}")
    out["gateway"] = cfg.nat == "on"
    for text in gateway():
        add("critical", "gateway", text)
    for text in network():
        add("warning", "network", text)
    out["auth_errors"] = errors()
    out["ok"], out["problems"] = not problems, problems
    return out


def publish(paths, data):
    d = paths.monitor
    d.mkdir(mode=0o750, exist_ok=True)
    group = "root"
    if os.geteuid() == 0:
        try:
            gid, group = grp.getgrnam("vpnctl-monitor").gr_gid, "vpnctl-monitor"
            os.chown(d, 0, gid)
        except KeyError:
            pass
    os.chmod(d, 0o750)
    write_file(d / "status.json", json.dumps(data, ensure_ascii=False), 0o640, "root", group)


def warnings(paths):
    """Krótkie ostrzeżenia pokazywane przy każdym poleceniu na terminalu."""
    try:
        d = json.loads((paths.monitor / "status.json").read_text())
        if days_left(d["generated_at"]) * 86400 < -STALE:
            return ["Kontrola stanu nie działa od ponad godziny. Sprawdź: systemctl status vpnctl-monitor.timer"]
        return [p["message"] for p in d["problems"]]
    except (OSError, ValueError, KeyError, TypeError):
        return ["Brak wyniku kontroli stanu. Sprawdź: systemctl status vpnctl-monitor.timer"]
