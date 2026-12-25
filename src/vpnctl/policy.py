"""Pliki polityk i CCD wyprowadzane z rejestru. Format czyta runtime/vpnctl_authd.py."""
import json

from .config import remove_file, write_file
from .network import client_options, own


def uid(user_id):
    return f"u{user_id}"


def device_doc(cfg, dev, sha256, enabled):
    return {"schema": 1, "cn": dev["cn"], "user_id": uid(dev["user_id"]), "mode": dev["mode"], "sha256": sha256, "ip": dev["ip"],
            "netmask": str(cfg.subnet.netmask), "enabled": bool(enabled), "version": dev["version"]}


def user_doc(u, enabled):
    return {"schema": 1, "id": uid(u["id"]), "login": u["login"], "enabled": bool(enabled), "version": u["version"],
            "password_version": u["password_version"], "totp_version": u["totp_version"]}


def ccd_text(cfg, reg, dev, mine=None):
    """Pierwszy wiersz to adres, który sprawdza vpnctl-authd. Dalej tylko opcje push i push-remove dla tras."""
    mine = own(reg).get(dev["id"], {}) if mine is None else mine
    return f"ifconfig-push {dev['ip']} {cfg.subnet.netmask}\n" + "".join(f"{x}\n" for x in client_options(cfg, mine))


def device_path(paths, cn):
    return paths.policy / "devices" / f"{cn}.json"


def user_path(paths, user_id):
    return paths.policy / "users" / f"{uid(user_id)}.json"


def put_device(paths, cfg, dev, sha256, enabled):
    write_file(device_path(paths, dev["cn"]), json.dumps(device_doc(cfg, dev, sha256, enabled)), 0o640, "root", "vpn-auth")


def put_user(paths, u, enabled):
    write_file(user_path(paths, u["id"]), json.dumps(user_doc(u, enabled)), 0o640, "root", "vpn-auth")


def put_ccd(paths, cfg, reg, dev):
    write_file(paths.ccd / dev["cn"], ccd_text(cfg, reg, dev), 0o640, "root", "vpn-svc")


def put_settings(paths, token_seconds):
    write_file(paths.policy / "settings.json", json.dumps({"schema": 1, "token_lifetime_seconds": token_seconds}), 0o640, "root", "vpn-auth")


def deny_device(paths, cn):
    """Natychmiastowa odmowa, zanim cokolwiek innego się zmieni. Brak pliku też jest odmową."""
    p = device_path(paths, cn)
    try:
        doc = json.loads(p.read_text())
        doc["enabled"] = False
        write_file(p, json.dumps(doc), 0o640, "root", "vpn-auth")
    except FileNotFoundError:
        pass
    except (ValueError, TypeError):
        remove_file(p)


def drop_device(paths, cn):
    remove_file(device_path(paths, cn))
    remove_file(paths.ccd / cn)
