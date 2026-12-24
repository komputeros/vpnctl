"""Stałe adresy IP. Adres raz przydzielony wraca do puli dopiero po jawnym zwolnieniu."""
import ipaddress

from . import VpnctlError


def used(reg):
    return {r["ip"]: r for r in reg.all("SELECT r.*, d.cn FROM ip_reservations r JOIN devices d ON d.id=r.device_id WHERE r.state!='released'")}


def allowed(cfg, ip):
    return (ip in cfg.subnet and cfg.pool[0] <= ip <= cfg.pool[1] and ip not in cfg.exclude
            and ip not in (cfg.server_ip, cfg.subnet.network_address, cfg.subnet.broadcast_address))


def free(cfg, taken):
    for n in range(int(cfg.pool[0]), int(cfg.pool[1]) + 1):
        ip = ipaddress.IPv4Address(n)
        if allowed(cfg, ip) and str(ip) not in taken:
            yield str(ip)


def ccd_addresses(ccd_dir):
    """Adresy z istniejących plików CCD, także obcych. {ip: nazwa pliku}"""
    out = {}
    for f in sorted(ccd_dir.iterdir()):
        try:
            for line in f.read_text().splitlines():
                w = line.split()
                if w[:1] == ["ifconfig-push"] and len(w) > 1:
                    out[w[1]] = f.name
        except (OSError, UnicodeDecodeError):
            raise VpnctlError(f"Nie można odczytać CCD {f.name}.", 5)
    return out


def choose(cfg, reg, ccd_dir, wanted):
    """Wywołuj wewnątrz transakcji. wanted: 'auto' albo adres."""
    taken = {ip: r["cn"] for ip, r in used(reg).items()}
    for ip, name in ccd_addresses(ccd_dir).items():
        taken.setdefault(ip, f"CCD {name}")
    if wanted == "auto":
        ip = next(free(cfg, taken), None)
        if ip is None:
            raise VpnctlError("Brak wolnych adresów w puli.", 3)
        return ip
    try:
        ip = ipaddress.IPv4Address(wanted)
    except ValueError:
        raise VpnctlError(f"Nieprawidłowy adres IP: {wanted!r}.", 2)
    if not allowed(cfg, ip):
        raise VpnctlError(f"Adres {ip} jest poza pulą albo wyłączony przez administratora.", 2)
    if str(ip) in taken:
        raise VpnctlError(f"Adres {ip} jest zajęty lub wycofany ({taken[str(ip)]}).", 3)
    return str(ip)
