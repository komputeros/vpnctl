"""Menu po polsku. Składa te same polecenia co CLI, więc nie ma własnej logiki."""
from .config import MODES


def pick(term, title, items):
    """items: [(etykieta, wartość)]. Pusta odpowiedź wraca."""
    term.tell(f"\n{title}")
    for i, (label, _) in enumerate(items, 1):
        term.tell(f"  {i}. {label}")
    term.tell("  0. Wróć")
    while True:
        v = term.ask("Wybór: ")
        if v in ("", "0"):
            return None
        if v.isascii() and v.isdigit() and int(v) <= len(items):
            return items[int(v) - 1][1]
        term.tell("Nie ma takiej pozycji.")


def device(ops, term, status=None):
    d = [x for x in ops.reg.devices() if status is None or x["status"] == status]
    if not d:
        return term.tell("Brak pasujących urządzeń.")
    return pick(term, "Urządzenie", [(f"{x['cn']}  {x['ip'] or ''}  {x['mode']}", x["cn"]) for x in d])


def user(ops, term):
    u = ops.reg.all("SELECT login, status FROM users WHERE status!='removed' ORDER BY login")
    if not u:
        return term.tell("Brak użytkowników.")
    return pick(term, "Użytkownik", [(x["login"] + ("" if x["status"] == "active" else "  (zablokowany)"), x["login"]) for x in u])


def mode(term):
    from .cli import MODE_LABELS
    return pick(term, "Metoda logowania (wybór jest obowiązkowy)", [(MODE_LABELS[m], m) for m in MODES])


def add(ops, term):
    login, name = term.ask("Login użytkownika: "), term.ask("Nazwa urządzenia, np. laptop: ")
    m = mode(term)
    if not m or not login or not name:
        return None
    ip = term.ask("Adres VPN (Enter = automatycznie): ") or "auto"
    days = term.ask(f"Ważność w dniach (Enter = {ops.cfg.days}): ")
    from .config import NEEDS
    remote = NEEDS[m][1] and ops.missing_factors(login, m)[1] and pick(term, "Kod TOTP", [("Użytkownik jest przy mnie, pokaż QR teraz", ""), ("Zapisz QR do pliku, przekażę go sam", "png")])
    if remote is None:
        return None
    # Znak = chroni przed wartością zaczynającą się od myślnika
    return ["add", f"--device={name}", f"--auth={m}", f"--ip={ip}"] + ([f"--days={days}"] if days else []) + ([f"--totp-file={remote}"] if remote else []) + ["--", login]


def with_device(*cmd, status=None):
    return lambda o, t: (lambda v: v and [*cmd, v])(device(o, t, status))


def with_user(*cmd):
    return lambda o, t: (lambda v: v and [*cmd, v])(user(o, t))


def auth_set(ops, term):
    cn = device(ops, term)
    m = cn and mode(term)
    return m and ["auth", "set", cn, m]


def token(ops, term):
    from .config import format_lifetime
    term.tell(f"\nPo zalogowaniu hasłem lub kodem urządzenie nie jest pytane ponownie przez ustawiony czas.\nTeraz: {format_lifetime(ops.cfg.token_seconds)}")
    v = term.ask("Nowy czas, np. 8h albo 90m (Enter = bez zmian): ")
    return v and ["settings", "token-lifetime", "--", v]


def network(ops, term):
    from .cli import render
    term.tell("\n" + render("network show", ops.network_show()))
    what = pick(term, "Zmień", [("Cały ruch przez VPN", "full"), ("Przez VPN tylko sieci firmowe", "split"), ("Serwery DNS dla klientów", "dns"), ("Domena wyszukiwania", "domain"), ("Sieci firmowe", "routes"),
                                ("Włącz przekazywanie i NAT", "on"), ("Wyłącz przekazywanie i NAT", "off"), ("Inny tryb dla jednego urządzenia", "device"), ("Przywróć ustawienia domyślne", "reset")])
    if what in ("full", "split"):
        return ["network", "set", f"--traffic={what}"]
    if what in ("on", "off"):
        return ["network", "set", f"--nat={what}"]
    if what in ("dns", "domain", "routes"):
        v = term.ask({"dns": "Adresy DNS po spacji", "domain": "Domena, np. firma.lan", "routes": "Sieci po spacji, np. 10.20.0.0/16"}[what] + " (none = usuń, Enter = bez zmian): ")
        return v and ["network", "set", f"--{what}={v}"]
    if what == "device":
        cn = device(ops, term)
        v = cn and pick(term, "Tryb ruchu", [("Cały ruch przez VPN", "full"), ("Tylko sieci firmowe", "split"), ("Jak dla wszystkich", "default")])
        return v and ["network", "device", cn, v]
    return what and ["network", "reset"]


def release(ops, term):
    from .ipam import used
    r = [(f"{ip}  {x['cn']}", ip) for ip, x in used(ops.reg).items() if x["state"] == "retired"]
    if not r:
        return term.tell("Brak wycofanych adresów.")
    ip = pick(term, "Wycofany adres", r)
    return ip and ["ip", "release", ip]


fixed = lambda *cmd: lambda o, t: list(cmd)
MENU = [
    ("Dodaj urządzenie", add),
    ("Lista urządzeń", fixed("list")),
    ("Szczegóły użytkownika", with_user("show")),
    ("Aktywne sesje", fixed("sessions")),
    ("Rozłącz sesję", with_device("disconnect")),
    ("Zablokuj urządzenie", with_device("device", "disable", status="active")),
    ("Odblokuj urządzenie", with_device("device", "enable", status="disabled")),
    ("Usuń urządzenie", with_device("device", "remove")),
    ("Zmień hasło użytkownika", with_user("passwd")),
    ("Zresetuj TOTP użytkownika", with_user("mfa", "reset")),
    ("Zapisz nowy TOTP do pliku (osoba zdalna)", lambda o, t: (lambda v: v and (["mfa", "reset", v, "--file=png"] if o.mfa_status(v)["enrolled"] else ["mfa", "enroll", v, "--file=png"]))(user(o, t))),
    ("Potwierdź TOTP kodem od użytkownika", with_user("mfa", "confirm")),
    ("Zmień metodę logowania", auth_set),
    ("Wydaj nowy klucz i profil", with_device("rekey")),
    ("Urządzenie zgubione: odbierz dostęp i wydaj nowy profil", with_device("rekey", "--lost")),
    ("Zablokuj konto", with_user("user", "disable")),
    ("Odblokuj konto", with_user("user", "enable")),
    ("Usuń konto", with_user("user", "remove")),
    ("Adresy", fixed("ip", "list")),
    ("Zwolnij wycofany adres", release),
    ("Wygasające certyfikaty", fixed("expiry")),
    ("CA: stan, podpisy i CRL", fixed("ca", "status")),
    ("CA na tym serwerze: podpisz oczekujące i odśwież CRL", fixed("ca", "sign")),
    ("Ważność tokenu sesji", token),
    ("Kontrola spójności", fixed("audit")),
    ("Sieć: DNS, cały ruch przez VPN, NAT", network),
]


def menu(ops, term, run):
    while True:
        action = pick(term, "vpnctl: zarządzanie OpenVPN", MENU)
        if action is None:
            return
        try:
            argv = action(ops, term)
        except KeyboardInterrupt:
            term.tell("")
            continue
        if argv:
            term.tell("")
            run(argv)
