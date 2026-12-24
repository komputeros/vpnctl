"""Sesje przez lokalny socket management."""
import re
import socket
import time

from . import VpnctlError


class Management:
    def __init__(self, path, timeout=5):
        self.path, self.timeout = path, timeout

    def __enter__(self):
        self.s = socket.socket(socket.AF_UNIX)
        self.s.settimeout(self.timeout)
        self.buf = b""
        try:
            self.s.connect(str(self.path))
        except OSError:
            self.s.close()
            raise VpnctlError("Socket zarządzania OpenVPN jest niedostępny.", 5)
        return self

    def __exit__(self, *_):
        try:
            self.s.sendall(b"quit\n")
        except OSError:
            pass
        self.s.close()

    def line(self):
        while b"\n" not in self.buf:
            try:
                d = self.s.recv(65536)
            except OSError:
                d = b""
            if not d:
                raise VpnctlError("OpenVPN nie odpowiada na sockecie zarządzania.", 5)
            self.buf += d
        out, self.buf = self.buf.split(b"\n", 1)
        return out.decode(errors="replace").rstrip("\r")

    def cmd(self, text, multi=False):
        self.s.sendall(text.encode() + b"\n")
        out = []
        while True:
            ln = self.line()
            if ln.startswith(">"):
                continue
            if multi and not ln.startswith("ERROR:"):
                if ln == "END":
                    return out
                out.append(ln)
            else:
                return ln

    def clients(self):
        head, out = None, []
        for ln in self.cmd("status 2", multi=True):
            f = ln.split(",")
            if f[:2] == ["HEADER", "CLIENT_LIST"]:
                head = f[2:]
            elif f[0] == "CLIENT_LIST" and head:
                r = dict(zip(head, f[1:]))
                out.append({"cn": r["Common Name"], "ip": r["Virtual Address"], "from": r["Real Address"], "cid": r["Client ID"],
                            "since": int(r["Connected Since (time_t)"]), "rx": int(r["Bytes Received"]), "tx": int(r["Bytes Sent"])})
        return out


class Sessions:
    def __init__(self, path):
        self.path = path

    def list(self):
        with Management(self.path) as m:
            return m.clients()

    def kill(self, cns, halt, wait=20):
        """Kończy sesje podanych CN i sprawdza ich brak. Zwraca liczbę zakończonych sesji.

        Każdą sesję kończymy raz: OpenVPN zamyka ją do 5 s później, a ponowienie mogłoby odliczać od nowa.
        Bez halt klient może od razu wrócić. Dotyczy to więc tylko połączeń istniejących na początku, także jeszcze
        nierozpoznanych (UNDEF). Późniejsze przeszły już kontrolę według nowej polityki.
        """
        cns, first, seen, t0, clean = set(cns), None, set(), time.monotonic(), 0
        if not cns:
            return 0
        with Management(self.path) as m:
            while True:
                now_ = m.clients()
                first = {c["cid"] for c in now_} if first is None else first
                for c in now_:
                    if c["cn"] in cns and c["cid"] not in seen and (halt or c["cid"] in first) and re.fullmatch(r"\d+", c["cid"]):
                        m.cmd(f"client-kill {c['cid']}{' HALT' if halt else ''}")
                        seen.add(c["cid"])
                now_ = m.clients()
                left = [c for c in now_ if c["cid"] in seen or halt and c["cn"] in cns]
                unknown = any(c["cid"] in first and c["cn"] == "UNDEF" for c in now_) and time.monotonic() < t0 + 3
                # Druga kontrola wyłapuje sesję, która kończyła uwierzytelnianie w chwili blokady.
                clean = 0 if left or unknown else clean + 1
                if clean == 2:
                    return len(seen)
                if time.monotonic() > t0 + wait:
                    raise VpnctlError(f"Nie udało się zakończyć sesji: {', '.join(sorted({c['cn'] for c in left}))}.", 6)
                time.sleep(0.4)
