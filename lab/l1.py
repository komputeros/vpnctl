#!/usr/bin/env python3
"""L1: prawdziwy tunel między kontenerami. Dwa połączenia z tym samym IP, odmowy, sprzątanie."""
import argparse
import re
import sys
import time

import server
from vpnlab import NET, PKI, SERVER_CN, Lab, LabError

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--id")
lab = Lab.pick(p.parse_args().id)
bad = 0


def report(tid, ok, msg):
    global bad
    bad += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {tid}  {msg}", flush=True)


try:
    pki = lab.pki.init()
    pki.issue("server", SERVER_CN, "server")
    for cn in ("lab-alfa-laptop", "lab-beta-laptop", "lab-nieznany"):
        pki.issue(cn, cn)
    server.prepare(lab)
    lab.push("srv", server.base_files(lab, {"lab-alfa-laptop": 10, "lab-beta-laptop": 11}))
    lab.sh("srv", "rm -rf /etc/systemd/system/openvpn-server@vpnctl.service.d; systemctl daemon-reload")
    server.start(lab, server.BASE_CONF)
    srv = lab.ip("srv")
    print("system:", lab.out("srv", '. /etc/os-release; echo "$PRETTY_NAME"; openvpn --version | head -1').replace("\n", " | "))

    def connect(role, tag, tid, ip):
        cur = server.cursor(lab)
        t = time.time()
        import threading
        box = {}
        th = threading.Thread(target=lambda: box.update(server.client(lab, role, {"profile": pki.profile(tag, srv), "hold": 3})))
        th.start()
        seen = {}
        while th.is_alive() and tag not in seen:
            time.sleep(0.3)
            seen = server.sessions(lab)
        th.join()
        log = server.journal(lab, cur)
        ok = (box.get("state") == "connected" and box["ip"] == ip and box["ping"] and box["clean"]
              and seen.get(tag) == ip and f"[{tag}] Peer Connection Initiated" in log)
        report(tid, ok, f"{tag}: klient {box.get('ip')}, status serwera {seen.get(tag)}, ping {box.get('ping')}, "
               f"zestawienie {box.get('connect_s')} s, sprzątnięte {box.get('clean')}, cykl {time.time() - t:.1f} s")
        if not ok:
            print(box, log[-1500:])

    connect("c1", "lab-alfa-laptop", "L1.1", f"{NET}.10")
    connect("c1", "lab-alfa-laptop", "L1.2", f"{NET}.10")
    connect("c2", "lab-beta-laptop", "L1.3", f"{NET}.11")

    cur = server.cursor(lab)
    r = server.client(lab, "c1", {"profile": pki.profile("lab-nieznany", srv)})
    log = server.journal(lab, cur)
    m = re.search(r".*client-config-dir authentication failed.*", log)
    report("L1.4", r["state"] == "auth_failed" and bool(m) and "lab-nieznany" not in server.sessions(lab),
           f"ważny certyfikat bez CCD: {r['state']}; serwer: {m[0][-120:] if m else log[-600:]}")

    other = PKI(lab.dir / "pki-obca").init("obca CA")
    other.issue("obcy", "lab-alfa-laptop")
    cur = server.cursor(lab)
    r = server.client(lab, "c1", {"timeout": 8, "profile": other.profile("obcy", srv, ca=pki, tc2_from=pki.read("lab-alfa-laptop.tc2"))})
    log = server.journal(lab, cur)
    m = re.search(r".*VERIFY ERROR.*", log)
    report("L1.5", r["state"] != "connected" and bool(m), f"obca CA: {r['state']}; serwer: {m[0][-130:] if m else log[-600:]}")

    connect("c1", "lab-alfa-laptop", "L1.6", f"{NET}.10")
    left = "".join(lab.out(x, "pgrep -a openvpn; ip -br link | grep -E '^tun' ; ls -A /run/vpnctl-labclient", check=False) for x in ("c1", "c2"))
    report("L1.7", not left.strip(), f"pozostałości u klientów: {left.strip() or 'brak'}")
except LabError as e:
    sys.exit(f"BŁĄD: {e}")
sys.exit(bool(bad))
