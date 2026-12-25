#!/usr/bin/env python3
"""Uruchamiany W KONTENERZE KLIENTA. Steruje prawdziwym klientem OpenVPN przez lokalny management.

Wejście (stdin, JSON): profile, username, password, otp, raw_password, timeout, hold,
answers (kolejne odpowiedzi przy renegocjacji), peer (IP serwera w tunelu).
Wyjście (stdout, JSON): state, ip, reason, times, ping, prompts, clean. Bez sekretów.
"""
import base64
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def answer(a, challenge):
    if "raw_password" in a:
        return a["raw_password"]
    if challenge and "otp" in a:  # dokładnie to, co wysyła GUI dla static-challenge
        b = lambda x: base64.b64encode(x.encode()).decode()
        return f"SCRV1:{b(a.get('password', ''))}:{b(a['otp'])}"
    return a.get("password", "")


def main():
    req = json.load(sys.stdin)
    base = "/run/vpnctl-labclient"
    os.makedirs(base, mode=0o700, exist_ok=True)
    d = tempfile.mkdtemp(dir=base)
    prof, sock = f"{d}/p.ovpn", f"{d}/m.sock"
    with open(os.open(prof, os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write(req["profile"])
    cmd = ["openvpn", "--config", prof, "--management", sock, "unix", "--management-hold",
           "--management-query-passwords", "--connect-retry-max", str(req.get("retry_max", 1)), "--suppress-timestamps"]
    t0 = time.time()
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    res = {"state": "none", "ip": None, "reason": None, "events": [], "prompts": 0, "ping": None}
    ev = lambda n: res["events"].append([round(time.time() - t0, 2), n])
    answers = [req] + req.get("answers", [])
    dev = None
    pinger = None
    try:
        s = socket.socket(socket.AF_UNIX)
        for _ in range(100):
            try:
                s.connect(sock)
                break
            except OSError:
                if p.poll() is not None:
                    raise RuntimeError("openvpn nie wystartował")
                time.sleep(0.05)
        s.settimeout(0.5)
        send = lambda x: s.sendall((x + "\n").encode())
        send("state on"); send("log on"); send("hold release")
        buf, deadline, hold_until = "", t0 + req.get("timeout", 20), None
        while True:
            now = time.time()
            if hold_until and (now >= hold_until or req.get("stop_file") and os.path.exists(req["stop_file"])):
                break
            if not hold_until and now >= deadline:
                res["state"], res["reason"] = "timeout", res["reason"] or "timeout"
                break
            try:
                data = s.recv(65536).decode(errors="replace")
                if not data:
                    if res["state"] != "auth_failed":
                        res["state"] = "ended" if hold_until else "exited"
                    ev("openvpn zakończony")
                    break
            except socket.timeout:
                continue
            buf += data
            *lines, buf = buf.split("\n")
            stop = False
            for ln in (x.strip() for x in lines):
                if ln.startswith(">HOLD:"):
                    if hold_until or res["prompts"]:
                        ev("ponowne łączenie")
                    send("hold release")
                elif ln.startswith(">PASSWORD:Need 'Auth'"):
                    a = answers[min(res["prompts"], len(answers) - 1)]
                    if res["prompts"]:
                        ev("ponowne pytanie o dane")
                    res["prompts"] += 1
                    if a.get("totp_secret"):
                        a = dict(a, otp=totp(a["totp_secret"]))
                        if a.get("otp_as_password"):
                            a["password"] = a["otp"]
                    send(f'username "Auth" {quote(a.get("username", ""))}')
                    send(f'password "Auth" {quote(answer(a, " SC:" in ln))}')
                elif ln.startswith(">PASSWORD:Verification Failed") or "AUTH_FAILED" in ln:
                    if res["state"] != "auth_failed":
                        ev("AUTH_FAILED")
                    res["state"], res["reason"] = "auth_failed", "AUTH_FAILED"
                    if req.get("hold") and hold_until is None or not req.get("hold"):
                        stop = True
                elif ln.startswith(">PASSWORD:Auth-Token:") and req.get("want_token"):
                    res["token"] = ln.split(":", 2)[2]  # syntetyczny, do testu przeniesienia tokenu
                elif ln.startswith(">STATE:"):
                    f = ln[7:].split(",")
                    if f[1] == "CONNECTED":
                        ev("CONNECTED")
                        res["state"], res["ip"] = "connected", f[3]
                        res.setdefault("connect_s", round(time.time() - t0, 2))
                        dev = tun_for(f[3])
                        if hold_until is None:
                            res["ping"] = ping(dev, req.get("peer", "10.203.47.1"))
                            hold_until = time.time() + req.get("hold", 0)
                            if req.get("hold"):
                                pinger = subprocess.Popen(["ping", "-D", "-n", "-i", "0.2", "-W", "1", "-I", dev, req.get("peer", "10.203.47.1")],
                                                          stdout=subprocess.PIPE, text=True)
                elif ln.startswith(">LOG:"):
                    m = ln.split(",", 2)[-1]
                    if "PUSH: Received control message" in m:
                        res["push"] = m.split("PUSH_REPLY,", 1)[-1].rstrip("'").split(",")
                    if "Data Channel" in m and "cipher" in m.lower() or "Outgoing Data Channel" in m:
                        ev("klucze kanału danych")
                    if re.search(r"VERIFY ERROR|TLS Error|TLS_ERROR|alert|DCO|Cannot load", m):
                        ev(m[:160])
                        if re.search(r"handshake failed|TLS Error: TLS key neg|alert", m) and hold_until is None:
                            res["state"], res["reason"], stop = "tls_failed", m[:160], True
                elif ln.startswith(">FATAL"):
                    res["state"], res["reason"], stop = "fatal", ln[:200], True
            if stop:
                break
    except (RuntimeError, OSError) as e:
        res["state"], res["reason"] = "error", str(e)
    finally:
        if pinger:
            pinger.send_signal(signal.SIGINT)
            out = pinger.communicate(timeout=5)[0]
            rtts = [(float(m[1]), float(m[2])) for m in re.finditer(r"\[([\d.]+)\].*time=([\d.]+)", out)]
            res["hold_ping"] = {"odebrane": len(rtts), "max_ms": max((r for _, r in rtts), default=None),
                                "ostatni_s": round(rtts[-1][0] - t0, 1) if rtts else None,
                                "max_przerwa_s": round(max((b[0] - a[0] for a, b in zip(rtts, rtts[1:])), default=0), 2)}
        if p.poll() is None:
            p.terminate()
        try:
            log = p.communicate(timeout=8)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            log = p.communicate()[0]
        res["log_tail"] = [x[:200] for x in log.splitlines() if not x.startswith("MANAGEMENT")][-6:]
        shutil.rmtree(d, ignore_errors=True)
        res["clean"] = not os.path.exists(d) and (dev is None or not os.path.exists(f"/sys/class/net/{dev}"))
        res["total_s"] = round(time.time() - t0, 2)
    print(json.dumps(res, ensure_ascii=False))


def totp(secret):
    import hashlib, hmac, struct
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10**6:06d}"


def tun_for(ip):
    o = subprocess.run(["ip", "-4", "-o", "addr"], capture_output=True, text=True).stdout
    return next((l.split()[1] for l in o.splitlines() if f" {ip}/" in l), None)


def ping(dev, peer):
    r = subprocess.run(["ping", "-n", "-c", "3", "-i", "0.2", "-W", "2", "-I", str(dev), peer], capture_output=True, text=True)
    return r.returncode == 0


main()
