#!/usr/bin/env python3
"""Uruchamiany W KONTENERZE SERWERA. Prowadzi vpnctl na prawdziwym pseudoterminalu, jak administrator.

Wejście (stdin, JSON): argv (albo cmd z całym poleceniem), password, ca_pass, answers ([fragment pytania, odpowiedź], zużywane po kolei),
menu (etykiety kolejnych pozycji). Wyjście: code, out, secret, step. Dane są syntetyczne.
"""
import base64
import hashlib
import hmac
import json
import os
import pty
import re
import select
import struct
import sys
import time


def totp(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


req = json.load(sys.stdin)
answers, labels = list(req.get("answers", [])), list(req.get("menu", []))
pid, fd = pty.fork()
if pid == 0:
    cmd = req.get("cmd") or ["/usr/local/sbin/vpnctl", *req["argv"]]
    os.execvp(cmd[0], cmd)
out, pos, res, end = "", 0, {"secret": None, "step": None}, time.time() + req.get("timeout", 45)


def reply(new):
    """Odpowiedź na pytanie, które stoi na końcu ekranu, albo None."""
    q = new.rsplit("\n", 1)[-1]
    if "asło CA" in q:
        return req["ca_pass"]
    if "hasło VPN" in q or "Powtórz hasło" in q:
        return req["password"]
    if "Kod z aplikacji" in q:
        res["secret"] = re.findall(r"Klucz: ([A-Z2-7]{32})", out)[-1]
        res["step"] = int(time.time()) // 30
        return totp(res["secret"], res["step"])
    if answers and answers[0][0] in q:
        return answers.pop(0)[1]
    if "Wybór:" in q:
        if not labels:
            return "0"
        m = re.findall(rf"^\s+(\d+)\. {re.escape(labels[0])}", new, re.M)
        if m:
            labels.pop(0)
            return m[-1]
        return "0"
    if "[t/N]" in q:
        return "t"
    if q.endswith(": ") and "(Enter" in q:
        return ""
    return None


while True:
    left = end - time.time()
    if left <= 0:
        os.kill(pid, 9)
        break
    if not select.select([fd], [], [], min(left, 1))[0]:
        continue
    try:
        part = os.read(fd, 65536)
    except OSError:
        part = b""
    if not part:
        break
    out += part.decode(errors="replace").replace("\r\n", "\n")
    if (a := reply(out[pos:])) is not None:
        pos = len(out)
        time.sleep(0.05)
        os.write(fd, (a + "\n").encode())
st = os.waitpid(pid, 0)[1]
print(json.dumps(res | {"code": os.waitstatus_to_exitcode(st), "out": out, "unused": labels + answers}, ensure_ascii=False))
