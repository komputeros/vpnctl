"""Bloki poleceń z dokumentacji, razem z maszyną i oczekiwanym wynikiem."""
import re
from collections import namedtuple

from vpnlab import REPO

HOSTS = {"🖥️": "srv", "🔐": "ca", "💻": "pc", "👤": "anna"}
Block = namedtuple("Block", "doc h2 title host text want exact")


def blocks(name):
    """want: fragmenty w `…` z wiersza ✅ pod blokiem. exact: cały blok ```text pod blokiem."""
    text, out = (REPO / "docs" / name).read_text(), []
    parts = re.split(r"^(#{2,3}) (.+)\n", text, flags=re.M)
    h2 = ""
    for level, title, body in zip(parts[1::3], parts[2::3], parts[3::3]):
        h2, host = title if level == "##" else h2, None
        pieces = re.split(r"^```bash\n(.*?)^```\n", body, flags=re.M | re.S)
        for i in range(1, len(pieces), 2):
            for m in re.finditer(r"^(\S+) \*\*(?:Serwer|Maszyna CA|Twój komputer|Laptop Anny)\*\*", pieces[i - 1], re.M):
                host = HOSTS[m[1]]
            ok, exact = re.search(r"^✅ (.*)", pieces[i + 1], re.M), re.match(r"\n```text\n(.*?)^```", pieces[i + 1], re.M | re.S)
            out.append(Block(name, h2, title, host, pieces[i].strip(), tuple(re.findall(r"`([^`]+)`", ok[1])) if ok else (), exact and exact[1].strip()))
    assert len(out) == text.count("```bash"), name
    return out
