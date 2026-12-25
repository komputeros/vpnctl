"""Dokumentacja zgodna z kodem: polecenia, opcje, menu, ustawienia, kody przyczyn, linki."""
import argparse
import re
import shlex
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src")]
from vpnctl import VpnctlError, cli, config, menu  # noqa: E402

FILES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
TEXT = {f.name: f.read_text() for f in FILES}
COMMON = {"-h", "--help", "--json"}


def commands(p, path=()):
    """{ścieżka polecenia: parser}"""
    subs = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
    return {k: v for a in subs for n, q in a.choices.items() for k, v in commands(q, (*path, n)).items()} if subs else {path: p}


def rows(name, program):
    """Wiersze tabel „| `program …` | opis<br>Opcje: `--opcje` |”: {słowa: zbiór opcji}"""
    return {m[1]: set(re.findall(r"`(--[a-z-]+)`", m[2].partition("<br>Opcje:")[2])) for m in re.finditer(rf"^\| `{program} ([^`]+)` \|([^|]*)\|", TEXT[name], re.M)}


def section(name, title):
    """Rozdział razem z podrozdziałami."""
    m = re.search(rf"^(#+) {re.escape(title)}\n", TEXT[name], re.M)
    return re.split(rf"^#{{1,{len(m[1])}}} ", TEXT[name][m.end():], maxsplit=1, flags=re.M)[0]


def helps(program, *args):
    p = subprocess.run([sys.executable, "-I", ROOT / program, *args, "--help"], capture_output=True, text=True, check=True)
    return set(re.findall(r"--[a-z][a-z-]+", p.stdout)) - {"--help"}


def slug(title):
    return re.sub(r"[^\w\- ]", "", re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", title).lower()).strip().replace(" ", "-")


def anchors(text):
    return {slug(t) for t in re.findall(r"^#+ (.+)$", re.sub(r"^```.*?^```", "", text, flags=re.M | re.S), re.M)}


class Docs(unittest.TestCase):
    def test_files(self):
        """PLIKI.md wymienia każdą ścieżkę, którą zna program i instalator."""
        code = (ROOT / "src/vpnctl/config.py").read_text() + (ROOT / "src/vpnctl/setup.py").read_text()
        paths = {"/" + x for x in re.findall(r'"((?:etc|var|run)/[a-zA-Z0-9_./-]+)"', code)}
        install = (ROOT / "install.py").read_text()
        paths |= set(re.findall(r'Path\("(/(?:etc|usr|opt)/[^"]+)"\)', install))
        paths -= {"/etc/openvpn/vpnctl-policy/devices", "/etc/openvpn/vpnctl-policy/users"}  # opisane przy katalogu nadrzędnym
        self.assertGreater(len(paths), 20)
        names = {f.name for f in (ROOT / "runtime/system").glob("vpnctl-*")} | {"vpn-svc", "vpn-auth", "vpnctl-monitor"}
        text = TEXT["PLIKI.md"]
        self.assertEqual([], sorted(p for p in paths if not re.search(rf"`{re.escape(p)}[/`]", text) and f"{p}/" not in text))
        self.assertEqual([], sorted(n for n in names if f"`{n}`" not in text))

    def test_commands(self):
        have, want = {}, commands(cli.parser())
        for words, options in rows("POLECENIA.md", "vpnctl").items():
            path = tuple(w for w in words.split() if re.fullmatch(r"[a-z-]+", w))
            have[path] = (options, words)
        self.assertEqual(set(have), set(want))
        for path, p in want.items():
            options = {s for a in p._actions for s in a.option_strings} - COMMON
            self.assertEqual(have[path][0], options, path)
            places = [a for a in p._actions if not a.option_strings]
            self.assertEqual(len(have[path][1].split()) - len(path), len(places), path)
            for a in places:
                if a.choices:
                    self.assertIn(",".join(a.choices), have[path][1])

    def test_options(self):
        """Tabela opcji add i wartości do wyboru."""
        add = commands(cli.parser())[("add",)]
        table = dict(re.findall(r"^\| `(--[a-z-]+)` \| ([^|]*) \|", section("POLECENIA.md", "Opcje add"), re.M))
        self.assertEqual(set(table), {s for a in add._actions for s in a.option_strings} - COMMON - {"--dry-run", "--yes", "--ca-pass-file"})
        for a in add._actions:
            for c in a.choices or ():
                self.assertIn(f"`{c}`", table[a.option_strings[0]])

    def test_other_programs(self):
        for words, options in rows("POLECENIA.md", "vpnctl-ca").items():
            self.assertEqual(options, helps("vpnctl-ca", words.split()[0]), words)
        self.assertEqual(helps("vpnctl-ca"), {"--dir", "--version"})
        out = subprocess.run([sys.executable, "-I", ROOT / "vpnctl-ca", "--help"], capture_output=True, text=True).stdout
        self.assertEqual({w.split()[0] for w in rows("POLECENIA.md", "vpnctl-ca")}, set(re.findall(r"^    ([a-z]+) ", out, re.M)))
        self.assertEqual(set(re.findall(r"^\| `(--[a-z-]+)` \|", section("POLECENIA.md", "install.py"), re.M)), helps("install.py"))
        self.assertEqual(set(re.findall(r"^\| `install\.py ([a-z]+)", TEXT["POLECENIA.md"], re.M)), {"check", "install", "upgrade", "rollback"})

    def test_menu(self):
        self.assertEqual(re.findall(r"^\| (\d+)\. (.+?) \|", section("POLECENIA.md", "Menu"), re.M), [(str(i), x) for i, (x, _) in enumerate(menu.MENU, 1)])

    def test_settings(self):
        table = dict(re.findall(r"^\| `([a-z_.]+)` \| ([^|]*) \|", section("POLECENIA.md", "Plik ustawień"), re.M))
        self.assertEqual(set(table), {f"{s}.{k}" for s, d in config.DEFAULTS.items() for k in d})
        for s, d in config.DEFAULTS.items():
            for k, v in d.items():
                self.assertIn(f"`{v}`" if v else table[f"{s}.{k}"], table[f"{s}.{k}"])

    def test_examples_parse(self):
        """Każde polecenie vpnctl z bloków bash we wszystkich dokumentach przechodzi przez parser."""
        seen = 0
        for name, text in TEXT.items():
            for block in re.findall(r"^```bash\n(.*?)^```", text, re.M | re.S):
                for line in block.replace("\\\n", " ").splitlines():
                    for part in re.split(r"\s*(?:\||&&|;|\$\(|\))\s*", line.split(" #")[0]):
                        w = re.split(r" [<>] ", part)[0].strip()
                        if not re.match(r"(sudo )?vpnctl( |$)", w):
                            continue
                        argv = shlex.split(w)
                        argv = argv[argv.index("vpnctl") + 1:]
                        try:
                            cli.parser().parse_args([re.sub(r"^\$\w+$", "x", x) for x in argv])
                        except (VpnctlError, SystemExit) as e:
                            self.fail(f"{name}: {line}: {e}")
                        seen += 1
        self.assertGreater(seen, 60)

    def test_reasons(self):
        """Kody odmowy, kontroli i ostrzeżeń opisane dokładnie te, które są w kodzie."""
        code = (ROOT / "runtime/vpnctl_authd.py").read_text()
        deny = set(re.findall(r'Deny\("([a-z_]+)"\)', code)) | set(re.findall(r'_load\([^\n]*?, "([a-z_]+)"\)', code)) | {"internal_error"}
        a = (ROOT / "src/vpnctl/audit.py").read_text()
        audit = set(re.findall(r'add\("([a-z_]+)"', a)) | {f"{x}_{y}" for x in ("policy", "ccd", "user_policy", "settings") for y in ("missing", "mismatch")}
        m = (ROOT / "src/vpnctl/monitor.py").read_text()
        mon = set(re.findall(r'add\("(?:warning|critical)", "([a-z_]+)"', m)) | {f"{x}_{y}" for x in ("crl", "ca", "server") for y in ("unreadable", "expiring")}
        for title, want in (("Kody odmowy logowania", deny), ("Kody z audit", audit), ("Kody z monitor", mon)):
            self.assertEqual({c for r in re.findall(r"^\| ((?:`[a-z_]+`(?:, )?)+) \|", section("PROBLEMY.md", title), re.M) for c in re.findall(r"`([a-z_]+)`", r)}, want, title)

    def test_links(self):
        for f in FILES:
            for target in re.findall(r"\]\((?!https?:)([^)]+)\)", TEXT[f.name]):
                path, _, anchor = target.partition("#")
                t = (f.parent / path).resolve() if path else f
                self.assertTrue(t.exists(), f"{f.name}: {target}")
                if anchor:
                    self.assertIn(anchor, anchors(t.read_text()), f"{f.name}: {target}")


if __name__ == "__main__":
    unittest.main()
