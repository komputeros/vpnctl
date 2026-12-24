"""Rejestr SQLite. Jedyne źródło prawdy o użytkownikach, urządzeniach, adresach i operacjach."""
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

from . import VpnctlError

MIGRATIONS = ["""
CREATE TABLE users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, login TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', email TEXT,
  status TEXT NOT NULL CHECK(status IN('active','disabled','removed')),
  version INTEGER NOT NULL DEFAULT 1, password_version INTEGER NOT NULL DEFAULT 0, totp_version INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE UNIQUE INDEX users_login ON users(login) WHERE status!='removed';
CREATE TABLE devices(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL, cn TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN('cert','cert-pass','cert-totp','cert-pass-totp')),
  status TEXT NOT NULL CHECK(status IN('pending','active','disabled','removed')),
  version INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL, updated TEXT NOT NULL);
CREATE UNIQUE INDEX devices_cn ON devices(cn) WHERE status!='removed';
CREATE UNIQUE INDEX devices_name ON devices(user_id,name) WHERE status!='removed';
CREATE TABLE ip_reservations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, device_id INTEGER NOT NULL REFERENCES devices(id),
  state TEXT NOT NULL CHECK(state IN('assigned','retired','released')),
  assigned_at TEXT NOT NULL, assigned_by TEXT NOT NULL, retired_at TEXT, released_at TEXT, released_by TEXT);
CREATE UNIQUE INDEX ip_current ON ip_reservations(ip) WHERE state!='released';
CREATE UNIQUE INDEX ip_device ON ip_reservations(device_id) WHERE state='assigned';
CREATE TABLE certificates(
  id INTEGER PRIMARY KEY AUTOINCREMENT, device_id INTEGER NOT NULL REFERENCES devices(id), ca_name TEXT NOT NULL UNIQUE,
  issuer TEXT NOT NULL, serial TEXT NOT NULL, sha256 TEXT NOT NULL UNIQUE, not_before TEXT NOT NULL, not_after TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN('pending','active','revocation-pending','revoked')), reason TEXT, created TEXT NOT NULL,
  UNIQUE(issuer, serial));
CREATE UNIQUE INDEX cert_active ON certificates(device_id) WHERE state='active';
CREATE TABLE operations(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL, phase TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN('running','done','failed','recovered')), data TEXT NOT NULL DEFAULT '{}', error TEXT,
  release TEXT NOT NULL, started TEXT NOT NULL, updated TEXT NOT NULL);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, operation TEXT, action TEXT NOT NULL,
  target TEXT NOT NULL, result TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}');
""", """
CREATE TABLE ca_requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL CHECK(kind IN('client','server')),
  purpose TEXT NOT NULL CHECK(purpose IN('add','rekey','auth-set','renew','server')), device_id INTEGER REFERENCES devices(id),
  operation TEXT NOT NULL REFERENCES operations(id), mode TEXT, cn TEXT NOT NULL, csr TEXT NOT NULL, days INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN('waiting','done','cancelled')), created TEXT NOT NULL, updated TEXT NOT NULL,
  CHECK((kind='client') = (device_id IS NOT NULL)));
CREATE UNIQUE INDEX request_waiting ON ca_requests(COALESCE(device_id,0)) WHERE state='waiting';
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Registry:
    def __init__(self, path, actor="system", release="dev", create=False, timeout=10):
        if not create and not os.path.exists(path):
            raise VpnctlError("Rejestr nie istnieje. Uruchom najpierw vpnctl init.", 4)
        self.actor, self.release = actor, release
        self.db = sqlite3.connect(path, timeout=timeout, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        try:
            v = self.db.execute("PRAGMA user_version").fetchone()[0]
            if v > len(MIGRATIONS):
                raise VpnctlError(f"Rejestr ma nowszy schemat ({v}) niż to wydanie ({len(MIGRATIONS)}).", 4)
            if v < len(MIGRATIONS):
                if not create:
                    raise VpnctlError(f"Rejestr wymaga migracji ({v} → {len(MIGRATIONS)}). Uruchom instalator tego wydania.", 4)
                self.migrate(v)
        except sqlite3.DatabaseError as e:
            raise VpnctlError(f"Nie można odczytać rejestru: {e}.", 5)

    def migrate(self, v, migrations=None):
        for n, sql in enumerate((migrations or MIGRATIONS)[v:], v + 1):
            try:
                self.db.executescript(f"BEGIN IMMEDIATE;{sql};PRAGMA user_version={n};COMMIT;")
            except sqlite3.Error:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    @contextmanager
    def tx(self):
        try:
            self.db.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError:
            raise VpnctlError("Rejestr jest zablokowany przez inny proces. Spróbuj ponownie.", 3)
        try:
            yield self
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def all(self, sql, *a):
        return [dict(r) for r in self.db.execute(sql, a)]

    def one(self, sql, *a):
        r = self.db.execute(sql, a).fetchone()
        return dict(r) if r else None

    def insert(self, table, **v):
        return self.db.execute(f"INSERT INTO {table}({','.join(v)}) VALUES({','.join('?' * len(v))})", tuple(v.values())).lastrowid

    def update(self, table, row_id, **v):
        self.db.execute(f"UPDATE {table} SET {','.join(k + '=?' for k in v)} WHERE id=?", (*v.values(), row_id))

    # --- odczyt -------------------------------------------------------------
    DEVICE = """SELECT d.*, u.login, u.status AS user_status, r.ip, c.serial, c.sha256, c.not_after, c.issuer
      FROM devices d JOIN users u ON u.id=d.user_id
      LEFT JOIN ip_reservations r ON r.device_id=d.id AND r.state='assigned'
      LEFT JOIN certificates c ON c.device_id=d.id AND c.state='active' """

    def user(self, login):
        u = self.one("SELECT * FROM users WHERE login=? AND status!='removed'", login)
        if not u:
            raise VpnctlError(f"Nie ma użytkownika {login}.", 2)
        return u

    def device(self, cn):
        d = self.one(self.DEVICE + "WHERE d.cn=? AND d.status!='removed'", cn)
        if not d:
            raise VpnctlError(f"Nie ma urządzenia {cn}.", 2)
        return d

    def devices(self, user_id=None):
        w, a = ("WHERE d.status!='removed'", ()) if user_id is None else ("WHERE d.status!='removed' AND d.user_id=?", (user_id,))
        return self.all(self.DEVICE + w + " ORDER BY u.login, d.name", *a)

    # --- operacje i dziennik ------------------------------------------------
    def begin(self, kind, target, **data):
        op = uuid.uuid4().hex[:12]
        self.insert("operations", id=op, kind=kind, actor=self.actor, target=target, phase="start", status="running",
                    data=json.dumps(data), release=self.release, started=now(), updated=now())
        return op

    def phase(self, op, phase, status="running", error=None):
        self.update("operations", op, phase=phase, status=status, error=error, updated=now())

    def finish(self, op, status, error=None):
        self.update("operations", op, status=status, error=error, updated=now())

    def audit(self, action, target, result, op=None, **details):
        self.insert("audit", ts=now(), actor=self.actor, operation=op, action=action, target=target, result=result,
                    details=json.dumps(details, ensure_ascii=False))
