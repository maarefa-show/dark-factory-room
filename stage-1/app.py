#!/usr/bin/env python3
"""Exposure service — Stage 1 implementation."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ──────────────────────────────────────────────────────────────────────────────
# Constants & regex
# ──────────────────────────────────────────────────────────────────────────────
VERSION_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))  # (severity_floor, days_to_fix)
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5

ROLES = ("feed", "scanner", "ops")
TOKEN_ROLES = {"feed", "scanner", "ops"}

# ──────────────────────────────────────────────────────────────────────────────
# Version utilities
# ──────────────────────────────────────────────────────────────────────────────
def parse_version(v: str) -> tuple[int, int, int]:
    m = VERSION_RE.fullmatch(v)
    if not m:
        raise ValueError("invalid version")
    return tuple(int(x) for x in m.groups())


def version_cmp(a: str, b: str) -> int:
    return (parse_version(a) > parse_version(b)) - (parse_version(a) < parse_version(b))


def version_inside(v: str, introduced: str | None, fixed: str | None) -> bool:
    at = parse_version(v)
    if introduced is not None and at < parse_version(introduced):
        return False
    if fixed is not None and at >= parse_version(fixed):
        return False
    return True


def fix_by_day(opened_day: int, severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


# ──────────────────────────────────────────────────────────────────────────────
# Database
# ──────────────────────────────────────────────────────────────────────────────
DB_PATH = os.environ.get("EXPOSURE_DB", "/data/exposure.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

_db_lock = threading.Lock()


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db() -> None:
    with _db_lock:
        conn = db()
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS teams (
                    team_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS deployments (
                    deployment_id TEXT PRIMARY KEY,
                    team_id TEXT NOT NULL,
                    criticality INTEGER NOT NULL,
                    windows TEXT NOT NULL,
                    FOREIGN KEY(team_id) REFERENCES teams(team_id)
                );
                CREATE TABLE IF NOT EXISTS releases (
                    package TEXT NOT NULL,
                    version TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    PRIMARY KEY (package, version)
                );
                CREATE TABLE IF NOT EXISTS advisories (
                    advisory_id TEXT PRIMARY KEY,
                    package TEXT NOT NULL,
                    ranges TEXT NOT NULL,
                    severity INTEGER NOT NULL,
                    likelihood INTEGER NOT NULL,
                    published_day INTEGER NOT NULL,
                    exploited_day INTEGER
                );
                CREATE TABLE IF NOT EXISTS scans (
                    deployment_id TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    seq INTEGER NOT NULL,
                    packages TEXT NOT NULL,
                    PRIMARY KEY (deployment_id, day, seq)
                );
                CREATE TABLE IF NOT EXISTS changes (
                    deployment_id TEXT NOT NULL,
                    day INTEGER NOT NULL,
                    criticality INTEGER,
                    windows TEXT,
                    PRIMARY KEY (deployment_id, day)
                );
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    caller TEXT NOT NULL,
                    key TEXT NOT NULL,
                    path TEXT NOT NULL,
                    body_hash TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    response TEXT NOT NULL,
                    PRIMARY KEY (caller, key)
                );
                CREATE TABLE IF NOT EXISTS plans (
                    day INTEGER PRIMARY KEY,
                    slots INTEGER NOT NULL,
                    upgrades TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    token TEXT PRIMARY KEY,
                    role TEXT,
                    team_id TEXT
                );
                CREATE TABLE IF NOT EXISTS token_history (
                    old_token TEXT PRIMARY KEY,
                    new_token TEXT NOT NULL
                );
            """)
            conn.commit()
        finally:
            conn.close()


def get_meta(key: str, default: str = "") -> str:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return row[0] if row else default
        finally:
            conn.close()


def set_meta(key: str, value: str) -> None:
    with _db_lock:
        conn = db()
        try:
            conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, value))
            conn.commit()
        finally:
            conn.close()


# ──────────────────────────────────────────────────────────────────────────────
# State helpers
# ──────────────────────────────────────────────────────────────────────────────
def highest_day() -> int:
    return int(get_meta("highest_day", "0"))


def set_highest_day(day: int) -> None:
    set_meta("highest_day", str(day))


def get_tokens() -> dict[str, tuple[str | None, str | None]]:
    """Returns {token: (role, team_id)}"""
    with _db_lock:
        conn = db()
        try:
            rows = conn.execute("SELECT token, role, team_id FROM tokens").fetchall()
            return {r[0]: (r[1], r[2]) for r in rows}
        finally:
            conn.close()


def get_token_role(token: str) -> tuple[str | None, str | None]:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute("SELECT role, team_id FROM tokens WHERE token=?", (token,)).fetchone()
            return (row[0], row[1]) if row else (None, None)
        finally:
            conn.close()


def add_token(token: str, role: str | None = None, team_id: str | None = None) -> None:
    with _db_lock:
        conn = db()
        try:
            conn.execute("INSERT INTO tokens(token,role,team_id) VALUES(?,?,?)", (token, role, team_id))
            conn.commit()
        finally:
            conn.close()


def replace_token(old: str, new: str, role: str | None = None, team_id: str | None = None) -> None:
    with _db_lock:
        conn = db()
        try:
            conn.execute("DELETE FROM tokens WHERE token=?", (old,))
            conn.execute("INSERT INTO tokens(token,role,team_id) VALUES(?,?,?)", (new, role, team_id))
            conn.execute("INSERT INTO token_history(old_token,new_token) VALUES(?,?)", (old, new))
            conn.commit()
        finally:
            conn.close()


def resolve_token(token: str) -> str:
    """Follow token history to current token."""
    with _db_lock:
        conn = db()
        try:
            while True:
                row = conn.execute("SELECT new_token FROM token_history WHERE old_token=?", (token,)).fetchone()
                if not row:
                    break
                token = row[0]
            return token
        finally:
            conn.close()


def check_idempotency(caller: str, key: str, path: str, body: dict) -> tuple[int, dict] | None:
    import hashlib
    body_hash = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    with _db_lock:
        conn = db()
        try:
            row = conn.execute(
                "SELECT status, response FROM idempotency_keys WHERE caller=? AND key=?",
                (caller, key)
            ).fetchone()
            if row:
                if row[1] != body_hash:
                    return (409, {"error": {"code": "idempotency_key_reuse", "message": "idempotency_key_reuse"}})
                return (row[0], json.loads(row[1]))
            return None
        finally:
            conn.close()


def save_idempotency(caller: str, key: str, path: str, body: dict, status: int, response: dict) -> None:
    import hashlib
    body_hash = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    with _db_lock:
        conn = db()
        try:
            conn.execute(
                "INSERT INTO idempotency_keys(caller,key,path,body_hash,status,response) VALUES(?,?,?,?,?,?)",
                (caller, key, path, body_hash, status, json.dumps(response))
            )
            conn.commit()
        finally:
            conn.close()


# ──────────────────────────────────────────────────────────────────────────────
# Core data access
# ──────────────────────────────────────────────────────────────────────────────
def get_team(team_id: str) -> dict | None:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute("SELECT team_id, token FROM teams WHERE team_id=?", (team_id,)).fetchone()
            return {"team_id": row[0], "token": row[1]} if row else None
        finally:
            conn.close()


def get_deployment(deployment_id: str) -> dict | None:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute(
                "SELECT deployment_id, team_id, criticality, windows FROM deployments WHERE deployment_id=?",
                (deployment_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "deployment_id": row[0],
                "team_id": row[1],
                "criticality": row[2],
                "windows": json.loads(row[3])
            }
        finally:
            conn.close()


def get_deployment_at(deployment_id: str, day: int) -> dict | None:
    """Get deployment with criticality/windows as of day, and latest scan packages."""
    dep = get_deployment(deployment_id)
    if not dep:
        return None
    with _db_lock:
        conn = db()
        try:
            # Get latest change on or before day
            row = conn.execute(
                "SELECT criticality, windows FROM changes WHERE deployment_id=? AND day<=? ORDER BY day DESC LIMIT 1",
                (deployment_id, day)
            ).fetchone()
            if row:
                crit = row[0] if row[0] is not None else dep["criticality"]
                wins = json.loads(row[1]) if row[1] else dep["windows"]
            else:
                crit, wins = dep["criticality"], dep["windows"]

            # Get latest scan on or before day
            row = conn.execute(
                "SELECT packages FROM scans WHERE deployment_id=? AND day<=? ORDER BY day DESC, seq DESC LIMIT 1",
                (deployment_id, day)
            ).fetchone()
            packages = json.loads(row[0]) if row else []
            last_scan_day = row[0] and day if row else None  # simplified

            return {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": crit,
                "windows": wins,
                "packages": [{"package": p, "version": v} for p, v in sorted(packages.items())],
                "last_scan_day": last_scan_day
            }
        finally:
            conn.close()


def get_latest_scan(deployment_id: str) -> tuple[dict, int] | tuple[None, None]:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute(
                "SELECT packages, day FROM scans WHERE deployment_id=? ORDER BY day DESC, seq DESC LIMIT 1",
                (deployment_id,)
            ).fetchone()
            if row:
                return json.loads(row[0]), row[1]
            return {}, None
        finally:
            conn.close()


def get_releases(package: str) -> list[str]:
    with _db_lock:
        conn = db()
        try:
            rows = conn.execute(
                "SELECT version FROM releases WHERE package=? ORDER BY version", (package,)
            ).fetchall()
            return [r[0] for r in rows]
        finally:
            conn.close()


def release_exists(package: str, version: str) -> bool:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute(
                "SELECT 1 FROM releases WHERE package=? AND version=?", (package, version)
            ).fetchone()
            return row is not None
        finally:
            conn.close()


def get_advisory(advisory_id: str) -> dict | None:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute(
                "SELECT advisory_id, package, ranges, severity, likelihood, published_day, exploited_day "
                "FROM advisories WHERE advisory_id=?", (advisory_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "advisory_id": row[0],
                "package": row[1],
                "ranges": json.loads(row[2]),
                "severity": row[3],
                "likelihood": row[4],
                "published_day": row[5],
                "exploited_day": row[6]
            }
        finally:
            conn.close()


def get_advisories_for_package(package: str) -> list[dict]:
    with _db_lock:
        conn = db()
        try:
            rows = conn.execute(
                "SELECT advisory_id, package, ranges, severity, likelihood, published_day, exploited_day "
                "FROM advisories WHERE package=?", (package,)
            ).fetchall()
            return [{
                "advisory_id": r[0], "package": r[1], "ranges": json.loads(r[2]),
                "severity": r[3], "likelihood": r[4], "published_day": r[5], "exploited_day": r[6]
            } for r in rows]
        finally:
            conn.close()


def get_all_advisories() -> list[dict]:
    with _db_lock:
        conn = db()
        try:
            rows = conn.execute(
                "SELECT advisory_id, package, ranges, severity, likelihood, published_day, exploited_day "
                "FROM advisories"
            ).fetchall()
            return [{
                "advisory_id": r[0], "package": r[1], "ranges": json.loads(r[2]),
                "severity": r[3], "likelihood": r[4], "published_day": r[5], "exploited_day": r[6]
            } for r in rows]
        finally:
            conn.close()


def get_plan(day: int) -> dict | None:
    with _db_lock:
        conn = db()
        try:
            row = conn.execute("SELECT slots, upgrades FROM plans WHERE day=?", (day,)).fetchone()
            if not row:
                return None
            return {"day": day, "slots": row[0], "upgrades": json.loads(row[1])}
        finally:
            conn.close()


# ──────────────────────────────────────────────────────────────────────────────
# Exposure computation
# ──────────────────────────────────────────────────────────────────────────────
def compute_exposures(deployment_id: str, day: int) -> list[dict]:
    """Compute open exposures for a deployment as of day."""
    dep = get_deployment_at(deployment_id, day)
    if not dep:
        return []
    packages = {p["package"]: p["version"] for p in dep["packages"]}
    exposures = []
    for pkg, ver in packages.items():
        for adv in get_advisories_for_package(pkg):
            if version_inside(ver, adv["ranges"][0].get("introduced"), adv["ranges"][0].get("fixed")):
                # Check all ranges
                inside_any = False
                for r in adv["ranges"]:
                    if version_inside(ver, r.get("introduced"), r.get("fixed")):
                        inside_any = True
                        break
                if inside_any:
                    opened = max(adv["published_day"], dep["last_scan_day"] or 0)
                    fix_by = fix_by_day(opened, adv["severity"])
                    exploited = adv["exploited_day"] is not None
                    overdue = day > fix_by
                    exposures.append({
                        "deployment_id": deployment_id,
                        "advisory_id": adv["advisory_id"],
                        "package": pkg,
                        "version": ver,
                        "opened_day": opened,
                        "fix_by": fix_by,
                        "exploited": exploited,
                        "overdue": overdue
                    })
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    return exposures


def compute_all_exposures(day: int) -> list[dict]:
    with _db_lock:
        conn = db()
        try:
            rows = conn.execute("SELECT deployment_id FROM deployments").fetchall()
            deps = [r[0] for r in rows]
        finally:
            conn.close()
    all_exp = []
    for d in deps:
        all_exp.extend(compute_exposures(d, day))
    return all_exp


# ──────────────────────────────────────────────────────────────────────────────
# Plan generation (starting policy from spec §14)
# ──────────────────────────────────────────────────────────────────────────────
def generate_plan(day: int, slots: int) -> list[dict]:
    """Generate plan using the starting policy from spec §14."""
    exposures = compute_all_exposures(day)
    # Filter: deployment window includes day, and some released version would close it
    candidates = []
    for exp in exposures:
        dep = get_deployment(exp["deployment_id"])
        if not dep:
            continue
        if day % 7 not in dep["windows"]:
            continue
        # Check if there's a released version newer than current that closes exposure
        adv = get_advisory(exp["advisory_id"])
        if not adv:
            continue
        releases = get_releases(exp["package"])
        current_ver = exp["version"]
        closing_versions = []
        for v in releases:
            if version_cmp(v, current_ver) > 0:
                # Check if v closes the exposure
                closes = True
                for r in adv["ranges"]:
                    if version_inside(v, r.get("introduced"), r.get("fixed")):
                        closes = False
                        break
                if closes:
                    closing_versions.append(v)
        if closing_versions:
            # Weight on this day
            crit = dep["criticality"]
            weight = crit * adv["severity"] * (EXPLOITED_FACTOR if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1) * (OVERDUE_FACTOR if day > exp["fix_by"] else 1)
            candidates.append((weight, exp["deployment_id"], exp["advisory_id"], exp["package"], closing_versions[0]))

    # Sort by weight desc, deployment_id asc, advisory_id asc
    candidates.sort(key=lambda x: (-x[0], x[1], x[2]))

    upgrades = []
    used = set()  # (deployment_id, package)
    for weight, dep_id, adv_id, pkg, ver in candidates:
        if len(upgrades) >= slots:
            break
        if (dep_id, pkg) in used:
            continue
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": ver})
        used.add((dep_id, pkg))
    return upgrades


# ──────────────────────────────────────────────────────────────────────────────
# HTTP Handler
# ──────────────────────────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, status: int, payload: dict | None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def fail(self, status: int, code: str) -> None:
        self.send_json(status, {"error": {"code": code, "message": code}})

    def read_body(self) -> dict | None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except ValueError:
            return None

    def get_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        return None

    def validate_idempotency_key(self) -> str | None:
        key = self.headers.get("Idempotency-Key", "")
        if not key or len(key) > 200:
            return None
        return key

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method: str):
        path = urlparse(self.path).path.rstrip("/") or "/"

        # Health - no auth
        if method == "GET" and path == "/health":
            return self.send_json(200, {"status": "ok"})

        # Test endpoints - no auth
        if method == "POST" and path == "/_test/reset":
            return self.handle_reset()
        if method == "GET" and path == "/_test/export":
            return self.handle_export()
        if method == "POST" and path == "/_test/import":
            return self.handle_import()

        # All other endpoints require auth
        token = self.get_token()
        if not token:
            return self.fail(401, "unauthenticated")
        token = resolve_token(token)
        role, team_id = get_token_role(token)
        if role is None and team_id is None:
            return self.fail(401, "unauthenticated")

        # Route to handlers
        if method == "POST" and path == "/releases":
            return self.handle_releases(role, token)
        if method == "POST" and path == "/advisories":
            return self.handle_advisories(role, token)
        if method == "POST" and path.startswith("/advisories/") and path.endswith("/exploited"):
            adv_id = path.split("/")[2]
            return self.handle_advisory_exploited(adv_id, role, token)
        if method == "GET" and path.startswith("/advisories/"):
            adv_id = path.split("/")[2]
            return self.handle_get_advisory(adv_id, role, token)
        if method == "POST" and path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            return self.handle_scan(dep_id, role, token)
        if method == "GET" and path.startswith("/deployments/"):
            dep_id = path.split("/")[2]
            return self.handle_get_deployment(dep_id, role, team_id, token)
        if method == "POST" and path.startswith("/deployments/") and path.endswith("/changes"):
            dep_id = path.split("/")[2]
            return self.handle_deployment_changes(dep_id, role, token)
        if method == "POST" and path == "/tokens":
            return self.handle_tokens(role, token)
        if method == "GET" and path == "/exposures":
            return self.handle_exposures(role, team_id, token)
        if method == "POST" and path == "/plans":
            return self.handle_plans(role, token)
        if method == "GET" and path == "/summary":
            return self.handle_summary(role, token)

        return self.fail(501, "not_implemented")

    # ──────────────────────────────────────────────────────────────────────────
    # Handlers
    # ──────────────────────────────────────────────────────────────────────────
    def handle_reset(self):
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        # Validate required fields
        required = ["teams", "deployments", "feed_token", "scanner_token", "ops_token"]
        for f in required:
            if f not in body:
                return self.fail(422, "validation_failed")
        # Check for extra fields
        allowed = set(required)
        if set(body.keys()) != allowed:
            return self.fail(422, "validation_failed")

        with _db_lock:
            conn = db()
            try:
                conn.executescript("""
                    DELETE FROM meta;
                    DELETE FROM teams;
                    DELETE FROM deployments;
                    DELETE FROM releases;
                    DELETE FROM advisories;
                    DELETE FROM scans;
                    DELETE FROM changes;
                    DELETE FROM idempotency_keys;
                    DELETE FROM plans;
                    DELETE FROM tokens;
                    DELETE FROM token_history;
                """)
                # Insert teams
                for t in body["teams"]:
                    if not ID_RE.fullmatch(t["team_id"]) or not isinstance(t["token"], str) or not t["token"]:
                        return self.fail(422, "validation_failed")
                    conn.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
                    conn.execute("INSERT INTO tokens(token,role,team_id) VALUES(?,?,?)", (t["token"], None, t["team_id"]))
                # Insert deployments
                for d in body["deployments"]:
                    if not ID_RE.fullmatch(d["deployment_id"]) or not ID_RE.fullmatch(d["team_id"]):
                        return self.fail(422, "validation_failed")
                    if not isinstance(d["criticality"], int) or not (1 <= d["criticality"] <= 5):
                        return self.fail(422, "validation_failed")
                    wins = d["windows"]
                    if not isinstance(wins, list) or not wins or len(set(wins)) != len(wins):
                        return self.fail(422, "validation_failed")
                    for w in wins:
                        if not isinstance(w, int) or not (0 <= w <= 6):
                            return self.fail(422, "validation_failed")
                    if not get_team(d["team_id"]):
                        return self.fail(404, "not_found")
                    conn.execute(
                        "INSERT INTO deployments(deployment_id,team_id,criticality,windows) VALUES(?,?,?,?)",
                        (d["deployment_id"], d["team_id"], d["criticality"], json.dumps(wins))
                    )
                # Insert tokens
                for role_name, token in [("feed", body["feed_token"]), ("scanner", body["scanner_token"]), ("ops", body["ops_token"])]:
                    if not isinstance(token, str) or not token:
                        return self.fail(422, "validation_failed")
                    conn.execute("INSERT INTO tokens(token,role,team_id) VALUES(?,?,?)", (token, role_name, None))
                set_meta("highest_day", "0")
                conn.commit()
            except sqlite3.IntegrityError:
                return self.fail(422, "validation_failed")
            finally:
                conn.close()
        return self.send_json(204, None)

    def handle_export(self):
        with _db_lock:
            conn = db()
            try:
                data = {
                    "meta": dict(conn.execute("SELECT key, value FROM meta").fetchall()),
                    "teams": [dict(zip(["team_id", "token"], r)) for r in conn.execute("SELECT team_id, token FROM teams").fetchall()],
                    "deployments": [dict(zip(["deployment_id", "team_id", "criticality", "windows"], r)) for r in conn.execute("SELECT deployment_id, team_id, criticality, windows FROM deployments").fetchall()],
                    "releases": [dict(zip(["package", "version", "day"], r)) for r in conn.execute("SELECT package, version, day FROM releases").fetchall()],
                    "advisories": [dict(zip(["advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"], r)) for r in conn.execute("SELECT advisory_id, package, ranges, severity, likelihood, published_day, exploited_day FROM advisories").fetchall()],
                    "scans": [dict(zip(["deployment_id", "day", "seq", "packages"], r)) for r in conn.execute("SELECT deployment_id, day, seq, packages FROM scans").fetchall()],
                    "changes": [dict(zip(["deployment_id", "day", "criticality", "windows"], r)) for r in conn.execute("SELECT deployment_id, day, criticality, windows FROM changes").fetchall()],
                    "idempotency_keys": [dict(zip(["caller", "key", "path", "body_hash", "status", "response"], r)) for r in conn.execute("SELECT caller, key, path, body_hash, status, response FROM idempotency_keys").fetchall()],
                    "plans": [dict(zip(["day", "slots", "upgrades"], r)) for r in conn.execute("SELECT day, slots, upgrades FROM plans").fetchall()],
                    "tokens": [dict(zip(["token", "role", "team_id"], r)) for r in conn.execute("SELECT token, role, team_id FROM tokens").fetchall()],
                    "token_history": [dict(zip(["old_token", "new_token"], r)) for r in conn.execute("SELECT old_token, new_token FROM token_history").fetchall()],
                }
                # Convert windows and ranges from JSON strings
                for d in data["deployments"]:
                    d["windows"] = json.loads(d["windows"])
                for a in data["advisories"]:
                    a["ranges"] = json.loads(a["ranges"])
                for s in data["scans"]:
                    s["packages"] = json.loads(s["packages"])
                for c in data["changes"]:
                    if c["windows"]:
                        c["windows"] = json.loads(c["windows"])
                for k in data["idempotency_keys"]:
                    k["response"] = json.loads(k["response"])
                for p in data["plans"]:
                    p["upgrades"] = json.loads(p["upgrades"])
            finally:
                conn.close()
        return self.send_json(200, data)

    def handle_import(self):
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        try:
            with _db_lock:
                conn = db()
                try:
                    conn.executescript("""
                        DELETE FROM meta;
                        DELETE FROM teams;
                        DELETE FROM deployments;
                        DELETE FROM releases;
                        DELETE FROM advisories;
                        DELETE FROM scans;
                        DELETE FROM changes;
                        DELETE FROM idempotency_keys;
                        DELETE FROM plans;
                        DELETE FROM tokens;
                        DELETE FROM token_history;
                    """)
                    for row in body.get("meta", []):
                        conn.execute("INSERT INTO meta(key,value) VALUES(?,?)", (row["key"], row["value"]))
                    for row in body.get("teams", []):
                        conn.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (row["team_id"], row["token"]))
                    for row in body.get("deployments", []):
                        conn.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows) VALUES(?,?,?,?)",
                                     (row["deployment_id"], row["team_id"], row["criticality"], json.dumps(row["windows"])))
                    for row in body.get("releases", []):
                        conn.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)", (row["package"], row["version"], row["day"]))
                    for row in body.get("advisories", []):
                        conn.execute("INSERT INTO advisories(advisory_id,package,ranges,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                                     (row["advisory_id"], row["package"], json.dumps(row["ranges"]), row["severity"], row["likelihood"], row["published_day"], row["exploited_day"]))
                    for row in body.get("scans", []):
                        conn.execute("INSERT INTO scans(deployment_id,day,seq,packages) VALUES(?,?,?,?)",
                                     (row["deployment_id"], row["day"], row["seq"], json.dumps(row["packages"])))
                    for row in body.get("changes", []):
                        conn.execute("INSERT INTO changes(deployment_id,day,criticality,windows) VALUES(?,?,?,?)",
                                     (row["deployment_id"], row["day"], row["criticality"], json.dumps(row["windows"]) if row["windows"] else None))
                    for row in body.get("idempotency_keys", []):
                        conn.execute("INSERT INTO idempotency_keys(caller,key,path,body_hash,status,response) VALUES(?,?,?,?,?,?)",
                                     (row["caller"], row["key"], row["path"], row["body_hash"], row["status"], json.dumps(row["response"])))
                    for row in body.get("plans", []):
                        conn.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)", (row["day"], row["slots"], json.dumps(row["upgrades"])))
                    for row in body.get("tokens", []):
                        conn.execute("INSERT INTO tokens(token,role,team_id) VALUES(?,?,?)", (row["token"], row["role"], row["team_id"]))
                    for row in body.get("token_history", []):
                        conn.execute("INSERT INTO token_history(old_token,new_token) VALUES(?,?)", (row["old_token"], row["new_token"]))
                    conn.commit()
                except Exception:
                    return self.fail(422, "validation_failed")
                finally:
                    conn.close()
        except Exception:
            return self.fail(422, "validation_failed")
        return self.send_json(204, None)

    def handle_releases(self, role: str | None, token: str):
        if role != "feed":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        # Validate body
        required = ["package", "version", "day"]
        if set(body.keys()) != set(required):
            return self.fail(422, "validation_failed")
        pkg, ver, day = body["package"], body["version"], body["day"]
        if not NAME_RE.fullmatch(pkg):
            return self.fail(422, "validation_failed")
        try:
            parse_version(ver)
        except ValueError:
            return self.fail(422, "validation_failed")
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        # Idempotency
        cached = check_idempotency("feed", key, "/releases", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("feed", key, "/releases", body, 409, resp)
            return self.send_json(409, resp)
        # Check duplicate
        if release_exists(pkg, ver):
            resp = {"error": {"code": "already_released", "message": "already_released"}}
            save_idempotency("feed", key, "/releases", body, 409, resp)
            return self.send_json(409, resp)
        # Insert
        with _db_lock:
            conn = db()
            try:
                conn.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)", (pkg, ver, day))
                conn.commit()
            finally:
                conn.close()
        set_highest_day(max(highest_day(), day))
        resp = {"release": {"package": pkg, "version": ver, "day": day}}
        save_idempotency("feed", key, "/releases", body, 201, resp)
        return self.send_json(201, resp)

    def handle_advisories(self, role: str | None, token: str):
        if role != "feed":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        required = ["advisory_id", "package", "ranges", "severity", "likelihood", "day"]
        if set(body.keys()) != set(required):
            return self.fail(422, "validation_failed")
        adv_id, pkg = body["advisory_id"], body["package"]
        ranges, severity, likelihood, day = body["ranges"], body["severity"], body["likelihood"], body["day"]
        if not ID_RE.fullmatch(adv_id) or not NAME_RE.fullmatch(pkg):
            return self.fail(422, "validation_failed")
        if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
            return self.fail(422, "validation_failed")
        for r in ranges:
            if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
                return self.fail(422, "validation_failed")
            intro, fixed = r.get("introduced"), r.get("fixed")
            if intro is not None:
                try:
                    parse_version(intro)
                except ValueError:
                    return self.fail(422, "validation_failed")
            if fixed is not None:
                try:
                    parse_version(fixed)
                except ValueError:
                    return self.fail(422, "validation_failed")
            if intro is not None and fixed is not None:
                if version_cmp(intro, fixed) >= 0:
                    return self.fail(422, "validation_failed")
        if not isinstance(severity, int) or not (0 <= severity <= 100):
            return self.fail(422, "validation_failed")
        if not isinstance(likelihood, int) or not (0 <= likelihood <= 1000):
            return self.fail(422, "validation_failed")
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        # Idempotency
        cached = check_idempotency("feed", key, "/advisories", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("feed", key, "/advisories", body, 409, resp)
            return self.send_json(409, resp)
        # Check duplicate
        with _db_lock:
            conn = db()
            try:
                row = conn.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (adv_id,)).fetchone()
                if row:
                    resp = {"error": {"code": "already_exists", "message": "already_exists"}}
                    save_idempotency("feed", key, "/advisories", body, 409, resp)
                    return self.send_json(409, resp)
                conn.execute(
                    "INSERT INTO advisories(advisory_id,package,ranges,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                    (adv_id, pkg, json.dumps(ranges), severity, likelihood, day, None)
                )
                conn.commit()
            finally:
                conn.close()
        set_highest_day(max(highest_day(), day))
        resp = {"advisory": {"advisory_id": adv_id, "package": pkg, "ranges": ranges,
                             "severity": severity, "likelihood": likelihood,
                             "published_day": day, "exploited_day": None}}
        save_idempotency("feed", key, "/advisories", body, 201, resp)
        return self.send_json(201, resp)

    def handle_advisory_exploited(self, adv_id: str, role: str | None, token: str):
        if role != "feed":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None or set(body.keys()) != {"day"}:
            return self.fail(422, "validation_failed")
        day = body["day"]
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        # Idempotency
        cached = check_idempotency("feed", key, f"/advisories/{adv_id}/exploited", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("feed", key, f"/advisories/{adv_id}/exploited", body, 409, resp)
            return self.send_json(409, resp)
        # Update
        with _db_lock:
            conn = db()
            try:
                row = conn.execute("SELECT exploited_day FROM advisories WHERE advisory_id=?", (adv_id,)).fetchone()
                if not row:
                    resp = {"error": {"code": "not_found", "message": "not_found"}}
                    save_idempotency("feed", key, f"/advisories/{adv_id}/exploited", body, 404, resp)
                    return self.send_json(404, resp)
                if row[0] is not None:
                    resp = {"error": {"code": "already_exploited", "message": "already_exploited"}}
                    save_idempotency("feed", key, f"/advisories/{adv_id}/exploited", body, 409, resp)
                    return self.send_json(409, resp)
                conn.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (day, adv_id))
                conn.commit()
                # Fetch updated
                row = conn.execute(
                    "SELECT advisory_id, package, ranges, severity, likelihood, published_day, exploited_day "
                    "FROM advisories WHERE advisory_id=?", (adv_id,)
                ).fetchone()
                adv = {
                    "advisory_id": row[0], "package": row[1], "ranges": json.loads(row[2]),
                    "severity": row[3], "likelihood": row[4], "published_day": row[5], "exploited_day": row[6]
                }
            finally:
                conn.close()
        set_highest_day(max(highest_day(), day))
        resp = {"advisory": adv}
        save_idempotency("feed", key, f"/advisories/{adv_id}/exploited", body, 200, resp)
        return self.send_json(200, resp)

    def handle_get_advisory(self, adv_id: str, role: str | None, token: str):
        if role != "ops":
            return self.fail(403, "forbidden")
        adv = get_advisory(adv_id)
        if not adv:
            return self.fail(404, "not_found")
        return self.send_json(200, {"advisory": {
            "advisory_id": adv["advisory_id"], "package": adv["package"], "ranges": adv["ranges"],
            "severity": adv["severity"], "likelihood": adv["likelihood"],
            "published_day": adv["published_day"], "exploited_day": adv["exploited_day"]
        }})

    def handle_scan(self, dep_id: str, role: str | None, token: str):
        if role != "scanner":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        required = ["day", "packages"]
        if set(body.keys()) != set(required):
            return self.fail(422, "validation_failed")
        day, packages = body["day"], body["packages"]
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        if not isinstance(packages, list):
            return self.fail(422, "validation_failed")
        seen = set()
        for p in packages:
            if not isinstance(p, dict) or set(p.keys()) != {"package", "version"}:
                return self.fail(422, "validation_failed")
            pkg, ver = p["package"], p["version"]
            if not NAME_RE.fullmatch(pkg):
                return self.fail(422, "validation_failed")
            try:
                parse_version(ver)
            except ValueError:
                return self.fail(422, "validation_failed")
            if pkg in seen:
                return self.fail(422, "validation_failed")
            seen.add(pkg)
            if not release_exists(pkg, ver):
                resp = {"error": {"code": "unknown_release", "message": "unknown_release"}}
                save_idempotency("scanner", key, f"/deployments/{dep_id}/scans", body, 409, resp)
                return self.send_json(409, resp)
        # Idempotency
        cached = check_idempotency("scanner", key, f"/deployments/{dep_id}/scans", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("scanner", key, f"/deployments/{dep_id}/scans", body, 409, resp)
            return self.send_json(409, resp)
        # Check deployment exists
        dep = get_deployment(dep_id)
        if not dep:
            resp = {"error": {"code": "not_found", "message": "not_found"}}
            save_idempotency("scanner", key, f"/deployments/{dep_id}/scans", body, 404, resp)
            return self.send_json(404, resp)
        # Insert scan
        with _db_lock:
            conn = db()
            try:
                seq = conn.execute(
                    "SELECT COALESCE(MAX(seq), -1) + 1 FROM scans WHERE deployment_id=? AND day=?",
                    (dep_id, day)
                ).fetchone()[0]
                conn.execute(
                    "INSERT INTO scans(deployment_id,day,seq,packages) VALUES(?,?,?,?)",
                    (dep_id, day, seq, json.dumps({p["package"]: p["version"] for p in packages}))
                )
                conn.commit()
            finally:
                conn.close()
        set_highest_day(max(highest_day(), day))
        # Return deployment at this day
        dep_at = get_deployment_at(dep_id, day)
        resp = {"deployment": dep_at}
        save_idempotency("scanner", key, f"/deployments/{dep_id}/scans", body, 200, resp)
        return self.send_json(200, resp)

    def handle_get_deployment(self, dep_id: str, role: str | None, team_id: str | None, token: str):
        dep = get_deployment(dep_id)
        if not dep:
            return self.fail(404, "not_found")
        if role is None and team_id is not None:
            # Team caller
            if dep["team_id"] != team_id:
                return self.fail(404, "not_found")
        elif role != "ops":
            return self.fail(403, "forbidden")
        # Return latest state
        dep_at = get_deployment_at(dep_id, highest_day())
        return self.send_json(200, {"deployment": dep_at})

    def handle_deployment_changes(self, dep_id: str, role: str | None, token: str):
        if role != "ops":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        required = ["day"]
        if "day" not in body:
            return self.fail(422, "validation_failed")
        day = body["day"]
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        # Must have at least one of criticality, windows
        has_crit = "criticality" in body
        has_wins = "windows" in body
        if not has_crit and not has_wins:
            return self.fail(422, "validation_failed")
        # No extra fields
        allowed = {"day", "criticality", "windows"}
        if set(body.keys()) - allowed:
            return self.fail(422, "validation_failed")
        if has_crit:
            crit = body["criticality"]
            if not isinstance(crit, int) or not (1 <= crit <= 5):
                return self.fail(422, "validation_failed")
        if has_wins:
            wins = body["windows"]
            if not isinstance(wins, list) or not wins or len(set(wins)) != len(wins):
                return self.fail(422, "validation_failed")
            for w in wins:
                if not isinstance(w, int) or not (0 <= w <= 6):
                    return self.fail(422, "validation_failed")
        # Idempotency
        cached = check_idempotency("ops", key, f"/deployments/{dep_id}/changes", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("ops", key, f"/deployments/{dep_id}/changes", body, 409, resp)
            return self.send_json(409, resp)
        # Check deployment exists
        dep = get_deployment(dep_id)
        if not dep:
            resp = {"error": {"code": "not_found", "message": "not_found"}}
            save_idempotency("ops", key, f"/deployments/{dep_id}/changes", body, 404, resp)
            return self.send_json(404, resp)
        # Apply change
        with _db_lock:
            conn = db()
            try:
                new_crit = body.get("criticality")
                new_wins = json.dumps(body["windows"]) if has_wins else None
                conn.execute(
                    "INSERT OR REPLACE INTO changes(deployment_id,day,criticality,windows) VALUES(?,?,?,?)",
                    (dep_id, day, new_crit, new_wins)
                )
                # Update deployments table for current values
                if has_crit:
                    conn.execute("UPDATE deployments SET criticality=? WHERE deployment_id=?", (new_crit, dep_id))
                if has_wins:
                    conn.execute("UPDATE deployments SET windows=? WHERE deployment_id=?", (new_wins, dep_id))
                conn.commit()
            finally:
                conn.close()
        set_highest_day(max(highest_day(), day))
        dep_at = get_deployment_at(dep_id, highest_day())
        resp = {"deployment": dep_at}
        save_idempotency("ops", key, f"/deployments/{dep_id}/changes", body, 200, resp)
        return self.send_json(200, resp)

    def handle_tokens(self, role: str | None, token: str):
        if role != "ops":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        required = ["token", "day"]
        if not all(f in body for f in required):
            return self.fail(422, "validation_failed")
        new_token, day = body["token"], body["day"]
        if not isinstance(new_token, str) or not new_token:
            return self.fail(422, "validation_failed")
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        # Exactly one of role, feed, scanner, team_id
        role_fields = [f for f in ("role", "feed", "scanner", "team_id") if f in body]
        if len(role_fields) != 1:
            return self.fail(422, "validation_failed")
        # No extra fields
        allowed = {"token", "day", "role", "feed", "scanner", "team_id"}
        if set(body.keys()) - allowed:
            return self.fail(422, "validation_failed")
        # Idempotency
        cached = check_idempotency("ops", key, "/tokens", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("ops", key, "/tokens", body, 409, resp)
            return self.send_json(409, resp)
        # Check token not taken
        with _db_lock:
            conn = db()
            try:
                row = conn.execute("SELECT 1 FROM tokens WHERE token=?", (new_token,)).fetchone()
                if row:
                    resp = {"error": {"code": "token_taken", "message": "token_taken"}}
                    save_idempotency("ops", key, "/tokens", body, 409, resp)
                    return self.send_json(409, resp)
                row = conn.execute("SELECT 1 FROM token_history WHERE old_token=?", (new_token,)).fetchone()
                if row:
                    resp = {"error": {"code": "token_taken", "message": "token_taken"}}
                    save_idempotency("ops", key, "/tokens", body, 409, resp)
                    return self.send_json(409, resp)
            finally:
                conn.close()
        # Determine target
        target_role = None
        target_team = None
        if "role" in body:
            target_role = body["role"]
            if target_role not in ("feed", "scanner"):
                return self.fail(422, "validation_failed")
        elif "feed" in body:
            target_role = "feed"
        elif "scanner" in body:
            target_role = "scanner"
        else:
            target_team = body["team_id"]
            if not ID_RE.fullmatch(target_team):
                return self.fail(422, "validation_failed")
            if not get_team(target_team):
                resp = {"error": {"code": "not_found", "message": "not_found"}}
                save_idempotency("ops", key, "/tokens", body, 404, resp)
                return self.send_json(404, resp)
        # Find old token
        old_token = None
        if target_role:
            with _db_lock:
                conn = db()
                try:
                    row = conn.execute("SELECT token FROM tokens WHERE role=?", (target_role,)).fetchone()
                    if row:
                        old_token = row[0]
                finally:
                    conn.close()
        else:
            with _db_lock:
                conn = db()
                try:
                    row = conn.execute("SELECT token FROM tokens WHERE team_id=?", (target_team,)).fetchone()
                    if row:
                        old_token = row[0]
                finally:
                    conn.close()
        if not old_token:
            resp = {"error": {"code": "not_found", "message": "not_found"}}
            save_idempotency("ops", key, "/tokens", body, 404, resp)
            return self.send_json(404, resp)
        # Replace
        replace_token(old_token, new_token, target_role, target_team)
        set_highest_day(max(highest_day(), day))
        resp = {"token": {"team_id": target_team, "day": day} if target_team else {"role": target_role, "day": day}}
        save_idempotency("ops", key, "/tokens", body, 200, resp)
        return self.send_json(200, resp)

    def handle_exposures(self, role: str | None, team_id: str | None, token: str):
        if role not in ("ops", None) or (role is None and team_id is None):
            return self.fail(403, "forbidden")
        # Parse query params
        query = parse_qs(urlparse(self.path).query)
        dep_filter = query.get("deployment_id", [None])[0]
        limit = query.get("limit", ["100"])[0]
        after = query.get("after", [None])[0]
        try:
            limit = int(limit)
        except ValueError:
            return self.fail(422, "validation_failed")
        if not (1 <= limit <= 500):
            return self.fail(422, "validation_failed")
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2:
                return self.fail(422, "validation_failed")
        # If team, filter to their deployments
        if role is None:
            if dep_filter:
                dep = get_deployment(dep_filter)
                if not dep or dep["team_id"] != team_id:
                    return self.fail(404, "not_found")
        day = highest_day()
        all_exp = compute_all_exposures(day)
        # Filter
        if role is None:
            all_exp = [e for e in all_exp if get_deployment(e["deployment_id"])["team_id"] == team_id]
        if dep_filter:
            all_exp = [e for e in all_exp if e["deployment_id"] == dep_filter]
        # After cursor
        if after:
            after_dep, after_adv = after.split("/")
            filtered = []
            for e in all_exp:
                if e["deployment_id"] > after_dep or (e["deployment_id"] == after_dep and e["advisory_id"] > after_adv):
                    filtered.append(e)
            all_exp = filtered
        has_more = len(all_exp) > limit
        return self.send_json(200, {"exposures": all_exp[:limit], "has_more": has_more})

    def handle_plans(self, role: str | None, token: str):
        if role != "ops":
            return self.fail(403, "forbidden")
        key = self.validate_idempotency_key()
        if not key:
            return self.fail(422, "validation_failed")
        body = self.read_body()
        if body is None:
            return self.fail(422, "validation_failed")
        required = ["day", "slots"]
        if set(body.keys()) != set(required):
            return self.fail(422, "validation_failed")
        day, slots = body["day"], body["slots"]
        if not isinstance(day, int) or day < 0:
            return self.fail(422, "validation_failed")
        if not isinstance(slots, int) or not (0 <= slots <= 1000):
            return self.fail(422, "validation_failed")
        # Idempotency
        cached = check_idempotency("ops", key, "/plans", body)
        if cached:
            return self.send_json(cached[0], cached[1])
        # Stale time
        if day < highest_day():
            resp = {"error": {"code": "stale_time", "message": "stale_time"}}
            save_idempotency("ops", key, "/plans", body, 409, resp)
            return self.send_json(409, resp)
        # Check if plan already exists
        existing = get_plan(day)
        if existing:
            resp = {"error": {"code": "already_planned", "message": "already_planned"}}
            save_idempotency("ops", key, "/plans", body, 409, resp)
            return self.send_json(409, resp)
        # Generate plan
        upgrades = generate_plan(day, slots)
        # Save plan
        with _db_lock:
            conn = db()
            try:
                conn.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)", (day, slots, json.dumps(upgrades)))
                conn.commit()
            finally:
                conn.close()
        set_highest_day(max(highest_day(), day))
        resp = {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}
        save_idempotency("ops", key, "/plans", body, 201, resp)
        return self.send_json(201, resp)

    def handle_summary(self, role: str | None, token: str):
        if role != "ops":
            return self.fail(403, "forbidden")
        day = highest_day()
        exposures = compute_all_exposures(day)
        open_count = len(exposures)
        overdue = sum(1 for e in exposures if e["overdue"])
        exploited_open = sum(1 for e in exposures if e["exploited"])
        risk = 0
        for e in exposures:
            adv = get_advisory(e["advisory_id"])
            dep = get_deployment(e["deployment_id"])
            if adv and dep:
                crit = dep["criticality"]
                exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
                late = day > e["fix_by"]
                risk += crit * adv["severity"] * (EXPLOITED_FACTOR if exploited else 1) * (OVERDUE_FACTOR if late else 1)
        return self.send_json(200, {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk
        })


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    init_db()
    port = int(os.environ.get("PORT", "8080"))
    print(f"Exposure service listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()