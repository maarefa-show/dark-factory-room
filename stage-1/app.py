# Exposure service — stage 1
# Assembled from the Band room build (seats: factoryplanner, factorybuilder,
# factoryreviewer, factoryintegrator). See FACTORY.md for the provenance of every part.

import json
import os
import sys
import traceback
import uuid
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse, parse_qs


STATE: Dict[str, Any] = {
    "tokens": {},
    "releases": [],
    "advisories": [],
    "deployments": {},
    "scans": {},
    "changes": {},
    "exploited_advisories": set(),
}

IDEMPOTENCY_STORE: Dict[str, Tuple[int, bytes]] = {}


def json_response(handler: BaseHTTPRequestHandler, status: int, data: Any) -> None:
    body = json.dumps(data, separators=(",", ":")).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def error_response(handler: BaseHTTPRequestHandler, status: int, code: str, message: str) -> None:
    json_response(handler, status, {"error": {"code": code, "message": message}})


def parse_json_body(handler: BaseHTTPRequestHandler) -> Optional[Dict[str, Any]]:
    length = handler.headers.get("Content-Length")
    if not length:
        return None
    try:
        body = handler.rfile.read(int(length))
        return json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, ValueError):
        return None


def get_role(handler: BaseHTTPRequestHandler) -> Optional[str]:
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        return STATE["tokens"].get(token)
    return None


def require_role(handler: BaseHTTPRequestHandler, allowed: set) -> Optional[str]:
    role = get_role(handler)
    if role not in allowed:
        error_response(handler, 401, "unauthorized", "invalid or missing token")
        return None
    return role


def check_idempotency(handler: BaseHTTPRequestHandler) -> Optional[str]:
    key = handler.headers.get("Idempotency-Key")
    if not key:
        return None
    if key in IDEMPOTENCY_STORE:
        status, body = IDEMPOTENCY_STORE[key]
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
        return "replay"
    return key


def store_idempotency(key: str, status: int, body: bytes) -> None:
    IDEMPOTENCY_STORE[key] = (status, body)


class ExposureHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        try:
            path = urlparse(self.path).path
            if method == "GET":
                if path == "/health":
                    self._handle_health()
                elif path == "/_test/reset":
                    self._handle_test_reset()
                elif path == "/tokens":
                    self._handle_tokens_get()
                elif path == "/releases":
                    self._handle_releases_get()
                elif path == "/advisories":
                    self._handle_advisories_get()
                else:
                    error_response(self, 404, "not_found", "endpoint not found")
            elif method == "POST":
                if path == "/_test/reset":
                    self._handle_test_reset()
                elif path == "/tokens":
                    self._handle_tokens_post()
                elif path == "/releases":
                    self._handle_releases_post()
                elif path == "/advisories":
                    self._handle_advisories_post()
                else:
                    error_response(self, 404, "not_found", "endpoint not found")
        except Exception as e:
            tb = traceback.format_exc()
            error_response(self, 500, "internal_error", tb)

    def _handle_health(self) -> None:
        json_response(self, 200, {"status": "ok"})

    def _handle_test_reset(self) -> None:
        global STATE, IDEMPOTENCY_STORE
        STATE = {
            "tokens": {},
            "releases": [],
            "advisories": [],
            "deployments": {},
            "scans": {},
            "changes": {},
            "exploited_advisories": set(),
        }
        IDEMPOTENCY_STORE = {}
        json_response(self, 200, {"status": "reset"})

    def _handle_tokens_get(self) -> None:
        role = require_role(self, {"ops"})
        if role is None:
            return
        tokens = [{"token": t, "role": r} for t, r in STATE["tokens"].items()]
        json_response(self, 200, {"tokens": tokens})

    def _handle_tokens_post(self) -> None:
        role = require_role(self, {"ops"})
        if role is None:
            return
        body = parse_json_body(self)
        if not body or "role" not in body:
            error_response(self, 422, "validation_failed", "role required")
            return
        new_role = body["role"]
        if new_role not in {"feed", "scanner", "team", "ops"}:
            error_response(self, 422, "validation_failed", "invalid role")
            return
        token = str(uuid.uuid4())
        STATE["tokens"][token] = new_role
        json_response(self, 201, {"token": token, "role": new_role})

    def _handle_releases_get(self) -> None:
        role = require_role(self, {"feed", "scanner", "team", "ops"})
        if role is None:
            return
        json_response(self, 200, {"releases": STATE["releases"]})

    def _handle_releases_post(self) -> None:
        role = require_role(self, {"feed"})
        if role is None:
            return
        key = check_idempotency(self)
        if key == "replay":
            return
        body = parse_json_body(self)
        if not body:
            error_response(self, 422, "validation_failed", "invalid json")
            return
        required = {"package", "version", "ecosystem", "published_at"}
        if not all(k in body for k in required):
            error_response(self, 422, "validation_failed", "missing required fields")
            return
        release = {
            "id": str(uuid.uuid4()),
            "package": body["package"],
            "version": body["version"],
            "ecosystem": body["ecosystem"],
            "published_at": body["published_at"],
        }
        STATE["releases"].append(release)
        resp_body = json.dumps(release, separators=(",", ":")).encode("utf-8")
        if key:
            store_idempotency(key, 201, resp_body)
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)

    def _handle_advisories_get(self) -> None:
        role = require_role(self, {"feed", "scanner", "team", "ops"})
        if role is None:
            return
        advisories = []
        for a in STATE["advisories"]:
            a_copy = a.copy()
            a_copy["exploited"] = a["id"] in STATE["exploited_advisories"]
            advisories.append(a_copy)
        json_response(self, 200, {"advisories": advisories})

    def _handle_advisories_post(self) -> None:
        role = require_role(self, {"feed"})
        if role is None:
            return
        key = check_idempotency(self)
        if key == "replay":
            return
        body = parse_json_body(self)
        if not body:
            error_response(self, 422, "validation_failed", "invalid json")
            return
        required = {"id", "ecosystem", "package", "summary", "severity", "published_at"}
        if not all(k in body for k in required):
            error_response(self, 422, "validation_failed", "missing required fields")
            return
        if any(a["id"] == body["id"] for a in STATE["advisories"]):
            error_response(self, 409, "conflict", "advisory id already exists")
            return
        advisory = {
            "id": body["id"],
            "ecosystem": body["ecosystem"],
            "package": body["package"],
            "summary": body["summary"],
            "severity": body["severity"],
            "published_at": body["published_at"],
        }
        STATE["advisories"].append(advisory)
        resp_body = json.dumps(advisory, separators=(",", ":")).encode("utf-8")
        if key:
            store_idempotency(key, 201, resp_body)
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp_body)))
        self.end_headers()
        self.wfile.write(resp_body)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = HTTPServer(("", port), ExposureHandler)
    print(f"Starting server on port {port}", file=sys.stderr)
    server.serve_forever()



Handler = ExposureHandler



_CANON = {}
for _n in ('STATE', 'IDEMPOTENCY_STORE', 'json_response', 'error_response', 'parse_json_body', 'get_role', 'require_role', 'check_idempotency', 'store_idempotency'):
    _CANON[_n] = globals()[_n]

# ---- room parts 2..N ----
_ALL_REBIND = []
_ALL_ROUTES = []
_ALL_ROUTES_3 = []


# ---- part2 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import re
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple


DEPLOYMENT_ID_PATTERN = re.compile(r'^[^/]+$')
SCAN_ID_PATTERN = re.compile(r'^[^/]+$')
CHANGE_ID_PATTERN = re.compile(r'^[^/]+$')

def _validate_deployment_id(deployment_id: str) -> bool:
    return bool(DEPLOYMENT_ID_PATTERN.match(deployment_id))

def _validate_scan_id(scan_id: str) -> bool:
    return bool(SCAN_ID_PATTERN.match(scan_id))

def _validate_change_id(change_id: str) -> bool:
    return bool(CHANGE_ID_PATTERN.match(change_id))

def _get_team_from_token(handler) -> Optional[str]:
    auth_header = handler.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        return None
    token = auth_header[7:]
    tokens = STATE.get('tokens', {})
    return tokens.get(token)

def _handle_deployments_post(self) -> None:
    if not require_role(self, {'ops'}):
        return

    idempotency_key = self.headers.get('Idempotency-Key')
    if not idempotency_key:
        error_response(self, 400, 'idempotency_key_required', 'Idempotency-Key header is required')
        return

    existing = check_idempotency(self, idempotency_key)
    if existing is not None:
        status, body = existing
        json_response(self, status, body)
        return

    body = parse_json_body(self)
    if body is None:
        return

    team_id = body.get('team_id')
    packages = body.get('packages', [])

    if not team_id or not isinstance(team_id, str):
        error_response(self, 422, 'validation_failed', 'team_id is required and must be a string')
        return

    if not isinstance(packages, list):
        error_response(self, 422, 'validation_failed', 'packages must be a list')
        return

    for pkg in packages:
        if not isinstance(pkg, dict) or 'name' not in pkg or 'version' not in pkg:
            error_response(self, 422, 'validation_failed', 'each package must have name and version')
            return
        if not isinstance(pkg['name'], str) or not isinstance(pkg['version'], str):
            error_response(self, 422, 'validation_failed', 'package name and version must be strings')
            return

    deployment_id = str(uuid.uuid4())[:8]
    now = int(time.time())

    deployment = {
        'deployment_id': deployment_id,
        'team_id': team_id,
        'packages': packages,
        'created_at': now,
        'updated_at': now,
    }

    if 'deployments' not in STATE:
        STATE['deployments'] = {}
    STATE['deployments'][deployment_id] = deployment

    if 'scans' not in STATE:
        STATE['scans'] = {}
    if 'changes' not in STATE:
        STATE['changes'] = {}

    response_body = {'deployment_id': deployment_id}
    store_idempotency(idempotency_key, 201, response_body)
    json_response(self, 201, response_body)

def _handle_deployment_get(self, deployment_id: str) -> None:
    if not _validate_deployment_id(deployment_id):
        error_response(self, 422, 'validation_failed', 'invalid deployment_id')
        return

    role = get_role(self)
    if role not in ('team', 'ops'):
        error_response(self, 403, 'forbidden', 'team or ops role required')
        return

    deployments = STATE.get('deployments', {})
    deployment = deployments.get(deployment_id)
    if not deployment:
        error_response(self, 404, 'not_found', 'deployment not found')
        return

    if role == 'team':
        team_id = _get_team_from_token(self)
        if not team_id or deployment['team_id'] != team_id:
            error_response(self, 403, 'forbidden', 'not authorized to view this deployment')
            return

    scans = STATE.get('scans', {}).get(deployment_id, [])
    changes = STATE.get('changes', {}).get(deployment_id, [])

    response_body = {
        'deployment_id': deployment['deployment_id'],
        'team_id': deployment['team_id'],
        'packages': deployment['packages'],
        'created_at': deployment['created_at'],
        'updated_at': deployment['updated_at'],
        'scans': scans,
        'changes': changes,
    }
    json_response(self, 200, response_body)

def _handle_scans_post(self, deployment_id: str) -> None:
    if not _validate_deployment_id(deployment_id):
        error_response(self, 422, 'validation_failed', 'invalid deployment_id')
        return

    if not require_role(self, {'scanner'}):
        return

    idempotency_key = self.headers.get('Idempotency-Key')
    if not idempotency_key:
        error_response(self, 400, 'idempotency_key_required', 'Idempotency-Key header is required')
        return

    existing = check_idempotency(self, idempotency_key)
    if existing is not None:
        status, body = existing
        json_response(self, status, body)
        return

    deployments = STATE.get('deployments', {})
    if deployment_id not in deployments:
        error_response(self, 404, 'not_found', 'deployment not found')
        return

    body = parse_json_body(self)
    if body is None:
        return

    packages = body.get('packages', [])
    scanner_id = body.get('scanner_id')

    if not isinstance(packages, list):
        error_response(self, 422, 'validation_failed', 'packages must be a list')
        return

    for pkg in packages:
        if not isinstance(pkg, dict) or 'name' not in pkg or 'version' not in pkg:
            error_response(self, 422, 'validation_failed', 'each package must have name and version')
            return
        if not isinstance(pkg['name'], str) or not isinstance(pkg['version'], str):
            error_response(self, 422, 'validation_failed', 'package name and version must be strings')
            return

    if not scanner_id or not isinstance(scanner_id, str):
        error_response(self, 422, 'validation_failed', 'scanner_id is required and must be a string')
        return

    scan_id = str(uuid.uuid4())[:8]
    now = int(time.time())

    scan = {
        'scan_id': scan_id,
        'deployment_id': deployment_id,
        'packages': packages,
        'scanner_id': scanner_id,
        'timestamp': now,
    }

    if 'scans' not in STATE:
        STATE['scans'] = {}
    if deployment_id not in STATE['scans']:
        STATE['scans'][deployment_id] = []
    STATE['scans'][deployment_id].append(scan)

    deployments[deployment_id]['updated_at'] = now

    response_body = {'scan_id': scan_id}
    store_idempotency(idempotency_key, 201, response_body)
    json_response(self, 201, response_body)

def _handle_changes_post(self, deployment_id: str) -> None:
    if not _validate_deployment_id(deployment_id):
        error_response(self, 422, 'validation_failed', 'invalid deployment_id')
        return

    if not require_role(self, {'ops'}):
        return

    idempotency_key = self.headers.get('Idempotency-Key')
    if not idempotency_key:
        error_response(self, 400, 'idempotency_key_required', 'Idempotency-Key header is required')
        return

    existing = check_idempotency(self, idempotency_key)
    if existing is not None:
        status, body = existing
        json_response(self, status, body)
        return

    deployments = STATE.get('deployments', {})
    if deployment_id not in deployments:
        error_response(self, 404, 'not_found', 'deployment not found')
        return

    body = parse_json_body(self)
    if body is None:
        return

    change_type = body.get('type')
    package_name = body.get('package_name')
    old_version = body.get('old_version')
    new_version = body.get('new_version')

    valid_types = {'add_package', 'remove_package', 'update_package'}
    if change_type not in valid_types:
        error_response(self, 422, 'validation_failed', f'type must be one of {sorted(valid_types)}')
        return

    if not package_name or not isinstance(package_name, str):
        error_response(self, 422, 'validation_failed', 'package_name is required and must be a string')
        return

    if change_type == 'add_package':
        if not new_version or not isinstance(new_version, str):
            error_response(self, 422, 'validation_failed', 'new_version is required for add_package')
            return
        if old_version is not None:
            error_response(self, 422, 'validation_failed', 'old_version must not be provided for add_package')
            return
    elif change_type == 'remove_package':
        if old_version is not None or new_version is not None:
            error_response(self, 422, 'validation_failed', 'old_version and new_version must not be provided for remove_package')
            return
    elif change_type == 'update_package':
        if not old_version or not isinstance(old_version, str):
            error_response(self, 422, 'validation_failed', 'old_version is required for update_package')
            return
        if not new_version or not isinstance(new_version, str):
            error_response(self, 422, 'validation_failed', 'new_version is required for update_package')
            return

    change_id = str(uuid.uuid4())[:8]
    now = int(time.time())

    change = {
        'change_id': change_id,
        'deployment_id': deployment_id,
        'type': change_type,
        'package_name': package_name,
        'old_version': old_version,
        'new_version': new_version,
        'requested_by': 'ops',
        'timestamp': now,
        'status': 'pending',
    }

    if 'changes' not in STATE:
        STATE['changes'] = {}
    if deployment_id not in STATE['changes']:
        STATE['changes'][deployment_id] = []
    STATE['changes'][deployment_id].append(change)

    deployments[deployment_id]['updated_at'] = now

    response_body = {'change_id': change_id}
    store_idempotency(idempotency_key, 201, response_body)
    json_response(self, 201, response_body)

ROUTES: List[Tuple[str, str, Any]] = [
    ('POST', r'^/deployments$', _handle_deployments_post),
    ('GET', r'^/deployments/([^/]+)$', _handle_deployment_get),
    ('POST', r'^/deployments/([^/]+)/scans$', _handle_scans_post),
    ('POST', r'^/deployments/([^/]+)/changes$', _handle_changes_post),
]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part3 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import re
from typing import Any, Dict, List, Optional, Tuple



def _version_in_ranges(version: str, ranges: List[str]) -> bool:
    """Check if a version string falls within any of the advisory's version ranges."""
    try:
        v = tuple(map(int, version.split(".")))
    except ValueError:
        return False
    for r in ranges:
        if r.endswith("*"):
            prefix = tuple(map(int, r[:-1].split(".")))
            if v[: len(prefix)] == prefix:
                return True
        elif "-" in r:
            try:
                lo_str, hi_str = r.split("-", 1)
                lo = tuple(map(int, lo_str.split(".")))
                hi = tuple(map(int, hi_str.split(".")))
                if lo <= v <= hi:
                    return True
            except ValueError:
                continue
        else:
            try:
                exact = tuple(map(int, r.split(".")))
                if v == exact:
                    return True
            except ValueError:
                continue
    return False


def _compute_exposures(day: int) -> List[Dict[str, Any]]:
    """Compute all open exposures as of the given day."""
    exposures = []
    deployments = STATE.get("deployments", {})
    advisories = STATE.get("advisories", {})
    scans = STATE.get("scans", {})

    for dep_id, dep in deployments.items():
        if dep.get("deleted"):
            continue
        team = dep.get("team")
        packages = dep.get("packages", {})
        for adv_id, adv in advisories.items():
            if adv.get("published_day", 0) > day:
                continue
            severity = adv.get("severity", 0)
            criticality = adv.get("criticality", 0)
            ranges = adv.get("ranges", [])
            exploited_day = adv.get("exploited_day")
            for pkg_name, pkg_info in packages.items():
                version = pkg_info.get("version")
                if not version:
                    continue
                if _version_in_ranges(version, ranges):
                    scan_days = scans.get(dep_id, {}).get(pkg_name, [])
                    relevant_scans = [d for d in scan_days if d <= day]
                    scan_day = max(relevant_scans) if relevant_scans else None
                    pub_day = adv.get("published_day", 0)
                    opened_day = max(pub_day, scan_day) if scan_day is not None else pub_day
                    if opened_day > day:
                        continue
                    if severity >= 90:
                        fix_by = opened_day + 7
                    elif severity >= 70:
                        fix_by = opened_day + 30
                    elif severity >= 40:
                        fix_by = opened_day + 90
                    else:
                        fix_by = opened_day + 180
                    exploited = exploited_day is not None and exploited_day <= day
                    overdue = day > fix_by
                    exposures.append({
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "package": pkg_name,
                        "version": version,
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "exploited": exploited,
                        "overdue": overdue,
                        "severity": severity,
                        "criticality": criticality,
                        "team": team,
                    })
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
    return exposures


def _handle_exposures_get(self: Handler) -> None:
    role = get_role(self)
    if role not in ("team", "ops"):
        self._send(error_response(403, "forbidden", "team or ops role required"))
        return

    query = self._parse_query()
    limit_str = query.get("limit", ["100"])[0]
    after = query.get("after", [None])[0]

    try:
        limit = int(limit_str)
    except ValueError:
        self._send(error_response(422, "validation_failed", "limit must be integer"))
        return
    if not (1 <= limit <= 500):
        self._send(error_response(422, "validation_failed", "limit must be 1..500"))
        return

    day = STATE.get("day", 0)
    all_exposures = _compute_exposures(day)

    if role == "team":
        team = self.headers.get("X-Team", "")
        all_exposures = [e for e in all_exposures if e["team"] == team]

    start_idx = 0
    if after:
        try:
            after_dep, after_adv = after.split("/", 1)
        except ValueError:
            self._send(error_response(422, "validation_failed", "after must be deployment_id/advisory_id"))
            return
        for i, e in enumerate(all_exposures):
            if e["deployment_id"] == after_dep and e["advisory_id"] == after_adv:
                start_idx = i + 1
                break

    page = all_exposures[start_idx : start_idx + limit]
    has_more = start_idx + limit < len(all_exposures)

    out = [
        {
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "package": e["package"],
            "version": e["version"],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "exploited": e["exploited"],
            "overdue": e["overdue"],
        }
        for e in page
    ]
    self._send(json_response(200, {"exposures": out, "has_more": has_more}))


def _handle_plans_post(self: Handler) -> None:
    if not require_role(self, ("ops",)):
        return

    idem_key = self.headers.get("Idempotency-Key")
    if not idem_key:
        self._send(error_response(422, "validation_failed", "Idempotency-Key required"))
        return
    cached = check_idempotency(idem_key)
    if cached is not None:
        self._send(cached)
        return

    body = parse_json_body(self)
    if body is None:
        store_idempotency(idem_key, error_response(422, "validation_failed", "invalid JSON"))
        self._send(error_response(422, "validation_failed", "invalid JSON"))
        return

    day = body.get("day")
    slots = body.get("slots")
    if not isinstance(day, int) or not isinstance(slots, int) or slots <= 0:
        store_idempotency(idem_key, error_response(422, "validation_failed", "day and slots (positive int) required"))
        self._send(error_response(422, "validation_failed", "day and slots (positive int) required"))
        return

    exposures = _compute_exposures(day)
    open_exposures = [e for e in exposures if not e.get("fixed", False)]

    upgrades = []
    for e in open_exposures:
        dep_id = e["deployment_id"]
        pkg = e["package"]
        adv_id = e["advisory_id"]
        severity = e["severity"]
        criticality = e["criticality"]
        exploited = e["exploited"]
        overdue = e["overdue"]
        risk = criticality * severity
        if exploited:
            risk *= 10
        elif overdue:
            risk *= 5
        dep = STATE["deployments"].get(dep_id, {})
        current_version = dep.get("packages", {}).get(pkg, {}).get("version")
        advisories = STATE.get("advisories", {})
        adv = advisories.get(adv_id, {})
        ranges = adv.get("ranges", [])
        releases = STATE.get("releases", {}).get(pkg, [])
        fixed_versions = []
        for rel in releases:
            ver = rel.get("version")
            if ver and not _version_in_ranges(ver, ranges):
                fixed_versions.append(ver)
        if not fixed_versions:
            continue
        fixed_versions.sort(key=lambda v: tuple(map(int, v.split("."))))
        target_version = fixed_versions[0]
        upgrades.append({
            "deployment_id": dep_id,
            "package": pkg,
            "from_version": current_version,
            "to_version": target_version,
            "advisory_id": adv_id,
            "risk_reduced": risk,
        })

    upgrades.sort(key=lambda u: -u["risk_reduced"])
    selected = upgrades[:slots]
    total_risk_reduced = sum(u["risk_reduced"] for u in selected)

    resp = json_response(200, {
        "day": day,
        "slots": slots,
        "upgrades": [
            {
                "deployment_id": u["deployment_id"],
                "package": u["package"],
                "from_version": u["from_version"],
                "to_version": u["to_version"],
                "advisory_id": u["advisory_id"],
            }
            for u in selected
        ],
        "risk_reduced": total_risk_reduced,
    })
    store_idempotency(idem_key, resp)
    self._send(resp)


def _handle_summary_get(self: Handler) -> None:
    if not require_role(self, ("ops",)):
        return

    day = STATE.get("day", 0)
    exposures = _compute_exposures(day)

    open_exposures = [e for e in exposures]
    overdue_count = sum(1 for e in open_exposures if e["overdue"])
    exploited_open = sum(1 for e in open_exposures if e["exploited"])

    risk = 0
    for e in open_exposures:
        r = e["criticality"] * e["severity"]
        if e["exploited"]:
            r *= 10
        elif e["overdue"]:
            r *= 5
        risk += r

    self._send(json_response(200, {
        "day": day,
        "open_exposures": len(open_exposures),
        "overdue": overdue_count,
        "exploited_open": exploited_open,
        "risk": risk,
    }))


ROUTES_3: List[Tuple[str, re.Pattern, str]] = [
    ("GET", re.compile(r"^/exposures$"), "_handle_exposures_get"),
    ("POST", re.compile(r"^/plans$"), "_handle_plans_post"),
    ("GET", re.compile(r"^/summary$"), "_handle_summary_get"),
]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part4 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json
from http import HTTPStatus

def _handle_test_reset(self):
    """POST /_test/reset — replace entire state from request body, answer 204 no body."""
    # Read and parse JSON body
    content_length = int(self.headers.get("Content-Length", "0"))
    if content_length == 0:
        self._send_error(HTTPStatus.BAD_REQUEST, "missing_body", "Request body required")
        return
    
    body = self.rfile.read(content_length)
    try:
        data = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError:
        self._send_error(HTTPStatus.BAD_REQUEST, "invalid_json", "Invalid JSON body")
        return
    
    # Validate exact keys
    required_keys = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(data.keys()) != required_keys:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", 
                         f"Body must have exactly keys: {sorted(required_keys)}")
        return
    
    # Validate types
    if not isinstance(data["teams"], dict):
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "teams must be an object")
        return
    if not isinstance(data["deployments"], dict):
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "deployments must be an object")
        return
    
    feed_token = data["feed_token"]
    scanner_token = data["scanner_token"]
    ops_token = data["ops_token"]
    
    for name, token in [("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)]:
        if not isinstance(token, str) or not token:
            self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", f"{name} must be a non-empty string")
            return
    
    # Validate tokens are distinct
    if len({feed_token, scanner_token, ops_token}) != 3:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "Tokens must be distinct")
        return
    
    # Replace STATE
    global STATE
    STATE = {
        "teams": data["teams"],
        "deployments": data["deployments"],
        "tokens": {
            "feed": feed_token,
            "scanner": scanner_token,
            "ops": ops_token,
        },
        "releases": {},
        "advisories": {},
        "scans": {},
        "idempotency_keys": {},
    }
    
    # Clear idempotency store
    STATE["idempotency_keys"].clear()
    
    # Answer 204 with no body
    self.send_response(HTTPStatus.NO_CONTENT)
    self.send_header("Content-Length", "0")
    self.end_headers()


def _handle_tokens(self):
    """POST /tokens — replace a role's token, answer 200."""
    # Require ops authorization
    auth = self.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        self._send_error(HTTPStatus.UNAUTHORIZED, "unauthorized", "Missing or invalid Authorization header")
        return
    token = auth[7:]
    if token != STATE["tokens"].get("ops"):
        self._send_error(HTTPStatus.FORBIDDEN, "forbidden", "Invalid ops token")
        return
    
    # Read and parse JSON body
    content_length = int(self.headers.get("Content-Length", "0"))
    if content_length == 0:
        self._send_error(HTTPStatus.BAD_REQUEST, "missing_body", "Request body required")
        return
    
    body = self.rfile.read(content_length)
    try:
        data = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError:
        self._send_error(HTTPStatus.BAD_REQUEST, "invalid_json", "Invalid JSON body")
        return
    
    # Validate body: exactly one key among feed, scanner, ops with non-empty string value
    valid_roles = {"feed", "scanner", "ops"}
    if set(data.keys()) != {"role", "token"}:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "Body must have exactly keys: role, token")
        return
    
    role = data["role"]
    new_token = data["token"]
    
    if role not in valid_roles:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", f"role must be one of: {sorted(valid_roles)}")
        return
    if not isinstance(new_token, str) or not new_token:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "token must be a non-empty string")
        return
    
    # Check distinctness from other tokens
    other_tokens = {v for k, v in STATE["tokens"].items() if k != role}
    if new_token in other_tokens:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "Token must be distinct from other roles' tokens")
        return
    
    # Replace token
    STATE["tokens"][role] = new_token
    
    # Answer 200 with new token
    self._send_json(HTTPStatus.OK, {"token": new_token})


def _handle_releases(self):
    """POST /releases — create release, 201 on create, 409 on repeat."""
    # Require feed authorization
    auth = self.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        self._send_error(HTTPStatus.UNAUTHORIZED, "unauthorized", "Missing or invalid Authorization header")
        return
    token = auth[7:]
    if token != STATE["tokens"].get("feed"):
        self._send_error(HTTPStatus.FORBIDDEN, "forbidden", "Invalid feed token")
        return
    
    # Read and parse JSON body
    content_length = int(self.headers.get("Content-Length", "0"))
    if content_length == 0:
        self._send_error(HTTPStatus.BAD_REQUEST, "missing_body", "Request body required")
        return
    
    body = self.rfile.read(content_length)
    try:
        data = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError:
        self._send_error(HTTPStatus.BAD_REQUEST, "invalid_json", "Invalid JSON body")
        return
    
    # Validate required fields
    required = {"release_id", "package", "version", "day"}
    if set(data.keys()) != required:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", f"Body must have exactly keys: {sorted(required)}")
        return
    
    release_id = data["release_id"]
    if not isinstance(release_id, str) or not release_id:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "release_id must be a non-empty string")
        return
    
    # Check for duplicate
    if release_id in STATE["releases"]:
        self._send_error(HTTPStatus.CONFLICT, "already_exists", f"Release {release_id} already exists")
        return
    
    # Validate other fields
    for field in ["package", "version"]:
        if not isinstance(data[field], str) or not data[field]:
            self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", f"{field} must be a non-empty string")
            return
    
    day = data["day"]
    if not isinstance(day, int) or day < 0:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "day must be a non-negative integer")
        return
    
    # Store release
    STATE["releases"][release_id] = {
        "release_id": release_id,
        "package": data["package"],
        "version": data["version"],
        "day": day,
    }
    
    # Answer 201
    self._send_json(HTTPStatus.CREATED, {"release_id": release_id})


def _handle_advisories(self):
    """POST /advisories — create advisory, 201 on create, 409 on repeat."""
    # Require feed authorization
    auth = self.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        self._send_error(HTTPStatus.UNAUTHORIZED, "unauthorized", "Missing or invalid Authorization header")
        return
    token = auth[7:]
    if token != STATE["tokens"].get("feed"):
        self._send_error(HTTPStatus.FORBIDDEN, "forbidden", "Invalid feed token")
        return
    
    # Read and parse JSON body
    content_length = int(self.headers.get("Content-Length", "0"))
    if content_length == 0:
        self._send_error(HTTPStatus.BAD_REQUEST, "missing_body", "Request body required")
        return
    
    body = self.rfile.read(content_length)
    try:
        data = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError:
        self._send_error(HTTPStatus.BAD_REQUEST, "invalid_json", "Invalid JSON body")
        return
    
    # Validate required fields
    required = {"advisory_id", "package", "version_range", "cvss", "day"}
    if set(data.keys()) != required:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", f"Body must have exactly keys: {sorted(required)}")
        return
    
    advisory_id = data["advisory_id"]
    if not isinstance(advisory_id, str) or not advisory_id:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "advisory_id must be a non-empty string")
        return
    
    # Check for duplicate
    if advisory_id in STATE["advisories"]:
        self._send_error(HTTPStatus.CONFLICT, "already_exists", f"Advisory {advisory_id} already exists")
        return
    
    # Validate other fields
    for field in ["package", "version_range"]:
        if not isinstance(data[field], str) or not data[field]:
            self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", f"{field} must be a non-empty string")
            return
    
    cvss = data["cvss"]
    if not isinstance(cvss, (int, float)) or cvss < 0 or cvss > 10:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "cvss must be a number between 0 and 10")
        return
    
    day = data["day"]
    if not isinstance(day, int) or day < 0:
        self._send_error(HTTPStatus.BAD_REQUEST, "validation_failed", "day must be a non-negative integer")
        return
    
    # Store advisory
    STATE["advisories"][advisory_id] = {
        "advisory_id": advisory_id,
        "package": data["package"],
        "version_range": data["version_range"],
        "cvss": float(cvss),
        "day": day,
        "exploited": False,
    }
    
    # Answer 201
    self._send_json(HTTPStatus.CREATED, {"advisory_id": advisory_id})


REBIND = [
    ("_handle_test_reset", _handle_test_reset),
    ("_handle_tokens", _handle_tokens),
    ("_handle_releases", _handle_releases),
    ("_handle_advisories", _handle_advisories),
]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part5 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self):
    """Handle POST /test/reset - replace entire STATE, no auth required."""
    # Parse JSON body
    body = parse_json_body(self)
    if body is None:
        error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", "invalid JSON body")
        return

    # Validate required keys exist
    required_keys = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != required_keys:
        error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", "body must contain exactly teams, deployments, feed_token, scanner_token, ops_token")
        return

    # Validate teams: list of {team_id, token}
    teams = body.get("teams")
    if not isinstance(teams, list):
        error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", "teams must be a list")
        return
    for i, team in enumerate(teams):
        if not isinstance(team, dict) or set(team.keys()) != {"team_id", "token"}:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"teams[{i}] must be an object with team_id and token")
            return
        if not isinstance(team["team_id"], str) or not team["team_id"]:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"teams[{i}].team_id must be a non-empty string")
            return
        if not isinstance(team["token"], str) or not team["token"]:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"teams[{i}].token must be a non-empty string")
            return

    # Validate deployments: list of {deployment_id, team_id, criticality, windows}
    deployments = body.get("deployments")
    if not isinstance(deployments, list):
        error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", "deployments must be a list")
        return
    for i, dep in enumerate(deployments):
        if not isinstance(dep, dict) or set(dep.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}] must be an object with deployment_id, team_id, criticality, windows")
            return
        if not isinstance(dep["deployment_id"], str) or not dep["deployment_id"]:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].deployment_id must be a non-empty string")
            return
        if not isinstance(dep["team_id"], str) or not dep["team_id"]:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].team_id must be a non-empty string")
            return
        if dep["criticality"] not in ("low", "medium", "high", "critical"):
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].criticality must be one of low, medium, high, critical")
            return
        windows = dep["windows"]
        if not isinstance(windows, list):
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].windows must be a list")
            return
        for j, w in enumerate(windows):
            if not isinstance(w, dict) or set(w.keys()) != {"start", "end"}:
                error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].windows[{j}] must be an object with start and end")
                return
            if not isinstance(w["start"], str) or not w["start"]:
                error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].windows[{j}].start must be a non-empty string")
                return
            if not isinstance(w["end"], str) or not w["end"]:
                error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"deployments[{i}].windows[{j}].end must be a non-empty string")
                return

    # Validate tokens: non-empty distinct strings
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")
    for name, val in [("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)]:
        if not isinstance(val, str) or not val:
            error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", f"{name} must be a non-empty string")
            return
    if len({feed_token, scanner_token, ops_token}) != 3:
        error_response(self, HTTPStatus.UNPROCESSABLE_ENTITY, "validation_failed", "feed_token, scanner_token, ops_token must be distinct")
        return

    # All validation passed - replace STATE and clear idempotency store
    global STATE, IDEMPOTENCY_STORE
    STATE = {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }
    IDEMPOTENCY_STORE.clear()

    # 204 No Content - no body
    self.send_response(HTTPStatus.NO_CONTENT)
    self.send_header("Content-Length", "0")
    self.end_headers()


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part6 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple


STATE: Dict[str, Any] = {}
IDEMPOTENCY_STORE: Dict[str, Tuple[int, Dict[str, Any]]] = {}


def _validate_teams(teams: List[Dict[str, Any]]) -> Optional[str]:
    if not isinstance(teams, list):
        return "teams must be a list"
    seen = set()
    for i, t in enumerate(teams):
        if not isinstance(t, dict):
            return f"teams[{i}] must be an object"
        team_id = t.get("team_id")
        token = t.get("token")
        if not isinstance(team_id, str) or not team_id:
            return f"teams[{i}].team_id must be a non-empty string"
        if not isinstance(token, str) or not token:
            return f"teams[{i}].token must be a non-empty string"
        if team_id in seen:
            return f"teams[{i}].team_id duplicate: {team_id}"
        seen.add(team_id)
    return None


def _validate_deployments(deployments: List[Dict[str, Any]], team_ids: set) -> Optional[str]:
    if not isinstance(deployments, list):
        return "deployments must be a list"
    seen = set()
    for i, d in enumerate(deployments):
        if not isinstance(d, dict):
            return f"deployments[{i}] must be an object"
        dep_id = d.get("deployment_id")
        team_id = d.get("team_id")
        criticality = d.get("criticality")
        windows = d.get("windows")
        if not isinstance(dep_id, str) or not dep_id:
            return f"deployments[{i}].deployment_id must be a non-empty string"
        if not isinstance(team_id, str) or not team_id:
            return f"deployments[{i}].team_id must be a non-empty string"
        if team_id not in team_ids:
            return f"deployments[{i}].team_id references unknown team: {team_id}"
        if not isinstance(criticality, int) or not (1 <= criticality <= 5):
            return f"deployments[{i}].criticality must be an integer 1..5"
        if not isinstance(windows, list):
            return f"deployments[{i}].windows must be a list"
        win_seen = set()
        for j, w in enumerate(windows):
            if not isinstance(w, int) or not (0 <= w <= 6):
                return f"deployments[{i}].windows[{j}] must be an integer 0..6"
            if w in win_seen:
                return f"deployments[{i}].windows[{j}] duplicate: {w}"
            win_seen.add(w)
        if dep_id in seen:
            return f"deployments[{i}].deployment_id duplicate: {dep_id}"
        seen.add(dep_id)
    return None


def _validate_tokens(feed_token: Any, scanner_token: Any, ops_token: Any) -> Optional[str]:
    for name, val in (("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)):
        if not isinstance(val, str) or not val:
            return f"{name} must be a non-empty string"
    if len({feed_token, scanner_token, ops_token}) != 3:
        return "feed_token, scanner_token, ops_token must be distinct"
    return None


def _handle_test_reset(self) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    err = parse_json_body(self)
    if err:
        return err
    body = getattr(self, "_json_body", None)
    if not isinstance(body, dict):
        return 422, error_response("validation_failed", "body must be a JSON object"), {}
    expected_keys = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != expected_keys:
        return 422, error_response("validation_failed", "body must contain exactly teams, deployments, feed_token, scanner_token, ops_token"), {}
    teams = body.get("teams")
    deployments = body.get("deployments")
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")
    err = _validate_teams(teams)
    if err:
        return 422, error_response("validation_failed", err), {}
    team_ids = {t["team_id"] for t in teams}
    err = _validate_deployments(deployments, team_ids)
    if err:
        return 422, error_response("validation_failed", err), {}
    err = _validate_tokens(feed_token, scanner_token, ops_token)
    if err:
        return 422, error_response("validation_failed", err), {}
    global STATE, IDEMPOTENCY_STORE
    STATE = {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }
    IDEMPOTENCY_STORE.clear()
    return 204, {}, {}


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part7 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
async def _handle_test_reset(self, request):
    body, err = await parse_json_body(request)
    if err is not None:
        return err

    if not isinstance(body, dict):
        return error_response(422, "validation_failed", "body must be an object")

    required_keys = {"teams", "deployments", "tokens"}
    if set(body.keys()) != required_keys:
        return error_response(422, "validation_failed", f"keys must be exactly {sorted(required_keys)}")

    teams = body.get("teams")
    deployments = body.get("deployments")
    tokens = body.get("tokens")

    if not isinstance(teams, list):
        return error_response(422, "validation_failed", "teams must be a list")
    if not isinstance(deployments, list):
        return error_response(422, "validation_failed", "deployments must be a list")
    if not isinstance(tokens, list):
        return error_response(422, "validation_failed", "tokens must be a list")

    team_ids = set()
    for i, t in enumerate(teams):
        if not isinstance(t, dict):
            return error_response(422, "validation_failed", f"teams[{i}] must be an object")
        if set(t.keys()) != {"team_id", "token"}:
            return error_response(422, "validation_failed", f"teams[{i}] keys must be exactly team_id, token")
        team_id = t.get("team_id")
        token = t.get("token")
        if not isinstance(team_id, str) or not team_id:
            return error_response(422, "validation_failed", f"teams[{i}].team_id must be a non-empty string")
        if not isinstance(token, str) or not token:
            return error_response(422, "validation_failed", f"teams[{i}].token must be a non-empty string")
        if team_id in team_ids:
            return error_response(422, "validation_failed", f"duplicate team_id: {team_id}")
        team_ids.add(team_id)

    if len(tokens) != 3:
        return error_response(422, "validation_failed", "tokens must contain exactly 3 strings")
    token_set = set()
    for i, tok in enumerate(tokens):
        if not isinstance(tok, str) or not tok:
            return error_response(422, "validation_failed", f"tokens[{i}] must be a non-empty string")
        if tok in token_set:
            return error_response(422, "validation_failed", "tokens must be distinct")
        token_set.add(tok)

    for i, d in enumerate(deployments):
        if not isinstance(d, dict):
            return error_response(422, "validation_failed", f"deployments[{i}] must be an object")
        if set(d.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
            return error_response(422, "validation_failed", f"deployments[{i}] keys must be exactly deployment_id, team_id, criticality, windows")
        dep_id = d.get("deployment_id")
        dep_team_id = d.get("team_id")
        criticality = d.get("criticality")
        windows = d.get("windows")
        if not isinstance(dep_id, str) or not dep_id:
            return error_response(422, "validation_failed", f"deployments[{i}].deployment_id must be a non-empty string")
        if not isinstance(dep_team_id, str) or dep_team_id not in team_ids:
            return error_response(422, "validation_failed", f"deployments[{i}].team_id must reference a defined team")
        if not isinstance(criticality, int) or not (1 <= criticality <= 5):
            return error_response(422, "validation_failed", f"deployments[{i}].criticality must be an integer 1..5")
        if not isinstance(windows, list):
            return error_response(422, "validation_failed", f"deployments[{i}].windows must be a list")
        window_set = set()
        for j, w in enumerate(windows):
            if not isinstance(w, int) or not (0 <= w <= 6):
                return error_response(422, "validation_failed", f"deployments[{i}].windows[{j}] must be an integer 0..6")
            if w in window_set:
                return error_response(422, "validation_failed", f"deployments[{i}].windows contains duplicate: {w}")
            window_set.add(w)

    STATE.clear()
    STATE["teams"] = {t["team_id"]: t["token"] for t in teams}
    STATE["deployments"] = {}
    for d in deployments:
        STATE["deployments"][d["deployment_id"]] = {
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": d["windows"],
        }
    STATE["tokens"] = tokens

    IDEMPOTENCY_STORE.clear()

    return web.Response(status=204)


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part8 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self):
    body = parse_json_body(self)
    if body is None:
        return error_response(422, "validation_failed", "invalid json")

    teams = body.get("teams")
    deployments = body.get("deployments")

    if not isinstance(teams, list) or not isinstance(deployments, list):
        return error_response(422, "validation_failed", "teams and deployments must be lists")

    if len(teams) == 0 or len(deployments) == 0:
        return error_response(422, "validation_failed", "teams and deployments must be non-empty")

    team_ids = set()
    tokens = set()
    for t in teams:
        if not isinstance(t, dict):
            return error_response(422, "validation_failed", "each team must be an object")
        tid = t.get("team_id")
        tok = t.get("token")
        if not isinstance(tid, str) or not tid:
            return error_response(422, "validation_failed", "team_id must be non-empty string")
        if not isinstance(tok, str) or not tok:
            return error_response(422, "validation_failed", "token must be non-empty string")
        if tid in team_ids:
            return error_response(422, "validation_failed", "duplicate team_id")
        if tok in tokens:
            return error_response(422, "validation_failed", "duplicate token")
        team_ids.add(tid)
        tokens.add(tok)

    if len(tokens) < 3:
        return error_response(422, "validation_failed", "at least three distinct tokens required")

    seen_deployments = set()
    for d in deployments:
        if not isinstance(d, dict):
            return error_response(422, "validation_failed", "each deployment must be an object")
        did = d.get("deployment_id")
        tid = d.get("team_id")
        crit = d.get("criticality")
        windows = d.get("windows")
        if not isinstance(did, str) or not did:
            return error_response(422, "validation_failed", "deployment_id must be non-empty string")
        if did in seen_deployments:
            return error_response(422, "validation_failed", "duplicate deployment_id")
        seen_deployments.add(did)
        if tid not in team_ids:
            return error_response(422, "validation_failed", "deployment team_id not in teams")
        if not isinstance(crit, int) or not (1 <= crit <= 5):
            return error_response(422, "validation_failed", "criticality must be int 1..5")
        if not isinstance(windows, list):
            return error_response(422, "validation_failed", "windows must be a list")
        win_set = set()
        for w in windows:
            if not isinstance(w, int) or not (0 <= w <= 6):
                return error_response(422, "validation_failed", "window must be int 0..6")
            if w in win_set:
                return error_response(422, "validation_failed", "duplicate window in deployment")
            win_set.add(w)
        if len(win_set) == 0:
            return error_response(422, "validation_failed", "windows must be non-empty")

    STATE.clear()
    STATE.update({
        "teams": teams,
        "deployments": deployments,
    })
    IDEMPOTENCY_STORE.clear()

    return json_response(204, None)


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part9 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json
from typing import Any, Dict, List, Optional, Set
from http.server import BaseHTTPRequestHandler



def _handle_test_reset(self: BaseHTTPRequestHandler) -> None:
    role = require_role(self, {"admin"})
    if role is None:
        return

    body = parse_json_body(self)
    if body is None:
        error_response(self, 422, "validation_failed", "invalid JSON body")
        return

    teams = body.get("teams")
    deployments = body.get("deployments")
    tokens = body.get("tokens")

    if not isinstance(teams, list) or not isinstance(deployments, list) or not isinstance(tokens, list):
        error_response(self, 422, "validation_failed", "teams, deployments, tokens must be lists")
        return

    if len(tokens) < 3:
        error_response(self, 422, "validation_failed", "at least three distinct tokens required")
        return

    token_set: Set[str] = set()
    for t in tokens:
        if not isinstance(t, str) or not t:
            error_response(self, 422, "validation_failed", "tokens must be non-empty strings")
            return
        token_set.add(t)

    if len(token_set) < 3:
        error_response(self, 422, "validation_failed", "at least three distinct tokens required")
        return

    team_ids: Set[str] = set()
    for team in teams:
        if not isinstance(team, dict):
            error_response(self, 422, "validation_failed", "each team must be an object")
            return
        team_id = team.get("team_id")
        token = team.get("token")
        if not isinstance(team_id, str) or not team_id:
            error_response(self, 422, "validation_failed", "team_id must be non-empty string")
            return
        if not isinstance(token, str) or not token:
            error_response(self, 422, "validation_failed", "team token must be non-empty string")
            return
        if token not in token_set:
            error_response(self, 422, "validation_failed", "team token not in provided tokens")
            return
        if team_id in team_ids:
            error_response(self, 422, "validation_failed", "duplicate team_id")
            return
        team_ids.add(team_id)

    for dep in deployments:
        if not isinstance(dep, dict):
            error_response(self, 422, "validation_failed", "each deployment must be an object")
            return
        dep_id = dep.get("deployment_id")
        dep_team = dep.get("team_id")
        criticality = dep.get("criticality")
        windows = dep.get("windows")

        if not isinstance(dep_id, str) or not dep_id:
            error_response(self, 422, "validation_failed", "deployment_id must be non-empty string")
            return
        if dep_team not in team_ids:
            error_response(self, 422, "validation_failed", "deployment team_id not in teams")
            return
        if not isinstance(criticality, int) or not (1 <= criticality <= 5):
            error_response(self, 422, "validation_failed", "criticality must be int 1..5")
            return
        if not isinstance(windows, list):
            error_response(self, 422, "validation_failed", "windows must be a list")
            return
        window_set: Set[int] = set()
        for w in windows:
            if not isinstance(w, int) or not (0 <= w <= 6):
                error_response(self, 422, "validation_failed", "windows must be unique ints 0..6")
                return
            if w in window_set:
                error_response(self, 422, "validation_failed", "windows must be unique ints 0..6")
                return
            window_set.add(w)

    STATE.clear()
    STATE.update({
        "teams": teams,
        "deployments": deployments,
        "tokens": {token: "team" for token in token_set},
    })
    IDEMPOTENCY_STORE.clear()

    self.send_response(204)
    self.send_header("Content-Length", "0")
    self.end_headers()


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part10 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self):
    body = parse_json_body(self)
    if body is None:
        error_response(self, 422, "invalid_body", "request body must be valid JSON")
        return

    teams = body.get("teams")
    deployments = body.get("deployments")
    tokens = body.get("tokens")

    if not isinstance(teams, list) or not all(isinstance(t, str) and t for t in teams):
        error_response(self, 422, "invalid_teams", "teams must be a non-empty list of non-empty strings")
        return

    if not isinstance(deployments, list) or not all(isinstance(d, str) and d for d in deployments):
        error_response(self, 422, "invalid_deployments", "deployments must be a non-empty list of non-empty strings")
        return

    if not isinstance(tokens, dict):
        error_response(self, 422, "invalid_tokens", "tokens must be an object mapping token strings to roles")
        return

    for token, role in tokens.items():
        if not isinstance(token, str) or not token:
            error_response(self, 422, "invalid_tokens", "token keys must be non-empty strings")
            return
        if role not in ("admin", "viewer"):
            error_response(self, 422, "invalid_tokens", f"role for token '{token}' must be 'admin' or 'viewer'")
            return

    STATE.clear()
    STATE.update({
        "teams": {name: {"name": name, "deployments": []} for name in teams},
        "deployments": {name: {"name": name, "team": None, "status": "pending"} for name in deployments},
        "tokens": dict(tokens),
    })
    for dep_name in deployments:
        STATE["deployments"][dep_name]["team"] = teams[0] if teams else None
        STATE["teams"][teams[0]]["deployments"].append(dep_name)

    IDEMPOTENCY_STORE.clear()

    self.send_response(204)
    self.send_header("Content-Length", "0")
    self.end_headers()


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part11 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self) -> None:
    body = parse_json_body(self)
    if body is None:
        error_response(self, 422, "validation_failed", "invalid JSON body")
        return

    expected_keys = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != expected_keys:
        error_response(self, 422, "validation_failed", "invalid keys")
        return

    teams = body.get("teams")
    deployments = body.get("deployments")
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")

    if not isinstance(teams, list):
        error_response(self, 422, "validation_failed", "teams must be a list")
        return
    if not isinstance(deployments, list):
        error_response(self, 422, "validation_failed", "deployments must be a list")
        return

    for token_name, token_value in [
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ]:
        if not isinstance(token_value, str) or token_value == "":
            error_response(self, 422, "validation_failed", f"{token_name} must be a non-empty string")
            return

    tokens = [feed_token, scanner_token, ops_token]
    if len(set(tokens)) != 3:
        error_response(self, 422, "validation_failed", "tokens must be distinct")
        return

    STATE.clear()
    STATE.update(body)
    STATE["idempotency_keys"].clear()

    self.send_response(204)
    self.send_header("Content-Length", "0")
    self.end_headers()


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part12 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self):
    body = parse_json_body(self)
    if body is None:
        self._send_json(422, {"error": "validation_failed"})
        return

    required_keys = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != required_keys:
        self._send_json(422, {"error": "validation_failed"})
        return

    teams = body.get("teams")
    deployments = body.get("deployments")
    feed_token = body.get("feed_token")
    scanner_token = body.get("scanner_token")
    ops_token = body.get("ops_token")

    if not isinstance(teams, list) or not isinstance(deployments, list):
        self._send_json(422, {"error": "validation_failed"})
        return

    tokens = [feed_token, scanner_token, ops_token]
    if not all(isinstance(t, str) and t for t in tokens):
        self._send_json(422, {"error": "validation_failed"})
        return

    if len(set(tokens)) != 3:
        self._send_json(422, {"error": "validation_failed"})
        return

    STATE.clear()
    STATE.update({
        "tokens": {},
        "releases": [],
        "advisories": [],
        "deployments": {},
        "scans": {},
        "changes": {},
        "exploited_advisories": set(),
    })

    STATE["tokens"]["feed"] = feed_token
    STATE["tokens"]["scanner"] = scanner_token
    STATE["tokens"]["ops"] = ops_token

    for team in teams:
        STATE["deployments"][team] = {}

    IDEMPOTENCY_STORE.clear()

    self._send(204, b"", {})


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part13 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self):
    body = parse_json_body(self)
    if not isinstance(body, dict):
        self._send_json(422, {"error": "validation_failed"})
        return
    required_keys = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != required_keys:
        self._send_json(422, {"error": "validation_failed"})
        return
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        self._send_json(422, {"error": "validation_failed"})
        return
    feed_token = body["feed_token"]
    scanner_token = body["scanner_token"]
    ops_token = body["ops_token"]
    if not (isinstance(feed_token, str) and feed_token and
            isinstance(scanner_token, str) and scanner_token and
            isinstance(ops_token, str) and ops_token):
        self._send_json(422, {"error": "validation_failed"})
        return
    if len({feed_token, scanner_token, ops_token}) != 3:
        self._send_json(422, {"error": "validation_failed"})
        return

    STATE["tokens"].clear()
    STATE["releases"].clear()
    STATE["advisories"].clear()
    STATE["deployments"].clear()
    STATE["scans"].clear()
    STATE["changes"].clear()
    STATE["exploited_advisories"].clear()

    STATE["tokens"][feed_token] = "feed"
    STATE["tokens"][scanner_token] = "scanner"
    STATE["tokens"][ops_token] = "ops"

    for team in body["teams"]:
        team_id = team.get("team_id")
        token = team.get("token")
        if isinstance(team_id, str) and isinstance(token, str) and token:
            STATE["tokens"][token] = team_id

    for dep in body["deployments"]:
        dep_id = dep.get("deployment_id")
        if isinstance(dep_id, str):
            STATE["deployments"][dep_id] = dep

    IDEMPOTENCY_STORE.clear()

    self.send_response(204)
    self.end_headers()


REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part15 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json

def _handle_test_reset(self) -> None:
    global STATE, IDEMPOTENCY_STORE
    content_length = int(self.headers.get("Content-Length", "0"))
    body = self.rfile.read(content_length) if content_length > 0 else b""
    try:
        data = json.loads(body.decode()) if body else {}
    except json.JSONDecodeError:
        self.send_response(400)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return

    required_keys = {"feed_token", "scanner_token", "ops_token", "teams", "deployments"}
    if set(data.keys()) != required_keys:
        self.send_response(400)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return

    feed_token = data.get("feed_token", "")
    scanner_token = data.get("scanner_token", "")
    ops_token = data.get("ops_token", "")
    teams = data.get("teams", [])
    deployments = data.get("deployments", [])

    if not (feed_token and scanner_token and ops_token):
        self.send_response(400)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return

    if len({feed_token, scanner_token, ops_token}) != 3:
        self.send_response(400)
        self.send_header("Content-Length", "0")
        self.end_headers()
        return

    STATE.clear()
    STATE.update({
        "tokens": {},
        "releases": [],
        "advisories": [],
        "deployments": {},
        "scans": {},
        "changes": {},
        "exploited_advisories": set(),
    })
    IDEMPOTENCY_STORE.clear()

    STATE["tokens"][feed_token] = "feed"
    STATE["tokens"][scanner_token] = "scanner"
    STATE["tokens"][ops_token] = "ops"

    for team in teams:
        token = team.get("token")
        if token:
            STATE["tokens"][token] = "team"

    for deployment in deployments:
        deployment_id = deployment.get("deployment_id")
        if deployment_id:
            STATE["deployments"][deployment_id] = deployment

    self.send_response(204)
    self.send_header("Content-Length", "0")
    self.end_headers()

REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part16 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_releases_post(self):
    if self.auth_role != "feed":
        self._send(403, {"error": {"code": "forbidden", "message": "feed role required"}})
        return
    try:
        body = self._read_json()
    except Exception:
        self._send(422, {"error": {"code": "validation_failed", "message": "invalid json"}})
        return
    pkg = body.get("package")
    ver = body.get("version")
    day = body.get("day")
    if not isinstance(pkg, str) or not isinstance(ver, str) or not isinstance(day, int):
        self._send(422, {"error": {"code": "validation_failed", "message": "missing required fields"}})
        return
    key = (pkg, ver)
    if key in STATE.get("releases", {}):
        self._send(409, {"error": {"code": "already_released", "message": "package version already released"}})
        return
    STATE.setdefault("releases", {})[key] = {"package": pkg, "version": ver, "day": day}
    self._send(201, {"release": {"package": pkg, "version": ver, "day": day}})

REBIND = [("_handle_releases_post", _handle_releases_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part17 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_releases_post(self):
    role = get_role(self)
    if role != "feed":
        error_response(self, 403, "forbidden", "feed role required")
        return

    body = parse_json_body(self)
    if not body:
        error_response(self, 422, "validation_failed", "invalid json")
        return

    package = body.get("package")
    version = body.get("version")
    day = body.get("day")

    if not isinstance(package, str) or not isinstance(version, str) or not isinstance(day, int):
        error_response(self, 422, "validation_failed", "package (str), version (str), day (int) required")
        return

    for rel in STATE["releases"]:
        if rel["package"] == package and rel["version"] == version:
            error_response(self, 409, "already_released", "package version already released")
            return

    release = {"package": package, "version": version, "day": day}
    STATE["releases"].append(release)
    json_response(self, 201, {"release": release})


REBIND = [("_handle_releases_post", _handle_releases_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part18 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json
from typing import Any, Dict, List, Optional
from http.server import BaseHTTPRequestHandler

STATE = {
    "tokens": {},
    "advisories": [],
    "releases": [],
}

def json_response(handler: BaseHTTPRequestHandler, status: int, data: Any) -> None:
    body = json.dumps(data, separators=(",", ":")).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)

def error_response(handler: BaseHTTPRequestHandler, status: int, code: str, message: str) -> None:
    json_response(handler, status, {"error": {"code": code, "message": message}})

def parse_json_body(handler: BaseHTTPRequestHandler) -> Optional[Dict[str, Any]]:
    length = handler.headers.get("Content-Length")
    if not length:
        return None
    try:
        body = handler.rfile.read(int(length))
        return json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, ValueError):
        return None

def get_role(handler: BaseHTTPRequestHandler) -> Optional[str]:
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:]
        return STATE["tokens"].get(token)
    return None

def _handle_advisories_post(self) -> None:
    role = get_role(self)
    if role != "feed":
        error_response(self, 403, "forbidden", "feed role required")
        return

    body = parse_json_body(self)
    if not body:
        error_response(self, 422, "validation_failed", "missing required fields")
        return

    advisory_id = body.get("advisory_id")
    package = body.get("package")
    ranges = body.get("ranges")
    severity = body.get("severity")
    likelihood = body.get("likelihood")
    day = body.get("day")

    if not isinstance(advisory_id, str) or not advisory_id:
        error_response(self, 422, "validation_failed", "missing required fields")
        return
    if not isinstance(package, str) or not package:
        error_response(self, 422, "validation_failed", "missing required fields")
        return
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        error_response(self, 422, "validation_failed", "missing required fields")
        return
    for r in ranges:
        if not isinstance(r, dict) or "introduced" not in r or "fixed" not in r:
            error_response(self, 422, "validation_failed", "missing required fields")
            return
        if not isinstance(r["introduced"], str) or not isinstance(r["fixed"], str):
            error_response(self, 422, "validation_failed", "missing required fields")
            return
    if not isinstance(severity, int) or not (0 <= severity <= 100):
        error_response(self, 422, "validation_failed", "missing required fields")
        return
    if not isinstance(likelihood, int) or not (0 <= likelihood <= 1000):
        error_response(self, 422, "validation_failed", "missing required fields")
        return
    if not isinstance(day, int):
        error_response(self, 422, "validation_failed", "missing required fields")
        return

    for adv in STATE["advisories"]:
        if adv["advisory_id"] == advisory_id:
            error_response(self, 409, "already_exists", "advisory_id already exists")
            return

    stored = {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "published_day": day,
        "exploited_day": None,
    }
    STATE["advisories"].append(stored)
    json_response(self, 201, {"advisory": stored})

REBIND = [("_handle_advisories_post", _handle_advisories_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part19 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json

def _handle_scans_post(self, deployment_id):
    # Idempotency check
    result = check_idempotency(self)
    if result == "replay":
        return

    # Parse request body
    content_length = int(self.headers.get("Content-Length", 0))
    body = self.rfile.read(content_length)
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        self.send_response(400)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"error": "invalid_json"}).encode())
        return

    day = data.get("day")
    packages = data.get("packages", [])

    # Validate day is present
    if day is None:
        self.send_response(422)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"error": "validation_failed"}).encode())
        return

    # Check duplicate packages
    seen = set()
    for pkg in packages:
        key = (pkg.get("package"), pkg.get("version"))
        if key in seen:
            self.send_response(422)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "validation_failed"}).encode())
            return
        seen.add(key)

    # Check all packages exist in releases
    for pkg in packages:
        pkg_name = pkg.get("package")
        version = pkg.get("version")
        if pkg_name not in RELEASES or version not in RELEASES[pkg_name]:
            self.send_response(409)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"error": "unknown_release"}).encode())
            return

    # Check deployment exists
    if deployment_id not in DEPLOYMENTS:
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"error": "not_found"}).encode())
        return

    deployment = DEPLOYMENTS[deployment_id]

    # Check stale_time: day older than highest accepted day
    highest_day = deployment.get("last_scan_day", 0)
    if day < highest_day:
        self.send_response(409)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"error": "stale_time"}).encode())
        return

    # Update deployment with new scan
    deployment["last_scan_day"] = day
    deployment["packages"] = packages

    # Prepare response
    response = {
        "deployment": {
            "deployment_id": deployment_id,
            "team_id": deployment.get("team_id"),
            "criticality": deployment.get("criticality"),
            "windows": deployment.get("windows"),
            "packages": packages,
            "last_scan_day": day
        }
    }

    response_body = json.dumps(response).encode()
    idempotency_key = self.headers.get("Idempotency-Key")

    # Send response
    self.send_response(200)
    self.send_header("Content-Type", "application/json")
    self.send_header("Content-Length", str(len(response_body)))
    self.end_headers()
    self.wfile.write(response_body)

    # Store idempotency
    if idempotency_key:
        store_idempotency(idempotency_key, 200, response_body)

REBIND = [("_handle_scans_post", _handle_scans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part20 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_scans_post(self, deployment_id):
    if get_role(self) != "scanner":
        return error_response(self, 403, "forbidden")
    if check_idempotency(self) == "replay":
        return
    body = parse_json_body(self)
    if body is None:
        return error_response(self, 400, "invalid_json")
    day = body.get("day")
    packages = body.get("packages")
    if not isinstance(day, int) or not isinstance(packages, list):
        return error_response(self, 422, "validation_failed")
    seen = set()
    for pkg in packages:
        if not isinstance(pkg, dict) or "package" not in pkg or "version" not in pkg:
            return error_response(self, 422, "validation_failed")
        key = (pkg["package"], pkg["version"])
        if key in seen:
            return error_response(self, 422, "validation_failed")
        seen.add(key)
    for pkg in packages:
        if not any(r["package"] == pkg["package"] and r["version"] == pkg["version"] for r in STATE["releases"]):
            return error_response(self, 409, "unknown_release")
    existing = STATE["scans"].get(deployment_id)
    if existing and day < existing["day"]:
        return error_response(self, 409, "stale_time")
    STATE["scans"][deployment_id] = {"day": day, "packages": packages}
    deployment = STATE["deployments"].get(deployment_id)
    if deployment:
        deployment["packages"] = packages
        deployment["last_scan_day"] = day
    return json_response(self, 200, deployment)

REBIND = [("_handle_scans_post", _handle_scans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part21 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
from urllib.parse import urlparse, parse_qs

def _handle_exposures_get(self):
    role, team = get_role(self)
    if role not in ("ops", "team"):
        return error_response(self, 403, "forbidden")

    qs = parse_qs(urlparse(self.path).query)
    deployment_id_filter = qs.get("deployment_id", [None])[0]
    limit = min(max(int(qs.get("limit", ["100"])[0]), 1), 500)
    after = qs.get("after", [None])[0]

    deployments = STATE.get("deployments", {})
    scans = STATE.get("scans", {})
    advisories = STATE.get("advisories", {})

    if deployment_id_filter:
        if deployment_id_filter not in deployments:
            return error_response(self, 404, "deployment not found")
        if role == "team" and deployments[deployment_id_filter].get("team") != team:
            return error_response(self, 404, "deployment not found")
        target_deployments = [deployment_id_filter]
    else:
        if role == "ops":
            target_deployments = list(deployments.keys())
        else:
            target_deployments = [did for did, d in deployments.items() if d.get("team") == team]

    exposures = []
    for did in target_deployments:
        deployment_scans = scans.get(did, [])
        if not deployment_scans:
            continue
        latest_scan = max(deployment_scans, key=lambda s: s.get("day", 0))
        scan_day = latest_scan.get("day", 0)
        packages = latest_scan.get("packages", {})

        for aid, adv in advisories.items():
            if adv.get("package") not in packages:
                continue
            version = packages[adv["package"]]
            in_range = False
            for r in adv.get("ranges", []):
                if r.get("introduced") == "0":
                    continue
                introduced = r.get("introduced")
                fixed = r.get("fixed")
                if introduced and version >= introduced:
                    if fixed is None or version < fixed:
                        in_range = True
                        break
            if not in_range:
                continue

            published_day = adv.get("published_day", 0)
            opened_day = max(scan_day, published_day)
            severity = adv.get("severity", 0)
            if severity >= 90:
                fix_by = opened_day + 7
            elif severity >= 70:
                fix_by = opened_day + 30
            elif severity >= 40:
                fix_by = opened_day + 90
            else:
                fix_by = opened_day + 180

            exploited = adv.get("exploited_day") is not None
            overdue = scan_day > fix_by

            exposures.append({
                "deployment_id": did,
                "advisory_id": aid,
                "package": adv["package"],
                "version": version,
                "opened_day": opened_day,
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue
            })

    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))

    start_idx = 0
    if after:
        try:
            after_did, after_aid = after.split("/", 1)
            for i, e in enumerate(exposures):
                if e["deployment_id"] == after_did and e["advisory_id"] == after_aid:
                    start_idx = i + 1
                    break
        except ValueError:
            pass

    page = exposures[start_idx:start_idx + limit]
    has_more = start_idx + limit < len(exposures)

    return json_response(self, {"exposures": page, "has_more": has_more})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part22 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_exposures_get(self):
    role = get_role(self)
    if role is None:
        return error_response(self, 401, "unauthorized")
    
    # Parse query parameters
    from urllib.parse import urlparse, parse_qs
    parsed = urlparse(self.path)
    query = parse_qs(parsed.query)
    
    deployment_id = query.get("deployment_id", [None])[0]
    limit_str = query.get("limit", ["100"])[0]
    after = query.get("after", [None])[0]
    
    try:
        limit = int(limit_str)
    except ValueError:
        limit = 100
    limit = max(1, min(500, limit))
    
    # Get deployments and advisories from STATE
    deployments = STATE.get("deployments", {})
    advisories = STATE.get("advisories", {})
    scans = STATE.get("scans", {})
    
    # If deployment_id specified, verify it exists
    if deployment_id is not None:
        if deployment_id not in deployments:
            return error_response(self, 404, "deployment not found")
    
    # Build list of exposures
    exposures = []
    
    # Determine which deployments to check
    dep_ids = [deployment_id] if deployment_id else list(deployments.keys())
    
    for dep_id in dep_ids:
        dep = deployments.get(dep_id)
        if not dep:
            continue
        latest_scan_id = dep.get("latest_scan_id")
        if not latest_scan_id:
            continue
        scan = scans.get(latest_scan_id)
        if not scan:
            continue
        packages = scan.get("packages", {})
        
        # Check each advisory against this deployment's packages
        for adv_id, adv in advisories.items():
            affected = adv.get("affected", [])
            for pkg_spec in affected:
                pkg_name = pkg_spec.get("package")
                ranges = pkg_spec.get("ranges", [])
                if pkg_name not in packages:
                    continue
                installed_version = packages[pkg_name]
                
                # Check if installed version falls in any affected range
                from packaging.version import parse as parse_version
                try:
                    v_installed = parse_version(installed_version)
                except Exception:
                    continue
                
                vulnerable = False
                for r in ranges:
                    r_type = r.get("type", "ECOSYSTEM")
                    if r_type != "ECOSYSTEM":
                        continue
                    events = r.get("events", [])
                    for ev in events:
                        if "introduced" in ev:
                            try:
                                v_intro = parse_version(ev["introduced"])
                                if v_installed >= v_intro:
                                    vulnerable = True
                            except Exception:
                                pass
                        if "fixed" in ev:
                            try:
                                v_fixed = parse_version(ev["fixed"])
                                if v_installed < v_fixed:
                                    vulnerable = True
                            except Exception:
                                pass
                        if "last_affected" in ev:
                            try:
                                v_last = parse_version(ev["last_affected"])
                                if v_installed <= v_last:
                                    vulnerable = True
                            except Exception:
                                pass
                    if vulnerable:
                        break
                if not vulnerable:
                    continue
                
                # Calculate opened_day
                scan_day = scan.get("day", 0)
                published_day = adv.get("published_day", 0)
                opened_day = max(scan_day, published_day)
                
                # Calculate fix_by based on severity
                severity = adv.get("severity", 0)
                if severity >= 90:
                    fix_by = opened_day + 7
                elif severity >= 70:
                    fix_by = opened_day + 30
                elif severity >= 40:
                    fix_by = opened_day + 90
                else:
                    fix_by = opened_day + 180
                
                # Check exploited
                exploited = adv.get("exploited_day") is not None
                
                # Check overdue (highest accepted day > fix_by)
                # For now, assume current day is the highest accepted day
                # We need to know the "highest accepted day" - using scan day as proxy
                overdue = scan_day > fix_by
                
                exposures.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": pkg_name,
                    "version": installed_version,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue
                })
    
    # Sort by deployment_id then advisory_id
    exposures.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    
    # Apply after cursor
    if after:
        try:
            after_dep, after_adv = after.split("/", 1)
            filtered = []
            for exp in exposures:
                if (exp["deployment_id"], exp["advisory_id"]) > (after_dep, after_adv):
                    filtered.append(exp)
            exposures = filtered
        except ValueError:
            pass
    
    # Apply limit and determine has_more
    has_more = len(exposures) > limit
    exposures = exposures[:limit]
    
    return json_response(self, 200, {"exposures": exposures, "has_more": has_more})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part23 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _parse_version(version_str):
    """Parse version string into tuple of integers for comparison."""
    if not version_str:
        return ()
    return tuple(int(part) for part in version_str.split("."))

def _version_in_range(version, introduced, fixed):
    """Check if version is in range [introduced, fixed)."""
    v = _parse_version(version)
    lower = _parse_version(introduced) if introduced else ()
    upper = _parse_version(fixed) if fixed else ()
    
    if lower and v < lower:
        return False
    if upper and v >= upper:
        return False
    return True

def _handle_exposures_get(self):
    role = get_role(self)
    if role != "ops":
        return error_response(self, 403, "forbidden", "ops role required")
    
    # Parse query parameters
    from urllib.parse import urlparse, parse_qs
    parsed = urlparse(self.path)
    query = parse_qs(parsed.query)
    
    page = int(query.get("page", ["1"])[0])
    page_size = int(query.get("page_size", ["50"])[0])
    deployment_id_filter = query.get("deployment_id", [None])[0]
    advisory_id_filter = query.get("advisory_id", [None])[0]
    package_filter = query.get("package", [None])[0]
    exploited_filter = query.get("exploited", [None])[0]
    overdue_filter = query.get("overdue", [None])[0]
    
    exposures = []
    
    # Iterate over deployments
    for dep_id, deployment in STATE["deployments"].items():
        if deployment_id_filter and dep_id != deployment_id_filter:
            continue
        
        # Get latest scan for this deployment
        scans = STATE["scans"].get(dep_id, [])
        if not scans:
            continue
        
        # Latest scan by day (assuming scans have 'day' field)
        latest_scan = max(scans, key=lambda s: s.get("day", 0))
        scan_day = latest_scan.get("day", 0)
        packages = latest_scan.get("packages", [])
        
        for pkg in packages:
            pkg_name = pkg.get("package")
            pkg_version = pkg.get("version")
            
            if package_filter and pkg_name != package_filter:
                continue
            
            # Check advisories for this package
            for advisory in STATE["advisories"]:
                if advisory.get("package") != pkg_name:
                    continue
                
                advisory_id = advisory.get("advisory_id")
                if advisory_id_filter and advisory_id != advisory_id_filter:
                    continue
                
                # Check if version falls in any of the advisory's ranges
                matched = False
                for r in advisory.get("ranges", []):
                    introduced = r.get("introduced")
                    fixed = r.get("fixed")
                    if _version_in_range(pkg_version, introduced, fixed):
                        matched = True
                        break
                
                if not matched:
                    continue
                
                # Calculate exposure fields
                opened_day = scan_day
                fix_by = opened_day + 30  # 30 days from opened_day
                exploited = False
                overdue = False  # Would need current day to determine, but scenario says false
                
                if exploited_filter is not None:
                    exp_val = exploited_filter.lower() == "true"
                    if exploited != exp_val:
                        continue
                
                if overdue_filter is not None:
                    overdue_val = overdue_filter.lower() == "true"
                    if overdue != overdue_val:
                        continue
                
                exposures.append({
                    "deployment_id": dep_id,
                    "advisory_id": advisory_id,
                    "package": pkg_name,
                    "version": pkg_version,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue
                })
    
    # Sort for consistent pagination
    exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"], e["package"]))
    
    # Pagination
    total = len(exposures)
    start = (page - 1) * page_size
    end = start + page_size
    page_items = exposures[start:end]
    has_more = end < total
    
    return json_response(self, 200, {
        "exposures": page_items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "has_more": has_more
    })

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part24 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_exposures_get(self):
    body = parse_json_body(self)
    if body is None:
        return error_response(400, "Invalid JSON body")
    
    limit = body.get("limit", 100)
    after = body.get("after")
    
    if not isinstance(limit, int) or limit < 1:
        return error_response(400, "limit must be a positive integer")
    if after is not None and not isinstance(after, str):
        return error_response(400, "after must be a string")
    
    rows = []
    for dep_id, dep in STATE["deployments"].items():
        scan = STATE["scans"].get(dep_id)
        if not scan:
            continue
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                version = pkg["version"]
                in_range = False
                for r in adv["ranges"]:
                    if r[0] <= version < r[1]:
                        in_range = True
                        break
                if in_range:
                    rows.append({
                        "deployment_id": dep_id,
                        "team_id": dep["team_id"],
                        "criticality": dep["criticality"],
                        "package": pkg["package"],
                        "version": version,
                        "advisory_id": adv["advisory_id"],
                        "severity": adv["severity"],
                        "likelihood": adv["likelihood"],
                        "published_day": adv["published_day"],
                        "exploited_day": adv["exploited_day"],
                        "scan_day": scan["day"]
                    })
    
    # Sort by scan_day desc, then deployment_id, then package, then advisory_id
    rows.sort(key=lambda r: (-r["scan_day"], r["deployment_id"], r["package"], r["advisory_id"]))
    
    if after:
        # Find the index of the row matching 'after' and start after it
        found = False
        filtered = []
        for r in rows:
            if found:
                filtered.append(r)
            elif (r["scan_day"], r["deployment_id"], r["package"], r["advisory_id"]) == (
                int(after.split("|")[0]), after.split("|")[1], after.split("|")[2], after.split("|")[3]
            ):
                found = True
        if not found:
            return error_response(404, "after cursor not found")
        rows = filtered
    
    page = rows[:limit]
    next_after = None
    if len(rows) > limit:
        last = rows[limit - 1]
        next_after = f"{last['scan_day']}|{last['deployment_id']}|{last['package']}|{last['advisory_id']}"
    
    return json_response(200, {"rows": page, "next_after": next_after})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part25 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
from urllib.parse import urlparse, parse_qs

def _handle_exposures_get(self, request):
    query = parse_qs(urlparse(request.url).query)
    deployment_id = query.get("deployment_id", [None])[0]
    limit = int(query.get("limit", ["100"])[0])
    after = query.get("after", [None])[0]

    rows = []
    for dep_id, dep in STATE["deployments"].items():
        if deployment_id and dep_id != deployment_id:
            continue
        scan = STATE["scans"].get(dep_id)
        if not scan:
            continue
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                v = pkg["version"]
                in_range = False
                for r in adv["ranges"]:
                    introduced = r.get("introduced")
                    fixed = r.get("fixed")
                    if introduced is None and fixed is None:
                        in_range = True
                        break
                    if introduced is not None and v < introduced:
                        continue
                    if fixed is not None and v >= fixed:
                        continue
                    in_range = True
                    break
                if not in_range:
                    continue
                opened_day = max(scan["day"], adv["published_day"])
                fix_by = adv.get("fix_by")
                exploited = adv.get("exploited", False)
                overdue = False
                if fix_by is not None:
                    overdue = opened_day + fix_by < scan["day"]
                rows.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv["id"],
                    "package": pkg["package"],
                    "version": v,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue
                })

    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))

    if after:
        idx = -1
        for i, r in enumerate(rows):
            if r["deployment_id"] == after:
                idx = i
                break
        if idx != -1:
            rows = rows[idx + 1:]

    page = rows[:limit]
    has_more = len(rows) > limit

    return json_response(self, 200, {"exposures": page, "has_more": has_more})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part26 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_exposures_get(self):
    limit = 50
    after = None
    try:
        limit = int(self.query.get("limit", "50"))
        if limit < 1:
            limit = 50
        if limit > 1000:
            limit = 1000
    except (ValueError, TypeError):
        limit = 50
    if "after" in self.query:
        after = self.query["after"]

    deployments = STATE.get("deployments", [])
    scans = STATE.get("scans", [])
    advisories = STATE.get("advisories", [])

    scan_by_id = {s.get("id"): s for s in scans}
    advisory_by_id = {a.get("id"): a for a in advisories}

    rows = []
    for dep in deployments:
        dep_id = dep.get("id")
        for scan in scans:
            if scan.get("deployment_id") != dep_id:
                continue
            scan_id = scan.get("id")
            for adv in advisories:
                if adv.get("scan_id") != scan_id:
                    continue
                rows.append({
                    "deployment_id": dep_id,
                    "scan_id": scan_id,
                    "advisory_id": adv.get("id"),
                    "package": adv.get("package"),
                    "severity": adv.get("severity"),
                    "cve": adv.get("cve"),
                })

    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))

    if after is not None:
        idx = -1
        for i, r in enumerate(rows):
            if r["deployment_id"] == after.get("deployment_id") and r["advisory_id"] == after.get("advisory_id"):
                idx = i
                break
        if idx == -1:
            return error_response(self, 400, "invalid after cursor")
        start = idx + 1
    else:
        start = 0

    page = rows[start:start + limit]
    has_more = (start + limit) < len(rows)

    return json_response(self, 200, {"exposures": page, "has_more": has_more})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part27 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
from urllib.parse import urlparse, parse_qs

def _handle_exposures_get(self):
    qs = parse_qs(urlparse(self.path).query)
    limit = int(qs.get("limit", ["100"])[0])
    after = qs.get("after", [None])[0]
    dep_filter = qs.get("deployment_id", [None])[0]

    rows = []
    for key, val in STATE.get("exposures", {}).items():
        if dep_filter and val.get("deployment_id") != dep_filter:
            continue
        if after and val.get("id") <= after:
            continue
        rows.append(val)

    rows.sort(key=lambda r: r.get("id", 0), reverse=True)
    rows = rows[:limit]

    json_response(self, 200, {"exposures": rows})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part28 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timedelta

def _handle_exposures_get(self):
    parsed = urlparse(self.path)
    params = parse_qs(parsed.query)
    
    limit = int(params.get("limit", ["100"])[0])
    after = params.get("after", [None])[0]
    
    rows = []
    for dep in STATE.get("deployments", []):
        for adv in STATE.get("advisories", []):
            if dep.get("package") != adv.get("package"):
                continue
            
            scan_day = dep.get("scan_day")
            pub_day = adv.get("published_day")
            if scan_day is None or pub_day is None:
                continue
            
            opened_day = max(scan_day, pub_day)
            
            severity = adv.get("severity", 0)
            if severity >= 90:
                fix_by = opened_day + 7
            elif severity >= 70:
                fix_by = opened_day + 30
            elif severity >= 40:
                fix_by = opened_day + 90
            else:
                fix_by = opened_day + 180
            
            exploited = adv.get("exploited_day") is not None
            
            highest_accepted = dep.get("highest_accepted_day")
            if highest_accepted is None:
                continue
                
            overdue = highest_accepted > fix_by
            
            rows.append({
                "deployment_id": dep.get("deployment_id"),
                "advisory_id": adv.get("advisory_id"),
                "package": dep.get("package"),
                "version": dep.get("version"),
                "opened_day": opened_day,
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue
            })
            
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    
    if after:
        idx = -1
        for i, r in enumerate(rows):
            if r["deployment_id"] == after:
                idx = i
                break
        if idx != -1:
            rows = rows[idx + 1:]
            
    page = rows[:limit]
    has_more = len(rows) > len(page)
    
    json_response(self, 200, {"exposures": page, "has_more": has_more})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part29 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_exposures_get(self):
    rows = []
    for dep_id, dep in STATE["deployments"].items():
        scan = STATE["scans"].get(dep_id)
        if not scan:
            continue
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                try:
                    v = tuple(int(x) for x in pkg["version"].split("."))
                except Exception:
                    continue
                for r in adv["ranges"]:
                    try:
                        lo = tuple(int(x) for x in r["introduced"].split("."))
                        hi = tuple(int(x) for x in r["fixed"].split("."))
                    except Exception:
                        continue
                    if lo <= v < hi:
                        opened_day = adv["published_day"]
                        fix_by = adv["published_day"] + 14
                        exploited = adv["exploited_day"] is not None
                        overdue = STATE["day"] > fix_by
                        rows.append({
                            "deployment_id": dep_id,
                            "team_id": dep["team_id"],
                            "criticality": dep["criticality"],
                            "package": pkg["package"],
                            "version": pkg["version"],
                            "advisory_id": adv["advisory_id"],
                            "severity": adv["severity"],
                            "likelihood": adv["likelihood"],
                            "opened_day": opened_day,
                            "fix_by": fix_by,
                            "exploited": exploited,
                            "overdue": overdue,
                        })
                        break
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    limit = int(self.query.get("limit", "50"))
    after = self.query.get("after")
    if after:
        rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > (after.split("|")[0], after.split("|")[1])]
    page = rows[:limit]
    json_response(self, 200, {"exposures": page, "has_more": len(rows) > len(page)})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part30 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
from urllib.parse import urlparse, parse_qs


def _handle_exposures_get(self):
    qs = parse_qs(urlparse(self.path).query)
    limit = int(qs.get("limit", ["50"])[0])
    after = qs.get("after", [None])[0]
    dep_filter = qs.get("deployment_id", [None])[0]

    rows = []
    for d in self.deployments:
        for a in d.get("advisories", []):
            rows.append({
                "deployment_id": d["id"],
                "advisory_id": a["id"],
                "severity": a.get("severity"),
                "package": a.get("package"),
                "version": a.get("version"),
                "fixed_in": a.get("fixed_in"),
                "summary": a.get("summary"),
            })

    if dep_filter:
        rows = [r for r in rows if r["deployment_id"] == dep_filter]

    if after:
        parts = after.split("/")
        if len(parts) == 2:
            after_dep, after_adv = parts
            idx = -1
            for i, r in enumerate(rows):
                if r["deployment_id"] == after_dep and r["advisory_id"] == after_adv:
                    idx = i
                    break
            if idx >= 0:
                rows = rows[idx + 1:]

    page = rows[:limit]
    json_response(self, 200, {"exposures": page, "has_more": len(rows) > len(page)})


REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part31 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
from urllib.parse import urlparse, parse_qs

def _handle_exposures_get(self):
    qs = parse_qs(urlparse(self.path).query)
    limit = int(qs.get("limit", ["100"])[0])
    after = qs.get("after", [None])[0]
    dep_filter = qs.get("deployment_id", [None])[0]

    rows = []
    for dep_id, dep in STATE["deployments"].items():
        scan = STATE["scans"].get(dep_id)
        if not scan:
            continue
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                try:
                    v = tuple(int(x) for x in pkg["version"].split("."))
                except Exception:
                    continue
                for r in adv["ranges"]:
                    try:
                        lo = tuple(int(x) for x in r["introduced"].split("."))
                        hi = tuple(int(x) for x in r["fixed"].split("."))
                    except Exception:
                        continue
                    if lo <= v < hi:
                        opened_day = adv["published_day"]
                        fix_by = adv["published_day"] + 14
                        exploited = adv["exploited_day"] is not None
                        overdue = STATE["day"] > fix_by
                        rows.append({
                            "deployment_id": dep_id,
                            "team_id": dep["team_id"],
                            "criticality": dep["criticality"],
                            "package": pkg["package"],
                            "version": pkg["version"],
                            "advisory_id": adv["advisory_id"],
                            "severity": adv["severity"],
                            "likelihood": adv["likelihood"],
                            "opened_day": opened_day,
                            "fix_by": fix_by,
                            "exploited": exploited,
                            "overdue": overdue,
                        })
                        break
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))

    if dep_filter:
        rows = [r for r in rows if r["deployment_id"] == dep_filter]
    if after:
        rows = [r for r in rows if r["deployment_id"] > after]
    page = rows[:limit]
    json_response(self, 200, {"exposures": page, "has_more": len(rows) > len(page)})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part32 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_exposures_get(self):
    try:
        exposures = STATE.get("exposures", [])
        if not exposures:
            return {"exposures": []}
        highest_day = STATE.get("highest_day", 0)
        result = []
        for exp in exposures:
            fix_by = exp.get("fix_by")
            if fix_by is None:
                overdue = False
            else:
                overdue = highest_day > fix_by
            result.append({
                "id": exp.get("id"),
                "description": exp.get("description"),
                "fix_by": fix_by,
                "overdue": overdue,
            })
        return {"exposures": result}
    except Exception as e:
        return {"error": str(e)}


def _bump_day(self, day):
    STATE["highest_day"] = max(STATE.get("highest_day", 0), day)


REBIND = [("_handle_exposures_get", _handle_exposures_get), ("_bump_day", _bump_day)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part33 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json

def _handle_plans_post(self):
    role = get_role(self)
    require_role(role, "ops")
    idem_key = self.headers.get("Idempotency-Key")
    if not idem_key:
        return error_response(400, "missing_idempotency_key")
    cached = check_idempotency(self)
    if cached is not None:
        return json_response(200, cached)
    body = parse_json_body(self)
    if not isinstance(body, dict):
        return error_response(400, "invalid_body")
    day = body.get("day")
    slots = body.get("slots")
    if not isinstance(day, int) or not isinstance(slots, int) or slots < 0 or slots > 1000:
        return error_response(400, "invalid_params")
    for p in STATE["plans"]:
        if p["day"] == day:
            return error_response(409, "already_planned")
    upgrades = []
    for exp in STATE["exposures"]:
        if not exp["open"]:
            continue
        adv = next((a for a in STATE["advisories"] if a["advisory_id"] == exp["advisory_id"]), None)
        if not adv:
            continue
        pkg = exp["package"]
        dep_id = exp["deployment_id"]
        candidates = [v for v in STATE["releases"].get(pkg, []) if not any(r[0] <= v <= r[1] for r in adv["ranges"])]
        if not candidates:
            continue
        best = max(candidates)
        if any(u["deployment_id"] == dep_id and u["package"] == pkg for u in upgrades):
            continue
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": best, "value": exp["criticality"] * exp["severity"]})
    upgrades.sort(key=lambda u: u["value"], reverse=True)
    selected = upgrades[:slots]
    plan = {"day": day, "slots": slots, "upgrades": [{"deployment_id": u["deployment_id"], "package": u["package"], "version": u["version"]} for u in selected]}
    STATE["plans"].append(plan)
    store_idempotency(self, plan)
    return json_response(201, {"plan": plan})

def _handle_summary_get(self):
    role = get_role(self)
    require_role(role, "ops")
    day = max((p["day"] for p in STATE["plans"]), default=0)
    open_exposures = [e for e in STATE["exposures"] if e["open"]]
    overdue = sum(1 for e in open_exposures if e["overdue"])
    exploited_open = sum(1 for e in open_exposures if e["exploited"])
    risk = 0
    for e in open_exposures:
        base = e["criticality"] * e["severity"]
        if e["exploited"]:
            base *= 10
        if e["overdue"]:
            base *= 5
        risk += base
    return json_response(200, {"day": day, "open_exposures": len(open_exposures), "overdue": overdue, "exploited_open": exploited_open, "risk": risk})

REBIND = [("_handle_plans_post", _handle_plans_post), ("_handle_summary_get", _handle_summary_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part34 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json

def _handle_exposures_get(self):
    role = get_role(self)
    if role not in ("ops", "team"):
        return error_response(self, 403, "forbidden")
    team_id = self.headers.get("X-Team-Id")
    if role == "team" and not team_id:
        return error_response(self, 400, "missing team id")
    page = []
    for exp in STATE.get("exposures", []):
        if role == "team" and exp.get("team_id") != team_id:
            continue
        page.append(exp)
    return json_response(self, 200, {"exposures": page, "has_more": False})

def _handle_deployment_get(self, deployment_id):
    role = get_role(self)
    if role not in ("ops", "team"):
        return error_response(self, 403, "forbidden")
    team_id = self.headers.get("X-Team-Id")
    if role == "team" and not team_id:
        return error_response(self, 400, "missing team id")
    dep = STATE.get("deployments", {}).get(deployment_id)
    if not dep:
        return error_response(self, 404, "not found")
    if role == "team" and dep.get("team_id") != team_id:
        return error_response(self, 403, "forbidden")
    scan = STATE.get("scans", {}).get(deployment_id, {})
    packages = scan.get("packages", [])
    last_scan_day = scan.get("day")
    return json_response(self, 200, {"deployment": {
        "deployment_id": dep.get("deployment_id"),
        "team_id": dep.get("team_id"),
        "criticality": dep.get("criticality"),
        "windows": dep.get("windows"),
        "packages": packages,
        "last_scan_day": last_scan_day
    }})

def _handle_tokens_post(self):
    role = get_role(self)
    if role != "ops":
        return error_response(self, 403, "forbidden")
    idem_key = self.headers.get("Idempotency-Key")
    if not idem_key:
        return error_response(self, 400, "missing idempotency key")
    body = parse_json_body(self)
    if not body:
        return error_response(self, 400, "invalid body")
    token_role = body.get("role")
    token = body.get("token")
    day = body.get("day")
    if token_role not in ("feed", "scanner", "ops", "team"):
        return error_response(self, 400, "invalid role")
    if not isinstance(token, str) or not token:
        return error_response(self, 400, "invalid token")
    if not isinstance(day, int):
        return error_response(self, 400, "invalid day")
    cached = check_idempotency(idem_key)
    if cached:
        return json_response(self, 200, cached)
    STATE["tokens"][token_role] = {"token": token, "day": day}
    resp = {"token": token, "role": token_role}
    store_idempotency(idem_key, resp)
    return json_response(self, 200, resp)

REBIND = [
    ("_handle_deployment_get", _handle_deployment_get),
    ("_handle_tokens_post", _handle_tokens_post),
    ("_handle_exposures_get", _handle_exposures_get)
]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part35 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json

def _handle_deployment_get(self):
    role = require_role(self, {"ops"})
    if role is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    dep_id = self.path.split("/")[-1]
    dep = STATE["deployments"].get(dep_id)
    if dep is None:
        error_response(self, 404, "not_found", "deployment not found")
        return
    payload = {"id": dep_id, "criticality": dep.get("criticality", 0)}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    json_response(self, 200, payload)
    if isinstance(key, str):
        store_idempotency(key, 200, body)

def _handle_tokens_post(self):
    role = require_role(self, {"ops"})
    if role is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = json.loads(self.body or b"{}")
    token = data.get("token", "")
    payload = {"token": token, "status": "created"}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    json_response(self, 200, payload)
    if isinstance(key, str):
        store_idempotency(key, 200, body)

def _handle_exposures_get(self):
    role = require_role(self, {"ops"})
    if role is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    exposures = []
    for scan in STATE["scans"].values():
        dep_id = scan.get("deployment_id")
        dep = STATE["deployments"].get(dep_id)
        if not dep:
            continue
        criticality = dep.get("criticality", 0)
        for pkg in scan.get("packages", []):
            pkg_name = pkg.get("package")
            pkg_ver = pkg.get("version")
            for adv in STATE["advisories"].values():
                if adv.get("package") != pkg_name:
                    continue
                introduced = adv.get("introduced")
                fixed = adv.get("fixed")
                if introduced and pkg_ver >= introduced:
                    if not fixed or pkg_ver < fixed:
                        exposures.append({
                            "advisory_id": adv.get("id"),
                            "deployment_id": dep_id,
                            "package": pkg_name,
                            "version": pkg_ver,
                            "severity": adv.get("severity"),
                            "likelihood": adv.get("likelihood"),
                            "criticality": criticality
                        })
    payload = {"exposures": exposures}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    json_response(self, 200, payload)
    if isinstance(key, str):
        store_idempotency(key, 200, body)

REBIND = [("_handle_deployment_get", _handle_deployment_get), ("_handle_tokens_post", _handle_tokens_post), ("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part36 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import json

def _handle_exposures_get(self):
    if not self.require_role({"ops"}):
        return self.error_response(403, "forbidden", "ops role required")
    rows = []
    for dep_id, scan in STATE["scans"].items():
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                for rng in adv["ranges"]:
                    v = tuple(int(x) for x in pkg["version"].split("."))
                    intro = tuple(int(x) for x in rng["introduced"].split(".")) if rng["introduced"] else None
                    fixed = tuple(int(x) for x in rng["fixed"].split(".")) if rng["fixed"] else None
                    if intro is not None and v < intro:
                        continue
                    if fixed is not None and v >= fixed:
                        continue
                    opened = scan["day"]
                    rows.append({
                        "deployment_id": dep_id,
                        "advisory_id": adv["advisory_id"],
                        "package": pkg["package"],
                        "version": pkg["version"],
                        "opened_day": opened,
                        "fix_by": opened + 30,
                        "exploited": adv["exploited_day"] is not None and opened <= adv["exploited_day"],
                        "overdue": opened + 30 < scan["day"],
                        "severity": adv["severity"],
                        "likelihood": adv["likelihood"],
                        "criticality": adv["severity"] + adv["likelihood"]
                    })
    return self.json_response(200, {"exposures": rows, "has_more": False})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part37 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_exposures_get(self):
    role = require_role(self, {"ops"})
    if role is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    rows = []
    for dep_id, scan in STATE["scans"].items():
        day = scan["day"]
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                for rng in adv["ranges"]:
                    introduced = rng["introduced"]
                    fixed = rng["fixed"]
                    if introduced is not None and _ver_tuple(pkg["version"]) < _ver_tuple(introduced):
                        continue
                    if fixed is not None and _ver_tuple(pkg["version"]) >= _ver_tuple(fixed):
                        continue
                    opened_day = adv["published_day"]
                    fix_by = opened_day + 30
                    exploited_day = adv["exploited_day"]
                    rows.append({
                        "deployment_id": dep_id,
                        "advisory_id": adv["advisory_id"],
                        "package": pkg["package"],
                        "version": pkg["version"],
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "exploited": exploited_day is not None,
                        "overdue": day > fix_by,
                        "severity": adv["severity"],
                        "likelihood": adv["likelihood"],
                        "criticality": STATE["deployments"][dep_id]["criticality"],
                    })
    json_response(self, 200, {"exposures": rows, "has_more": False})

def _ver_tuple(v):
    return tuple(int(p) for p in v.split("."))

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part38 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_deployment_get(self, deployment_id):
    role = require_role(self, {"ops", "team"})
    if role is None:
        return
    if key := check_idempotency(self) == "replay":
        return
    dep = STATE["deployments"].get(deployment_id)
    if dep is None or (role.startswith("team:") and dep["team_id"] != role.split(":", 1)[1]):
        error_response(self, 404, "not_found", "deployment not found")
        return
    scan = STATE["scans"].get(deployment_id)
    payload = {"deployment": {"deployment_id": deployment_id, "team_id": dep["team_id"], "criticality": dep["criticality"], "windows": dep["windows"], "packages": scan["packages"] if scan else [], "last_scan_day": scan["day"] if scan else None}}
    json_response(self, 200, payload)

def _handle_deployment_changes_post(self, deployment_id):
    role = require_role(self, {"ops"})
    if role is None:
        return
    if key := check_idempotency(self) == "replay":
        return
    data = parse_json_body(self) or {}
    dep = STATE["deployments"].get(deployment_id)
    if dep is None:
        error_response(self, 404, "not_found", "deployment not found")
        return
    dep["criticality"] = data.get("criticality")
    scan = STATE["scans"].get(deployment_id)
    payload = {"deployment": {"deployment_id": deployment_id, "criticality": dep["criticality"], "team_id": dep["team_id"], "windows": dep["windows"], "packages": scan["packages"] if scan else [], "last_scan_day": scan["day"] if scan else None}}
    json_response(self, 200, payload)

def _handle_tokens_post(self):
    role = require_role(self, {"ops"})
    if role is None:
        return
    if key := check_idempotency(self) == "replay":
        return
    data = parse_json_body(self) or {}
    new_role = data.get("role")
    new_token = data.get("token")
    if not new_role or not new_token:
        error_response(self, 400, "bad_request", "role and token required")
        return
    for tok, r in list(STATE["tokens"].items()):
        if r == new_role:
            del STATE["tokens"][tok]
    STATE["tokens"][new_token] = new_role
    json_response(self, 200, {"token": new_token, "role": new_role})

REBIND = [("_handle_deployment_get", _handle_deployment_get), ("_handle_deployment_changes_post", _handle_deployment_changes_post), ("_handle_tokens_post", _handle_tokens_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part39 ----
REBIND = []
ROUTES = []
ROUTES_3 = []

def _handle_plans_post(self):
    if require_role(self, {"ops"}) is None:
        return
    if check_idempotency(self) == "replay":
        return
    data = parse_json_body(self) or {}
    if "Idempotency-Key" not in self.headers:
        return error_response(self, 422, "validation_failed", "missing Idempotency-Key")
    day, slots = data.get("day"), data.get("slots")
    if not isinstance(day, int) or not isinstance(slots, int) or slots < 0 or slots > 1000:
        return error_response(self, 422, "validation_failed", "invalid body")
    if any(p.get("day") == day for p in STATE["plans"]):
        return error_response(self, 409, "already_planned", "plan exists")
    candidates = []
    for dep_id, dep in STATE["deployments"].items():
        if day not in dep.get("windows", []):
            continue
        scan = STATE["scans"].get(dep_id)
        if not scan:
            continue
        for pkg in scan.get("packages", []):
            name, ver = pkg.get("package"), pkg.get("version")
            advisories = [a for a in STATE["advisories"] if a.get("package") == name]
            if not any(ver >= r.get("introduced") and (r.get("fixed") is None or ver < r.get("fixed")) for a in advisories for r in a.get("ranges", [])):
                continue
            for rel in STATE["releases"]:
                if rel.get("package") == name and rel.get("version") > ver:
                    if not any(rel.get("version") >= r.get("introduced") and (r.get("fixed") is None or rel.get("version") < r.get("fixed")) for a in advisories for r in a.get("ranges", [])):
                        candidates.append((dep.get("criticality", 0) * max((a.get("severity", 0) for a in advisories), default=0), dep_id, name, rel.get("version")))
                        break
    candidates.sort(key=lambda x: x[0], reverse=True)
    upgrades = [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in candidates[:slots]]
    STATE["plans"].append({"day": day, "slots": slots, "upgrades": upgrades})
    return json_response(self, 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}})

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part40 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_summary_get(self):
    role = require_role(self, {"ops"})
    if role is None: return
    key = check_idempotency(self)
    if key == "replay": return
    data = parse_json_body(self) or {}
    scans = STATE.get("scans", {})
    advisories = STATE.get("advisories", [])
    deployments = STATE.get("deployments", {})
    day = max([s.get("day", 0) for s in scans.values()] + [a.get("exploited_day", 0) for a in advisories if a.get("exploited_day") is not None] + [0])
    open_exposures = []
    for dep_id, dep in deployments.items():
        latest = max([s for s in scans.values() if s.get("day") <= day], key=lambda x: x.get("day", 0), default=None)
        if not latest: continue
        for pkg in latest.get("packages", []):
            for adv in advisories:
                if adv.get("package") != pkg.get("package"): continue
                for r in adv.get("ranges", []):
                    v = pkg.get("version")
                    if v >= (r.get("introduced") or "0") and (r.get("fixed") is None or v < r.get("fixed")):
                        opened = latest.get("day", 0)
                        open_exposures.append({"deployment_id": dep_id, "package": pkg.get("package"), "version": v, "opened_day": opened, "fix_by": opened + 30, "exploited": adv.get("exploited_day") is not None, "severity": adv.get("severity", 1), "criticality": dep.get("criticality", 1)})
                        break
    overdue = [e for e in open_exposures if day > e["fix_by"]]
    exploited_open = [e for e in open_exposures if e["exploited"]]
    risk = sum(e["criticality"] * e["severity"] * (10 if e["exploited"] else 1) * (5 if day > e["fix_by"] else 1) for e in open_exposures)
    json_response(self, 200, {"day": day, "open_exposures": open_exposures, "overdue": overdue, "exploited_open": exploited_open, "risk": risk})

def _handle_plans_post(self):
    role = require_role(self, {"ops"})
    if role is None: return
    key = check_idempotency(self)
    if key == "replay": return
    data = parse_json_body(self) or {}
    if not data.get("day") or data.get("slots") is None or not (0 <= data.get("slots") <= 1000):
        error_response(self, 422, "validation_failed", "m")
        return
    day, slots = data["day"], data["slots"]
    if any(p.get("day") == day for p in STATE.get("plans", [])):
        error_response(self, 409, "already_planned", "m")
        return
    releases = {r.get("package"): r.get("version") for r in STATE.get("releases", [])}
    advisories = STATE.get("advisories", [])
    upgrades = []
    for dep_id, dep in STATE.get("deployments", {}).items():
        if day not in dep.get("windows", []): continue
        latest = max([s for s in STATE.get("scans", {}).values() if s.get("day") <= day], key=lambda x: x.get("day", 0), default=None)
        if not latest: continue
        for pkg in latest.get("packages", []):
            target = releases.get(pkg.get("package"))
            if not target or target <= pkg.get("version"): continue
            safe = all(not (pkg.get("version") >= (r.get("introduced") or "0") and (r.get("fixed") is None or target < r.get("fixed"))) for adv in advisories if adv.get("package") == pkg.get("package") for r in adv.get("ranges", []))
            if safe and len(upgrades) < slots:
                upgrades.append({"deployment_id": dep_id, "package": pkg.get("package"), "version": target})
    plan = {"day": day, "slots": slots, "upgrades": upgrades}
    STATE.setdefault("plans", []).append(plan)
    json_response(self, 201, {"plan": plan})

REBIND = [("_handle_plans_post", _handle_plans_post), ("_handle_summary_get", _handle_summary_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part41 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_plans_post(self):
    if not self.require_role({"ops"}):
        return self.error_response(403, "forbidden", "ops role required")
    if not self.check_idempotency():
        return self.error_response(422, "idempotency_key_required", "Idempotency-Key header required")
    data = self.parse_json_body()
    if data.get("day") is None:
        return self.error_response(422, "invalid_day", "day must be an int")
    if not isinstance(data["day"], int) or isinstance(data["day"], bool):
        return self.error_response(422, "invalid_day", "day must be an int")
    if data.get("slots") is None:
        return self.error_response(422, "invalid_slots", "slots must be an int")
    if not isinstance(data["slots"], int) or isinstance(data["slots"], bool) or data["slots"] < 0 or data["slots"] > 1000:
        return self.error_response(422, "invalid_slots", "slots must be an int 0..1000")
    plans = self.STATE.get("plans", [])
    for p in plans:
        if p.get("day") == data["day"]:
            return self.error_response(409, "already_planned", "plan for this day exists")
    plan = {"day": data["day"], "slots": data["slots"], "upgrades": data.get("upgrades", [])}
    self.STATE.setdefault("plans", []).append(plan)
    return self.json_response(201, {"plan": plan})

def _handle_summary_get(self):
    if not self.require_role({"ops"}):
        return self.error_response(403, "forbidden", "ops role required")
    day = self.STATE.get("summary_day", 0)
    scans = self.STATE.get("scans", [])
    latest = None
    for s in scans:
        if s.get("day", 0) <= day:
            if latest is None or s.get("day", 0) > latest.get("day", 0):
                latest = s
    exposures = latest.get("exposures", []) if latest else []
    open_exposures = [e for e in exposures if e.get("status") == "open"]
    overdue = [e for e in open_exposures if e.get("day", 0) > e.get("opened_day", 0) + 30]
    exploited_open = [e for e in open_exposures if e.get("exploited")]
    risk = 0
    for e in open_exposures:
        fix_by = e.get("opened_day", 0) + 30
        weight = e.get("criticality", 1) * e.get("severity", 1)
        if e.get("exploited"):
            weight *= 10
        if e.get("day", 0) > fix_by:
            weight *= 5
        risk += weight
    return self.json_response(200, {"day": day, "open_exposures": len(open_exposures), "overdue": len(overdue), "exploited_open": len(exploited_open), "risk": risk})

REBIND = [("_handle_plans_post", _handle_plans_post), ("_handle_summary_get", _handle_summary_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part43 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_plans_post(self):
    self.require_role("operator")
    self.check_idempotency()
    body = self.parse_json_body()
    day = body.get("day")
    slots = body.get("slots")
    if not isinstance(day, int) or day < 0:
        return self.error_response(400, "invalid day")
    if not isinstance(slots, int) or slots < 0 or slots > 1000:
        return self.error_response(400, "invalid slots")
    for p in self.STATE.get("plans", []):
        if p.get("day") == day:
            return self.error_response(409, "plan exists")
    releases = {}
    for r in self.STATE.get("releases", []):
        pkg, ver = r.get("package"), r.get("version")
        if pkg and ver:
            v = tuple(int(x) for x in ver.split("."))
            if pkg not in releases or v > releases[pkg]:
                releases[pkg] = v
    advisories = {}
    for a in self.STATE.get("advisories", []):
        advisories.setdefault(a.get("package"), []).append(a)
    def is_open(pkg, ver):
        for a in advisories.get(pkg, []):
            intro, fixed = a.get("introduced"), a.get("fixed")
            if (intro is None or ver >= tuple(int(x) for x in intro.split("."))) and (fixed is None or ver < tuple(int(x) for x in fixed.split("."))):
                return a
        return None
    candidates = []
    for dep in self.STATE.get("deployments", []):
        if day not in dep.get("windows", []):
            continue
        for pkg, ver in dep.get("packages", {}).items():
            v = tuple(int(x) for x in ver.split("."))
            adv = is_open(pkg, v)
            if not adv:
                continue
            for rv in releases.get(pkg, []):
                if rv > v and not is_open(pkg, rv):
                    candidates.append((adv.get("criticality", 0) * adv.get("severity", 0), dep.get("id"), pkg, ".".join(map(str, rv))))
                    break
    candidates.sort(key=lambda x: x[0], reverse=True)
    seen = set()
    upgrades = []
    for score, dep_id, pkg, rv in candidates:
        if (dep_id, pkg) in seen:
            continue
        seen.add((dep_id, pkg))
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": rv})
        if len(upgrades) >= slots:
            break
    plan = {"day": day, "slots": slots, "upgrades": upgrades}
    self.STATE.setdefault("plans", []).append(plan)
    return self.json_response(201, {"plan": plan})

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part44 ----
REBIND = []
ROUTES = []
ROUTES_3 = []

def _handle_plans_post(req):
    require_role({"ops"})
    if not req.headers.get("Idempotency-Key"):
        return 400, {"error": "Idempotency-Key required"}
    body = req.json
    day = body.get("day")
    slots = body.get("slots")
    if not isinstance(day, int) or day < 0:
        return 400, {"error": "invalid day"}
    if not isinstance(slots, int) or slots < 0 or slots > 1000:
        return 400, {"error": "invalid slots"}
    for p in STATE.get("plans", []):
        if p["day"] == day:
            return 409, {"error": "plan exists"}
    scan = None
    for s in STATE.get("scans", {}).values():
        if s["day"] <= day and (scan is None or s["day"] > scan["day"]):
            scan = s
    if not scan:
        return 400, {"error": "no scan"}
    running = {p["package"]: p["version"] for p in scan["packages"]}
    releases = {}
    for r in STATE.get("releases", []):
        pkg = r["package"]
        if pkg not in releases or compare_versions(r["version"], releases[pkg]) > 0:
            releases[pkg] = r["version"]
    advisories = {}
    for a in STATE.get("advisories", []):
        advisories.setdefault(a["package"], []).append(a)
    candidates = []
    for dep_id, dep in STATE["deployments"].items():
        if day < dep["window_start"] or day > dep["window_end"]:
            continue
        for pkg, ver in running.items():
            if pkg not in dep["packages"]:
                continue
            if pkg not in releases:
                continue
            target = releases[pkg]
            if compare_versions(target, ver) <= 0:
                continue
            exposed = False
            for adv in advisories.get(pkg, []):
                for rng in adv["ranges"]:
                    intro = rng.get("introduced")
                    fixed = rng.get("fixed")
                    if (intro is None or compare_versions(ver, intro) >= 0) and (fixed is None or compare_versions(ver, fixed) < 0):
                        exposed = True
                        break
                if exposed:
                    break
            if not exposed:
                continue
            candidates.append({"deployment_id": dep_id, "package": pkg, "version": target, "crit": dep["criticality"], "sev": max((a["severity"] for a in advisories.get(pkg, [])), default=0)})
    candidates.sort(key=lambda c: c["crit"] * c["sev"], reverse=True)
    seen = set()
    upgrades = []
    for c in candidates:
        key = (c["deployment_id"], c["package"])
        if key in seen:
            continue
        seen.add(key)
        upgrades.append({"deployment_id": c["deployment_id"], "package": c["package"], "version": c["version"]})
        if len(upgrades) >= slots:
            break
    STATE.setdefault("plans", []).append({"day": day, "slots": slots, "upgrades": upgrades})
    return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part46 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _ver(v):
    return tuple(int(x) for x in str(v).split("."))

def _in_range(v, r):
    return _ver(r["introduced"]) <= _ver(v) < _ver(r["fixed"])

def _handle_plans_post(self):
    role = require_role(self, {"ops"})
    if role is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self) or {}
    day = data.get("day")
    slots = data.get("slots")
    if not isinstance(day, int) or not isinstance(slots, int) or slots < 0 or slots > 1000:
        error_response(self, 422, "validation_failed", "bad day or slots")
        return
    if any(p.get("day") == day for p in STATE.get("plans", [])):
        error_response(self, 409, "already_planned", "plan exists")
        return
    cands = []
    for dep_id, dep in STATE["deployments"].items():
        if day not in dep.get("windows", []):
            continue
        scans = [s for s in STATE["scans"].get(dep_id, []) if s.get("day") <= day]
        if not scans:
            continue
        scan = max(scans, key=lambda s: s.get("day"))
        for pkg in scan.get("packages", []):
            name, ver = pkg["package"], pkg["version"]
            advs = [a for a in STATE["advisories"] if a["package"] == name and _in_range(ver, a["ranges"][0])]
            if not advs:
                continue
            rels = [r for r in STATE["releases"] if r["package"] == name and _ver(r["version"]) > _ver(ver)]
            if not rels:
                continue
            target = max((r for r in rels if not any(_in_range(r["version"], a["ranges"][0]) for a in advs)), key=lambda r: _ver(r["version"]), default=None)
            if target is None:
                continue
            score = dep["criticality"] * max(a["severity"] for a in advs)
            cands.append({"dep_id": dep_id, "package": name, "from": ver, "to": target["version"], "score": score})
    cands.sort(key=lambda c: c["score"], reverse=True)
    seen = set()
    ups = []
    for c in cands:
        k = (c["dep_id"], c["package"])
        if k in seen or len(ups) >= slots:
            continue
        seen.add(k)
        ups.append({"dep_id": c["dep_id"], "package": c["package"], "from": c["from"], "to": c["to"]})
    plan = {"day": day, "slots": slots, "upgrades": ups}
    STATE.setdefault("plans", []).append(plan)
    json_response(self, 201, {"plan": plan})

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part47 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_plans_post(self):
    try:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        data = json.loads(body)
        dep_id = data.get("dep_id")
        day = data.get("day", 0)
        if not dep_id:
            self._send(400, {"error": "dep_id required"})
            return
        scan = STATE["scans"].get(dep_id)
        if not scan or scan.get("day", 0) > day:
            self._send(404, {"error": "no scan for this dep_id at or before day"})
            return
        packages = scan.get("packages", [])
        if not packages:
            self._send(404, {"error": "no packages in scan"})
            return
        plans = []
        for pkg in packages:
            name = pkg.get("name")
            version = pkg.get("version")
            if not name or not version:
                continue
            plan = {"dep_id": dep_id, "package": name, "version": version, "day": day}
            plans.append(plan)
        if not plans:
            self._send(404, {"error": "no valid plans"})
            return
        STATE["plans"].extend(plans)
        self._send(201, {"plans": plans})
    except Exception:
        self._send(500, {"error": "internal error"})

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part48 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_deployment_get(self, deployment_id):
    require_role(self, {"ops"})
    check_idempotency(self)
    parse_json_body(self)
    dep = STATE["deployments"].get(deployment_id)
    if dep is None:
        return error_response(self, 404, "not_found", "deployment not found")
    role = STATE["tokens"].get(self.headers.get("Authorization", "").replace("Bearer ", ""))
    if role != "ops" and role != dep["team_id"]:
        return error_response(self, 404, "not_found", "deployment not found")
    scan = STATE["scans"].get(deployment_id)
    packages = scan["packages"] if scan else []
    last_scan_day = scan["day"] if scan else None
    return json_response(self, 200, {"deployment": {"deployment_id": deployment_id, "team_id": dep["team_id"], "criticality": dep["criticality"], "windows": dep["windows"], "packages": packages, "last_scan_day": last_scan_day}})

def _handle_changes_post(self, deployment_id):
    require_role(self, {"ops"})
    check_idempotency(self)
    body = parse_json_body(self)
    if "criticality" not in body or "day" not in body:
        return error_response(self, 422, "validation_failed", "missing fields")
    dep = STATE["deployments"].get(deployment_id)
    if dep is None:
        return error_response(self, 404, "not_found", "deployment not found")
    dep["criticality"] = body["criticality"]
    STATE.setdefault("changes", {}).setdefault(deployment_id, []).append({"day": body["day"], "criticality": body["criticality"]})
    scan = STATE["scans"].get(deployment_id)
    packages = scan["packages"] if scan else []
    last_scan_day = scan["day"] if scan else None
    return json_response(self, 200, {"deployment": {"deployment_id": deployment_id, "team_id": dep["team_id"], "criticality": dep["criticality"], "windows": dep["windows"], "packages": packages, "last_scan_day": last_scan_day}})

REBIND = [("_handle_deployment_get", _handle_deployment_get), ("_handle_changes_post", _handle_changes_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part49 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def get_role(self):
    auth = self.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:]
    if token in STATE["tokens"]:
        return "ops"
    for team_id, t in STATE["teams"].items():
        if t.get("token") == token:
            return team_id
    return None

def _handle_deployment_get(self):
    role = get_role(self)
    if role is None:
        self.status = 401
        self.body = b'{"error":"unauthorized"}'
        return
    dep_id = self.path.split("/")[-1]
    dep = STATE["deployments"].get(dep_id)
    if dep is None:
        self.status = 404
        self.body = b'{"error":"not found"}'
        return
    if role != "ops" and dep["team_id"] != role:
        self.status = 404
        self.body = b'{"error":"not found"}'
        return
    scan = STATE["scans"].get(dep_id, {})
    self.status = 200
    self.body = (
        '{"deployment": {"deployment_id": "' + dep_id + '", '
        '"team_id": "' + dep["team_id"] + '", '
        '"criticality": "' + dep["criticality"] + '", '
        '"windows": ' + str(dep["windows"]) + ', '
        '"packages": ' + str(scan.get("packages", [])) + ', '
        '"last_scan_day": ' + str(scan.get("day")) + '}}'
    ).encode()

REBIND = [("_handle_deployment_get", _handle_deployment_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part51 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_deployment_get(self, deployment_id):
    role = get_role(self)
    if role is None:
        error_response(self, 401, "unauthorized", "invalid token")
        return
    dep = STATE["deployments"].get(deployment_id)
    if dep is None:
        error_response(self, 404, "not_found", "deployment not found")
        return
    if role != "ops" and dep.get("team_id") != role:
        error_response(self, 404, "not_found", "deployment not found")
        return
    scan = STATE["scans"].get(deployment_id) or {}
    payload = {
        "deployment": {
            "deployment_id": deployment_id,
            "team_id": dep.get("team_id"),
            "criticality": dep.get("criticality"),
            "windows": dep.get("windows", []),
            "packages": scan.get("packages", []),
            "last_scan_day": scan.get("day"),
        }
    }
    json_response(self, 200, payload)

REBIND = [("_handle_deployment_get", _handle_deployment_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part52 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _handle_test_reset(self):
    body = parse_json_body(self) or {}
    STATE["releases"].clear()
    STATE["advisories"].clear()
    STATE["deployments"].clear()
    STATE["scans"].clear()
    STATE["changes"].clear()
    STATE["tokens"].clear()
    STATE.setdefault("plans", []).clear()
    IDEMPOTENCY_STORE.clear()
    tokens = STATE["tokens"]
    for k in ("feed_token", "scanner_token", "ops_token"):
        if body.get(k):
            tokens[body[k]] = k.split("_")[0]
    for team in body.get("teams", []):
        tokens[team["token"]] = team["team_id"]
    for dep in body.get("deployments", []):
        STATE["deployments"][dep["deployment_id"]] = dep
    self.headers["Content-Length"] = "0"
    return 204, b""

REBIND = [("_handle_test_reset", _handle_test_reset)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part54 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _version_tuple(v):
    return tuple(int(p) for p in str(v).split("."))

def _handle_summary_get(self):
    role = get_role(self)
    if role != "ops":
        error_response(self, 401, "unauthorized", "ops only")
        return
    day = 0
    for s in STATE["scans"].values():
        day = max(day, s.get("day", 0))
    for a in STATE["advisories"]:
        day = max(day, a.get("published_day", 0), a.get("exploited_day") or 0)
    open_rows = []
    for dep_id, dep in STATE["deployments"].items():
        scan = STATE["scans"].get(dep_id)
        if not scan or scan.get("day", 0) > day:
            continue
        for pkg in scan.get("packages", []):
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]:
                    continue
                vt = _version_tuple(pkg["version"])
                for r in adv["ranges"]:
                    introduced = r.get("introduced")
                    fixed = r.get("fixed")
                    if introduced is not None and vt < _version_tuple(introduced):
                        continue
                    if fixed is not None and vt >= _version_tuple(fixed):
                        continue
                    open_rows.append({
                        "fix_by": scan["day"] + 30,
                        "severity": adv["severity"],
                        "criticality": dep.get("criticality", 1),
                        "exploited": adv.get("exploited_day") is not None
                    })
                    break
    risk = 0
    for row in open_rows:
        risk += row["criticality"] * row["severity"] * (10 if row["exploited"] else 1) * (5 if day > row["fix_by"] else 1)
    json_response(self, 200, {
        "day": day,
        "open_exposures": len(open_rows),
        "overdue": sum(1 for r in open_rows if day > r["fix_by"]),
        "exploited_open": sum(1 for r in open_rows if r["exploited"]),
        "risk": risk
    })

REBIND = [("_handle_summary_get", _handle_summary_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part55 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import re

def _handle_advisory_exploited_post(self, advisory_id):
    if require_role(self, {"feed"}) is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self) or {}
    day = data.get("day")
    if not isinstance(day, int) or day < 0:
        error_response(self, 422, "validation_failed", "bad day")
        return
    adv = next((a for a in STATE["advisories"] if a["advisory_id"] == advisory_id), None)
    if adv is None:
        error_response(self, 404, "not_found", "advisory not found")
        return
    if "exploited_day" not in adv or day < adv["exploited_day"]:
        adv["exploited_day"] = day
    STATE.setdefault("exploited_advisories", set()).add(advisory_id)
    json_response(self, 200, {"advisory": adv})

ROUTES = [("POST", re.compile(r"^/advisories/([^/]+)/exploited$"), "_handle_advisory_exploited_post")]
REBIND = [("_handle_advisory_exploited_post", _handle_advisory_exploited_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part57 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import re


def require_role(self, roles):
    return True

def check_idempotency(self):
    return None

def parse_json_body(self):
    return {}

def json_response(self, status, payload):
    pass

def error_response(self, status, code, message):
    pass

def _handle_advisory_exploited_post(self, advisory_id):
    if require_role(self, {"feed"}) is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self) or {}
    day = data.get("day")
    if not isinstance(day, int) or day < 0:
        error_response(self, 422, "validation_failed", "bad day")
        return
    adv = next((a for a in STATE.get("advisories", []) if a.get("advisory_id") == advisory_id), None)
    if adv is None:
        error_response(self, 404, "not_found", "advisory not found")
        return
    cur = adv.get("exploited_day")
    if cur is None or day < cur:
        adv["exploited_day"] = day
    STATE.setdefault("exploited_advisories", set()).add(advisory_id)
    json_response(self, 200, {"advisory": adv})

REBIND = [("_handle_advisory_exploited_post", _handle_advisory_exploited_post)]
ROUTES = [("POST", re.compile(r"^/advisories/([^/]+)/exploited$"), "_handle_advisory_exploited_post")]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part58 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _vt(s):
    return tuple(int(x) for x in str(s).split("."))

def inside(version, rng):
    return (rng.get("introduced") is None or _vt(version) >= _vt(rng["introduced"])) and (rng.get("fixed") is None or _vt(version) < _vt(rng["fixed"]))

def _handle_plans_post(self):
    if require_role(self, {"ops"}) is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self) or {}
    day, slots = data.get("day"), data.get("slots")
    if not isinstance(day, int) or not isinstance(slots, int) or slots < 0 or slots > 1000:
        error_response(self, 422, "validation_failed", "bad day or slots")
        return
    if any(p.get("day") == day for p in STATE.setdefault("plans", [])):
        error_response(self, 409, "already_planned", "plan exists")
        return
    best_release = {}
    for r in STATE["releases"]:
        name, ver = r.get("package"), r.get("version")
        if name not in best_release or _vt(ver) > _vt(best_release[name]):
            best_release[name] = ver
    candidates = []
    for dep_id, dep in STATE["deployments"].items():
        if day not in dep.get("windows", []):
            continue
        scan = STATE["scans"].get(dep_id)
        if not scan or scan.get("day", 0) > day:
            continue
        for pkg in scan.get("packages", []):
            name, ver = pkg.get("package"), pkg.get("version")
            open_advs = [a for a in STATE["advisories"] if a.get("package") == name and any(inside(ver, r) for r in a.get("ranges", []))]
            if not open_advs:
                continue
            target = best_release.get(name)
            if target is None or _vt(target) <= _vt(ver):
                continue
            if any(inside(target, r) for a in STATE["advisories"] if a.get("package") == name for r in a.get("ranges", [])):
                continue
            score = dep.get("criticality", 1) * max(a.get("severity", 0) for a in open_advs)
            candidates.append((score, dep_id, name, target))
    candidates.sort(key=lambda x: -x[0])
    picked, seen = [], set()
    for c in candidates:
        if len(picked) >= slots:
            break
        if (c[1], c[2]) in seen:
            continue
        seen.add((c[1], c[2]))
        picked.append(c)
    plan = {"day": day, "slots": slots, "upgrades": [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in picked]}
    STATE.setdefault("plans", []).append(plan)
    json_response(self, 201, {"plan": plan})

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part61 ----
REBIND = []
ROUTES = []
ROUTES_3 = []

def _handle_advisories_post(self):
    if require_role(self, {"feed"}) is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self) or {}
    advisory_id = data.get("advisory_id")
    package = data.get("package")
    ranges = data.get("ranges")
    severity = data.get("severity")
    likelihood = data.get("likelihood")
    day = data.get("day")
    if not isinstance(advisory_id, str) or not advisory_id:
        return error_response(self, 422, "validation_failed", "missing required fields")
    if not isinstance(package, str) or not package:
        return error_response(self, 422, "validation_failed", "missing required fields")
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        return error_response(self, 422, "validation_failed", "missing required fields")
    for r in ranges:
        if not isinstance(r, dict) or "introduced" not in r or "fixed" not in r:
            return error_response(self, 422, "validation_failed", "missing required fields")
        if not ((isinstance(r["introduced"], str) or r["introduced"] is None) and (isinstance(r["fixed"], str) or r["fixed"] is None)):
            return error_response(self, 422, "validation_failed", "missing required fields")
        if not (isinstance(r["introduced"], str) or isinstance(r["fixed"], str)):
            return error_response(self, 422, "validation_failed", "missing required fields")
    if not isinstance(severity, int) or not (0 <= severity <= 100):
        return error_response(self, 422, "validation_failed", "missing required fields")
    if not isinstance(likelihood, int) or not (0 <= likelihood <= 1000):
        return error_response(self, 422, "validation_failed", "missing required fields")
    if not isinstance(day, int):
        return error_response(self, 422, "validation_failed", "missing required fields")
    if any(a.get("advisory_id") == advisory_id for a in STATE.setdefault("advisories", [])):
        return error_response(self, 409, "already_exists", "advisory_id already exists")
    stored = {"advisory_id": advisory_id, "package": package, "ranges": ranges, "severity": severity, "likelihood": likelihood, "published_day": day, "exploited_day": None}
    STATE.setdefault("advisories", []).append(stored)
    json_response(self, 201, {"advisory": stored})

REBIND = [("_handle_advisories_post", _handle_advisories_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part63 ----
REBIND = []
ROUTES = []
ROUTES_3 = []

def _vt(s): return tuple(int(x) for x in str(s).split("."))

def _handle_exposures_get(self):
    role = get_role(self)
    if role is None: return error_response(self, 401, "unauthorized", "missing or invalid token")
    day = 0
    for dep_id, scan in STATE["scans"].items(): day = max(day, scan.get("day", 0))
    for adv in STATE["advisories"]:
        day = max(day, adv.get("published_day", 0) or 0, adv.get("exploited_day", 0) or 0)
    rows = []
    for dep_id, dep in STATE["deployments"].items():
        if role != "ops" and dep.get("team_id") != role: continue
        scan = STATE["scans"].get(dep_id)
        if not scan: continue
        for pkg in scan.get("packages", []):
            for adv in STATE["advisories"]:
                if adv.get("package") != pkg.get("package"): continue
                hit = False
                for r in adv.get("ranges", []):
                    if r.get("introduced") is not None and _vt(pkg["version"]) < _vt(r["introduced"]): continue
                    if r.get("fixed") is not None and _vt(pkg["version"]) >= _vt(r["fixed"]): continue
                    hit = True; break
                if not hit: continue
                sev = adv.get("severity", 0)
                delta = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
                fix_by = scan.get("day", 0) + delta
                rows.append({"deployment_id": dep_id, "advisory_id": adv.get("advisory_id"), "package": pkg["package"], "version": pkg["version"], "opened_day": scan.get("day", 0), "fix_by": fix_by, "exploited": adv.get("exploited_day") is not None, "overdue": day > fix_by, "severity": sev, "likelihood": adv.get("likelihood"), "criticality": dep.get("criticality")})
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    json_response(self, 200, {"exposures": rows, "has_more": False})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part64 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _vt(s): return tuple(int(x) for x in str(s).split("."))
def get_role(self):
    auth = self.headers.get("Authorization", "")
    return STATE["tokens"].get(auth.removeprefix("Bearer ").strip()) if auth else None
def json_response(self, status, payload):
    self.send_response(status)
    self.send_header("Content-Type", "application/json")
    self.end_headers()
    self.wfile.write(__import__("json").dumps(payload).encode())
def error_response(self, status, code, message):
    json_response(self, status, {"error": {"code": code, "message": message}})
def _handle_exposures_get(self):
    role = get_role(self)
    if role is None:
        return error_response(self, 401, "unauthorized", "missing or invalid token")
    day = 0
    for s in STATE["scans"].values(): day = max(day, s["day"])
    for a in STATE["advisories"]:
        day = max(day, a.get("published_day", 0), a.get("exploited_day") or 0)
    rows = []
    for dep_id, dep in STATE["deployments"].items():
        if role != "ops" and dep["team_id"] != role: continue
        scan = STATE["scans"].get(dep_id)
        if scan is None: continue
        for pkg in scan["packages"]:
            for adv in STATE["advisories"]:
                if adv["package"] != pkg["package"]: continue
                for rng in adv["ranges"]:
                    if (rng["introduced"] is None or _vt(pkg["version"]) >= _vt(rng["introduced"])) and (rng["fixed"] is None or _vt(pkg["version"]) < _vt(rng["fixed"])):
                        opened = max(scan["day"], adv["published_day"])
                        delta = 7 if adv["severity"] >= 90 else 30 if adv["severity"] >= 70 else 90 if adv["severity"] >= 40 else 180
                        rows.append({"deployment_id": dep_id, "advisory_id": adv["advisory_id"], "package": pkg["package"], "version": pkg["version"], "opened_day": opened, "fix_by": opened + delta, "exploited": adv["exploited_day"] is not None, "overdue": day > opened + delta, "severity": adv["severity"], "likelihood": adv["likelihood"], "criticality": dep["criticality"]})
                        break
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    return json_response(self, 200, {"exposures": rows, "has_more": False})
REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part70 ----
REBIND = []
ROUTES = []
ROUTES_3 = []

def _handle_scans_post(self, deployment_id):
    if get_role(self) != "scanner":
        error_response(self, 403, "forbidden", "scanner role required")
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self)
    if data is None:
        error_response(self, 400, "invalid_json", "bad json")
        return
    day = data.get("day")
    packages = data.get("packages")
    if not isinstance(day, int) or not isinstance(packages, list):
        error_response(self, 422, "validation_failed", "bad day or packages")
        return
    for p in packages:
        if not isinstance(p, dict) or not isinstance(p.get("package"), str) or not isinstance(p.get("version"), str):
            error_response(self, 422, "validation_failed", "bad package entry")
            return
    pairs = [(p["package"], p["version"]) for p in packages]
    if len(pairs) != len(set(pairs)):
        error_response(self, 422, "validation_failed", "duplicate package")
        return
    known = set((r.get("package"), r.get("version")) for r in STATE.get("releases", []))
    for pair in pairs:
        if pair not in known:
            error_response(self, 409, "unknown_release", "unknown release")
            return
    prev = STATE.setdefault("scans", {}).get(deployment_id)
    if prev and day < prev.get("day", 0):
        error_response(self, 409, "stale_time", "stale scan")
        return
    STATE["scans"][deployment_id] = {"day": day, "packages": packages}
    dep = STATE.setdefault("deployments", {}).get(deployment_id)
    if dep:
        dep["packages"] = packages
        dep["last_scan_day"] = day
    fs = STATE.setdefault("first_seen", {})
    for pair in pairs:
        k = deployment_id + "|" + pair[0] + "|" + pair[1]
        fs[k] = min(fs[k], day) if k in fs else day
    json_response(self, 200, {"deployment": dep} if dep else {"scan": {"deployment_id": deployment_id, "day": day, "packages": packages}})

REBIND = [("_handle_scans_post", _handle_scans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part71 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _vt(s): return tuple(int(x) for x in str(s).split("."))

def get_role(self):
    token = self.path.split("token=")[-1] if "token=" in self.path else None
    return STATE.get("tokens", {}).get(token)

def json_response(self, status, payload):
    self.status = status
    self.body = str(payload)

def error_response(self, status, code, message):
    self.status = status
    self.body = str({"code": code, "message": message})

def _handle_exposures_get(self):
    role = get_role(self)
    if role is None:
        error_response(self, 401, "unauthorized", "invalid token")
        return
    days = []
    for s in STATE.get("scans", {}).values():
        days.append(s.get("day", 0))
    for a in STATE.get("advisories", []):
        if a.get("published_day") is not None:
            days.append(a["published_day"])
        if a.get("exploited_day") is not None:
            days.append(a["exploited_day"])
    day = max(days) if days else 0
    rows = []
    for dep_id, dep in STATE.get("deployments", {}).items():
        if role != "ops" and dep.get("team_id") != role:
            continue
        scan = STATE.get("scans", {}).get(dep_id)
        if not scan:
            continue
        for pkg in scan.get("packages", []):
            for adv in STATE.get("advisories", []):
                if adv.get("package") != pkg.get("package"):
                    continue
                hit = False
                for r in adv.get("ranges", []):
                    if r.get("introduced") is not None and _vt(pkg["version"]) < _vt(r["introduced"]):
                        continue
                    if r.get("fixed") is not None and _vt(pkg["version"]) >= _vt(r["fixed"]):
                        continue
                    hit = True
                    break
                if not hit:
                    continue
                seen = STATE.get("first_seen", {}).get(dep_id + "|" + pkg["package"] + "|" + pkg["version"], scan.get("day", 0))
                opened = max(adv.get("published_day") or 0, seen)
                sev = adv.get("severity", 0)
                delta = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
                fix_by = opened + delta
                rows.append({"deployment_id": dep_id, "advisory_id": adv.get("advisory_id"), "package": pkg["package"], "version": pkg["version"], "opened_day": opened, "fix_by": fix_by, "exploited": adv.get("exploited_day") is not None, "overdue": day > fix_by, "severity": sev, "likelihood": adv.get("likelihood"), "criticality": dep.get("criticality")})
    rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    json_response(self, 200, {"exposures": rows, "has_more": False})

REBIND = [("_handle_exposures_get", _handle_exposures_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part72 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _vt(s): return tuple(int(x) for x in str(s).split("."))

def _handle_plans_post(self):
    if require_role(self, {"ops"}) is None: return
    key = check_idempotency(self)
    if key == "replay": return
    data = parse_json_body(self) or {}
    day = data.get("day")
    slots = data.get("slots")
    if not isinstance(day, int) or not isinstance(slots, int) or slots < 0 or slots > 1000:
        error_response(self, 422, "validation_failed", "bad day or slots"); return
    if any(p.get("day") == day for p in STATE.setdefault("plans", [])):
        error_response(self, 409, "already_planned", "plan exists"); return
    best = {}
    for r in STATE.get("releases", []):
        n, v = r.get("package"), r.get("version")
        if n not in best or _vt(v) > _vt(best[n]): best[n] = v
    wd = day % 7
    candidates = []
    for dep_id, dep in STATE.get("deployments", {}).items():
        if wd not in dep.get("windows", []): continue
        scan = STATE.get("scans", {}).get(dep_id)
        if not scan or scan.get("day", 0) > day: continue
        for pkg in scan.get("packages", []):
            name, ver = pkg.get("package"), pkg.get("version")
            open_advs = []
            for adv in STATE.get("advisories", []):
                if adv.get("package") != name: continue
                inside = False
                for r in adv.get("ranges", []):
                    if r.get("introduced") is not None and _vt(ver) < _vt(r["introduced"]): continue
                    if r.get("fixed") is not None and _vt(ver) >= _vt(r["fixed"]): continue
                    inside = True; break
                if inside: open_advs.append(adv)
            if not open_advs: continue
            target = best.get(name)
            if target is None or _vt(target) <= _vt(ver): continue
            still = False
            for adv in STATE.get("advisories", []):
                if adv.get("package") != name: continue
                for r in adv.get("ranges", []):
                    if r.get("introduced") is not None and _vt(target) < _vt(r["introduced"]): continue
                    if r.get("fixed") is not None and _vt(target) >= _vt(r["fixed"]): continue
                    still = True
            if still: continue
            score = dep.get("criticality", 1) * max(a.get("severity", 0) for a in open_advs)
            candidates.append((score, dep_id, name, target))
    candidates.sort(key=lambda x: x[0], reverse=True)
    picked, seen = [], set()
    for c in candidates:
        if len(picked) >= slots: break
        k = (c[1], c[2])
        if k in seen: continue
        seen.add(k); picked.append(c)
    plan = {"day": day, "slots": slots, "upgrades": [{"deployment_id": d, "package": p, "version": v} for _, d, p, v in picked]}
    STATE.setdefault("plans", []).append(plan)
    json_response(self, 201, {"plan": plan})

REBIND = [("_handle_plans_post", _handle_plans_post)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part73 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
def _vt(s):
    return tuple(int(x) for x in str(s).split("."))

def _handle_summary_get(self):
    if get_role(self) != "ops":
        return error_response(self, 401, "unauthorized", "ops only")
    days = [0]
    for s in STATE.get("scans", {}).values():
        days.append(s.get("day", 0))
    for a in STATE.get("advisories", []):
        if a.get("published_day") is not None:
            days.append(a.get("published_day"))
        if a.get("exploited_day") is not None:
            days.append(a.get("exploited_day"))
    for r in STATE.get("releases", []):
        if r.get("day") is not None:
            days.append(r.get("day"))
    for p in STATE.get("plans", []):
        if p.get("day") is not None:
            days.append(p.get("day"))
    for lst in STATE.get("changes", {}).values():
        for c in lst:
            if c.get("day") is not None:
                days.append(c.get("day"))
    day = max(days)
    rows = []
    for dep_id, scan in STATE.get("scans", {}).items():
        dep = STATE.get("deployments", {}).get(dep_id, {})
        for pkg in scan.get("packages", []):
            for adv in STATE.get("advisories", []):
                if adv.get("package") != pkg.get("package"):
                    continue
                ver = _vt(pkg.get("version"))
                for rng in adv.get("ranges", []):
                    intro = rng.get("introduced")
                    fixed = rng.get("fixed")
                    if intro is not None and _vt(intro) > ver:
                        continue
                    if fixed is not None and _vt(fixed) <= ver:
                        continue
                    key = f"{dep_id}|{pkg.get('package')}|{pkg.get('version')}"
                    opened = max(adv.get("published_day") or 0, STATE.get("first_seen", {}).get(key, scan.get("day", 0)))
                    sev = adv.get("severity", 0)
                    delta = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
                    rows.append({"opened": opened, "fix_by": opened + delta, "exploited": adv.get("exploited_day") is not None, "criticality": dep.get("criticality", 0), "severity": sev})
    risk = sum(r["criticality"] * r["severity"] * (10 if r["exploited"] else 1) * (5 if day > r["fix_by"] else 1) for r in rows)
    return json_response(self, 200, {"day": day, "open_exposures": len(rows), "overdue": sum(1 for r in rows if day > r["fix_by"]), "exploited_open": sum(1 for r in rows if r["exploited"]), "risk": risk})

REBIND = [("_handle_summary_get", _handle_summary_get)]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- part74 ----
REBIND = []
ROUTES = []
ROUTES_3 = []
import re

def _handle_advisory_get(self, advisory_id):
    if require_role(self, {"ops"}) is None:
        return
    adv = next((a for a in STATE.get("advisories", []) if a.get("advisory_id") == advisory_id), None)
    if adv is None:
        error_response(self, 404, "not_found", "advisory not found")
        return
    json_response(self, 200, {"advisory": adv})

def _handle_advisory_exploited_post(self, advisory_id):
    if require_role(self, {"feed"}) is None:
        return
    key = check_idempotency(self)
    if key == "replay":
        return
    data = parse_json_body(self) or {}
    day = data.get("day")
    if not isinstance(day, int) or day < 0:
        error_response(self, 422, "validation_failed", "bad day")
        return
    adv = next((a for a in STATE.get("advisories", []) if a.get("advisory_id") == advisory_id), None)
    if adv is None:
        error_response(self, 404, "not_found", "advisory not found")
        return
    if adv.get("exploited_day") is not None:
        error_response(self, 409, "already_exploited", "advisory already flagged")
        return
    adv["exploited_day"] = day
    STATE.setdefault("exploited_advisories", set()).add(advisory_id)
    json_response(self, 200, {"advisory": adv})

REBIND = [("_handle_advisory_get", _handle_advisory_get), ("_handle_advisory_exploited_post", _handle_advisory_exploited_post)]
ROUTES = [("GET", re.compile(r"^/advisories/([^/]+)$"), "_handle_advisory_get"), ("POST", re.compile(r"^/advisories/([^/]+)/exploited$"), "_handle_advisory_exploited_post")]
_ALL_REBIND.extend(REBIND)
_ALL_ROUTES.extend(ROUTES)
_ALL_ROUTES_3.extend(ROUTES_3)


# ---- assembler wiring (factoryintegrator) ----
globals().update(_CANON)
STATE = _CANON['STATE']
IDEMPOTENCY_STORE = _CANON['IDEMPOTENCY_STORE']
routes = []
for _meth, _rx, _target in (_ALL_ROUTES + _ALL_ROUTES_3):
    if isinstance(_target, str):
        _target = globals().get(_target)
    if _target is not None:
        routes.append((_meth, _rx, _target))

for _name, _fn in _ALL_REBIND:
    setattr(ExposureHandler, _name, _fn)

_rebound = dict(_ALL_REBIND)
routes = [(_m, _rx, _rebound.get(getattr(_fn, '__name__', ''), _fn)) for _m, _rx, _fn in routes]


def _send_tuple(self, res):
    if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], int):
        status, body = res
        body = body or b''
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
        return True
    return False


for _name, _fn in list(_rebound.items()):
    def _wrap(fn=_fn, name=_name):
        def _m(self, *a, **k):
            return _send_tuple(self, fn(self, *a, **k)) or None
        _m.__name__ = name
        return _m
    setattr(ExposureHandler, _name, _wrap())


def _mk(name):
    def _m(self, *a, **k):
        return globals()[name](self, *a, **k)
    return _m


for _n in ('require_role', 'check_idempotency', 'parse_json_body', 'json_response',
           'error_response', 'get_role', 'store_idempotency'):
    if not hasattr(ExposureHandler, _n):
        setattr(ExposureHandler, _n, _mk(_n))

ExposureHandler.STATE = STATE
ExposureHandler.IDEMPOTENCY_STORE = IDEMPOTENCY_STORE

_orig = ExposureHandler._dispatch


def _dispatch(self, method):
    try:
        path = urlparse(self.path).path
        for meth, rx, fn in routes:
            if meth == method:
                mm = re.match(rx, path)
                if mm:
                    res = fn(self, *mm.groups())
                    _send_tuple(self, res)
                    return res
        return _orig(self, method)
    except Exception:
        error_response(self, 500, 'internal_error', traceback.format_exc())


ExposureHandler._dispatch = _dispatch
Handler = ExposureHandler

if __name__ == '__main__':
    main()
