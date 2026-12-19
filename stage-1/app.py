import json
import re
import threading
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

STATE = {
    "teams": [],
    "deployments": [],
    "feed_token": "",
    "scanner_token": "",
    "ops_token": "",
    "releases": {},
    "advisories": {},
    "scans": {},
    "scan_history": {},
    "changes": [],
    "plans": {},
    "idem": {"feed": {}, "scanner": {}, "ops": {}, "team": {}},
    "highest_day": 0,
}
LOCK = threading.RLock()

def read_body(h):
    cl = h.headers.get("Content-Length")
    if not cl:
        return None
    try:
        n = int(cl)
    except ValueError:
        return None
    data = h.rfile.read(n)
    try:
        return json.loads(data.decode())
    except json.JSONDecodeError:
        return None

def send_json(h, code, obj):
    body = json.dumps(obj, separators=(",", ":")).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)

def auth(h):
    auth_header = h.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return None, None
    token = auth_header[7:]
    with LOCK:
        if token == STATE["feed_token"]:
            return "feed", token
        if token == STATE["scanner_token"]:
            return "scanner", token
        if token == STATE["ops_token"]:
            return "ops", token
        for t in STATE["teams"]:
            if t["token"] == token:
                return "team", token
    return None, None

def team_for(token):
    with LOCK:
        for t in STATE["teams"]:
            if t["token"] == token:
                return t["team_id"]
    return None

def err(code, name):
    return {"error": {"code": name, "message": name}}

def idem_get(role, key, route, body):
    with LOCK:
        store = STATE["idem"][role]
        if key not in store:
            return None
        entry = store[key]
        if entry["body"] != json.dumps(body, separators=(",", ":"), sort_keys=True):
            return "reuse"
        return entry["response"]

def idem_set(role, key, route, body, response):
    with LOCK:
        STATE["idem"][role][key] = {
            "body": json.dumps(body, separators=(",", ":"), sort_keys=True),
            "response": response,
        }

def check_day(day):
    with LOCK:
        return day >= STATE["highest_day"]

def parse_version(v):
    if not re.match(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$", v):
        return None
    return tuple(int(x) for x in v.split("."))

def _ids(path):
    parts = [p for p in path.split("/") if p]
    d = {}
    if parts and parts[0] == "deployments" and len(parts) > 1:
        d["dep_id"] = parts[1]
    if parts and parts[0] == "advisories" and len(parts) > 1:
        d["advisory_id"] = parts[1]
    return d

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        body = read_body(self)
        role, token = auth(self)
        if path == "/health":
            _dispatch("api_health", self, locals())
        elif path == "/_test/export":
            _dispatch("api_export", self, locals())
        elif path == "/exposures":
            _dispatch("api_exposures", self, locals())
        elif path == "/summary":
            _dispatch("api_summary", self, locals())
        elif path.startswith("/advisories/") and path.count("/") == 2:
            _dispatch("api_advisory", self, {**locals(), **_ids(path)})
        elif path.startswith("/deployments/"):
            _dispatch("api_deployment", self, {**locals(), **_ids(path)})
        else:
            send_json(self, 404, err(404, "not_found"))

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        body = read_body(self)
        role, token = auth(self)
        if path == "/_test/reset":
            _dispatch("api_reset", self, locals())
        elif path == "/_test/import":
            _dispatch("api_import", self, locals())
        elif path == "/tokens":
            _dispatch("api_tokens", self, locals())
        elif path == "/releases":
            _dispatch("api_releases", self, locals())
        elif path == "/advisories":
            _dispatch("api_advisories", self, locals())
        elif path.startswith("/advisories/") and path.endswith("/exploited"):
            _dispatch("api_exploited", self, {**locals(), **_ids(path)})
        elif path.startswith("/deployments/") and path.endswith("/scans"):
            _dispatch("api_scan", self, {**locals(), **_ids(path)})
        elif path.startswith("/deployments/") and path.endswith("/changes"):
            _dispatch("api_changes", self, {**locals(), **_ids(path)})
        elif path == "/plans":
            _dispatch("api_plans", self, locals())
        else:
            send_json(self, 404, err(404, "not_found"))

def api_health(h):
    send_json(h, 200, {})

def api_reset(h, body):
    if body is None:
        send_json(h, 422, err(422, "validation_failed"))
        return
    required = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
    if set(body.keys()) != required:
        send_json(h, 422, err(422, "validation_failed"))
        return
    teams = body["teams"]
    deployments = body["deployments"]
    feed_token = body["feed_token"]
    scanner_token = body["scanner_token"]
    ops_token = body["ops_token"]
    if not (isinstance(teams, list) and isinstance(deployments, list) and
            isinstance(feed_token, str) and isinstance(scanner_token, str) and isinstance(ops_token, str)):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if not (feed_token and scanner_token and ops_token):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if len({feed_token, scanner_token, ops_token}) != 3:
        send_json(h, 422, err(422, "validation_failed"))
        return
    team_ids = set()
    tokens = {feed_token, scanner_token, ops_token}
    for t in teams:
        if not (isinstance(t, dict) and set(t.keys()) == {"team_id", "token"}):
            send_json(h, 422, err(422, "validation_failed"))
            return
        tid, tok = t["team_id"], t["token"]
        if not (isinstance(tid, str) and isinstance(tok, str) and tid and tok):
            send_json(h, 422, err(422, "validation_failed"))
            return
        if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", tid):
            send_json(h, 422, err(422, "validation_failed"))
            return
        if tid in team_ids or tok in tokens:
            send_json(h, 422, err(422, "validation_failed"))
            return
        team_ids.add(tid)
        tokens.add(tok)
    dep_ids = set()
    for d in deployments:
        if not (isinstance(d, dict) and set(d.keys()) == {"deployment_id", "team_id", "criticality", "windows"}):
            send_json(h, 422, err(422, "validation_failed"))
            return
        did, tid, crit, wins = d["deployment_id"], d["team_id"], d["criticality"], d["windows"]
        if not (isinstance(did, str) and isinstance(tid, str) and isinstance(crit, int) and isinstance(wins, list)):
            send_json(h, 422, err(422, "validation_failed"))
            return
        if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", did):
            send_json(h, 422, err(422, "validation_failed"))
            return
        if tid not in team_ids:
            send_json(h, 422, err(422, "validation_failed"))
            return
        if not (1 <= crit <= 5):
            send_json(h, 422, err(422, "validation_failed"))
            return
        if not wins or len(wins) != len(set(wins)) or any(not isinstance(w, int) or w < 0 or w > 6 for w in wins):
            send_json(h, 422, err(422, "validation_failed"))
            return
        if did in dep_ids:
            send_json(h, 422, err(422, "validation_failed"))
            return
        dep_ids.add(did)
    with LOCK:
        STATE["teams"] = teams
        STATE["deployments"] = deployments
        STATE["feed_token"] = feed_token
        STATE["scanner_token"] = scanner_token
        STATE["ops_token"] = ops_token
        STATE["releases"] = {}
        STATE["advisories"] = {}
        STATE["scans"] = {}
        STATE["scan_history"] = {}
        STATE["changes"] = []
        STATE["plans"] = {}
        STATE["idem"] = {"feed": {}, "scanner": {}, "ops": {}, "team": {}}
        STATE["highest_day"] = 0
    h.send_response(204)
    h.end_headers()

def api_tokens(h, body, role):
    if role != "ops":
        send_json(h, 403, err(403, "forbidden"))
        return
    if body is None:
        send_json(h, 422, err(422, "validation_failed"))
        return
    keys = set(body.keys())
    if not (keys == {"team_id", "token", "day"} or keys == {"role", "token", "day"} or keys == {"feed", "token", "day"} or keys == {"scanner", "token", "day"}):
        send_json(h, 422, err(422, "validation_failed"))
        return
    day = body.get("day")
    new_token = body.get("token")
    if not isinstance(day, int) or day < 0 or not isinstance(new_token, str) or not new_token:
        send_json(h, 422, err(422, "validation_failed"))
        return
    if not check_day(day):
        send_json(h, 409, err(409, "stale_time"))
        return
    with LOCK:
        all_tokens = {STATE["feed_token"], STATE["scanner_token"], STATE["ops_token"]}
        for t in STATE["teams"]:
            all_tokens.add(t["token"])
        if new_token in all_tokens:
            send_json(h, 409, err(409, "token_taken"))
            return
        if "team_id" in body:
            tid = body["team_id"]
            found = False
            for t in STATE["teams"]:
                if t["team_id"] == tid:
                    t["token"] = new_token
                    found = True
                    break
            if not found:
                send_json(h, 404, err(404, "not_found"))
                return
        elif "role" in body:
            if body["role"] == "feed":
                STATE["feed_token"] = new_token
            elif body["role"] == "scanner":
                STATE["scanner_token"] = new_token
            elif body["role"] == "ops":
                STATE["ops_token"] = new_token
            else:
                send_json(h, 422, err(422, "validation_failed"))
                return
        elif "feed" in body:
            STATE["feed_token"] = new_token
        elif "scanner" in body:
            STATE["scanner_token"] = new_token
        else:
            send_json(h, 422, err(422, "validation_failed"))
            return
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
    send_json(h, 200, {"token": {"team_id": body.get("team_id") or body.get("role") or body.get("feed") or body.get("scanner"), "day": day}})

import json
import threading

def api_releases(h, body, role):
    if role != "feed":
        send_json(h, 403, err(403, "forbidden"))
        return
    key = h.headers.get("Idempotency-Key")
    if not key or not (1 <= len(key) <= 200):
        send_json(h, 422, err(422, "validation_failed"))
        return
    route = h.path
    idem = idem_get("feed", key, route, json.dumps(body, sort_keys=True))
    if idem == "reuse":
        send_json(h, 409, err(409, "idempotency_key_reuse"))
        return
    if idem:
        send_json(h, idem[0], idem[1])
        return
    if not isinstance(body, dict):
        send_json(h, 422, err(422, "validation_failed"))
        return
    pkg = body.get("package")
    ver = body.get("version")
    day = body.get("day")
    if not (isinstance(pkg, str) and isinstance(ver, str) and isinstance(day, int)):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if set(body.keys()) != {"package", "version", "day"}:
        send_json(h, 422, err(422, "validation_failed"))
        return
    import re
    if not re.match(r"^[a-z0-9][a-z0-9-]{0,63}$", pkg):
        send_json(h, 422, err(422, "validation_failed"))
        return
    try:
        parse_version(ver)
    except Exception:
        send_json(h, 422, err(422, "validation_failed"))
        return
    if day < 0 or not check_day(day):
        send_json(h, 409, err(409, "stale_time"))
        return
    with LOCK:
        if pkg in STATE["releases"]:
            for r in STATE["releases"][pkg]:
                if r["version"] == ver:
                    send_json(h, 409, err(409, "already_released"))
                    return
        else:
            STATE["releases"][pkg] = []
        STATE["releases"][pkg].append({"version": ver, "day": day})
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
        resp = {"release": {"package": pkg, "version": ver, "day": day}}
        idem_set("feed", key, route, json.dumps(body, sort_keys=True), (201, resp))
        send_json(h, 201, resp)

def api_advisories(h, body, role):
    if role != "feed":
        send_json(h, 403, err(403, "forbidden"))
        return
    key = h.headers.get("Idempotency-Key")
    if not key or not (1 <= len(key) <= 200):
        send_json(h, 422, err(422, "validation_failed"))
        return
    route = h.path
    idem = idem_get("feed", key, route, json.dumps(body, sort_keys=True))
    if idem == "reuse":
        send_json(h, 409, err(409, "idempotency_key_reuse"))
        return
    if idem:
        send_json(h, idem[0], idem[1])
        return
    if not isinstance(body, dict):
        send_json(h, 422, err(422, "validation_failed"))
        return
    adv_id = body.get("advisory_id")
    pkg = body.get("package")
    ranges = body.get("ranges")
    sev = body.get("severity")
    lik = body.get("likelihood")
    day = body.get("day")
    if not (isinstance(adv_id, str) and isinstance(pkg, str) and isinstance(ranges, list) and isinstance(sev, int) and isinstance(lik, int) and isinstance(day, int)):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if set(body.keys()) != {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}:
        send_json(h, 422, err(422, "validation_failed"))
        return
    import re
    if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", adv_id):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if not re.match(r"^[a-z0-9][a-z0-9-]{0,63}$", pkg):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if not (1 <= len(ranges) <= 10):
        send_json(h, 422, err(422, "validation_failed"))
        return
    for r in ranges:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            send_json(h, 422, err(422, "validation_failed"))
            return
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None:
            if not isinstance(intro, str):
                send_json(h, 422, err(422, "validation_failed"))
                return
            try:
                parse_version(intro)
            except Exception:
                send_json(h, 422, err(422, "validation_failed"))
                return
        if fixed is not None:
            if not isinstance(fixed, str):
                send_json(h, 422, err(422, "validation_failed"))
                return
            try:
                parse_version(fixed)
            except Exception:
                send_json(h, 422, err(422, "validation_failed"))
                return
        if intro is not None and fixed is not None:
            if parse_version(intro) >= parse_version(fixed):
                send_json(h, 422, err(422, "validation_failed"))
                return
    if not (0 <= sev <= 100) or not (0 <= lik <= 1000):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if day < 0 or not check_day(day):
        send_json(h, 409, err(409, "stale_time"))
        return
    with LOCK:
        if adv_id in STATE["advisories"]:
            send_json(h, 409, err(409, "already_exists"))
            return
        STATE["advisories"][adv_id] = {
            "advisory_id": adv_id,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": day,
            "exploited_day": None
        }
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
        resp = {"advisory": STATE["advisories"][adv_id]}
        idem_set("feed", key, route, json.dumps(body, sort_keys=True), (201, resp))
        send_json(h, 201, resp)

def api_advisory(h, role, advisory_id):
    if role != "ops":
        send_json(h, 403, err(403, "forbidden"))
        return
    import re
    if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", advisory_id):
        send_json(h, 422, err(422, "validation_failed"))
        return
    with LOCK:
        adv = STATE["advisories"].get(advisory_id)
        if not adv:
            send_json(h, 404, err(404, "not_found"))
            return
        send_json(h, 200, {"advisory": adv})

def api_exploited(h, body, role, advisory_id):
    if role != "feed":
        send_json(h, 403, err(403, "forbidden"))
        return
    key = h.headers.get("Idempotency-Key")
    if not key or not (1 <= len(key) <= 200):
        send_json(h, 422, err(422, "validation_failed"))
        return
    route = h.path
    idem = idem_get("feed", key, route, json.dumps(body, sort_keys=True))
    if idem == "reuse":
        send_json(h, 409, err(409, "idempotency_key_reuse"))
        return
    if idem:
        send_json(h, idem[0], idem[1])
        return
    if not isinstance(body, dict) or set(body.keys()) != {"day"}:
        send_json(h, 422, err(422, "validation_failed"))
        return
    day = body.get("day")
    if not isinstance(day, int):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if day < 0 or not check_day(day):
        send_json(h, 409, err(409, "stale_time"))
        return
    import re
    if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", advisory_id):
        send_json(h, 422, err(422, "validation_failed"))
        return
    with LOCK:
        adv = STATE["advisories"].get(advisory_id)
        if not adv:
            send_json(h, 404, err(404, "not_found"))
            return
        if adv["exploited_day"] is not None:
            send_json(h, 409, err(409, "already_exploited"))
            return
        adv["exploited_day"] = day
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
        resp = {"advisory": adv}
        idem_set("feed", key, route, json.dumps(body, sort_keys=True), (200, resp))
        send_json(h, 200, resp)

def api_deployment(h, role, dep_id):
    if role not in ("team", "ops"):
        send_json(h, 403, err(403, "forbidden"))
        return
    import re
    if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", dep_id):
        send_json(h, 422, err(422, "validation_failed"))
        return
    with LOCK:
        dep = None
        for d in STATE["deployments"]:
            if d["deployment_id"] == dep_id:
                dep = d
                break
        if not dep:
            send_json(h, 404, err(404, "not_found"))
            return
        if role == "team":
            team_id = team_for(auth(h)[1])
            if dep["team_id"] != team_id:
                send_json(h, 404, err(404, "not_found"))
                return
        scan = STATE["scans"].get(dep_id)
        packages = []
        last_scan_day = None
        if scan:
            last_scan_day = scan["day"]
            for p in sorted(scan["packages"], key=lambda x: x["package"]):
                packages.append({"package": p["package"], "version": p["version"]})
        resp = {
            "deployment": {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": dep["windows"],
                "packages": packages,
                "last_scan_day": last_scan_day
            }
        }
        send_json(h, 200, resp)

def api_changes(h, body, role, dep_id):
    if role != "ops":
        send_json(h, 403, err(403, "forbidden"))
        return
    key = h.headers.get("Idempotency-Key")
    if not key or not (1 <= len(key) <= 200):
        send_json(h, 422, err(422, "validation_failed"))
        return
    route = h.path
    idem = idem_get("ops", key, route, json.dumps(body, sort_keys=True))
    if idem == "reuse":
        send_json(h, 409, err(409, "idempotency_key_reuse"))
        return
    if idem:
        send_json(h, idem[0], idem[1])
        return
    if not isinstance(body, dict):
        send_json(h, 422, err(422, "validation_failed"))
        return
    day = body.get("day")
    crit = body.get("criticality")
    wins = body.get("windows")
    if not isinstance(day, int):
        send_json(h, 422, err(422, "validation_failed"))
        return
    allowed_keys = {"day", "criticality", "windows"}
    if not set(body.keys()).issubset(allowed_keys) or "day" not in body:
        send_json(h, 422, err(422, "validation_failed"))
        return
    if crit is None and wins is None:
        send_json(h, 422, err(422, "validation_failed"))
        return
    if crit is not None:
        if not isinstance(crit, int) or not (1 <= crit <= 5):
            send_json(h, 422, err(422, "validation_failed"))
            return
    if wins is not None:
        if not isinstance(wins, list) or len(wins) == 0:
            send_json(h, 422, err(422, "validation_failed"))
            return
        seen = set()
        for w in wins:
            if not isinstance(w, int) or not (0 <= w <= 6) or w in seen:
                send_json(h, 422, err(422, "validation_failed"))
                return
            seen.add(w)
    if day < 0 or not check_day(day):
        send_json(h, 409, err(409, "stale_time"))
        return
    import re
    if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", dep_id):
        send_json(h, 422, err(422, "validation_failed"))
        return
    with LOCK:
        dep = None
        for d in STATE["deployments"]:
            if d["deployment_id"] == dep_id:
                dep = d
                break
        if not dep:
            send_json(h, 404, err(404, "not_found"))
            return
        if crit is not None:
            dep["criticality"] = crit
        if wins is not None:
            dep["windows"] = wins
        STATE["changes"].append({
            "deployment_id": dep_id,
            "day": day,
            "criticality": dep["criticality"],
            "windows": dep["windows"]
        })
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
        scan = STATE["scans"].get(dep_id)
        packages = []
        last_scan_day = None
        if scan:
            last_scan_day = scan["day"]
            for p in sorted(scan["packages"], key=lambda x: x["package"]):
                packages.append({"package": p["package"], "version": p["version"]})
        resp = {
            "deployment": {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": dep["windows"],
                "packages": packages,
                "last_scan_day": last_scan_day
            }
        }
        idem_set("ops", key, route, json.dumps(body, sort_keys=True), (200, resp))
        send_json(h, 200, resp)

def api_scan(h, body, role, dep_id):
    if role != "scanner":
        send_json(h, 403, err(403, "forbidden"))
        return
    if not isinstance(body, dict):
        send_json(h, 422, err(422, "validation_failed"))
        return
    day = body.get("day")
    packages = body.get("packages")
    if not isinstance(day, int) or day < 0 or not isinstance(packages, list):
        send_json(h, 422, err(422, "validation_failed"))
        return
    for p in packages:
        if not isinstance(p, dict) or set(p.keys()) != {"package", "version"}:
            send_json(h, 422, err(422, "validation_failed"))
            return
    seen = set()
    for p in packages:
        pkg = p["package"]
        if pkg in seen:
            send_json(h, 422, err(422, "validation_failed"))
            return
        seen.add(pkg)
        if pkg not in STATE["releases"]:
            send_json(h, 409, err(409, "unknown_release"))
            return
        vers = [r["version"] for r in STATE["releases"][pkg]]
        if p["version"] not in vers:
            send_json(h, 409, err(409, "unknown_release"))
            return
    if not check_day(day):
        send_json(h, 409, err(409, "stale_time"))
        return
    with LOCK:
        dep = next((d for d in STATE["deployments"] if d["deployment_id"] == dep_id), None)
        if not dep:
            send_json(h, 404, err(404, "not_found"))
            return
        STATE["scans"][dep_id] = {"day": day, "packages": packages}
        STATE["scan_history"].setdefault(dep_id, []).append((day, {p["package"]: p["version"] for p in packages}))
        STATE["scan_history"][dep_id].sort(key=lambda x: x[0])
        dep["packages"] = sorted(packages, key=lambda x: x["package"])
        dep["last_scan_day"] = day
        if day > STATE["highest_day"]:
            STATE["highest_day"] = day
    send_json(h, 200, {"deployment": {
        "deployment_id": dep["deployment_id"],
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": dep["windows"],
        "packages": dep["packages"],
        "last_scan_day": dep["last_scan_day"]
    }})

def api_exposures(h, role):
    q = h.path.split("?", 1)[1] if "?" in h.path else ""
    params = {}
    for part in q.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            params[k] = v
    dep_filter = params.get("deployment_id")
    limit = params.get("limit", "100")
    after = params.get("after")
    try:
        limit = int(limit)
    except:
        send_json(h, 422, err(422, "validation_failed"))
        return
    if not (1 <= limit <= 500):
        send_json(h, 422, err(422, "validation_failed"))
        return
    if after:
        parts = after.split("/")
        if len(parts) != 2:
            send_json(h, 422, err(422, "validation_failed"))
            return
        after_dep, after_adv = parts
    else:
        after_dep = after_adv = None
    if dep_filter:
        dep = next((d for d in STATE["deployments"] if d["deployment_id"] == dep_filter), None)
        if not dep:
            send_json(h, 404, err(404, "not_found"))
            return
        if role == "team":
            team_id = team_for(auth(h)[1])
            if dep["team_id"] != team_id:
                send_json(h, 404, err(404, "not_found"))
                return
        allowed_deps = [dep]
    else:
        if role == "team":
            team_id = team_for(auth(h)[1])
            allowed_deps = [d for d in STATE["deployments"] if d["team_id"] == team_id]
        elif role == "ops":
            allowed_deps = STATE["deployments"]
        else:
            send_json(h, 403, err(403, "forbidden"))
            return
    current_day = STATE["highest_day"]
    exposures = []
    for dep in allowed_deps:
        scan = STATE["scans"].get(dep["deployment_id"])
        if not scan:
            continue
        for pkg_info in scan["packages"]:
            pkg = pkg_info["package"]
            ver = pkg_info["version"]
            ver_t = parse_version(ver)
            for adv in STATE["advisories"].values():
                if adv["package"] != pkg:
                    continue
                in_range = False
                for r in adv["ranges"]:
                    intro = r.get("introduced")
                    fixed = r.get("fixed")
                    if intro and ver_t < parse_version(intro):
                        continue
                    if fixed and ver_t >= parse_version(fixed):
                        continue
                    in_range = True
                    break
                if not in_range:
                    continue
                opened_day = _opened(dep["deployment_id"], pkg, ver, adv)
                sev = adv["severity"]
                if sev >= 90:
                    fix_by = opened_day + 7
                elif sev >= 70:
                    fix_by = opened_day + 30
                elif sev >= 40:
                    fix_by = opened_day + 90
                else:
                    fix_by = opened_day + 180
                exploited = adv["exploited_day"] is not None
                overdue = current_day > fix_by
                exp = {
                    "deployment_id": dep["deployment_id"],
                    "advisory_id": adv["advisory_id"],
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened_day,
                    "fix_by": fix_by,
                    "exploited": exploited,
                    "overdue": overdue
                }
                exposures.append(exp)
    exposures.sort(key=lambda x: (x["deployment_id"], x["advisory_id"]))
    if after_dep:
        new_list = []
        past = False
        for e in exposures:
            if not past:
                if e["deployment_id"] == after_dep and e["advisory_id"] == after_adv:
                    past = True
                continue
            new_list.append(e)
        exposures = new_list
    has_more = len(exposures) > limit
    exposures = exposures[:limit]
    send_json(h, 200, {"exposures": exposures, "has_more": has_more})

import os, threading, json
from http.server import ThreadingHTTPServer


def _in_range(ver, adv):
    vt = parse_version(ver)
    for r in adv["ranges"]:
        intro = parse_version(r["introduced"]) if r["introduced"] else None
        fixed = parse_version(r["fixed"]) if r["fixed"] else None
        if (intro is None or vt >= intro) and (fixed is None or vt < fixed):
            return True
    return False

def _opened(dep_id, pkg, ver, adv):
    start = None
    for d, pkgs in reversed(STATE["scan_history"].get(dep_id, [])):
        v = pkgs.get(pkg)
        if v is None or not _in_range(v, adv):
            break
        start = d
    if start is None:
        scan = STATE["scans"].get(dep_id)
        start = scan["day"] if scan else 0
    return max(start, adv["published_day"])

def api_plans(h, body, role):
    if role != "ops":
        send_json(h, 403, err(403, "forbidden"))
        return
    key = h.headers.get("Idempotency-Key")
    if not key or not (1 <= len(key) <= 200):
        send_json(h, 422, err(422, "validation_failed"))
        return
    day = body.get("day")
    slots = body.get("slots")
    if not isinstance(day, int) or day < 0 or not isinstance(slots, int) or not (0 <= slots <= 1000):
        send_json(h, 422, err(422, "validation_failed"))
        return
    with LOCK:
        if day < STATE["highest_day"]:
            send_json(h, 409, err(409, "stale_time"))
            return
        if day in STATE["plans"]:
            send_json(h, 409, err(409, "already_planned"))
            return
        cached = idem_get("ops", key, "/plans", body)
        if cached == "reuse":
            send_json(h, 409, err(409, "idempotency_key_reuse"))
            return
        if cached:
            send_json(h, *cached)
            return
        exposures = []
        for dep in STATE["deployments"]:
            dep_id = dep["deployment_id"]
            if day % 7 not in dep["windows"]:
                continue
            scan = STATE["scans"].get(dep_id)
            if not scan:
                continue
            for pkg_info in scan["packages"]:
                pkg = pkg_info["package"]
                ver = pkg_info["version"]
                for adv_id, adv in STATE["advisories"].items():
                    if adv["package"] != pkg:
                        continue
                    vt = parse_version(ver)
                    in_range = False
                    for r in adv["ranges"]:
                        intro = parse_version(r["introduced"]) if r["introduced"] else None
                        fixed = parse_version(r["fixed"]) if r["fixed"] else None
                        if (intro is None or vt >= intro) and (fixed is None or vt < fixed):
                            in_range = True
                            break
                    if not in_range:
                        continue
                    opened = _opened(dep["deployment_id"], pkg, ver, adv)
                    sev = adv["severity"]
                    if sev >= 90:
                        fix_by = opened + 7
                    elif sev >= 70:
                        fix_by = opened + 30
                    elif sev >= 40:
                        fix_by = opened + 90
                    else:
                        fix_by = opened + 180
                    exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
                    overdue = STATE["highest_day"] > fix_by
                    crit = dep["criticality"]
                    weight = crit * sev * (10 if exploited else 1) * (5 if overdue else 1)
                    releases = STATE["releases"].get(pkg, [])
                    newer = [r for r in releases if parse_version(r["version"]) > vt]
                    if not newer:
                        continue
                    closes = False
                    for r in sorted(newer, key=lambda x: parse_version(x["version"])):
                        rv = parse_version(r["version"])
                        outside_all = True
                        for rr in adv["ranges"]:
                            intro = parse_version(rr["introduced"]) if rr["introduced"] else None
                            fixed = parse_version(rr["fixed"]) if rr["fixed"] else None
                            if (intro is None or rv >= intro) and (fixed is None or rv < fixed):
                                outside_all = False
                                break
                        if outside_all:
                            closes = True
                            break
                    if not closes:
                        continue
                    exposures.append((weight, dep_id, adv_id, pkg, ver, r["version"]))
        exposures.sort(key=lambda x: (-x[0], x[1], x[2]))
        upgrades = []
        seen = set()
        for w, did, aid, pkg, cver, nver in exposures:
            if len(upgrades) >= slots:
                break
            if (did, pkg) in seen:
                continue
            seen.add((did, pkg))
            upgrades.append({"deployment_id": did, "package": pkg, "version": nver})
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        STATE["plans"][day] = plan
        STATE["highest_day"] = max(STATE["highest_day"], day)
        resp = (201, {"plan": plan})
        idem_set("ops", key, "/plans", body, resp)
        send_json(h, *resp)

def api_summary(h, role):
    if role != "ops":
        send_json(h, 403, err(403, "forbidden"))
        return
    with LOCK:
        day = STATE["highest_day"]
        open_exp = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for dep in STATE["deployments"]:
            dep_id = dep["deployment_id"]
            scan = STATE["scans"].get(dep_id)
            if not scan:
                continue
            for pkg_info in scan["packages"]:
                pkg = pkg_info["package"]
                ver = pkg_info["version"]
                vt = parse_version(ver)
                for adv_id, adv in STATE["advisories"].items():
                    if adv["package"] != pkg:
                        continue
                    in_range = False
                    for r in adv["ranges"]:
                        intro = parse_version(r["introduced"]) if r["introduced"] else None
                        fixed = parse_version(r["fixed"]) if r["fixed"] else None
                        if (intro is None or vt >= intro) and (fixed is None or vt < fixed):
                            in_range = True
                            break
                    if not in_range:
                        continue
                    opened = _opened(dep["deployment_id"], pkg, ver, adv)
                    sev = adv["severity"]
                    if sev >= 90:
                        fix_by = opened + 7
                    elif sev >= 70:
                        fix_by = opened + 30
                    elif sev >= 40:
                        fix_by = opened + 90
                    else:
                        fix_by = opened + 180
                    exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
                    is_overdue = day > fix_by
                    crit = dep["criticality"]
                    weight = crit * sev * (10 if exploited else 1) * (5 if is_overdue else 1)
                    open_exp += 1
                    if is_overdue:
                        overdue += 1
                    if exploited:
                        exploited_open += 1
                    risk += weight
        send_json(h, 200, {"day": day, "open_exposures": open_exp, "overdue": overdue, "exploited_open": exploited_open, "risk": risk})


def _dispatch(name, h, values):
    fn = globals().get(name)
    if fn is None:
        send_json(h, 500, err(500, "not_implemented"))
        return
    import inspect
    params = [p for p in inspect.signature(fn).parameters]
    args = []
    for p in params:
        if p in ("h", "handler", "self"):
            args.append(h)
        elif p in values:
            args.append(values[p])
        else:
            args.append(None)
    try:
        fn(*args)
    except Exception:
        import traceback
        send_json(h, 500, {"error": {"code": "internal", "message": traceback.format_exc()[-400:]}})


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("", port), Handler)
    server.serve_forever()

if __name__ == "__main__":
    main()