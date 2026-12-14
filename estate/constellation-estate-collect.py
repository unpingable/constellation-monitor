#!/usr/bin/env python3
"""Constellation estate collector: is every service we are responsible for up AND doing its job?

One pass reads the estate registry (JSON, `constellation.estate_registry/v1`), and for each service:
  runtime  - systemd ActiveState, or Docker State/Health
  status   - the project's own declared status producer (`project.ops.status/v1`, the `.ops/observation.toml`
             contract), a Labelwatch-recent watcher report, an HTTP probe, or a published incident snapshot
             (publication age and the age of the incident sync it carries, separately)
  declared - an operator declaration such as a deliberate pause (with since and reason)
  hold     - a deliberate hold with a recovery obligation (since, reason, ref, recovery). The verdict is still the
             observed one (a held service that is down stays DOWN); the hold is carried beside it and prefixed to
             the reason, so an intended stop is distinguishable from an unexpected failure without hiding either.
Exclusions in `unsupervised` may carry `expires_at` (UTC, YYYY-MM-DDTHH:MM:SSZ). An expired exclusion stops
matching and is itself reported by estate-coverage until it is removed, so an expiry is a control, not a note.
and writes one verdict per service to `constellation.estate/v1` (atomic JSON), which the attention evaluator,
the telemetry exporter and the dashboard read. Verdicts:
  DOWN      runtime not running
  DEGRADED  running, but a required concern is not PRESENT (missing required observation counts, as in
            Monitor's project-concern contract), or the probe failed
  PAUSED    declared paused by the operator (never alerts; shown with since/reason)
  UNKNOWN   status producer could not be run or returned an unrecognised document
  OK        running and every required concern PRESENT (or NOT_APPLICABLE)
Read-only towards services. Never shells out through a shell; argv is executed directly with a timeout.
"""
import argparse, concurrent.futures, fnmatch, hashlib, json, math, os, pwd, selectors, shutil, signal, stat, subprocess, sys, tempfile, time, urllib.request
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

REGISTRY_SCHEMA = "constellation.estate_registry/v1"
OUTPUT_SCHEMA = "constellation.estate/v1"
STATUS_SCHEMA = "project.ops.status/v1"
OK_STATES = {"PRESENT", "NOT_APPLICABLE"}
NAME_OK = set("abcdefghijklmnopqrstuvwxyz0123456789-")
THRESHOLD_KEYS = {
    "last_success_age_seconds", "cursor_lag_seconds", "output_age_seconds", "store_bytes",
    "wal_growth_bytes", "backup_age_seconds", "metrics_observation_age_seconds",
}
DECLARATION_FIELDS = {
    "name", "role", "runtime", "status", "declared", "contract", "hold", "timers", "probes",
    "dependencies", "health_url", "metrics_url", "status_command", "status_user", "thresholds",
}
DECLARATION_BYTES = 1 << 16


def parse_utc(value):
    """Strict UTC instant (YYYY-MM-DDTHH:MM:SSZ) as epoch seconds; anything else is a registry error."""
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string: %r" % (value,))
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def now_iso(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_declaration(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("service declaration must be a regular file")
        raw = source.read(DECLARATION_BYTES + 1)
    if len(raw) > DECLARATION_BYTES:
        raise ValueError("service declaration exceeds 64 KiB")
    return raw


def derive_registry(base, directory, declaration_root=None):
    """Render the expected set from authored input without contacting the target."""
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib

    root = Path(declaration_root) if declaration_root is not None else Path(directory).resolve()
    if not root.is_absolute():
        raise ValueError("declaration-root must be absolute")
    services, pins = [], []
    for path in sorted(Path(directory).glob("*.toml")):
        raw = read_declaration(path)
        service = tomllib.loads(raw.decode("utf-8"))
        unknown = set(service) - DECLARATION_FIELDS
        if unknown:
            raise ValueError("unknown declaration fields in %s: %s" % (path.name, ", ".join(sorted(unknown))))
        if sum(key in service for key in ("status", "health_url", "status_command")) > 1:
            raise ValueError("choose status, health_url or status_command in %s" % path.name)
        if "health_url" in service:
            service["status"] = {"kind": "http", "url": service.pop("health_url")}
        if "status_command" in service:
            service["status"] = {"kind": "project-ops-status", "argv": service.pop("status_command"),
                                 "user": service.pop("status_user", None)}
        elif "status_user" in service:
            raise ValueError("status_user requires status_command")
        services.append(service)
        pins.append({"name": service.get("name"), "path": str(root / path.name),
                     "sha256": hashlib.sha256(raw).hexdigest()})
    if not services:
        raise ValueError("no service declarations in %s" % directory)
    result = dict(base, services=services, service_declarations=pins)
    validate(result)
    result["services"].sort(key=lambda service: service["name"])
    result["service_declarations"].sort(key=lambda pin: pin["name"])
    return result


def declaration_discrepancy(pin, timeout):
    rc, out, _ = run([sys.executable, "-I", os.path.abspath(__file__), "--probe-worker",
                      "declaration_digest", pin["path"]], timeout, limit=128)
    if rc != 0:
        return "approved declaration unavailable: " + pin["path"]
    if json.loads(out) != pin["sha256"]:
        return "installed declaration differs from approved registry: " + pin["path"]
    return None


def kill_and_reap(p, original):
    """Stop a timed-out child without making cleanup an unbounded wait."""
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        p.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        raise RuntimeError("child PID %d remains pending exit after SIGKILL; original %s: %s" %
                           (p.pid, type(original).__name__, original)) from original


def run(argv, timeout, user=None, cwd=None, env=None, limit=1 << 20):
    if user:
        argv = ["setpriv", "--reuid", user, "--regid", user, "--init-groups", "--"] + argv
    full_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
    full_env.update(env or {})
    # Drain pipes throughout the run. communicate()/subprocess.run() retains all
    # output before slicing, so a noisy producer could exhaust collector memory.
    p = subprocess.Popen(argv, cwd=cwd, env=full_env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    captured = {p.stdout: bytearray(), p.stderr: bytearray()}
    caps = {p.stdout: limit, p.stderr: 2000}
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as sel:
        for pipe in captured:
            os.set_blocking(pipe.fileno(), False)
            sel.register(pipe, selectors.EVENT_READ)
        try:
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, _ in sel.select(remaining):
                    pipe = key.fileobj
                    try:
                        chunk = os.read(pipe.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(pipe)
                        pipe.close()
                        continue
                    if pipe is p.stderr:
                        captured[pipe] = (captured[pipe] + chunk)[-caps[pipe]:]
                    else:
                        room = caps[pipe] - len(captured[pipe])
                        if room > 0:
                            captured[pipe].extend(chunk[:room])
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv, timeout)
            p.wait(timeout=remaining)
        except BaseException as exc:
            kill_and_reap(p, exc)
            raise
        finally:
            for pipe in captured:
                pipe.close()
    return p.returncode, bytes(captured[p.stdout]), captured[p.stderr].decode("utf-8", "replace")


def parse_concerns(path):
    """Required concern ids of a project.concerns/v1 file. Minimal reader for the [[concerns]] id/required keys
    (the host has Python 3.10, without tomllib); anything it cannot read is an error, never an empty contract."""
    ids, current = [], None
    with open(path) as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if line == "[[concerns]]":
                current = {"required": True}; ids.append(current)
            elif line.startswith("[") :
                current = None
            elif current is not None and "=" in line:
                key, value = (x.strip() for x in line.split("=", 1))
                if key == "id":
                    current["id"] = value.strip('"')
                elif key == "required":
                    current["required"] = value == "true"
    if not ids or any("id" not in c for c in ids):
        raise ValueError("no readable [[concerns]] in %s" % path)
    return [c["id"] for c in ids if c["required"]]


def unit_props(unit, timeout, props, *, strict=False):
    rc, out, _ = run(["systemctl", "show", unit, "-p", ",".join(props)], timeout,
                     env={"TZ": "UTC"} if strict else None)
    values = dict(line.split("=", 1) for line in out.decode().splitlines() if "=" in line)
    if strict and rc and values.get("LoadState") != "not-found":
        raise RuntimeError("systemctl show failed for %s (status %d)" % (unit, rc))
    return values


def deadline_timestamp(value):
    """Read an authored portable instant, or None for an invalid value."""
    if finite_nonnegative(value):
        return float(value)
    if not isinstance(value, str):
        return None
    try:
        iso = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = datetime.fromisoformat(iso)
        seconds = parsed.timestamp() if parsed.tzinfo is not None else None
        return seconds if finite_nonnegative(seconds) else None
    except (ValueError, OverflowError):
        return None


def scheduled_result(spec, service, now):
    """Evaluate an acquired systemd activation snapshot against an authored deadline."""
    if service.get("LoadState") == "not-found":
        return "DEGRADED", "timer target is missing"
    if service.get("ActiveState") in {"activating", "deactivating", "reloading"}:
        return "UNKNOWN", "run in progress; successful completion history unavailable"
    if not service.get("ActiveState") or not service.get("Result"):
        return "UNKNOWN", "timer target result unavailable"
    if service["Result"] != "success" or service["ActiveState"] == "failed":
        return "DEGRADED", "last run failed (result %s, status %s)" % (service["Result"], service.get("ExecMainStatus", "?"))
    raw_exit = service.get("ExecMainExitTimestamp")
    if raw_exit is None or "ExecMainStatus" not in service:
        return "UNKNOWN", "timer target completion properties unavailable"
    if raw_exit in ("", "n/a", "never"):
        if now >= deadline_timestamp(spec["first_result_due_at"]):
            return "DEGRADED", "first successful result overdue"
        return "UNKNOWN", "armed; no successful result observed"
    try:
        # systemctl is invoked with TZ=UTC; retain the UTC property verbatim in systemd's native format.
        exited = datetime.strptime(raw_exit, "%a %Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return "UNKNOWN", "successful result timestamp is invalid"
    if exited > now:
        return "UNKNOWN", "successful result timestamp is in the future"
    if service.get("ExecMainStatus") not in {str(code) for code in spec.get("ok_status", [0])}:
        return "DEGRADED", "last run exited with an unaccepted status"
    if now - exited > spec.get("max_success_age_seconds", math.inf):
        return "STALE", "last success exceeds maximum age"
    return "PRESENT", "successful result within declared age"


def timer_concern(spec, timeout, now=None):
    """Observe timer arming separately from its target's completion."""
    spec = {"unit": spec} if isinstance(spec, str) else spec
    unit = spec["unit"]
    scheduled = "first_result_due_at" in spec
    t = unit_props(unit, timeout, ["ActiveState", "LoadState", "Unit", "LastTriggerUSec"], strict=scheduled)
    target = t.get("Unit")
    ok_status = [str(x) for x in spec.get("ok_status", [0])]
    if scheduled and not t.get("ActiveState") and t.get("LoadState") != "not-found":
        state, reason = "UNKNOWN", "timer state unavailable"
    elif t.get("ActiveState") != "active":
        state, reason = "DEGRADED", "timer %s is %s" % (unit, t.get("ActiveState", "missing"))
    elif scheduled and spec.get("target_unit", target) != target:
        state, reason = "DEGRADED", "timer target is %s, expected %s" % (target or "missing", spec["target_unit"])
    elif scheduled and not target:
        state, reason = "UNKNOWN", "timer target unavailable"
    elif scheduled:
        service = unit_props(target, timeout, ["LoadState", "Result", "ExecMainStatus", "ActiveState", "ExecMainExitTimestamp"], strict=True)
        state, reason = scheduled_result(spec, service, time.time() if now is None else now)
    else:
        state, reason = "PRESENT", "armed; last trigger %s" % (t.get("LastTriggerUSec") or "never")
        if target and spec.get("check_result", True):
            service = unit_props(target, timeout, ["Result", "ExecMainStatus", "ActiveState"])
            if service.get("ActiveState") == "failed" and service.get("ExecMainStatus") not in ok_status:
                state, reason = "DEGRADED", "last run of %s failed (status %s)" % (target, service.get("ExecMainStatus"))
    return {"id": "timer." + unit, "required": True, "state": state, "reason": reason}


def runtime_state(spec, timeout, *, strict=False):
    if "systemd" in spec:
        unit = spec["systemd"]
        names = ["ActiveState", "SubState", "ActiveEnterTimestamp"]
        if strict:
            names.append("LoadState")
        props = unit_props(unit, timeout, names, strict=strict)
        if strict and not props.get("ActiveState") and props.get("LoadState") != "not-found":
            raise RuntimeError("systemd runtime state unavailable")
        up = props.get("ActiveState") == "active"
        return {"kind": "systemd", "target": unit, "up": up,
                "state": "%s/%s" % (props.get("ActiveState", "?"), props.get("SubState", "?"))}
    if "docker" in spec:
        name = spec["docker"]
        rc, out, err = run(["docker", "inspect", "--format", "{{json .State}}", name], timeout)
        if rc != 0:
            absent = {"Error: No such object: " + name, "Error: No such container: " + name}
            if strict and err.strip() not in absent:
                raise RuntimeError("Docker runtime state unavailable")
            return {"kind": "docker", "target": name, "up": False, "state": "absent"}
        st = json.loads(out)
        if strict and (not isinstance(st.get("Running"), bool) or not isinstance(st.get("Status"), str)):
            raise ValueError("invalid Docker runtime state")
        health = (st.get("Health") or {}).get("Status")
        up = bool(st.get("Running")) and health != "unhealthy"
        return {"kind": "docker", "target": name, "up": up,
                "state": st.get("Status", "?") + ("/" + health if health else "")}
    raise ValueError("runtime needs systemd or docker")


def project_status(spec, timeout, *, pinned=False):
    """Run a project.ops.status/v1 producer; return (concerns, error)."""
    argv, user, env = spec["argv"], spec.get("user"), spec.get("environment")
    if pinned:
        # An authored account is resolved on the target. Its primary GID need
        # not equal its UID and its name need not be "root" to have UID zero.
        account = pwd.getpwnam(user)
        groups = os.getgrouplist(account.pw_name, account.pw_gid)
        if account.pw_uid == 0 or 0 in groups:
            raise ValueError("authored command account requires a non-root UID and groups")
        # Supply producer environment only after privileges have dropped.
        argv = ["/usr/bin/setpriv", "--no-new-privs", "--reuid", str(account.pw_uid),
                "--regid", str(account.pw_gid), "--groups", ",".join(map(str, groups)), "--",
                "/usr/bin/env", "--", *[f"{key}={value}" for key, value in (env or {}).items()], *argv]
        user, env = None, None
    rc, out, err = run(argv, spec.get("timeout_seconds", timeout), user=user, cwd=spec.get("cwd"), env=env)
    if rc != 0:
        return None, "producer exited %d: %s" % (rc, err.strip().splitlines()[-1] if err.strip() else "")
    doc = json.loads(out)
    if doc.get("schema", STATUS_SCHEMA) != STATUS_SCHEMA or not isinstance(doc.get("concerns"), list):
        return None, "producer output is not %s" % STATUS_SCHEMA
    concerns = []
    now = time.time()
    for c in doc["concerns"]:
        obs = c.get("observation") or {}
        state, reason = obs.get("local_state") or "ABSENT", obs.get("reason") or ""
        # the observation's own time and validity travel with it: a fresh estate document must not refresh old evidence
        observed_at, valid_for = obs.get("observed_at"), obs.get("valid_for_seconds")
        if observed_at and isinstance(valid_for, (int, float)) and valid_for > 0:
            try:
                at = datetime.strptime(observed_at[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
                if now - at > valid_for and state in ("PRESENT", "NOT_APPLICABLE"):
                    state, reason = "STALE", "observation %ds old exceeds its %ds validity; was %s: %s" % (now - at, valid_for, obs.get("local_state"), reason)
            except ValueError:
                state, reason = "UNKNOWN", "observed_at %r is not a timestamp" % observed_at
        concerns.append({"id": c.get("id"), "required": bool(c.get("required", True)), "state": state, "reason": reason,
                         "observed_at": observed_at, "valid_for_seconds": valid_for})
    return concerns, None


def recent_watch_status(spec):
    """Labelwatch-recent obligations watcher report: L1..L11 verdicts are the product's concerns."""
    path, max_age = spec["path"], spec.get("max_age_seconds", 900)
    with open(path) as fh:
        report = json.load(fh)
    at = datetime.strptime(report["evaluated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    age = time.time() - at
    if age > max_age:
        return [{"id": "labelwatch-recent-watch.report", "required": True, "state": "STALE",
                 "reason": "watcher report is %d s old" % age}], None
    ignore = set(spec.get("advisory", []))
    out = []
    for oid, v in sorted((report.get("verdicts") or {}).items()):
        verdict = v["verdict"] if isinstance(v, dict) else v
        state = {"ok": "PRESENT", "skip": "NOT_APPLICABLE", "held": "NOT_APPLICABLE", "unknown": "UNKNOWN"}.get(verdict, "DEGRADED")
        out.append({"id": "labelwatch-recent." + oid, "required": oid not in ignore, "state": state,
                    "reason": verdict})
    return out, None


def incident_snapshot_status(spec):
    """A published incident snapshot has two freshness facts that must not stand in for each other: when it was
    published (file mtime) and how current its content is (the incident sync time recorded inside it). A recent
    publication of old incident knowledge is stale."""
    path = spec["path"]
    now = time.time()
    concerns = []
    st = os.stat(path)
    pub_age, pub_max = now - st.st_mtime, spec.get("max_publication_age_seconds", 900)
    concerns.append({"id": "incident-snapshot.publication.fresh", "required": True,
                     "state": "PRESENT" if 0 <= pub_age <= pub_max else "STALE",
                     "reason": "published %d s ago (bound %d s)" % (pub_age, pub_max)})
    import sqlite3
    with closing(sqlite3.connect("file:%s?mode=ro&immutable=1" % urllib.request.pathname2url(path), uri=True, timeout=5)) as db:
        meta = dict(db.execute("SELECT k, v FROM meta WHERE k IN ('last_sync_at', 'last_sync_ok')").fetchall())
    src_max = spec.get("max_source_age_seconds", 900)
    try:
        src_age = now - parse_utc(meta.get("last_sync_at"))
        state = "PRESENT" if 0 <= src_age <= src_max else "STALE"
        reason = "incident sync %s, %d s ago (bound %d s)" % (meta["last_sync_at"], src_age, src_max)
    except (TypeError, ValueError):
        state, reason = "UNKNOWN", "snapshot records no valid last_sync_at: %r" % meta.get("last_sync_at")
    concerns.append({"id": "incident-snapshot.source.fresh", "required": True, "state": state, "reason": reason})
    ok = meta.get("last_sync_ok")
    concerns.append({"id": "incident-snapshot.source.sync_ok", "required": True,
                     "state": "PRESENT" if ok == "1" else ("DEGRADED" if ok == "0" else "UNKNOWN"),
                     "reason": "last incident sync %s" % {"1": "succeeded", "0": "failed"}.get(ok, "outcome missing")})
    return concerns, None


def http_status(spec, timeout):
    req = urllib.request.Request(spec["url"], headers={"User-Agent": "constellation-estate/1"})
    try:
        with urllib.request.urlopen(req, timeout=spec.get("timeout_seconds", timeout)) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    want = spec.get("expect_status", 200)
    return [{"id": spec.get("concern", "http.health"), "required": True,
             "state": "PRESENT" if code == want else "DEGRADED",
             "reason": "HTTP %d from %s" % (code, spec["url"]) }], None


def evaluate(svc, timeout, *, pin=None, probe_failures=(), probe_timeout=3):
    out = {"name": svc["name"], "role": svc.get("role", ""), "declared": svc.get("declared")}
    try:
        out["runtime"] = runtime_state(svc["runtime"], timeout, strict=pin is not None)
    except Exception as e:  # noqa: BLE001 - one service never stops the pass
        out["runtime"] = {"up": False, "state": "error", "error": str(e)[:300]}
    concerns, error = None, None
    st = svc.get("status")
    if st and out["runtime"].get("up"):
        try:
            kind = st["kind"]
            if kind == "project-ops-status":
                concerns, error = project_status(st, timeout, pinned=pin is not None)
            elif kind == "labelwatch-recent-watch":
                concerns, error = recent_watch_status(st)
            elif kind == "http":
                concerns, error = http_status(st, timeout)
            elif kind == "incident-snapshot":
                concerns, error = incident_snapshot_status(st)
            else:
                error = "unknown status kind %r" % kind
        except subprocess.TimeoutExpired:
            error = "status producer timed out"
        except Exception as e:  # noqa: BLE001
            error = "%s: %s" % (type(e).__name__, str(e)[:300])
    out["concerns"] = concerns or []
    # Declared means acquired: every required concern of the service's contract must have been observed.
    contract = svc.get("contract") or {}
    if contract.get("concerns") and out["runtime"].get("up") and not error:
        try:
            with open(contract["concerns"], "rb") as fh:
                digest = "sha256:" + hashlib.sha256(fh.read()).hexdigest()
            if contract.get("sha256") and digest != contract["sha256"]:
                out["concerns"].append({"id": "contract.revision", "required": True, "state": "DEGRADED",
                                        "reason": "contract drift: %s is %s, registry pins %s" % (contract["concerns"], digest[:19], contract["sha256"][:19])})
            acquired = {c["id"] for c in out["concerns"]}
            for cid in parse_concerns(contract["concerns"]):
                if cid not in acquired:
                    out["concerns"].append({"id": cid, "required": True, "state": "MISSING_REQUIRED_OBSERVATION",
                                            "reason": "declared in %s, not acquired" % contract["concerns"]})
        except Exception as e:  # noqa: BLE001 - an unreadable contract is a failure, not an empty one
            error = "contract unreadable: %s" % str(e)[:200]
    indeterminate_timers = set()
    for spec in svc.get("timers", []):
        unit = spec if isinstance(spec, str) else spec["unit"]
        try:
            concern = timer_concern(spec, timeout)
        except Exception as e:  # noqa: BLE001
            concern = {"id": "timer." + unit, "required": True, "state": "UNKNOWN", "reason": str(e)[:200]}
        out["concerns"].append(concern)
        if not isinstance(spec, str) and "first_result_due_at" in spec and concern["state"] == "UNKNOWN":
            indeterminate_timers.add(concern["id"])
    if pin is not None or "metrics_url" in svc:
        discrepancies = []
        if pin is not None:
            try:
                problem = declaration_discrepancy(pin, probe_timeout)
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                problem = "approved declaration could not be acquired: " + pin["path"]
            if problem:
                discrepancies.append(problem)
            if not out["runtime"].get("up"):
                discrepancies.append("declared runtime unavailable")
            if error or (st and st["kind"] == "http" and any(c["state"] not in OK_STATES for c in concerns or [])):
                discrepancies.append("declared status unavailable or failed")
            discrepancies.extend(probe_failures)
        if "metrics_url" in svc:
            try:
                result, _ = http_status({"url": svc["metrics_url"]}, timeout)
                metrics_up = result[0]["state"] == "PRESENT"
            except (OSError, ValueError):
                metrics_up = False
            if not metrics_up:
                discrepancies.append("declared metrics endpoint unavailable")
        if discrepancies:
            out["concerns"].append({"id": "declaration.drift", "required": True, "state": "DEGRADED",
                                    "reason": "; ".join(discrepancies)[:400]})
    failing = [c for c in out["concerns"] if c["required"] and c["state"] not in OK_STATES]
    declared = (svc.get("declared") or {}).get("state")
    if declared == "paused":
        verdict = "PAUSED"
        reason = "declared paused since %s: %s" % (svc["declared"].get("since", "?"), svc["declared"].get("reason", ""))
    elif pin is not None and out["runtime"].get("state") == "error":
        verdict, reason = "UNKNOWN", "runtime observation unavailable: " + out["runtime"]["error"]
    elif not out["runtime"].get("up"):
        verdict, reason = "DOWN", "%s %s is %s" % (out["runtime"].get("kind", ""), out["runtime"].get("target", ""), out["runtime"].get("state"))
    elif error:
        verdict, reason = "UNKNOWN", error
    elif failing and all(c["id"] in indeterminate_timers for c in failing):
        verdict, reason = "UNKNOWN", "; ".join("%s: %s" % (c["id"], c["reason"]) for c in failing)
    elif failing:
        verdict = "DEGRADED"
        reason = "; ".join("%s %s" % (c["id"].split(".", 1)[-1], c["state"]) for c in failing)
    else:
        required = sum(1 for c in out["concerns"] if c["required"])
        verdict, reason = "OK", "running" + (", %d required concerns present" % required if required else "")
    hold = svc.get("hold")
    if hold:
        out["hold"] = hold
        held = "HELD since %s (%s): %s; recovery: %s" % (hold["since"], hold["ref"], hold["reason"], hold["recovery"])
        reason = (held + " | " + reason) if verdict != "OK" else (reason + " | hold declared but service is OK: lift or remove the hold")
    out["verdict"], out["reason"] = verdict, reason[:400]
    out["failing"] = [c["id"] for c in failing]
    return out


def coverage(reg, timeout):
    """Deterministic completeness: every enabled or running service unit and every running container is either
    supervised (a registry runtime target) or explicitly unsupervised (an `unsupervised` glob with a reason).
    Anything else is reported, so an unregistered workload is a visible failure, not a silent gap."""
    targets = {"systemd": set(), "docker": set(), "timer": set()}
    for s in reg["services"]:
        for kind in ("systemd", "docker"):
            if kind in s["runtime"]:
                targets[kind].add(s["runtime"][kind])
        for spec in s.get("timers", []):
            targets["timer"].add(spec if isinstance(spec, str) else spec["unit"])
    excluded = reg.get("unsupervised") or {}
    found = {"systemd": set(), "docker": set(), "timer": set()}
    rc, out, err = run(["systemctl", "list-units", "--type=timer", "--state=active", "--no-legend", "--plain"], timeout)
    if rc != 0:
        raise RuntimeError("systemctl list-units --type=timer failed")
    found["timer"].update(line.split()[0] for line in out.decode().splitlines() if line.strip())
    for args in (["list-unit-files", "--type=service", "--state=enabled"], ["list-units", "--type=service", "--state=running"]):
        rc, out, err = run(["systemctl"] + args + ["--no-legend", "--plain"], timeout)
        if rc != 0:
            raise RuntimeError("systemctl %s failed" % args[0])
        found["systemd"].update(line.split()[0] for line in out.decode().splitlines() if line.strip())
    # A host without Docker runs no containers; only a registry that declares containers needs it to answer.
    if targets["docker"] or shutil.which("docker", path="/usr/local/bin:/usr/bin:/bin"):
        rc, out, err = run(["docker", "ps", "--format", "{{.Names}}"], timeout)
        if rc != 0:
            raise RuntimeError("docker ps failed")
        found["docker"].update(out.decode().split())
    unregistered = []
    # A supervised unit whose working directory declares an .ops contract must acquire it (or waive it with a reason).
    for s in reg["services"]:
        unit = s["runtime"].get("systemd")
        if not unit or (s.get("contract") or {}).get("concerns") or (s.get("contract") or {}).get("waived"):
            continue
        wd = unit_props(unit, timeout, ["WorkingDirectory"]).get("WorkingDirectory", "")
        if wd and os.path.isfile(os.path.join(wd, ".ops", "concerns.toml")):
            unregistered.append("contract:%s:%s/.ops" % (s["name"], wd))
    now = time.time()
    for kind in ("systemd", "docker", "timer"):
        globs = []
        for e in excluded.get(kind, []):
            if "expires_at" in e and parse_utc(e["expires_at"]) <= now:
                unregistered.append("expired-exclusion:%s:%s (expired %s)" % (kind, e["match"], e["expires_at"]))
            else:
                globs.append(e["match"])
        for name in sorted(found[kind] - targets[kind]):
            if not any(fnmatch.fnmatchcase(name, g) for g in globs):
                unregistered.append("%s:%s" % (kind, name))
    return unregistered


def vmalert_policy(document):
    """Stable identity of actually loaded alert definitions, not firing state."""
    if document.get("status") != "success":
        raise ValueError("vmalert rule read unsuccessful")
    groups, identities = [], set()
    for group in document["data"]["groups"]:
        identity = (os.path.basename(group["file"]), group["name"])
        if identity in identities:
            raise ValueError("duplicate vmalert group identity")
        identities.add(identity)
        rules, names = [], set()
        for rule in group["rules"]:
            if rule.get("type") != "alerting" or rule["name"] in names:
                raise ValueError("unsupported or duplicate loaded rule")
            names.add(rule["name"])
            rules.append({"name": rule["name"], "query": rule["query"].strip(),
                          "duration_seconds": rule["duration"], "keep_firing_for_seconds": rule.get("keep_firing_for", 0),
                          "labels": rule.get("labels", {}), "annotations": rule.get("annotations", {})})
        groups.append({"file": identity[0], "name": identity[1], "interval_seconds": group["interval"],
                       "rules": sorted(rules, key=lambda r: r["name"])})
    if not groups or not any(g["rules"] for g in groups):
        raise ValueError("vmalert loaded no alert definitions")
    return {"schema": "constellation.vmalert_policy/v1", "groups": sorted(groups, key=lambda g: (g["file"], g["name"]))}


def deployed_digest(d, timeout):
    """The deployed identity of one definition, as its own subsystem computes it."""
    kind = d["kind"]
    if kind == "file":
        with open(d["path"], "rb") as fh:
            return "sha256:" + hashlib.sha256(fh.read()).hexdigest()
    if kind == "attention-policy":
        rc, out, err = run(["/usr/bin/constellation-attention", "check-config", "--config", d["config"]], timeout, user="nq")
        if rc != 0:
            raise RuntimeError("check-config refused the deployed config: %s" % err.strip()[-200:])
        return json.loads(out)["attention_policy_digest"]
    if kind == "nq-saved-check":
        rc, out, err = run(["/usr/bin/nq", "--config", d["nq_config"], "--json", "saved-check", "inspect", d["reference"]], timeout, user="nq")
        if rc != 0:
            raise RuntimeError("saved check %s is not installed: %s" % (d["reference"], err.strip()[-200:]))
        return json.loads(out)["definition_digest"]
    if kind == "nq-watcher-admission":
        rc, out, err = run([d.get("program", "/usr/bin/nq"), "--config", d["nq_config"], "--json",
                            "watcher", "inspect", d["instance_id"]], timeout)
        if rc != 0:
            raise RuntimeError("watcher admission inspection unavailable: %s" % err.strip()[-200:])
        doc = json.loads(out)
        digest = doc.get("binding_digest", "")
        if (doc.get("schema") != "nq.watcher_inspection.v1" or doc.get("instance_id") != d["instance_id"] or
                len(digest) != 71 or not digest.startswith("sha256:") or
                any(c not in "0123456789abcdef" for c in digest[7:])):
            raise ValueError("watcher admission inspection has wrong identity or digest")
        return digest
    if kind == "vmalert-policy":
        with urllib.request.urlopen(d["url"], timeout=timeout) as response:
            raw = response.read((1 << 20) + 1)
        if len(raw) > 1 << 20:
            raise ValueError("vmalert rule read exceeds 1 MiB")
        policy = vmalert_policy(json.loads(raw))
        return "sha256:" + hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
    raise ValueError("unknown definition kind %r" % kind)


def definitions(reg, timeout):
    """Declared versus deployed: every pinned definition must be deployed exactly as declared."""
    concerns = []
    for d in reg.get("definitions", []):
        try:
            got = deployed_digest(d, timeout)
            state = "PRESENT" if got == d["digest"] else "DEGRADED"
            reason = "deployed as declared" if state == "PRESENT" else "drift: deployed %s, declared %s" % (got[:19], d["digest"][:19])
        except Exception as e:  # noqa: BLE001 - a definition that cannot be read is not "as declared"
            state, reason = "UNKNOWN", "%s: %s" % (type(e).__name__, str(e)[:200])
        concerns.append({"id": "definition." + d["id"], "required": True, "state": state, "reason": reason,
                         "owner": d.get("owner", "")})
    return concerns


def definition_service(defs):
    bad = [x for x in defs if x["state"] != "PRESENT"]
    return {"name": "estate-definitions", "role": "alert and policy definitions deployed exactly as declared",
            "runtime": {"kind": "registry", "up": True, "state": "checked"}, "concerns": defs,
            # Unknown required verification is a known supervision failure;
            # preserve the individual UNKNOWN and notify through the evaluator.
            "verdict": "DEGRADED" if bad else "OK",
            "reason": ("; ".join("%s %s" % (x["id"][len("definition."):], x["reason"]) for x in bad)[:400]
                       if bad else "%d definitions deployed as declared" % len(defs)),
            "failing": [x["id"] for x in bad]}


PROBE_FIELDS = {"stores": "store", "outputs": "output", "backups": "backup"}
PROBE_OPERATION_FIELDS = {
    "filesystem": {"filesystem_avail_bytes", "filesystem_avail_inodes"},
    "sqlite": {"store_bytes", "store_wal_bytes", "store_freelist_pages", "store_page_size_bytes"},
    "store_mtime": {"store_age_seconds"},
    "output_mtime": {"output_age_seconds"},
    "backup_mtime": {"backup_age_seconds", "backup_created_timestamp_seconds"},
}
PROBE_FAMILIES = {
    "filesystem_avail_bytes": "Available bytes on the filesystem containing the declared store",
    "filesystem_avail_inodes": "Available inodes on the filesystem containing the declared store",
    "store_bytes": "Declared SQLite store file size in bytes",
    "store_wal_bytes": "Declared SQLite store WAL file size in bytes (zero when absent)",
    "store_freelist_pages": "SQLite freelist page count from the database header",
    "store_page_size_bytes": "SQLite page size from the database header",
    "store_age_seconds": "Age of the declared store file mtime in seconds",
    "output_age_seconds": "Age of the declared output file mtime in seconds",
    "backup_age_seconds": "Age of the declared backup file mtime in seconds",
    "backup_created_timestamp_seconds": "Declared backup file mtime as Unix seconds",
    "probe_success": "Whether the latest scheduled probe succeeded",
    "probe_last_success_timestamp_seconds": "Unix time of the last successful probe observation",
    "probe_observed_timestamp_seconds": "Unix time when the emitted measurement was observed",
}


def probe_specs(reg):
    """Expand approved file declarations into independently acquired operations."""
    specs = []
    for svc in reg["services"]:
        probes = svc.get("probes") or {}
        if not isinstance(probes, dict) or set(probes) - set(PROBE_FIELDS):
            raise ValueError("%s: probes must contain only stores, outputs, backups" % svc["name"])
        for field, kind in PROBE_FIELDS.items():
            entries = probes.get(field, [])
            if not isinstance(entries, list):
                raise ValueError("%s: probes.%s must be a list" % (svc["name"], field))
            seen = set()
            for entry in entries:
                if not isinstance(entry, dict) or set(entry) != {"name", "path"}:
                    raise ValueError("%s: %s probe needs only name and path" % (svc["name"], kind))
                name, path = entry["name"], entry["path"]
                if (not isinstance(name, str) or not name or len(name) > 48 or set(name) - NAME_OK or
                        name in seen or not isinstance(path, str) or not os.path.isabs(path)):
                    raise ValueError("%s: invalid or duplicate %s probe" % (svc["name"], kind))
                seen.add(name)
                operations = ("filesystem", "sqlite", "store_mtime") if kind == "store" else (kind + "_mtime",)
                for operation in operations:
                    specs.append((svc["name"], kind, name, path, operation))
    if len(specs) > 256:
        raise ValueError("too many probes (maximum 256)")
    return specs


def probe_worker(operation, path):
    """One read-only filesystem operation, isolated in a deadline-bound child."""
    if operation == "declaration_digest":
        return hashlib.sha256(read_declaration(path)).hexdigest()
    if operation == "filesystem":
        fs = os.statvfs(path)
        return {"filesystem_avail_bytes": fs.f_bavail * fs.f_frsize,
                "filesystem_avail_inodes": fs.f_favail}
    if operation == "sqlite":
        # Use the same resolved pathname for the main file and its WAL. A
        # declared symlink may point to a store on another filesystem.
        main_path = os.path.realpath(path)
        with open(main_path, "rb") as fh:
            header = fh.read(100)
            size = os.fstat(fh.fileno()).st_size
        if len(header) != 100 or header[:16] != b"SQLite format 3\x00":
            raise ValueError("invalid SQLite header")
        page_size = int.from_bytes(header[16:18], "big")
        if page_size == 1:
            page_size = 65536
        if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
            raise ValueError("invalid SQLite page size")
        wal_path = main_path + "-wal"
        try:
            wal_size = os.stat(wal_path).st_size
        except FileNotFoundError:
            wal_size = 0
        return {"store_bytes": size, "store_wal_bytes": wal_size,
                "store_freelist_pages": int.from_bytes(header[36:40], "big"),
                "store_page_size_bytes": page_size}
    st = os.stat(path)
    observed = time.time()
    if operation == "store_mtime":
        return {"store_age_seconds": max(0, observed - st.st_mtime)}
    if operation == "output_mtime":
        if not 0 <= st.st_mtime <= observed:
            raise ValueError("output mtime outside the observation clock")
        return {"output_age_seconds": observed - st.st_mtime}
    if operation == "backup_mtime":
        if not stat.S_ISREG(st.st_mode) or not 0 <= st.st_mtime <= observed:
            raise ValueError("backup is not a regular file with a valid mtime")
        return {"backup_age_seconds": observed - st.st_mtime,
                "backup_created_timestamp_seconds": st.st_mtime}
    raise ValueError("unknown probe operation")


def probe_key(spec):
    return json.dumps(spec, separators=(",", ":"))


def collect_one_probe(spec, timeout):
    _, _, _, path, operation = spec
    rc, out, err = run([sys.executable, "-I", os.path.abspath(__file__), "--probe-worker", operation, path],
                       timeout, limit=4096)
    if rc != 0:
        raise RuntimeError("probe exited %d: %s" % (rc, err[-200:]))
    values = json.loads(out)
    if not isinstance(values, dict) or set(values) != PROBE_OPERATION_FIELDS[operation]:
        raise ValueError("unexpected probe result")
    return values


def finite_nonnegative(value):
    try:
        return type(value) in (int, float) and math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def valid_probe_cache_entry(entry, operation, now):
    if not isinstance(entry, dict) or not isinstance(entry.get("success"), bool):
        return False
    attempt = entry.get("attempted_at")
    observation = entry.get("observed_at")
    values = entry.get("values")
    if not finite_nonnegative(attempt) or attempt > now:
        return False
    if observation is not None and (not finite_nonnegative(observation) or observation > now):
        return False
    if not isinstance(values, dict):
        return False
    if entry["success"]:
        return observation is not None and set(values) == PROBE_OPERATION_FIELDS[operation] and all(
            finite_nonnegative(value) for value in values.values())
    return not values


def collect_probes(specs, state_path, timeout, slow_seconds=600, workers=4):
    try:
        with open(state_path) as fh:
            old = json.load(fh)
        if not isinstance(old, dict) or old.get("schema") != "constellation.estate_probes/v1":
            old = {}
    except (OSError, ValueError):
        old = {}
    old_entries = old.get("entries", {})
    if not isinstance(old_entries, dict):
        old_entries = {}
    now = time.time()
    entries = {}
    futures = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for spec in specs:
            key = probe_key(spec)
            previous = old_entries.get(key, {})
            if not valid_probe_cache_entry(previous, spec[4], now):
                previous = {}
            entries[key] = dict(previous)
            due = (spec[4] != "sqlite" or now - previous.get("attempted_at", 0) >= slow_seconds)
            if due:
                futures[pool.submit(collect_one_probe, spec, timeout)] = key
        for future in concurrent.futures.as_completed(futures):
            key = futures[future]
            entry = entries[key]
            entry["attempted_at"] = time.time()
            try:
                entry["values"] = future.result()
                entry["observed_at"] = time.time()
                entry["success"] = True
                entry.pop("error", None)
            except Exception as exc:  # one unavailable path must not stop another
                entry["values"] = {}
                entry["success"] = False
                entry["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    state = {"schema": "constellation.estate_probes/v1", "entries": entries}
    write_atomic(state_path, state)
    return entries


def prometheus_escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def render_probes(specs, entries, now=None):
    now = time.time() if now is None else now
    rows = {name: [] for name in PROBE_FAMILIES}
    for spec in specs:
        service, kind, name, _, operation = spec
        entry = entries[probe_key(spec)]
        labels = {"service": service, kind: name, "probe": operation}
        probe_labels = ",".join('%s="%s"' % (k, prometheus_escape(v)) for k, v in labels.items())
        rows["probe_success"].append((probe_labels, int(bool(entry.get("success")))))
        if entry.get("observed_at"):
            rows["probe_last_success_timestamp_seconds"].append((probe_labels, entry["observed_at"]))
        if not entry.get("success"):
            continue
        for field, value in entry.get("values", {}).items():
            # Age measurements keep the original file mtime when carried from
            # a slow pass; a schedule skip must not make old data look fresh.
            if field.endswith("_age_seconds"):
                value += max(0, now - entry["observed_at"])
            metric_labels = ",".join('%s="%s"' % (k, prometheus_escape(v))
                                     for k, v in {"service": service, kind: name}.items())
            rows[field].append((metric_labels, value))
        rows["probe_observed_timestamp_seconds"].append((probe_labels, entry["observed_at"]))
    lines = []
    for name, help_text in PROBE_FAMILIES.items():
        metric = "service_" + name
        lines.extend(["# HELP %s %s" % (metric, help_text), "# TYPE %s gauge" % metric])
        lines.extend("%s{%s} %s" % (metric, labels, value) for labels, value in rows[name])
    return "\n".join(lines) + "\n"


def render_service_limits(reg, now):
    """Publish approved limits and the pass clock, irrespective of target availability."""
    services = sorted(reg["services"], key=lambda service: service["name"])
    clock = "service_declaration_observed_timestamp_seconds"
    lines = [f"# HELP {clock} Collector pass over an approved service declaration",
             f"# TYPE {clock} gauge"]
    for key in sorted(THRESHOLD_KEYS):
        metric = f"service_{key}_limit"
        lines.extend([f"# HELP {metric} Authored service threshold", f"# TYPE {metric} gauge"])
        for service in services:
            if key in service.get("thresholds", {}):
                lines.append('%s{service="%s"} %s' % (metric, service["name"], service["thresholds"][key]))
    for service in services:
        lines.append('%s{service="%s"} %s' % (clock, service["name"], now))
    return "\n".join(lines) + "\n"


def write_textfile(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".estate-probes-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def valid_http_url(value):
    if not isinstance(value, str):
        return False
    try:
        url = urlsplit(value)
        return url.scheme in {"http", "https"} and bool(url.hostname) and url.username is None
    except ValueError:
        return False


def validate_pinned_service(svc):
    runtime = svc["runtime"]
    if len(runtime) != 1 or any(not isinstance(target, str) or not target.strip() for target in runtime.values()):
        raise ValueError("authored runtime requires one non-empty systemd or docker target")
    if "role" in svc and not isinstance(svc["role"], str):
        raise ValueError("authored service role must be a string")
    if svc["name"] in {"estate-coverage", "estate-definitions"}:
        raise ValueError("authored service name is reserved for estate supervision")
    if "status" not in svc:
        return
    status = svc["status"]
    if not isinstance(status, dict) or status.get("kind") not in {
        "project-ops-status", "labelwatch-recent-watch", "http", "incident-snapshot",
    }:
        raise ValueError("unsupported authored status kind")
    if status["kind"] == "http" and not valid_http_url(status.get("url")):
        raise ValueError("authored HTTP status requires an HTTP(S) URL without credentials")
    if status["kind"] == "project-ops-status":
        user = status.get("user")
        if not isinstance(user, str) or not user or user != user.strip() or user.lower() == "root" or user.isdecimal():
            raise ValueError("authored command status requires an explicit non-root user name")
        argv = status.get("argv")
        if not isinstance(argv, list) or not argv or not argv[0] or any(not isinstance(arg, str) for arg in argv):
            raise ValueError("authored status command must be a non-empty argv list")
        env = status.get("environment", {})
        if not isinstance(env, dict) or any(not key or "=" in key or not isinstance(value, str) for key, value in env.items()):
            raise ValueError("authored status command requires string environment values and valid keys")


def validate(reg):
    if reg.get("schema") != REGISTRY_SCHEMA:
        raise ValueError("registry schema must be " + REGISTRY_SCHEMA)
    names = set()
    for svc in reg["services"]:
        n = svc.get("name")
        if not isinstance(n, str) or not n or len(n) > 48 or set(n) - NAME_OK or n in names:
            raise ValueError("service names must be unique lowercase tokens: %r" % n)
        names.add(n)
        if not ({"systemd", "docker"} & set(svc["runtime"])):
            raise ValueError("%s: runtime needs systemd or docker" % n)
        deps = svc.get("dependencies", [])
        if not isinstance(deps, list) or any(not isinstance(dep, str) for dep in deps) or len(deps) != len(set(deps)):
            raise ValueError("%s: dependencies must be unique service names" % n)
        if "metrics_url" in svc and not valid_http_url(svc["metrics_url"]):
            raise ValueError("%s: metrics_url requires an HTTP(S) URL without credentials" % n)
        thresholds = svc.get("thresholds", {})
        if not isinstance(thresholds, dict) or set(thresholds) - THRESHOLD_KEYS:
            raise ValueError("%s: unknown service threshold" % n)
        if any(not finite_nonnegative(value) or not value for value in thresholds.values()):
            raise ValueError("%s: thresholds must be positive finite numbers" % n)
        for timer in svc.get("timers", []):
            if isinstance(timer, str):
                continue
            if not isinstance(timer, dict) or not isinstance(timer.get("unit"), str) or not timer["unit"]:
                raise ValueError("%s: timer requires a unit name" % n)
            if "first_result_due_at" in timer:
                if not timer["unit"].endswith(".timer"):
                    raise ValueError("%s: scheduled obligation requires a systemd timer" % n)
                if deadline_timestamp(timer["first_result_due_at"]) is None:
                    raise ValueError("%s: first_result_due_at requires timezone-aware ISO text or finite nonnegative Unix seconds" % n)
                if timer.get("check_result", True) is not True:
                    raise ValueError("%s: a scheduled deadline requires checking the result" % n)
                if "target_unit" in timer and (not isinstance(timer["target_unit"], str) or not timer["target_unit"].endswith(".service")):
                    raise ValueError("%s: target_unit must name a systemd service" % n)
            elif "target_unit" in timer:
                raise ValueError("%s: target_unit requires first_result_due_at" % n)
            if "max_success_age_seconds" in timer:
                age = timer["max_success_age_seconds"]
                if not finite_nonnegative(age) or not age or "first_result_due_at" not in timer:
                    raise ValueError("%s: max_success_age_seconds requires positive seconds and first_result_due_at" % n)
        hold = svc.get("hold")
        if hold is not None:
            if not isinstance(hold, dict) or any(not isinstance(hold.get(k), str) or not hold.get(k).strip()
                                                 for k in ("since", "reason", "ref", "recovery")):
                raise ValueError("%s: a hold needs non-empty since, reason, ref and recovery" % n)
            parse_utc(hold["since"])
    pins = reg.get("service_declarations", [])
    if not isinstance(pins, list):
        raise ValueError("service_declarations must be a list")
    if pins:
        pin_names, pin_paths = set(), set()
        for pin in pins:
            if not isinstance(pin, dict) or set(pin) != {"name", "path", "sha256"}:
                raise ValueError("declaration pins need name, path and sha256")
            name, path, digest = pin["name"], pin["path"], pin["sha256"]
            if (not isinstance(name, str) or name in pin_names or not isinstance(path, str) or not os.path.isabs(path) or
                    path in pin_paths or not isinstance(digest, str) or len(digest) != 64 or set(digest) - set("0123456789abcdef")):
                raise ValueError("invalid or duplicate service declaration pin")
            pin_names.add(name)
            pin_paths.add(path)
        if pin_names != names:
            raise ValueError("declaration pins must cover every service exactly once")
    for svc in reg["services"]:
        deps = svc.get("dependencies", [])
        if svc["name"] in deps or set(deps) - names:
            raise ValueError("%s: dependencies must name other declared services" % svc["name"])
        if pins:
            validate_pinned_service(svc)
    for kind, entries in (reg.get("unsupervised") or {}).items():
        for e in entries:
            if not e.get("match") or not str(e.get("reason", "")).strip():
                raise ValueError("unsupervised %s exclusions need a match and a reason" % kind)
            if "expires_at" in e:
                parse_utc(e["expires_at"])
    probe_specs(reg)


def write_atomic(path, doc):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".estate-")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(doc, fh, indent=1, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main(argv=None):
    if argv is None and len(sys.argv) == 4 and sys.argv[1] == "--probe-worker":
        print(json.dumps(probe_worker(sys.argv[2], sys.argv[3])))
        return 0
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry", default="/etc/constellation-estate/estate.json")
    ap.add_argument("--output", default="/var/lib/constellation-estate/estate.json")
    ap.add_argument("--services-dir", help="authored TOML directory for rendering the approved registry")
    ap.add_argument("--declaration-root", help="absolute target directory for rendered declaration pins")
    ap.add_argument("--render-registry", help="write approved registry JSON without acquiring observations")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--textfile-dir", help="node_exporter textfile collector directory for declared probes")
    ap.add_argument("--probe-timeout", type=float, default=3, help="deadline in seconds for each file probe")
    ap.add_argument("--probe-slow-seconds", type=int, default=600, help="SQLite geometry polling interval")
    ap.add_argument("--service-workers", type=int, default=4, help="maximum concurrent service checks")
    ap.add_argument("--print", action="store_true")
    ap.add_argument("--definitions-only", action="store_true", help="inspect only declared definition pins; no workload or coverage claim")
    a = ap.parse_args(argv)
    if a.render_registry and (not a.services_dir or a.definitions_only):
        ap.error("--render-registry requires --services-dir and cannot collect definitions")
    if not a.render_registry and (a.services_dir or a.declaration_root):
        ap.error("--services-dir and --declaration-root require --render-registry")
    with open(a.registry, "rb") as fh:
        registry_bytes = fh.read()
    reg = json.loads(registry_bytes)
    if a.render_registry:
        write_atomic(a.render_registry, derive_registry(reg, a.services_dir, a.declaration_root))
        return 0
    validate(reg)
    started = time.time()
    if a.service_workers < 1 or a.service_workers > 16:
        raise ValueError("service-workers must be between 1 and 16")
    specs = probe_specs(reg)
    pins = {pin["name"]: pin for pin in reg.get("service_declarations", [])}
    has_limits = any(svc.get("thresholds") for svc in reg["services"])
    textfile_available = a.textfile_dir and os.path.isdir(a.textfile_dir)
    probe_failures = {}
    if not a.definitions_only and (specs or has_limits) and not textfile_available:
        raise ValueError("declared probes and limits require an existing --textfile-dir")
    if not a.definitions_only and (pins or specs) and (not math.isfinite(a.probe_timeout) or a.probe_timeout <= 0):
        raise ValueError("probe deadline must be positive and finite")
    if not a.definitions_only and textfile_available:
        entries = {}
        if specs:
            if a.probe_slow_seconds <= 0:
                raise ValueError("probe schedule must be positive")
            entries = collect_probes(specs, os.path.join(os.path.dirname(a.output), "probe-state.json"),
                                     a.probe_timeout, a.probe_slow_seconds)
            for spec in specs:
                service, kind, name, _, operation = spec
                if not entries[probe_key(spec)].get("success"):
                    probe_failures.setdefault(service, []).append(f"{kind} {name} {operation} probe unavailable")
        text = render_probes(specs, entries)
        if pins or has_limits:
            text += render_service_limits(reg, started)
        # Removing the last declaration must remove its old metric series.
        write_textfile(os.path.join(a.textfile_dir, "constellation-estate.prom"), text)
    if a.definitions_only:
        defs = definitions(reg, a.timeout)
        if not defs:
            raise ValueError("definitions-only registry has no definitions")
        service = definition_service(defs)
        service["since"] = now_iso(started)
        doc = {"schema": OUTPUT_SCHEMA, "site": reg.get("site", ""), "scope": "definitions-only",
               "generated_at": now_iso(), "registry_sha256": hashlib.sha256(registry_bytes).hexdigest(),
               "duration_seconds": round(time.time() - started, 3), "services": [service],
               "counts": {v: int(service["verdict"] == v) for v in ("OK", "DEGRADED", "DOWN", "PAUSED", "UNKNOWN")}}
        write_atomic(a.output, doc)
        return 0
    try:
        with open(a.output) as fh:
            previous = {s["name"]: s for s in json.load(fh).get("services", [])}
    except (OSError, ValueError):
        previous = {}
    services = []
    # File metrics are already published above. A slow status producer cannot
    # keep unrelated service evaluations waiting behind it in registry order.
    def evaluate_approved(svc):
        name = svc["name"]
        if name in pins:
            return evaluate(svc, a.timeout, pin=pins[name], probe_failures=probe_failures.get(name, ()),
                            probe_timeout=a.probe_timeout)
        return evaluate(svc, a.timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.service_workers) as pool:
        evaluated = list(pool.map(evaluate_approved, reg["services"]))
    current = {s["name"]: s for s in evaluated}
    for declaration, s in zip(reg["services"], evaluated):
        if declaration.get("dependencies"):
            s["dependencies"] = [{"service": target, "verdict": current[target]["verdict"]}
                                 for target in declaration["dependencies"]]
        prev = previous.get(s["name"])
        s["since"] = prev["since"] if prev and prev.get("verdict") == s["verdict"] and prev.get("since") else now_iso(started)
        services.append(s)
    # The registry's own completeness is a supervised service like any other.
    cov = {"name": "estate-coverage", "role": "every workload supervised or explicitly excluded",
           "runtime": {"kind": "registry", "up": True, "state": "checked"}}
    try:
        unregistered = coverage(reg, a.timeout)
        state = "DEGRADED" if unregistered else "PRESENT"
        cov.update(verdict="DEGRADED" if unregistered else "OK",
                   reason=("unsupervised and not excluded: " + ", ".join(unregistered))[:400] if unregistered
                   else "every enabled/running service and container is supervised or explicitly excluded",
                   unregistered=unregistered, failing=["estate.coverage.complete"] if unregistered else [],
                   concerns=[{"id": "estate.coverage.complete", "required": True, "state": state, "reason": ""}])
    except Exception as e:  # noqa: BLE001 - an unknown inventory is never "complete"
        cov.update(verdict="UNKNOWN", reason="inventory failed: %s" % str(e)[:200], failing=[], concerns=[])
    defs = definitions(reg, a.timeout)
    if defs:
        services.append(definition_service(defs))
        prev = previous.get("estate-definitions")
        services[-1]["since"] = prev["since"] if prev and prev.get("verdict") == services[-1]["verdict"] and prev.get("since") else now_iso(started)
    prev = previous.get(cov["name"])
    cov["since"] = prev["since"] if prev and prev.get("verdict") == cov["verdict"] and prev.get("since") else now_iso(started)
    services.append(cov)
    doc = {"schema": OUTPUT_SCHEMA, "site": reg.get("site", ""), "generated_at": now_iso(),
           "registry_sha256": hashlib.sha256(registry_bytes).hexdigest(),
           "duration_seconds": round(time.time() - started, 3), "services": services,
           "counts": {v: sum(1 for s in services if s["verdict"] == v) for v in ("OK", "DEGRADED", "DOWN", "PAUSED", "UNKNOWN")}}
    write_atomic(a.output, doc)
    if a.print:
        for s in services:
            print("%-9s %-24s %s" % (s["verdict"], s["name"], s["reason"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
