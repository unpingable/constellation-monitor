#!/usr/bin/env python3
"""Run one bounded, declared service journey and publish node_exporter gauges."""

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
import fcntl
import hashlib
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import math
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time
from urllib.parse import SplitResult, urlsplit


TOKEN = re.compile(r"[a-z][a-z0-9_-]{0,62}", re.ASCII)
STEP_PATH = re.compile(r"/(?!/)[!-~]*", re.ASCII)
POINTER = re.compile(r"(?:/(?:[^~/]|~[01])*)*")
MAX_BYTES = 1 << 20
MAX_CONFIG = 16 << 10
MAX_CREDENTIAL = 4096
MAX_STEPS = 8
BEARER_TOKEN = re.compile(rb"[A-Za-z0-9._~+/-]+=*")
BROWSER_CODES = {
    "browser_verified": "success",
    "browser_login_rejected": "authentication_failure",
    "browser_session_expired": "authentication_failure",
    "browser_form_contract": "feature_failure",
    "browser_navigation_failed": "transport_failure",
    "browser_deadline_elapsed": "timeout",
    "browser_unavailable": "runner_failure",
    "browser_sequence_stopped": "skipped",
}
OUTCOMES = ("success", "feature_failure", "timeout", "transport_failure",
            "authentication_failure", "runner_failure", "skipped")
DATA_STATES = ("current", "stale", "unknown", "unavailable", "unconfigured", "not_checked")
HEADER = "# constellation.journey_history/v1 "
WORKBENCH_PATH = "/api/explore"
WORKBENCH_QUERY = json.dumps({"sql": "SELECT incident_id FROM incidents ORDER BY incident_id LIMIT 1"}).encode()
INCIDENT_ID = re.compile(r"inc-[0-9a-f]{8}(?:-[0-9]+)?", re.ASCII)
MISSING = object()


@dataclass(frozen=True)
class Definition:
    identity: str
    service: str
    vantage: str
    origin: SplitResult
    deadline: float
    max_body_bytes: int
    held: bool
    authentication: str | None
    steps: list[dict]
    digest: str
    browser: dict | None

    @property
    def step_ids(self):
        steps = tuple(step["id"] for step in self.steps)
        return ("login", *steps) if self.browser is not None else steps


@dataclass(frozen=True)
class Result:
    outcome: str
    duration: float = 0
    data_state: str = "not_checked"
    data_age: float | None = None
    detail: str = ""


class SemanticFailure(Exception):
    """A fixed failure code suitable for the operator's journal."""


def reject_constant(_):
    raise ValueError("unsupported JSON constant")


def unique_keys(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON field")
    return value


def read_json(data):
    return json.loads(data, object_pairs_hook=unique_keys, parse_constant=reject_constant)


def closed_object(value, fields, required=()):
    if not isinstance(value, dict) or value.keys() - set(fields) or set(required) - value.keys():
        raise ValueError("unexpected or missing configuration field")


def finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def between(value, minimum, maximum):
    return finite_number(value) and minimum <= value <= maximum


def is_token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def is_pointer(value):
    return isinstance(value, str) and len(value) <= 200 and POINTER.fullmatch(value) is not None


def is_path(value):
    return (isinstance(value, str) and len(value) <= 1024 and STEP_PATH.fullmatch(value)
            and not set(value) & {"#", "\\"})


def validate_step(value):
    closed_object(value, ("id", "path", "status", "location", "json_equals", "html_ids", "freshness", "kind"), ("id",))
    if not is_token(value["id"]) or value["id"] == "overall":
        raise ValueError("invalid step identity")
    kind = value.get("kind", "get")
    if kind == "workbench_query":
        closed_object(value, ("id", "kind", "json_equals", "freshness"))
    elif kind != "get" or not is_path(value.get("path")):
        raise ValueError("invalid origin-relative request target")
    status = value.get("status", 200)
    if type(status) is not int or not 200 <= status <= 599 or status in (401, 407):
        raise ValueError("invalid expected HTTP status")
    if "location" in value and (not 300 <= status < 400 or not is_path(value["location"])):
        raise ValueError("invalid expected redirect location")
    equality = value.get("json_equals", {})
    if not isinstance(equality, dict) or len(equality) > 12 or any(not is_pointer(key) for key in equality):
        raise ValueError("invalid JSON assertion pointer")
    if "freshness" in value:
        freshness = value["freshness"]
        closed_object(freshness, ("timestamp", "max_age_seconds"), ("timestamp", "max_age_seconds"))
        if not is_pointer(freshness["timestamp"]) or not between(freshness["max_age_seconds"], 1, 31_536_000):
            raise ValueError("invalid data freshness objective")
    if "html_ids" in value:
        ids = value["html_ids"]
        if ("json_equals" in value or "freshness" in value or not isinstance(ids, list)
                or not 1 <= len(ids) <= 12 or any(not is_token(item) for item in ids)):
            raise ValueError("invalid HTML id assertions")


def validate_browser(value, steps):
    elements = ("username_id", "password_id", "submit_id", "ready_id", "rejected_id", "expired_id")
    fields = ("login_path", *elements)
    closed_object(value, fields, fields)
    if (not is_path(value["login_path"]) or not all(is_token(value[key]) for key in elements)
            or len({value[key] for key in elements}) != len(elements)):
        raise ValueError("invalid browser login contract")
    for step in steps:
        closed_object(step, ("id", "path", "click_id", "visible_id"), ("id", "visible_id"))
        if (not is_token(step["id"]) or step["id"] in ("login", "overall") or not is_token(step["visible_id"])
                or step["visible_id"] in {value["rejected_id"], value["expired_id"], value["password_id"]}
                or ("path" in step) == ("click_id" in step)
                or ("path" in step and not is_path(step["path"]))
                or ("click_id" in step and not is_token(step["click_id"]))):
            raise ValueError("invalid browser step contract")


def definition(path, instance):
    with path.open("rb") as stream:
        raw = stream.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise ValueError("configuration exceeds byte budget")
    value = read_json(raw)
    fields = ("schema", "journey", "service", "vantage", "origin", "deadline_seconds", "steps")
    closed_object(value, (*fields, "held", "authentication", "max_body_bytes", "browser"), fields)
    if value["schema"] != "constellation.journey/v1" or value["journey"] != instance:
        raise ValueError("unexpected journey schema or identity")
    if not all(is_token(value[key]) for key in ("journey", "service", "vantage")):
        raise ValueError("invalid journey, service or vantage identity")
    host = value["origin"]
    if not isinstance(host, str) or not re.fullmatch(r"https?://[0-9A-Za-z._:\[\]-]+/?", host):
        raise ValueError("invalid authority for journey origin")
    origin = urlsplit(host)
    if not origin.hostname or origin.port == 0:
        raise ValueError("invalid journey origin hostname or port")
    authentication = value.get("authentication")
    if "authentication" in value and (authentication not in ("bearer", "browser") or origin.scheme != "https"):
        raise ValueError("authentication requires an HTTPS origin")
    browser = authentication == "browser"
    if browser != ("browser" in value) or browser == ("max_body_bytes" in value):
        raise ValueError("invalid browser or HTTP acquisition settings")
    deadline, cap, held = value["deadline_seconds"], value.get("max_body_bytes", MAX_BYTES), value.get("held", False)
    if not between(deadline, 0.1, 30) or type(cap) is not int or not 1 <= cap <= MAX_BYTES or type(held) is not bool:
        raise ValueError("invalid request budget or hold setting")
    steps = value["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ValueError("invalid journey step count")
    if browser:
        validate_browser(value["browser"], steps)
    else:
        for step in steps:
            validate_step(step)
    if len({step["id"] for step in steps}) != len(steps):
        raise ValueError("duplicate journey step identity")
    # Compare exact settings and ignore whitespace or object field reordering.
    digest = hashlib.sha256(json.dumps(value, sort_keys=True, allow_nan=False).encode()).hexdigest()
    return Definition(instance, value["service"], value["vantage"], origin, deadline, cap, held, authentication,
                      steps, digest, value.get("browser"))


def read_credential(path, authentication):
    if path is None:
        raise ValueError("credential file is required")
    # Check the opened file. A symlink or FIFO must not redirect or block
    # acquisition, and an atomic replacement will be read on the next attempt.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) not in (0o400, 0o600)):
            raise ValueError("credential file ownership or mode")
        raw = stream.read(MAX_CREDENTIAL + 1)
    if len(raw) > MAX_CREDENTIAL:
        raise ValueError("credential file format")
    if authentication == "bearer":
        token = raw.removesuffix(b"\n")
        if not BEARER_TOKEN.fullmatch(token):
            raise ValueError("credential file format")
        return b"Bearer " + token
    credential = read_json(raw)
    fields = ("username", "password")
    closed_object(credential, fields, fields)
    for value in credential.values():
        if (not isinstance(value, str) or not 1 <= len(value) <= 1024
                or any(ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF for char in value)):
            raise ValueError("credential file format")
    return credential


def pointer(document, target):
    for part in target.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(document, dict):
            document = document.get(part, MISSING)
        elif isinstance(document, list) and re.fullmatch(r"0|[1-9][0-9]{0,7}", part):
            index = int(part)
            document = document[index] if index < len(document) else MISSING
        else:
            return MISSING
    return document


class ElementIDs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        if tag not in ("script", "template", "style"):
            self.ids.update(value for name, value in attrs if name == "id")


def source_age(value, limit, now):
    try:
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            value = parsed.timestamp() if parsed.tzinfo is not None else MISSING
        if not finite_number(value) or value <= 0 or value > now + 5:
            return "unknown", None
    except (OSError, ValueError, OverflowError):
        return "unknown", None
    age = max(0, now - value)
    return ("stale" if age > limit else "current"), age


def workbench_state(document):
    # The selected ID must agree with the Workbench-owned list of pivotable incidents.
    rows = pointer(document, "/rows")
    if (pointer(document, "/schema") != "workbench-explore/v2"
            or pointer(document, "/columns") != ["incident_id"]
            or pointer(document, "/truncated") is not False or not isinstance(rows, list)
            or len(rows) > 1 or any(not isinstance(row, list) or len(row) != 1
                                    or not isinstance(row[0], str) or not INCIDENT_ID.fullmatch(row[0]) for row in rows)
            or pointer(document, "/incident_ids") != [row[0] for row in rows]):
        raise SemanticFailure("workbench_query_contract")
    snapshot = pointer(document, "/snapshot")
    if not isinstance(snapshot, dict) or not {"source_error", "freshness", "mode", "owner_read_at", "sync_at"} <= snapshot.keys():
        raise SemanticFailure("workbench_source_disclosure_missing")
    freshness, error = snapshot["freshness"], snapshot["source_error"]
    if not isinstance(freshness, str) or (error is not None and not isinstance(error, str)):
        raise SemanticFailure("workbench_source_disclosure_invalid")
    if error is not None:
        return "unconfigured" if error == "ValueError: incident source not configured" else "unavailable"
    if freshness == "recent":
        return "current"
    if freshness == "stale":
        return "stale"
    if freshness in ("inspection stale / unknown", "last-known export; current sync unknown"):
        return "unknown"
    return "unknown" if freshness == "unknown" else "unavailable"


def request_timeout(*_):
    raise TimeoutError("journey request deadline")


def stop_browser_attempt(number, _):
    raise SystemExit(128 + number)


def request(spec, step, timeout, authorization):
    workbench = step.get("kind") == "workbench_query"
    expect_json = workbench or "json_equals" in step or "freshness" in step
    expect_html = "html_ids" in step
    accept = "application/json" if expect_json else "text/html" if expect_html else "*/*"
    headers = {"Accept": accept, "User-Agent": "ConstellationJourney/1"}
    if workbench:
        headers["Content-Type"] = "application/json"
    if authorization is not None:
        headers["Authorization"] = authorization
    origin = spec.origin
    connector = HTTPSConnection if origin.scheme == "https" else HTTPConnection
    # The socket timeout handles individual operations. The real-time alarm also
    # bounds a peer that dribbles bytes and a blocking resolver.
    signal.setitimer(signal.ITIMER_REAL, timeout)
    try:
        options = {}
        if authorization is not None:
            # Use normal trust and hostname validation without TLS key logging.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs()
            context.set_alpn_protocols(["http/1.1"])
            options["context"] = context
        with closing(connector(origin.hostname, origin.port, timeout=timeout, **options)) as client:
            if workbench:
                client.request("POST", WORKBENCH_PATH, body=WORKBENCH_QUERY, headers=headers)
            else:
                client.request("GET", step["path"], headers=headers)
            with client.getresponse() as response:
                if response.status in (401, 407) or (response.status == 403 and step.get("status") != 403):
                    return "authentication_failure", "not_checked", None, "http_access_refused"
                if response.status != step.get("status", 200):
                    raise SemanticFailure("unexpected_http_status")
                if "location" in step and response.getheader("Location") != step["location"]:
                    raise SemanticFailure("unexpected_redirect_location")
                if not (expect_json or expect_html):
                    return "success", "not_checked", None, "verified_http_status"
                media = (response.getheader("Content-Type") or "").partition(";")[0].strip().lower()
                if media != accept or response.getheader("Content-Encoding", "identity").lower() != "identity":
                    raise SemanticFailure("unexpected_response_media")
                body = response.read(spec.max_body_bytes + 1)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    if len(body) > spec.max_body_bytes:
        raise SemanticFailure("response_exceeds_byte_budget")
    try:
        if expect_html:
            page = ElementIDs()
            page.feed(body.decode("utf-8"))
            page.close()
            if not set(step["html_ids"]) <= page.ids:
                raise SemanticFailure("missing_workspace_controls")
            return "success", "not_checked", None, "verified_html"
        doc = read_json(body)
        for path, expected in step.get("json_equals", {}).items():
            observed = pointer(doc, path)
            if observed is MISSING or json.dumps(observed, sort_keys=True) != json.dumps(expected, sort_keys=True):
                raise SemanticFailure("json_assertion_failed")
        state = workbench_state(doc) if workbench else "not_checked"
        age = None
        if "freshness" in step and state in ("not_checked", "current", "stale", "unknown"):
            objective = step["freshness"]
            observed, age = source_age(pointer(doc, objective["timestamp"]), objective["max_age_seconds"], time.time())
            if state in ("not_checked", "current") or observed == "stale":
                state = observed
        return "success", state, age, "verified_json"
    except (UnicodeError, ValueError, RecursionError) as error:
        raise SemanticFailure("invalid_response_structure") from error


def browser_attempt(spec, credential, started):
    deadline = started + spec.deadline
    payload = json.dumps({
        "origin": spec.origin.geturl(), "browser": spec.browser, "steps": spec.steps,
        "credential": credential, "budget_ms": max(0, int((deadline - time.monotonic()) * 1000)),
    })
    helper = Path(__file__).with_name("constellation-browser.mjs")
    env = os.environ.copy()
    for key in ("DEBUG", "PWDEBUG", "NODE_OPTIONS", "NODE_DEBUG", "NODE_DEBUG_NATIVE", "SSLKEYLOGFILE"):
        env.pop(key, None)
    node = env.get("CONSTELLATION_JOURNEY_NODE", "node")
    # Playwright may detach Chromium into its own process group. Make the
    # helper PID 1 so its exit closes the whole namespace and profile mount.
    command = [
        "bwrap", "--unshare-pid", "--as-pid-1", "--die-with-parent", "--new-session",
        "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
        "--tmpfs", "/dev/shm", "--setenv", "TMPDIR", "/dev/shm",
        "--", node, str(helper),
    ]
    records = []
    failure = "browser_unavailable"
    handlers = {number: signal.signal(number, stop_browser_attempt) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, remaining)
        execution = subprocess.run(command, input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, encoding="utf-8", env=env, timeout=remaining)
        output = execution.stdout
        candidate = read_json(output) if execution.returncode == 0 and len(output) <= 4096 else []
        if (isinstance(candidate, list) and 1 <= len(candidate) <= len(spec.step_ids)
                and all(isinstance(row, list) and len(row) == 2 and row[0] in BROWSER_CODES
                        and between(row[1], 0, spec.deadline + 1) for row in candidate)):
            records = candidate
    except subprocess.TimeoutExpired:
        failure = "browser_deadline_elapsed"
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        pass
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
    if not records:
        records = [[failure, 0]]
    results = {name: Result(BROWSER_CODES[code], duration, detail=code)
               for name, (code, duration) in zip(spec.step_ids, records)}
    for name in spec.step_ids[len(records):]:
        results[name] = Result("skipped", detail="browser_sequence_stopped")
    return results


def overall_result(results, started):
    failed = next(((step, item.outcome) for step, item in results.items() if item.outcome != "success"), None)
    outcome, detail = (failed[1], failed[0]) if failed else ("success", "all_steps_verified")
    if outcome == "skipped":
        outcome = "timeout"
    results["overall"] = Result(outcome, time.monotonic() - started, detail=detail)
    return results


def attempt(spec, credential_file=None):
    started = time.monotonic()
    results = {}
    if spec.held:
        return {step: Result("skipped", detail="declared_hold") for step in ("overall", *spec.step_ids)}
    credential = None
    if spec.authentication is not None:
        signal.setitimer(signal.ITIMER_REAL, spec.deadline)
        try:
            credential = read_credential(credential_file, spec.authentication)
        except (OSError, ValueError, RecursionError):
            results = {name: Result("skipped", detail="credential_unavailable") for name in spec.step_ids}
            results["overall"] = Result("authentication_failure", time.monotonic() - started,
                                        detail="credential_unavailable")
            return results
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    if spec.browser is not None:
        return overall_result(browser_attempt(spec, credential, started), started)
    for step in spec.steps:
        began = time.monotonic()
        remaining = spec.deadline - (began - started)
        if remaining <= 0:
            results[step["id"]] = Result("skipped", detail="journey_deadline_elapsed")
            continue
        state, age = "not_checked", None
        try:
            outcome, state, age, detail = request(spec, step, remaining, credential)
        except SemanticFailure as error:
            outcome, detail = "feature_failure", str(error)
        except TimeoutError:
            outcome, detail = "timeout", "request_deadline_elapsed"
        except PermissionError:
            outcome, detail = "runner_failure", "request_permission_denied"
        except (OSError, HTTPException):
            outcome, detail = "transport_failure", "request_transport_failed"
        except Exception:
            outcome, detail = "runner_failure", "unexpected_runner_error"
        results[step["id"]] = Result(outcome, time.monotonic() - began, state, age, detail)
    return overall_result(results, started)


def history(path, spec, now):
    try:
        with path.open(encoding="utf-8") as stream:
            first = stream.readline(MAX_CONFIG)
        if not first.startswith(HEADER):
            return {}
        saved = read_json(first.removeprefix(HEADER))
        if saved["digest"] != spec.digest:
            return {}
        steps = {"overall", *spec.step_ids}
        if (not between(saved["first_attempt"], 1, saved["last_attempt"])
                or not between(saved["last_attempt"], 1, now)
                or type(saved["failures"]) is not int or not 0 <= saved["failures"] <= 2**53 - 1
                or saved["success"].keys() != steps
                or any(not between(stamp, 0, saved["last_attempt"]) for stamp in saved["success"].values())):
            return {}
        return saved
    except (FileNotFoundError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        return {}


def publish(path, spec, results, now):
    saved = history(path, spec, now)
    first = saved.get("first_attempt", now)
    failures = min(saved.get("failures", 0) + 1, 2**53 - 1) if results["overall"].outcome not in ("success", "skipped") else 0
    success = {name: now if result.outcome == "success" else saved.get("success", {}).get(name, 0)
               for name, result in results.items()}
    common = f'journey="{spec.identity}",service="{spec.service}",vantage="{spec.vantage}"'
    rows = {
        "first_attempt_timestamp_seconds": [(common, first)],
        "last_attempt_timestamp_seconds": [(common, now)],
        "consecutive_failures": [(common, failures)],
        "duration_seconds": [], "last_success_timestamp_seconds": [], "outcome": [], "data_state": [], "data_age_seconds": [],
    }
    for name, result in results.items():
        labels = f'{common},step="{name}"'
        rows["duration_seconds"].append((labels, result.duration))
        rows["last_success_timestamp_seconds"].append((labels, success[name]))
        rows["outcome"].extend((f'{labels},outcome="{outcome}"', int(result.outcome == outcome)) for outcome in OUTCOMES)
        if name != "overall":
            rows["data_state"].extend((f'{labels},state="{state}"', int(result.data_state == state)) for state in DATA_STATES)
        if result.data_age is not None:
            rows["data_age_seconds"].append((labels, result.data_age))
    state = {"digest": spec.digest, "first_attempt": first, "last_attempt": now, "failures": failures, "success": success}
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".journey-", delete=False) as stream:
        pending = Path(stream.name)
        try:
            stream.write(HEADER + json.dumps(state, sort_keys=True) + "\n")
            for name, series in rows.items():
                metric = "constellation_journey_" + name
                stream.write(f"# TYPE {metric} gauge\n")
                for labels, value in series:
                    stream.write(f"{metric}{{{labels}}} {value}\n")
            os.fchmod(stream.fileno(), 0o644)
            stream.close()
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", required=True, help="stable identity matching the declaration")
    parser.add_argument("--config", required=True, type=Path)
    credentials = parser.add_mutually_exclusive_group()
    credentials.add_argument("--credential-file", type=Path, help="owner-only file for an authenticated journey")
    credentials.add_argument("--credential-directory", type=Path, help="resolve INSTANCE.bearer or INSTANCE.browser.json")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--textfile", type=Path, help="existing node_exporter directory and journey-INSTANCE.prom filename")
    mode.add_argument("--check-config", action="store_true", help="validate without contacting the service")
    args = parser.parse_args(argv)
    try:
        spec = definition(args.config, args.instance)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        print("journey: runner_failure (invalid_or_unreadable_definition)", file=sys.stderr)
        return 2
    if args.check_config:
        print(f"{spec.identity}: valid configuration")
        return 0
    if args.textfile.name != f"journey-{spec.identity}.prom":
        print("journey: runner_failure (unexpected_textfile_name)", file=sys.stderr)
        return 2
    signal.signal(signal.SIGALRM, request_timeout)
    credential_file = args.credential_file
    if args.credential_directory is not None and spec.authentication is not None:
        suffix = "browser.json" if spec.browser is not None else "bearer"
        credential_file = args.credential_directory / f"{spec.identity}.{suffix}"
    try:
        # Hold the lock across observation and replacement so an earlier attempt
        # cannot race with a later attempt and overwrite its history.
        with args.textfile.with_suffix(".lock").open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            results = attempt(spec, credential_file)
            publish(args.textfile, spec, results, time.time())
    except BlockingIOError:
        print("journey: runner_failure (another_attempt_running)", file=sys.stderr)
        return 2
    except OSError:
        print("journey: runner_failure (textfile_unavailable)", file=sys.stderr)
        return 2
    for name, result in results.items():
        print(f"{name}: {result.outcome} ({result.detail})")
    return int(results["overall"].outcome not in ("success", "skipped"))


if __name__ == "__main__":
    sys.exit(main())
