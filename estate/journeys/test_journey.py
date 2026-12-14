"""Exercise the native runner's contract, bounded HTTP acquisition and recovery."""

from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import threading
import time

import pytest


HERE = Path(__file__).resolve().parent
FILE = HERE / "constellation-journey.py"
IMPORT = importlib.util.spec_from_file_location("constellation_journey", FILE)
journey = importlib.util.module_from_spec(IMPORT)
sys.modules[IMPORT.name] = journey
IMPORT.loader.exec_module(journey)


def declared(**changes):
    return dict(schema="constellation.journey/v1", journey="fixture", service="example", vantage="local-fixture",
                origin="http://127.0.0.1:8420", deadline_seconds=2, max_body_bytes=4096,
                steps=[{"id": "http", "path": "/lookup?account=FIXTURE_DO_NOT_EXPORT",
                        "json_equals": {"/schema": "fixture.lookup/v1", "/did": "fixture-identity"},
                        "freshness": {"timestamp": "/observed_at", "max_age_seconds": 60}}], **changes)


def definition(tmp_path, value=None):
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps(declared() if value is None else value), encoding="utf-8")
    return path, journey.definition(path, "fixture")


def cli(config, *mode):
    return subprocess.run([sys.executable, "-I", str(FILE), "--config", str(config), "--instance", "fixture", *mode],
                          check=False, capture_output=True, text=True, timeout=8)


def snapshot(**changes):
    return {"mode": "OWNER INSPECTION READ", "freshness": "recent", "owner_read_at": 1,
            "sync_at": 1, "source_error": None} | changes


def board_result(**changes):
    return {"schema": "workbench-explore/v2", "columns": ["incident_id"], "rows": [], "truncated": False,
            "incident_ids": [], "snapshot": snapshot()} | changes


@contextmanager
def server(routes, *, tls=None, observe=None):
    class FixtureHandler(BaseHTTPRequestHandler):
        def get(self):
            payload = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if observe is not None:
                observe(self)
            route = routes[(self.command, self.path)]
            status, media, body, headers = route(payload) if callable(route) else route
            self.send_response(status)
            self.send_header("Content-Type", media)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        do_GET = do_POST = get

        def log_message(self, *_):
            pass

    try:
        host = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    except PermissionError:
        pytest.skip("fixture needs permission to create a loopback socket")
    if tls is not None:
        host.socket = tls.wrap_socket(host.socket, server_side=True)
    worker = threading.Thread(target=host.serve_forever, daemon=True, kwargs={"poll_interval": 0.01})
    worker.start()
    try:
        scheme = "https" if tls is not None else "http"
        yield f"{scheme}://127.0.0.1:{host.server_port}"
    finally:
        host.shutdown()
        host.server_close()
        worker.join(timeout=2)


def json_response(data):
    return 200, "application/json", json.dumps(data).encode(), {}


@pytest.fixture
def verified_tls(tmp_path, monkeypatch):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=journey-fixture", "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True, timeout=10)
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    return tls


@pytest.mark.parametrize("change", [
    {"origin": "https://user@id.invalid"},
    {"origin": "https://example.invalid/private"},
    {"origin": "http://127.0.0.1:0"},
    {"steps": [{"id": "cross-origin", "path": "//remote.invalid"}]},
    {"steps": [{"id": "shortened-path", "path": "/\\other"}]},
    {"steps": [{"id": "write", "kind": "workbench_query", "path": "/mutate"}]},
    {"steps": [{"id": "write", "kind": "workbench_query", "sql": "DELETE FROM incidents"}]},
    {"steps": [{"id": "overall", "path": "/"}]},
    {"steps": [{"id": "duplicate", "path": "/"}] * 2},
    {"steps": [{"id": "status", "path": "/", "status": True}]},
    {"steps": [{"id": "bad-pointer", "path": "/", "json_equals": {"/a~x": 1}}]},
    {"authentication": "bearer"},
    {"origin": "https://example.invalid", "authentication": {"token": "INLINE_SENTINEL"}},
    {"origin": "https://example.invalid", "authentication": "basic"},
    {"origin": "https://example.invalid", "authentication": None},
    {"max_body_bytes": True},
    {"deadline_seconds": float("inf")},
])
def test_refuses_invalid_declarations_without_acquisition(tmp_path, change):
    config = tmp_path / "fixture.json"
    config.write_text(json.dumps(declared() | change))
    result = cli(config, "--check-config")
    assert result.returncode == 2
    assert "invalid_or_unreadable_definition" in result.stderr
    assert all(value not in result.stderr for value in ("DELETE", "remote.invalid", "INLINE_SENTINEL"))


def test_sanitized_counters_bound_to_definition(tmp_path):
    path, spec = definition(tmp_path)
    metrics = tmp_path / "journey-fixture.prom"
    assert cli(path, "--check-config").returncode == 0
    success = {key: journey.Result("success") for key in ("http", "overall")}
    journey.publish(metrics, spec, success, 100)
    failure = {key: journey.Result("feature_failure") for key in success}
    journey.publish(metrics, spec, failure, 110)
    persisted = journey.history(metrics, spec, 120)
    assert persisted["failures"] == 1 and persisted["success"] == {"http": 100, "overall": 100}
    assert persisted["first_attempt"] == 100
    assert "FIXTURE_DO_NOT_EXPORT" not in metrics.read_text()
    assert journey.history(metrics, spec, 109) == {}
    _, successor = definition(tmp_path, declared() | {"origin": "http://127.0.0.1:8421"})
    journey.publish(metrics, successor, failure, 120)
    rebound = journey.history(metrics, successor, 130)
    assert rebound["success"] == {"http": 0, "overall": 0} and rebound["first_attempt"] == 120
    journey.publish(metrics, successor, success, 130)
    assert journey.history(metrics, successor, 140)["failures"] == 0


def test_hold_publishes_skips_without_request(tmp_path):
    config, spec = definition(tmp_path, declared(held=True))
    metrics = tmp_path / "journey-fixture.prom"
    result = cli(config, "--textfile", str(metrics))
    assert result.returncode == 0 and "declared_hold" in result.stdout
    assert 'step="overall",outcome="skipped"} 1' in metrics.read_text()
    assert journey.history(metrics, spec, time.time())["failures"] == 0


def test_concurrent_attempt_and_invalid_definition_leave_existing_sample_in_place(tmp_path):
    config, spec = definition(tmp_path, declared(held=True))
    metrics = tmp_path / "journey-fixture.prom"
    assert cli(config, "--textfile", str(metrics)).returncode == 0
    original = metrics.read_bytes()
    with metrics.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        already_running = cli(config, "--textfile", str(metrics))
        assert already_running.returncode == 2 and "another_attempt_running" in already_running.stderr
        assert metrics.read_bytes() == original
    config.write_text('{"bad": true}')
    invalid = cli(config, "--textfile", str(metrics))
    assert invalid.returncode == 2 and "invalid_or_unreadable_definition" in invalid.stderr
    assert metrics.read_bytes() == original
    assert journey.history(metrics, spec, time.time())["last_attempt"] > 0


def test_wrong_identity_then_empty_and_independent_data_freshness(tmp_path):
    received_path = declared()["steps"][0]["path"]
    document = {"schema": "fixture.lookup/v1", "did": "wrong-identity", "records": [],
                "observed_at": time.time(), "private_output": "FIXTURE_RESPONSE_DO_NOT_EXPORT"}
    routes = {("GET", received_path): lambda _: json_response(document)}
    with server(routes) as origin:
        config, spec = definition(tmp_path, declared() | {"origin": origin})
        metrics = tmp_path / "journey-fixture.prom"
        first = cli(config, "--textfile", str(metrics))
        assert first.returncode == 1 and "json_assertion_failed" in first.stdout
        assert journey.history(metrics, spec, time.time())["success"]["overall"] == 0
        document.update(did="fixture-identity", observed_at=time.time() - 120)
        recovered = cli(config, "--textfile", str(metrics))
        assert recovered.returncode == 0 and "all_steps_verified" in recovered.stdout
        saved = journey.history(metrics, spec, time.time())
        assert saved["failures"] == 0 and saved["success"]["overall"] > 0
        assert 'step="http",state="stale"} 1' in metrics.read_text()
        document["observed_at"] = datetime.now(timezone.utc).isoformat()
        fresh = cli(config, "--textfile", str(metrics))
        assert fresh.returncode == 0 and 'step="http",state="current"} 1' in metrics.read_text()
        document["observed_at"] = None
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="http",state="unknown"} 1' in metrics.read_text()
        assert "FIXTURE_RESPONSE_DO_NOT_EXPORT" not in metrics.read_text() + first.stdout + recovered.stdout
        assert "FIXTURE_DO_NOT_EXPORT" not in metrics.read_text() + first.stdout + recovered.stdout
        last = journey.history(metrics, spec, time.time())["last_attempt"]
    # No fabricated attempts when the runner stops. The existing time() rule
    # can age the final sample despite a later scrape of the textfile.
    assert journey.history(metrics, spec, last + 900)["last_attempt"] == last


def test_redirect_is_observed_without_following_and_transport_is_separate(tmp_path):
    calls = []

    def unexpected(_):
        calls.append("followed")
        return 200, "text/html", b"wrong target", {}

    routes = {("GET", "/"): (302, "text/html", b"", {"Location": "/destination"}),
              ("GET", "/destination"): unexpected}
    steps = [{"id": "redirect", "path": "/", "status": 302, "location": "/destination"}]
    metrics = tmp_path / "journey-fixture.prom"
    with server(routes) as origin:
        config, _ = definition(tmp_path, declared() | {"origin": origin, "steps": steps})
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert not calls
    result = cli(config, "--textfile", str(metrics))
    assert result.returncode == 1 and "transport_failure" in result.stdout


def test_timeout_authentication_and_limited_response(tmp_path):
    def timed_out(_):
        time.sleep(0.3)
        return json_response({})

    routes = {("GET", "/timeout"): timed_out, ("GET", "/auth"): (401, "text/plain", b"ignored", {}),
              ("GET", "/huge"): (200, "application/json", b" " * 4097, {})}
    metrics = tmp_path / "journey-fixture.prom"
    with server(routes) as origin:
        for path, outcome, deadline in [
            ("timeout", "timeout", 0.125), ("auth", "authentication_failure", 1), ("huge", "feature_failure", 1),
        ]:
            steps = [{"id": "request", "path": "/" + path, "json_equals": {}}]
            config, _ = definition(tmp_path, declared() | {"origin": origin, "steps": steps, "deadline_seconds": deadline})
            result = cli(config, "--textfile", str(metrics))
            assert result.returncode == 1 and f"request: {outcome} " in result.stdout


def test_authenticated_read_fault_missing_and_rotated_recovery(tmp_path, verified_tls):
    token, next_token = "FIXTURE_ONLY.Bearer", "FIXTURE_ONLY.Rotated"
    response = {"scope": "read", "private": token}
    accepted = token
    received = []

    def observe(request):
        received.append(request.headers.get("Authorization") == f"Bearer {accepted}")

    def read_only(_):
        if received[-1]:
            return json_response(response)
        return 401, "text/plain", token.encode(), {}

    routes = {("GET", "/private"): read_only}
    credential, metrics = tmp_path / "private.bearer", tmp_path / "journey-fixture.prom"
    steps = [{"id": "protected", "path": "/private", "json_equals": {"/scope": "read"}}]
    outputs = []

    def run():
        output = cli(config, "--credential-file", str(credential), "--textfile", str(metrics))
        outputs.extend([output.stdout, output.stderr, metrics.read_text()])
        return output

    with server(routes, tls=verified_tls, observe=observe) as origin:
        config, spec = definition(tmp_path, declared(authentication="bearer") | {"origin": origin, "steps": steps})
        assert cli(config, "--check-config").returncode == 0
        credential.write_text(token + "\n")
        credential.chmod(0o400)
        assert run().returncode == 0 and received == [True]
        success = journey.history(metrics, spec, time.time())

        accepted = next_token
        rejected = run()
        assert rejected.returncode == 1 and "http_access_refused" in rejected.stdout
        assert received == [True, False]
        credential.unlink()
        missing = run()
        assert missing.returncode == 1 and "credential_unavailable" in missing.stdout
        assert received == [True, False]
        fault = journey.history(metrics, spec, time.time())
        assert fault["success"] == success["success"] and fault["failures"] == 2
        assert fault["last_attempt"] > success["last_attempt"]
        assert 'step="overall",outcome="authentication_failure"} 1' in metrics.read_text()
        assert 'step="protected",outcome="skipped"} 1' in metrics.read_text()

        replacement = tmp_path / "replacement"
        replacement.write_text(next_token)
        replacement.chmod(0o600)
        replacement.replace(credential)
        assert run().returncode == 0 and received == [True, False, True]
        recovered = journey.history(metrics, spec, time.time())
        assert recovered["failures"] == 0 and recovered["success"]["overall"] > success["last_attempt"]
        assert recovered["first_attempt"] == success["first_attempt"]
    assert not any(value in "".join(outputs) for value in (token, next_token, str(credential), "/private"))


def test_inadmissible_creds_and_hold_never_contact_server(tmp_path, verified_tls):
    paths = []
    metrics = tmp_path / "journey-fixture.prom"
    private = tmp_path / "file"
    private.write_bytes(b"FIXTURE_ONLY")
    private.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(private)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo, 0o600)
    group_readable = tmp_path / "readable"
    group_readable.write_bytes(b"FIXTURE_ONLY")
    group_readable.chmod(0o640)
    multiline, huge = tmp_path / "multiline", tmp_path / "huge"
    for path, data in ((multiline, b"FIXTURE_ONLY\r\nsecond-line"), (huge, b"x" * 4097)):
        path.write_bytes(data)
        path.chmod(0o600)

    routes = {("GET", "/"): json_response({})}
    with server(routes, tls=verified_tls, observe=lambda request: paths.append(request.path)) as origin:
        config, _ = definition(tmp_path, declared(authentication="bearer") | {
            "origin": origin, "steps": [{"id": "protected", "path": "/"}]})
        for credential in (None, link, fifo, tmp_path, group_readable, multiline, huge):
            option = [] if credential is None else ["--credential-file", str(credential)]
            result = cli(config, *option, "--textfile", str(metrics))
            assert result.returncode == 1 and "credential_unavailable" in result.stdout
            assert 'step="overall",outcome="authentication_failure"} 1' in metrics.read_text()
        doc = json.loads(config.read_text())
        config, _ = definition(tmp_path, doc | {"held": True})
        result = cli(config, "--textfile", str(metrics))
        assert result.returncode == 0 and "declared_hold" in result.stdout
    assert not paths


def test_authenticated_verified_tls_and_redirects(tmp_path, verified_tls, monkeypatch):
    token, credential = "FIXTURE_ONLY.Redirect", tmp_path / "cred"
    credential.write_text(token)
    credential.chmod(0o600)
    metrics = tmp_path / "journey-fixture.prom"
    redirected, received = [], []
    keylog = tmp_path / "tls-secrets"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))

    def observe(request):
        received.append((request.path, request.headers.get("Authorization") == f"Bearer {token}",
                         request.headers.get("Cookie") is None))

    with server({("GET", "/elsewhere"): json_response({})}, tls=verified_tls,
                observe=lambda request: redirected.append(request.path)) as destination:
        routes = {
            ("GET", "/start"): (302, "text/plain", b"", {"Location": destination + "/elsewhere",
                                                       "Set-Cookie": "fixture=private"}),
            ("GET", "/explicit"): json_response({"scope": "read"}),
        }
        with server(routes, tls=verified_tls, observe=observe) as origin:
            steps = [{"id": "redirect", "path": "/start", "status": 302},
                     {"id": "explicit", "path": "/explicit", "json_equals": {"/scope": "read"}}]
            spec = declared(authentication="bearer") | {"origin": origin, "steps": steps}
            config, _ = definition(tmp_path, spec)
            mode = ["--credential-file", str(credential), "--textfile", str(metrics)]
            assert cli(config, *mode).returncode == 0
            config, _ = definition(tmp_path, spec | {"origin": origin.replace("127.0.0.1", "localhost")})
            wrong_name = cli(config, *mode)
            assert wrong_name.returncode == 1 and "transport_failure" in wrong_name.stdout
            empty = tmp_path / "untrusted"
            empty.mkdir()
            monkeypatch.setenv("SSL_CERT_FILE", str(empty / "absent.pem"))
            monkeypatch.setenv("SSL_CERT_DIR", str(empty))
            config, _ = definition(tmp_path, spec)
            untrusted = cli(config, *mode)
            assert untrusted.returncode == 1 and "transport_failure" in untrusted.stdout
    assert received == [("/start", True, True), ("/explicit", True, True)]
    assert not redirected and not keylog.exists()


def test_workbench_fixed_query_serves_empty_valid_result_then_semantic_failure(tmp_path):
    result = board_result()
    queries = []

    def query(body):
        queries.append(json.loads(body))
        return json_response(result)

    routes = {("GET", "/explore.html"): (200, "text/html", b'<form id="query-form">read only</form>', {}),
              ("POST", "/api/explore"): query}
    steps = [{"id": "workspace", "path": "/explore.html", "html_ids": ["query-form"]},
             {"id": "incident_query", "kind": "workbench_query"}]
    metrics = tmp_path / "journey-fixture.prom"
    with server(routes) as origin:
        config, _ = definition(tmp_path, declared() | {"origin": origin, "steps": steps})
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="incident_query",state="current"} 1' in metrics.read_text()
        result["snapshot"] = snapshot(freshness="stale")
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="incident_query",state="stale"} 1' in metrics.read_text()
        result["snapshot"] = snapshot(source_error="ValueError: incident source not configured")
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="incident_query",state="unconfigured"} 1' in metrics.read_text()
        result["snapshot"] = snapshot(source_error="fixture private details")
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="incident_query",state="unavailable"} 1' in metrics.read_text()
        result["rows"] = [["inc-deadbeef"]]
        broken = cli(config, "--textfile", str(metrics))
        assert broken.returncode == 1 and "workbench_query_contract" in broken.stdout
        result.update(incident_ids=["inc-deadbeef"], snapshot=snapshot())
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="incident_query",state="current"} 1' in metrics.read_text()
        assert "inc-deadbeef" not in metrics.read_text()
    assert queries == [json.loads(journey.WORKBENCH_QUERY)] * 6


def test_actual_workbench_query_and_contextual_pivot(tmp_path, monkeypatch):
    source = os.environ.get("WORKBENCH_SOURCE")
    if source is None:
        pytest.skip("set WORKBENCH_SOURCE to a reviewed Explore checkout")
    source = Path(source)
    monkeypatch.syspath_prepend(str(source / "src"))
    from operational_ecad import incident_board

    inspection = json.loads((source / "fixtures/incidents/demo.json").read_text())
    inspection.pop("demo_at", None)
    inspection.pop("pending_detections", None)
    entries = inspection["incidents"][:1]
    for entry in entries:
        entry.pop("demo_checkpoint", None)
    inspection["incidents"] = entries
    inspection["source"] = {"kind": "incident-store/v1", "locator": "/fixture/incidents.sqlite"}
    now = incident_board.iso(time.time())
    inspection["read_at"] = inspection["meta"]["last_sync_at"] = now
    inspection["meta"]["last_sync_ok"] = "1"
    reader = incident_board.Reader(source=lambda: json.dumps(inspection).encode())
    try:
        host = ThreadingHTTPServer(("127.0.0.1", 0), incident_board.handler(reader))
    except PermissionError:
        pytest.skip("fixture needs permission to create a loopback socket")
    worker = threading.Thread(target=host.serve_forever, daemon=True, kwargs={"poll_interval": 0.01})
    worker.start()
    try:
        example = json.loads((HERE / "workbench.example.json").read_text())
        identity = entries[0]["incident"]["id"]
        example["steps"].append({
            "id": "retained_pivot", "path": f"/api/incidents/{identity}",
            "json_equals": {"/schema": "constellation.workbench.incidents/v1",
                            "/rows/0/incident/id": identity},
        })
        example.update(journey="fixture", origin=f"http://127.0.0.1:{host.server_port}")
        config, _ = definition(tmp_path, example)
        metrics = tmp_path / "journey-fixture.prom"
        verified = cli(config, "--textfile", str(metrics))
        assert verified.returncode == 0
        assert 'step="incident_query",state="current"} 1' in metrics.read_text()
        assert "retained_pivot: success" in verified.stdout

        inspection["meta"]["last_sync_at"] = incident_board.iso(time.time() - 400)
        stale = cli(config, "--textfile", str(metrics))
        assert stale.returncode == 0
        assert 'step="incident_query",state="stale"} 1' in metrics.read_text()
        inspection["meta"]["last_sync_at"] = now
        assert cli(config, "--textfile", str(metrics)).returncode == 0
        assert 'step="incident_query",state="current"} 1' in metrics.read_text()
        assert identity not in verified.stdout + metrics.read_text()
    finally:
        host.shutdown()
        host.server_close()
        worker.join(timeout=2)
