"""Exercise the scheduled runner's browser mode against a disposable TLS app."""

from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import hashlib
from http import HTTPStatus
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs

import pytest

from test_journey import FILE, declared, definition, journey, server, verified_tls


LOGIN = b"""<!doctype html><form method="post" action="/sign-in">
<input id="user" name="username" type="email">
<input id="password" name="password" type="password">
<button id="submit" type="submit">Sign in</button></form>"""
APP = b"""<!doctype html><main id="ready">Signed in
<button id="read" type="button">Read account</button></main>
<script>
document.getElementById('read').addEventListener('click', async () => {
  const response = await fetch('/protected-read');
  const marker = document.createElement('div');
  if (response.status === 401) {
    marker.id = 'expired';
    marker.textContent = 'Session expired';
  } else if (response.ok && (await response.json()).access === 'read-only') {
    marker.id = 'result';
    marker.textContent = 'Private account response';
  }
  document.body.append(marker);
});
</script>"""


def browser_data(origin):
    value = declared(authentication="browser", browser={
        "login_path": "/sign-in", "username_id": "user", "password_id": "password",
        "submit_id": "submit", "ready_id": "ready", "rejected_id": "rejected", "expired_id": "expired",
    }) | {
        "origin": origin, "deadline_seconds": 7,
        "steps": [{"id": "use_account", "click_id": "read", "visible_id": "result"}],
    }
    value.pop("max_body_bytes")
    return value


def command(config, *mode):
    return [sys.executable, "-I", str(FILE), "--config", str(config), "--instance", "fixture", *mode]


def run(config, *mode):
    return subprocess.run(command(config, *mode), check=False, capture_output=True, text=True, timeout=13)


@contextmanager
def private_app(tls):
    state = {"password": "local-fixture-secret", "expired": False, "hold_result": False,
             "calls": [], "signin_cookies": [], "posts": [],
             "redirect": None, "form_action": None}

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, body=b"", *, content_type="text/html", **headers):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in headers.items():
                self.send_header(name.replace("_", "-"), value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            state["calls"].append(self.path)
            if self.path == "/sign-in":
                state["signin_cookies"].append(self.headers.get("Cookie") is not None)
                action = state["form_action"]
                self.reply(200, LOGIN if action is None else LOGIN.replace(b"/sign-in", action.encode()))
                return
            valid_session = self.headers.get("Cookie") == "sid=fixture-session"
            if self.path == "/workspace":
                self.reply(200, APP) if valid_session else self.reply(303, Location="/sign-in")
            elif self.path == "/protected-read":
                if valid_session and not state["expired"]:
                    body = b"{}" if state["hold_result"] else b'{"access":"read-only"}'
                    self.reply(200, body, content_type="application/json")
                else:
                    self.reply(401, b"Session expired")
            else:
                self.reply(404)

        def do_POST(self):
            state["posts"].append(self.path)
            incoming = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            if self.path != "/sign-in":
                self.reply(404)
            elif state["redirect"]:
                self.reply(307, Location=state["redirect"])
            elif incoming == {"username": ["fixture@example.invalid"], "password": [state["password"]]}:
                self.reply(303, Location="/workspace",
                           Set_Cookie="sid=fixture-session; Path=/; Secure; HttpOnly; SameSite=Strict")
            else:
                self.reply(HTTPStatus.UNAUTHORIZED, b'<div id="rejected">Sign-in refused</div>')

        def log_message(self, *_):
            pass

    try:
        listener = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        pytest.skip("fixture needs permission to create a loopback socket")
    listener.socket = tls.wrap_socket(listener.socket, server_side=True)
    thread = threading.Thread(target=listener.serve_forever, daemon=True, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield f"https://127.0.0.1:{listener.server_port}", state
    finally:
        listener.shutdown()
        listener.server_close()
        thread.join(timeout=2)


@pytest.fixture
def browser_binary(tmp_path, verified_tls, monkeypatch):
    binary = os.environ.get("SITE_TEST_JOURNEY_CHROMIUM")
    if binary is None:
        pytest.skip("set SITE_TEST_JOURNEY_CHROMIUM and use an installed Playwright")
    binary = Path(binary).resolve(strict=True)
    monkeypatch.setenv("CONSTELLATION_JOURNEY_CHROMIUM", str(binary))
    # Pin only the temporary loopback key in the test executable. The original
    # executable remains available for the untrusted-certificate control.
    public = subprocess.check_output(["openssl", "x509", "-in", str(tmp_path / "cert.pem"), "-pubkey", "-noout"])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public)
    spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
    executable = tmp_path / "fixture-chromium"
    executable.write_text(f"#!/bin/sh\nexec {shlex.quote(str(binary))} --ignore-certificate-errors-spki-list={spki} \"$@\"\n")
    executable.chmod(0o700)
    return executable


@pytest.mark.parametrize("change", [
    {"origin": "http://127.0.0.1"},
    {"max_body_bytes": 4096},
    {"browser": {"login_path": "//another.invalid"}},
    {"steps": [{"id": "login", "click_id": "read", "visible_id": "result"}]},
    {"steps": [{"id": "run", "click_id": "read", "path": "/read", "visible_id": "result"}]},
    {"steps": [{"id": "run", "click_id": "read", "visible_id": "result", "script": "fixture"}]},
])
def test_browser_definition_refuses_unsupported_contracts(tmp_path, change):
    config = tmp_path / "fixture.json"
    config.write_text(json.dumps(browser_data("https://127.0.0.1") | change))
    result = run(config, "--check-config")
    assert result.returncode == 2 and "invalid_or_unreadable_definition" in result.stderr


def test_browser_credentials_scope_fault_and_recovery(tmp_path, verified_tls, browser_binary, monkeypatch):
    metrics = tmp_path / "journey-fixture.prom"
    secrets = tmp_path / "credentials"
    secrets.mkdir(mode=0o700)
    credential = secrets / "fixture.browser.json"
    outputs = []

    def replace(password):
        pending = secrets / ".replacement"
        pending.write_text(json.dumps({"username": "fixture@example.invalid", "password": password}))
        pending.chmod(0o600)
        pending.replace(credential)

    with private_app(verified_tls) as (origin, state):
        config, spec = definition(tmp_path, browser_data(origin))
        assert run(config, "--check-config").returncode == 0

        def check():
            result = run(config, "--credential-directory", str(secrets), "--textfile", str(metrics))
            outputs.extend([result.stdout, result.stderr, metrics.read_text()])
            return result

        replace("local-fixture-secret")
        untrusted = check()
        assert untrusted.returncode == 1 and "browser_navigation_failed" in untrusted.stdout, untrusted
        assert not state["calls"]

        monkeypatch.setenv("CONSTELLATION_JOURNEY_CHROMIUM", str(browser_binary))
        healthy = check()
        assert healthy.returncode == 0 and "use_account: success" in healthy.stdout, healthy
        assert "/protected-read" in state["calls"]
        first = journey.history(metrics, spec, time.time())
        assert first["success"]["overall"] > 0

        state["expired"] = True
        expired = check()
        assert expired.returncode == 1 and "browser_session_expired" in expired.stdout, expired
        assert "login: success" in expired.stdout
        state["expired"] = False

        state["password"] = "local-fixture-rotated"
        rejected = check()
        assert rejected.returncode == 1 and "browser_login_rejected" in rejected.stdout, rejected
        assert "use_account: skipped" in rejected.stdout
        hits = list(state["calls"])
        credential.unlink()
        missing = check()
        assert missing.returncode == 1 and "credential_unavailable" in missing.stdout, missing
        assert state["calls"] == hits
        assert 'step="overall",outcome="authentication_failure"} 1' in metrics.read_text()
        fault = journey.history(metrics, spec, time.time())
        assert fault["failures"] == 3 and fault["success"]["overall"] == first["success"]["overall"]

        replace("local-fixture-rotated")
        recovered = check()
        assert recovered.returncode == 0 and "use_account: success" in recovered.stdout, recovered
        terminal = journey.history(metrics, spec, time.time())
        assert terminal["failures"] == 0 and terminal["success"]["overall"] > first["success"]["overall"]
        assert terminal["first_attempt"] == first["first_attempt"]
        assert state["signin_cookies"] == [False, False, False, False]
    for private in ("local-fixture-secret", "local-fixture-rotated", "fixture@example.invalid", "fixture-session"):
        assert all(private not in output for output in outputs)


def test_browser_refuses_foreign_form_and_307_credential_forwarding(tmp_path, verified_tls, browser_binary, monkeypatch):
    monkeypatch.setenv("CONSTELLATION_JOURNEY_CHROMIUM", str(browser_binary))
    received = []
    def seen(request):
        received.append(request.command)

    with server({("POST", "/other"): (200, "text/plain", b"foreign", {})}, tls=verified_tls, observe=seen) as other:
        with private_app(verified_tls) as (origin, state):
            config, _ = definition(tmp_path, browser_data(origin))
            credential = tmp_path / "browser.json"
            credential.write_text('{"username":"fixture@example.invalid","password":"local-fixture-secret"}')
            credential.chmod(0o600)
            metrics = tmp_path / "journey-fixture.prom"
            mode = ["--credential-file", str(credential), "--textfile", str(metrics)]

            state["form_action"] = other + "/other"
            bad_form = run(config, *mode)
            assert bad_form.returncode == 1 and "browser_form_contract" in bad_form.stdout, bad_form
            assert not state["posts"]
            state["form_action"] = None
            state["redirect"] = other + "/other"
            redirected = run(config, *mode)
            assert redirected.returncode == 1 and "use_account: skipped" in redirected.stdout, redirected
            assert state["posts"] == ["/sign-in"]
    assert not received


def processes_under(runner):
    pending = [runner]
    visited = set()
    while pending:
        pid = pending.pop()
        if pid in visited:
            continue
        visited.add(pid)
        proc = Path(f"/proc/{pid}")
        try:
            for thread in (proc / "task").iterdir():
                pending.extend(int(child) for child in (thread / "children").read_text().split())
            yield proc
        except (FileNotFoundError, ProcessLookupError):
            continue


@pytest.mark.parametrize("stop", ["deadline", "sigterm", "sigint", "helper_crash"])
def test_browser_lifetime_contains_detached_chromium(tmp_path, verified_tls, browser_binary, monkeypatch, stop):
    monkeypatch.setenv("CONSTELLATION_JOURNEY_CHROMIUM", str(browser_binary))
    with private_app(verified_tls) as (origin, state), ExitStack() as resources:
        state["hold_result"] = True
        config, _ = definition(tmp_path, browser_data(origin) | {"deadline_seconds": 6})
        credential = tmp_path / "browser.json"
        credential.write_text('{"username":"fixture@example.invalid","password":"local-fixture-secret"}')
        credential.chmod(0o600)
        metrics = tmp_path / "journey-fixture.prom"
        args = command(config, "--credential-file", str(credential), "--textfile", str(metrics))
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as worker:
            try:
                until = time.monotonic() + 5
                while "/protected-read" not in state["calls"] and worker.poll() is None and time.monotonic() < until:
                    time.sleep(0.025)
                assert "/protected-read" in state["calls"], "Chromium did not reach the protected action"
                helper_path = os.fsencode(FILE.with_name("constellation-browser.mjs"))
                proc = next(path for path in processes_under(worker.pid)
                            if (path / "cmdline").read_bytes().split(b"\0")[1:2] == [helper_path])
                helper = int(proc.name)
                child_pid = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("NSpid:"))
                assert child_pid.split()[-1] == "1"
                profiles = list((proc / "root/dev/shm").glob("constellation-browser-*"))
                assert len(profiles) == 1 and profiles[0].is_dir()
                assert not (Path("/dev/shm") / profiles[0].name).exists()
                helper_fd = os.pidfd_open(helper)
                resources.callback(os.close, helper_fd)
                browser_fds = []
                executable = Path(os.environ["SITE_TEST_JOURNEY_CHROMIUM"]).resolve().name[:15]
                for child in processes_under(helper):
                    pid = int(child.name)
                    try:
                        if pid != helper and (child / "comm").read_text().strip() == executable:
                            fd = os.pidfd_open(pid)
                            resources.callback(os.close, fd)
                            browser_fds.append(fd)
                    except (FileNotFoundError, ProcessLookupError):
                        continue
                assert browser_fds, "No live Chromium processes in the browser namespace"

                if stop == "helper_crash":
                    signal.pidfd_send_signal(helper_fd, signal.SIGKILL)
                elif stop in ("sigterm", "sigint"):
                    worker.send_signal(signal.Signals[stop.upper()])
                stdout, stderr = worker.communicate(timeout=9)
                for fd in [helper_fd, *browser_fds]:
                    assert select.select([fd], [], [], 2)[0] == [fd]
                assert not profiles[0].exists()
                assert stderr == ""

                if stop == "deadline":
                    assert worker.returncode == 1 and "browser_deadline_elapsed" in stdout
                elif stop == "helper_crash":
                    assert worker.returncode == 1 and "browser_unavailable" in stdout
                else:
                    assert worker.returncode == 128 + signal.Signals[stop.upper()]
                    assert not metrics.exists()
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.communicate(timeout=3)


def test_browser_helper_refuses_oversized_input():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the private helper")
    helper = FILE.with_name("constellation-browser.mjs")
    result = subprocess.run([node, str(helper)], input=b" " * (64 * 1024 + 1),
                            capture_output=True, check=True, timeout=3)
    assert json.loads(result.stdout) == [["browser_unavailable", 0]]
    assert not result.stderr
