"""Collector tests: declared contracts must be acquired, coverage includes timers and contracts."""
import importlib.util, json, os, pathlib, sys, threading, time
from types import SimpleNamespace

import pytest

HERE = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("collect", HERE / "constellation-estate-collect.py")
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)

CONCERNS = """schema = "project.concerns/v1"
project = "demo"

[[concerns]]
id = "demo.ingest.progress"   # comment
question = "q/v1"
required = true

[[concerns]]
id = "demo.optional.thing"
required = false

[[concerns]]
id = "demo.output.fresh"
required = true
"""


def fake_run(table):
    def run(argv, timeout, user=None, cwd=None, env=None, limit=1 << 20):
        key = " ".join(argv)
        for prefix, (rc, out) in table.items():
            if key.startswith(prefix):
                return rc, out.encode(), ""
        raise AssertionError("unexpected argv: " + key)
    return run


def test_render_registry_uses_tomli_without_stdlib_toml(tmp_path, monkeypatch):
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib

    monkeypatch.setitem(sys.modules, "tomli", tomllib)
    monkeypatch.setitem(sys.modules, "tomllib", None)
    (tmp_path / "app.toml").write_text('name="app"\nruntime={systemd="app.service"}\n')
    registry = c.derive_registry({"schema": c.REGISTRY_SCHEMA}, tmp_path)
    assert registry["services"] == [{"name": "app", "runtime": {"systemd": "app.service"}}]


def test_approved_declaration_survives_loss_and_tracks_same_pass_dependencies(tmp_path, monkeypatch):
    authored = tmp_path / "authored"
    authored.mkdir()
    installed = tmp_path / "installed"
    installed.mkdir()
    app = 'name="app"\nruntime={systemd="app.service"}\ndependencies=["db"]\n'
    db = 'name="db"\nruntime={systemd="database.service"}\nthresholds={last_success_age_seconds=300}\n'
    for directory in (authored, installed):
        (directory / "10-app.toml").write_text(app)
        (directory / "20-db.toml").write_text(db)
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"schema": c.REGISTRY_SCHEMA, "site": "fixture", "services": []}))
    registry = tmp_path / "approved.json"
    monkeypatch.chdir(tmp_path)

    def unavailable_at_render(*args, **kwargs):
        raise AssertionError("render must acquire no target observations")

    with monkeypatch.context() as render:
        render.setattr(c, "run", unavailable_at_render)
        args = ["--registry", str(base), "--services-dir", str(authored), "--declaration-root", str(installed),
                "--render-registry", "approved.json"]
        assert c.main(args) == 0
        first = registry.read_bytes()
        assert c.main(args) == 0
        assert registry.read_bytes() == first
    assert [pin["path"] for pin in json.loads(first)["service_declarations"]] == [
        str(installed / "10-app.toml"), str(installed / "20-db.toml")]

    monkeypatch.setattr(c, "coverage", lambda *args: [])
    observed = {"systemctl show app.service": (0, "ActiveState=active\nSubState=running\n"),
                "systemctl show database.service": (0, "ActiveState=active\nSubState=running\n")}
    real_run = c.run

    def run(argv, *args, **kwargs):
        if argv[0] == "systemctl":
            return fake_run(observed)(argv, *args, **kwargs)
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(c, "run", run)
    report_path = tmp_path / "report.json"

    def collect():
        assert c.main(["--registry", str(registry), "--output", str(report_path), "--textfile-dir", str(tmp_path)]) == 0
        assert registry.read_bytes() == first
        return {svc["name"]: svc for svc in json.loads(report_path.read_text())["services"]}

    initial = collect()
    assert initial["app"]["dependencies"] == [{"service": "db", "verdict": "OK"}]
    assert initial["db"]["verdict"] == "OK"

    (installed / "20-db.toml").unlink()
    observed["systemctl show database.service"] = (1, "LoadState=not-found\nActiveState=inactive\n")
    absent = collect()
    assert absent["db"]["runtime"]["target"] == "database.service"
    assert absent["db"]["verdict"] == "DOWN"
    assert absent["db"]["failing"] == ["declaration.drift"]
    assert absent["app"]["verdict"] == "OK"
    assert absent["app"]["dependencies"] == [{"service": "db", "verdict": "DOWN"}]
    metrics = (tmp_path / "constellation-estate.prom").read_text()
    assert 'service_last_success_age_seconds_limit{service="db"} 300\n' in metrics
    assert 'service_declaration_observed_timestamp_seconds{service="db"}' in metrics
    assert 'service_last_success_timestamp_seconds{' not in metrics

    (installed / "20-db.toml").write_text(db.replace("database.service", "replacement.service"))
    observed["systemctl show database.service"] = (1, "")
    unavailable = collect()
    assert unavailable["db"]["verdict"] == "UNKNOWN"
    assert "differs from approved registry" in unavailable["db"]["concerns"][0]["reason"]
    assert unavailable["app"]["dependencies"] == [{"service": "db", "verdict": "UNKNOWN"}]

    (installed / "20-db.toml").write_text(db)
    observed["systemctl show database.service"] = observed["systemctl show app.service"]
    recovered = collect()
    assert recovered["db"]["verdict"] == "OK"
    assert recovered["app"]["dependencies"] == initial["app"]["dependencies"]

    (authored / "20-db.toml").unlink()
    (authored / "10-app.toml").write_text(app.split("dependencies=")[0])
    (installed / "10-app.toml").write_bytes((authored / "10-app.toml").read_bytes())
    first = registry.read_bytes()  # Collection has made no desired-state change.
    assert c.main(args) == 0
    assert registry.read_bytes() != first
    first = registry.read_bytes()
    assert "db" not in collect()
    assert 'service_last_success_age_seconds_limit{service="db"}' not in (tmp_path / "constellation-estate.prom").read_text()


def test_scheduled_obligation_fences_the_target_and_distinguishes_completion(monkeypatch):
    timer = "systemctl show report.timer"
    target = "systemctl show report.service"
    armed = "ActiveState=active\nUnit=report.service\n"
    waiting = "ActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainExitTimestamp="
    observed = {timer: (0, armed), target: (0, waiting + "n/a\n")}
    monkeypatch.setattr(c, "run", fake_run(observed))
    due = c.deadline_timestamp("2026-10-20T12:00:00Z")
    spec = {"unit": "report.timer", "target_unit": "report.service", "first_result_due_at": due,
            "max_success_age_seconds": 20}

    assert c.timer_concern(spec, 1, now=due - 1)["state"] == "UNKNOWN"
    assert c.timer_concern(spec, 1, now=due)["state"] == "DEGRADED"
    observed[target] = (0, waiting + "Tue 2026-10-20 12:00:00 UTC\n")
    assert c.timer_concern(spec, 1, now=due - 1)["state"] == "UNKNOWN"
    assert c.timer_concern(spec, 1, now=due + 20)["state"] == "PRESENT"
    assert c.timer_concern(spec, 1, now=due + 21)["state"] == "STALE"
    observed[target] = (0, "ActiveState=activating\nResult=success\nExecMainStatus=0\nExecMainExitTimestamp=n/a\n")
    observed["systemctl show app.service"] = (0, "ActiveState=active\nSubState=running\n")
    app = {"name": "app", "runtime": {"systemd": "app.service"}, "timers": [spec]}
    pending = c.evaluate(app, 1)
    assert pending["verdict"] == "UNKNOWN"
    assert pending["concerns"][0]["id"] == "timer.report.timer"
    observed[target] = (1, "")
    assert c.evaluate(app, 1)["verdict"] == "UNKNOWN"
    observed[target] = (0, "ActiveState=failed\nResult=timeout\nExecMainStatus=0\n")
    assert c.evaluate(app, 1)["verdict"] == "DEGRADED"
    observed[timer] = (0, "ActiveState=active\nUnit=unexpected.service\n")
    assert "expected report.service" in c.timer_concern(spec, 1, now=due)["reason"]


def test_authored_command_requires_unprivileged_target_account(tmp_path, monkeypatch):
    instance = tmp_path / "demo.toml"
    prefix = 'name="app"\nruntime={systemd="app.service"}\nstatus_command=["producer"]\n'
    base = {"schema": c.REGISTRY_SCHEMA}
    for assignment in ("", 'status_user="root"\n', 'status_user="00"\n'):
        instance.write_text(prefix + assignment)
        with pytest.raises(ValueError, match="non-root user"):
            c.derive_registry(base, tmp_path)
    instance.write_text(prefix + 'status_user="worker"\n')
    spec = c.derive_registry(base, tmp_path)["services"][0]["status"]
    calls = []

    def run(argv, timeout, **kwargs):
        calls.append((argv, kwargs))
        return 0, b'{"schema":"project.ops.status/v1","concerns":[]}', ""

    monkeypatch.setattr(c, "run", run)
    monkeypatch.setattr(c.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=731, pw_gid=723, pw_name=name))
    monkeypatch.setattr(c.os, "getgrouplist", lambda *_: [723, 716, 0])
    with pytest.raises(ValueError, match="non-root UID and groups"):
        c.project_status(spec, 1, pinned=True)
    assert not calls
    monkeypatch.setattr(c.os, "getgrouplist", lambda *_: [723, 716])
    spec["environment"] = {"EXAMPLE": "worker data"}
    assert c.project_status(spec, 1, pinned=True) == ([], None)
    assert calls == [(["/usr/bin/setpriv", "--no-new-privs", "--reuid", "731", "--regid", "723", "--groups", "723,716",
                       "--", "/usr/bin/env", "--", "EXAMPLE=worker data", "producer"], {"user": None, "cwd": None, "env": None})]


def test_named_backup_samples_keep_missing_and_future_artifacts_unavailable(tmp_path):
    paths = {name: tmp_path / (name + ".sqlite") for name in ("valid", "future", "missing")}
    paths["valid"].write_bytes(b"closed backup artifact")
    paths["future"].write_bytes(b"different closed backup artifact")
    now = time.time()
    os.utime(paths["valid"], (now - 300, now - 300))
    os.utime(paths["future"], (now + 300, now + 300))
    reg = {"services": [{"name": "app", "thresholds": {"backup_age_seconds": 450},
                         "probes": {"backups": [{"name": name, "path": str(path)} for name, path in paths.items()]}}]}
    specs = c.probe_specs(reg)
    entries = c.collect_probes(specs, str(tmp_path / "state.json"), 3)
    metrics = c.render_probes(specs, entries) + c.render_service_limits(reg, now)
    assert 'service_backup_age_seconds_limit{service="app"} 450\n' in metrics
    assert 'service_backup_age_seconds{service="app",backup="valid"} ' in metrics
    for unavailable in ("future", "missing"):
        assert ('service_probe_success{service="app",backup="%s",probe="backup_mtime"} 0\n' % unavailable) in metrics
        assert ('service_backup_age_seconds{service="app",backup="%s"}' % unavailable) not in metrics


@pytest.mark.parametrize("invalid", ["2026-10-20", "2026-10-20T12:00:00", "Tue 2026-10-20 12:00:00 UTC", float("inf"), True])
def test_authored_deadline_rejects_nonportable_and_nonfinite_values(invalid):
    assert c.deadline_timestamp("2026-10-20T14:00:00+02:00") == c.deadline_timestamp("2026-10-20T12:00:00Z")
    with pytest.raises(ValueError, match="timezone-aware ISO"):
        c.validate({"schema": c.REGISTRY_SCHEMA, "services": [{"name": "app", "runtime": {"systemd": "app.service"},
                    "timers": [{"unit": "report.timer", "first_result_due_at": invalid}]}]})


def test_parse_concerns_reads_required_ids(tmp_path):
    p = tmp_path / "concerns.toml"; p.write_text(CONCERNS)
    assert c.parse_concerns(str(p)) == ["demo.ingest.progress", "demo.output.fresh"]


def test_parse_concerns_refuses_an_unreadable_contract(tmp_path):
    p = tmp_path / "concerns.toml"; p.write_text('schema = "x"\n')
    try:
        c.parse_concerns(str(p))
    except ValueError:
        return
    raise AssertionError("an empty contract must not read as satisfied")


def test_declared_but_not_acquired_concern_degrades(tmp_path, monkeypatch):
    p = tmp_path / "concerns.toml"; p.write_text(CONCERNS)
    status = {"schema": "project.ops.status/v1", "concerns": [
        {"id": "demo.ingest.progress", "required": True, "observation": {"local_state": "PRESENT", "reason": "ok"}}]}
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl show demo.service": (0, "ActiveState=active\nSubState=running\n"),
        "producer": (0, json.dumps(status))}))
    svc = {"name": "demo", "runtime": {"systemd": "demo.service"},
           "status": {"kind": "project-ops-status", "argv": ["producer"]}, "contract": {"concerns": str(p)}}
    out = c.evaluate(svc, 10)
    assert out["verdict"] == "DEGRADED", out
    assert "demo.output.fresh" in out["failing"]
    missing = [x for x in out["concerns"] if x["id"] == "demo.output.fresh"][0]
    assert missing["state"] == "MISSING_REQUIRED_OBSERVATION"


def test_failed_timer_run_degrades_and_ok_status_is_honoured(monkeypatch):
    table = {
        "systemctl show demo.service": (0, "ActiveState=active\nSubState=running\n"),
        "systemctl show demo-job.timer": (0, "ActiveState=active\nUnit=demo-job.service\nLastTriggerUSec=Tue\n"),
        "systemctl show demo-job.service": (0, "Result=exit-code\nExecMainStatus=3\nActiveState=failed\n")}
    monkeypatch.setattr(c, "run", fake_run(table))
    svc = {"name": "demo", "runtime": {"systemd": "demo.service"}, "timers": ["demo-job.timer"]}
    assert c.evaluate(svc, 10)["verdict"] == "DEGRADED"
    svc["timers"] = [{"unit": "demo-job.timer", "ok_status": [0, 3]}]
    assert c.evaluate(svc, 10)["verdict"] == "OK"


def test_coverage_names_unregistered_timers_and_unacquired_contracts(tmp_path, monkeypatch):
    (tmp_path / ".ops").mkdir(); (tmp_path / ".ops" / "concerns.toml").write_text(CONCERNS)
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl list-units --type=timer": (0, "demo-job.timer loaded active waiting x\nstray.timer loaded active waiting y\napt-daily.timer loaded active waiting z\n"),
        "systemctl list-unit-files": (0, "demo.service enabled enabled\n"),
        "systemctl list-units --type=service": (0, ""),
        "docker ps": (0, ""),
        "systemctl show demo.service -p WorkingDirectory": (0, "WorkingDirectory=%s\n" % tmp_path)}))
    reg = {"services": [{"name": "demo", "runtime": {"systemd": "demo.service"}, "timers": ["demo-job.timer"]}],
           "unsupervised": {"timer": [{"match": "apt-*", "reason": "base"}]}}
    assert c.coverage(reg, 10) == ["contract:demo:%s/.ops" % tmp_path, "timer:stray.timer"]
    reg["services"][0]["contract"] = {"waived": "old architecture"}
    assert c.coverage(reg, 10) == ["timer:stray.timer"]


def test_contract_drift_against_the_pinned_digest_degrades(tmp_path, monkeypatch):
    import hashlib
    p = tmp_path / "concerns.toml"; p.write_text(CONCERNS)
    pinned = "sha256:" + hashlib.sha256(CONCERNS.encode()).hexdigest()
    status = {"schema": "project.ops.status/v1", "concerns": [
        {"id": cid, "required": True, "observation": {"local_state": "PRESENT", "reason": "ok"}}
        for cid in ("demo.ingest.progress", "demo.output.fresh")]}
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl show demo.service": (0, "ActiveState=active\nSubState=running\n"),
        "producer": (0, json.dumps(status))}))
    svc = {"name": "demo", "runtime": {"systemd": "demo.service"},
           "status": {"kind": "project-ops-status", "argv": ["producer"]}, "contract": {"concerns": str(p), "sha256": pinned}}
    assert c.evaluate(svc, 10)["verdict"] == "OK"
    p.write_text(CONCERNS + "\n# edited on the host\n")
    out = c.evaluate(svc, 10)
    assert out["verdict"] == "DEGRADED" and "contract.revision" in out["failing"], out


def test_definition_drift_is_detected_per_kind(tmp_path, monkeypatch):
    import hashlib
    f = tmp_path / "attention.toml"; f.write_text("x = 1\n")
    good = "sha256:" + hashlib.sha256(b"x = 1\n").hexdigest()
    monkeypatch.setattr(c, "run", fake_run({
        "/usr/bin/constellation-attention check-config": (0, json.dumps({"attention_policy_digest": "sha256:" + "a" * 64})),
        "/usr/bin/nq --config /etc/nq/ops.toml --json saved-check inspect sc.one": (0, json.dumps({"definition_digest": "sha256:" + "b" * 64})),
        "/usr/bin/nq --config /etc/nq/ops.toml --json saved-check inspect sc.gone": (1, "")}))
    reg = {"definitions": [
        {"id": "cfg", "kind": "file", "path": str(f), "digest": good, "owner": "constellation"},
        {"id": "policy", "kind": "attention-policy", "config": str(f), "digest": "sha256:" + "a" * 64},
        {"id": "sc.one", "kind": "nq-saved-check", "nq_config": "/etc/nq/ops.toml", "reference": "sc.one", "digest": "sha256:" + "b" * 64},
        {"id": "sc.gone", "kind": "nq-saved-check", "nq_config": "/etc/nq/ops.toml", "reference": "sc.gone", "digest": "sha256:" + "c" * 64}]}
    states = {x["id"]: x["state"] for x in c.definitions(reg, 10)}
    assert states == {"definition.cfg": "PRESENT", "definition.policy": "PRESENT",
                      "definition.sc.one": "PRESENT", "definition.sc.gone": "UNKNOWN"}
    f.write_text("x = 2\n")   # edited on the host, outside review
    reg["definitions"][1]["digest"] = "sha256:" + "f" * 64   # a policy that is not the one deployed
    out = {x["id"]: x for x in c.definitions(reg, 10)}
    assert out["definition.cfg"]["state"] == "DEGRADED" and "drift" in out["definition.cfg"]["reason"]
    assert out["definition.policy"]["state"] == "DEGRADED"


def test_coverage_on_a_host_without_docker(monkeypatch):
    """No Docker and no declared containers means no containers, not a failed inventory (found by cartography #94)."""
    monkeypatch.setattr(c.shutil, "which", lambda *a, **k: None)
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl list-units --type=timer": (0, ""),
        "systemctl list-unit-files": (0, "demo.service enabled enabled\n"),
        "systemctl list-units --type=service": (0, ""),
        "systemctl show demo.service -p WorkingDirectory": (0, "WorkingDirectory=/\n")}))
    reg = {"services": [{"name": "demo", "runtime": {"systemd": "demo.service"}}], "unsupervised": {}}
    assert c.coverage(reg, 10) == []
    reg["services"].append({"name": "box", "runtime": {"docker": "box"}})
    try:
        c.coverage(reg, 10)
    except AssertionError as e:  # a declared container still requires `docker ps` to answer
        assert "docker ps" in str(e)
    else:
        raise AssertionError("coverage ignored a declared container on a host without docker")


def test_report_pins_the_registry_bytes_actually_read(tmp_path, monkeypatch):
    """A later pathname replacement must not re-label an earlier collection."""
    import hashlib
    registry = tmp_path / "registry.json"
    report = tmp_path / "estate.json"
    original = b'{"schema":"constellation.estate_registry/v1","site":"fixture","services":[]}'
    registry.write_bytes(original)

    def coverage(reg, timeout):
        registry.write_bytes(original + b'\n')
        return []

    monkeypatch.setattr(c, "coverage", coverage)
    assert c.main(["--registry", str(registry), "--output", str(report)]) == 0
    doc = json.loads(report.read_bytes())
    assert doc["registry_sha256"] == hashlib.sha256(original).hexdigest()
    assert doc["registry_sha256"] != hashlib.sha256(registry.read_bytes()).hexdigest()


def test_release_observation_golden(monkeypatch, tmp_path):
    fixture = HERE / "fixtures" / "definition-release"
    registry = fixture / "registry.json"
    report = tmp_path / "estate.json"
    monkeypatch.setattr(c.time, "time", lambda: 1002)
    monkeypatch.setattr(c, "coverage", lambda *args: [])
    monkeypatch.setattr(c, "deployed_digest", lambda d, timeout: d["digest"])
    assert c.main(["--registry", str(registry), "--output", str(report)]) == 0
    assert json.loads(report.read_bytes()) == json.loads((fixture / "report.json").read_bytes())


def test_admission_inspection_uses_owner_verification_and_preserves_unknown(monkeypatch):
    vector = json.loads((HERE / "fixtures" / "watcher-inspection-v1.json").read_bytes())
    definition = {"id": "nq.fixture.admission", "kind": "nq-watcher-admission", "owner": "nq-owner",
                  "nq_config": "/fixture/nq.toml", "instance_id": vector["instance_id"],
                  "program": "/fixture/nq", "digest": vector["binding_digest"]}
    reg = {"definitions": [definition]}
    monkeypatch.setattr(c, "run", fake_run({"/fixture/nq --config /fixture/nq.toml --json watcher inspect": (0, json.dumps(vector))}))
    assert c.definitions(reg, 5)[0]["state"] == "PRESENT"
    definition["digest"] = "sha256:" + "d" * 64
    assert c.definitions(reg, 5)[0]["state"] == "DEGRADED"
    for doc in [dict(vector, schema="unsupported"), dict(vector, instance_id="other"), dict(vector, binding_digest="unknown")]:
        monkeypatch.setattr(c, "run", fake_run({"/fixture/nq --config": (0, json.dumps(doc))}))
        assert c.definitions(reg, 5)[0]["state"] == "UNKNOWN"
    monkeypatch.setattr(c, "run", fake_run({"/fixture/nq --config": (2, "old CLI has no inspect command")}))
    assert c.definitions(reg, 5)[0]["state"] == "UNKNOWN"


def test_unavailable_required_definition_is_an_operator_visible_supervision_failure(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    output = tmp_path / "estate.json"
    registry.write_text(json.dumps({"schema":"constellation.estate_registry/v1", "site":"fixture", "services":[],
        "definitions":[{"id":"missing-admission", "kind":"file", "path":str(tmp_path / "missing.json"),
                        "owner":"operator", "digest":"sha256:" + "a" * 64}]}))
    monkeypatch.setattr(c, "coverage", lambda *args: [])
    assert c.main(["--registry", str(registry), "--output", str(output)]) == 0
    doc = json.loads(output.read_bytes())
    service = next(s for s in doc["services"] if s["name"] == "estate-definitions")
    assert service["concerns"][0]["state"] == "UNKNOWN"
    assert service["verdict"] == "DEGRADED"
    assert service["failing"] == ["definition.missing-admission"]


def test_definition_only_collection_makes_no_workload_coverage_claim(tmp_path, monkeypatch):
    path = tmp_path / "rule.yml"; path.write_text("known rule\n")
    registry = tmp_path / "registry.json"; report = tmp_path / "report.json"
    registry.write_text(json.dumps({"schema":"constellation.estate_registry/v1", "site":"crow", "services":[],
        "definitions":[{"id":"crow.rules", "kind":"file", "path":str(path), "owner":"operator",
                        "digest":"sha256:" + c.hashlib.sha256(path.read_bytes()).hexdigest()}]}))
    def forbidden(*args):
        raise AssertionError("definition-only collection must not inspect workloads")
    monkeypatch.setattr(c, "coverage", forbidden)
    monkeypatch.setattr(c, "evaluate", forbidden)
    assert c.main(["--registry",str(registry),"--output",str(report),"--definitions-only"]) == 0
    doc = json.loads(report.read_bytes())
    assert doc["scope"] == "definitions-only" and len(doc["services"]) == 1
    assert doc["services"][0]["verdict"] == "OK"
    path.unlink()
    c.main(["--registry",str(registry),"--output",str(report),"--definitions-only"])
    doc = json.loads(report.read_bytes())
    assert doc["services"][0]["verdict"] == "DEGRADED"
    assert doc["services"][0]["concerns"][0]["state"] == "UNKNOWN"


def test_vmalert_loaded_policy_matches_shared_declared_vector():
    import copy
    import pytest
    vector = json.loads((HERE / "fixtures/vmalert-policy-v1.json").read_bytes())
    assert c.vmalert_policy(vector["api"]) == vector["policy"]
    runtime = copy.deepcopy(vector["api"])
    runtime["data"]["groups"][0]["rules"][0]["state"] = "firing"
    assert c.vmalert_policy(runtime) == vector["policy"]  # firing is not definition identity
    runtime["data"]["groups"][0]["rules"][0]["query"] = "vector(0)"
    assert c.vmalert_policy(runtime) != vector["policy"]
    for bad in [{"status":"error"}, {"status":"success","data":{"groups":[]}}]:
        with pytest.raises(ValueError):
            c.vmalert_policy(bad)


def test_an_observation_past_its_own_validity_is_stale_even_when_the_producer_says_present(monkeypatch):
    import json as _json
    doc = {"schema": "project.ops.status/v1", "concerns": [
        {"id": "a.fresh", "required": True, "observation": {"local_state": "PRESENT", "reason": "ok", "observed_at": "2099-01-01T00:00:00Z", "valid_for_seconds": 60}},
        {"id": "a.old", "required": True, "observation": {"local_state": "PRESENT", "reason": "ok", "observed_at": "2020-01-01T00:00:00Z", "valid_for_seconds": 60}},
        {"id": "a.nodate", "required": True, "observation": {"local_state": "PRESENT", "reason": "ok"}}]}
    monkeypatch.setattr(c, "run", lambda argv, timeout, user=None, cwd=None, env=None, limit=1 << 20: (0, _json.dumps(doc).encode(), ""))
    concerns, err = c.project_status({"argv": ["x"]}, 5)
    assert err is None
    by = {x["id"]: x for x in concerns}
    assert by["a.fresh"]["state"] == "PRESENT" and by["a.nodate"]["state"] == "PRESENT"
    assert by["a.old"]["state"] == "STALE" and "exceeds its 60s validity" in by["a.old"]["reason"]
    assert by["a.old"]["observed_at"] == "2020-01-01T00:00:00Z"


def test_declared_file_probes_emit_geometry_and_age_without_sqlite_sidecars(tmp_path):
    import sqlite3
    db = tmp_path / "store.sqlite"
    connection = sqlite3.connect(db)
    connection.execute("CREATE TABLE records (x TEXT)")
    connection.commit()
    connection.close()
    wal = tmp_path / "store.sqlite-wal"
    wal.write_bytes(b"wal fixture")
    output = tmp_path / "output.json"; output.write_text("{}")
    backup = tmp_path / "backup.sqlite"; backup.write_bytes(b"backup")
    before = set(tmp_path.iterdir())
    reg = {"services": [{"name": "demo", "runtime": {"systemd": "demo.service"}, "probes": {
        "stores": [{"name": "main", "path": str(db)}],
        "outputs": [{"name": "report", "path": str(output)}],
        "backups": [{"name": "daily", "path": str(backup)}]}}]}
    specs = c.probe_specs(reg)
    entries = c.collect_probes(specs, str(tmp_path / "state.json"), 2)
    metrics = c.render_probes(specs, entries)
    assert 'service_store_bytes{service="demo",store="main"} ' in metrics
    assert 'service_store_wal_bytes{service="demo",store="main"} 11' in metrics
    assert 'service_store_freelist_pages{service="demo",store="main"} 0' in metrics
    assert 'service_filesystem_avail_bytes{service="demo",store="main"} ' in metrics
    assert 'service_filesystem_avail_inodes{service="demo",store="main"} ' in metrics
    assert 'service_output_age_seconds{service="demo",output="report"} ' in metrics
    assert 'service_backup_created_timestamp_seconds{service="demo",backup="daily"} ' in metrics
    assert set(tmp_path.iterdir()) - before == {tmp_path / "state.json"}
    assert not (tmp_path / "store.sqlite-shm").exists()


def test_hung_file_probe_does_not_delay_other_probe_or_clear_missing(tmp_path, monkeypatch):
    blocked = tmp_path / "blocked.sqlite"
    os.mkfifo(blocked)
    good = tmp_path / "good.json"; good.write_text("good")
    missing = tmp_path / "missing.json"
    specs = [("demo", "store", "blocked", str(blocked), "sqlite"),
             ("demo", "output", "good", str(good), "output_mtime"),
             ("demo", "output", "missing", str(missing), "output_mtime")]
    healthy_finished = threading.Event()
    collect_one_probe = c.collect_one_probe

    def collect_with_separate_allowances(spec, timeout):
        if spec == specs[0]:
            try:
                return collect_one_probe(spec, 0.25)
            finally:
                # Require healthy work before this worker completes.
                assert healthy_finished.wait(timeout), "healthy probe did not finish concurrently"
        values = collect_one_probe(spec, timeout)
        if spec == specs[1]:
            healthy_finished.set()
        return values

    monkeypatch.setattr(c, "collect_one_probe", collect_with_separate_allowances)
    started = time.monotonic()
    entries = c.collect_probes(specs, str(tmp_path / "state.json"), 2, workers=3)
    assert time.monotonic() - started < 3
    assert entries[c.probe_key(specs[0])]["success"] is False
    assert entries[c.probe_key(specs[0])]["error"].startswith("TimeoutExpired:")
    assert entries[c.probe_key(specs[1])]["success"] is True
    assert entries[c.probe_key(specs[2])]["success"] is False
    metrics = c.render_probes(specs, entries)
    assert 'service_probe_success{service="demo",output="good",probe="output_mtime"} 1' in metrics
    assert 'service_probe_success{service="demo",output="missing",probe="output_mtime"} 0' in metrics
    assert 'service_output_age_seconds{service="demo",output="missing"}' not in metrics


def test_slow_probe_retains_observation_time_then_reports_failure(tmp_path):
    import sqlite3
    db = tmp_path / "store.sqlite"
    cx = sqlite3.connect(db); cx.execute("CREATE TABLE x (v)"); cx.close()
    spec = ("demo", "store", "main", str(db), "sqlite")
    state = str(tmp_path / "state.json")
    first = c.collect_probes([spec], state, 2, slow_seconds=600)
    observed = first[c.probe_key(spec)]["observed_at"]
    db.unlink()
    skipped = c.collect_probes([spec], state, 2, slow_seconds=600)
    assert skipped[c.probe_key(spec)]["observed_at"] == observed
    assert 'service_probe_observed_timestamp_seconds{service="demo",store="main",probe="sqlite"} ' in c.render_probes([spec], skipped)
    due = c.collect_probes([spec], state, 2, slow_seconds=0)
    assert due[c.probe_key(spec)]["success"] is False
    assert due[c.probe_key(spec)]["observed_at"] == observed
    assert 'service_store_bytes{service="demo",store="main"}' not in c.render_probes([spec], due)


def test_command_output_capture_is_bounded_while_draining_both_pipes():
    code = "import os; os.write(1,b'x'*2000000); os.write(2,b'y'*2000000+b'end')"
    rc, out, err = c.run([sys.executable, "-c", code], 4, limit=128)
    assert rc == 0 and out == b"x" * 128 and len(err) == 2000 and err.endswith("end")


def test_filesystem_probe_uses_declared_path(monkeypatch):
    class Stat:
        f_bavail = 2
        f_frsize = 4096
        f_favail = 3
    seen = []
    monkeypatch.setattr(c.os, "statvfs", lambda path: (seen.append(path), Stat())[1])
    assert c.probe_worker("filesystem", "/a/link-to-store") == {
        "filesystem_avail_bytes": 8192, "filesystem_avail_inodes": 3}
    assert seen == ["/a/link-to-store"]


def test_main_publishes_probes_before_concurrent_service_checks(tmp_path, monkeypatch):
    import threading
    output = tmp_path / "output.json"; output.write_text("{}")
    textfiles = tmp_path / "textfiles"; textfiles.mkdir()
    report = tmp_path / "estate.json"
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"schema": "constellation.estate_registry/v1", "services": [
        {"name": name, "runtime": {"systemd": name + ".service"},
         "probes": {"outputs": [{"name": "report", "path": str(output)}]}}
        for name in ("one", "two")]}))
    barrier = threading.Barrier(2)

    def evaluate(svc, timeout):
        assert 'service_output_age_seconds{service="one",output="report"}' in (textfiles / "constellation-estate.prom").read_text()
        barrier.wait(timeout=2)
        return {"name": svc["name"], "verdict": "OK", "reason": "fixture", "concerns": []}

    monkeypatch.setattr(c, "evaluate", evaluate)
    monkeypatch.setattr(c, "coverage", lambda *args: [])
    assert c.main(["--registry", str(registry), "--output", str(report),
                   "--textfile-dir", str(textfiles)]) == 0
    assert [s["name"] for s in json.loads(report.read_text())["services"][:2]] == ["one", "two"]
    registry.write_text(json.dumps({"schema": "constellation.estate_registry/v1", "services": []}))
    assert c.main(["--registry", str(registry), "--output", str(report),
                   "--textfile-dir", str(textfiles)]) == 0
    assert "service_output_age_seconds{" not in (textfiles / "constellation-estate.prom").read_text()


def test_timeout_cleanup_reports_pending_child_pid_without_waiting_forever(monkeypatch):
    import pytest
    import subprocess
    seen = []

    class Pending:
        pid = 4242

        def wait(self, timeout):
            seen.append(timeout)
            raise subprocess.TimeoutExpired(["fixture"], timeout)

    with monkeypatch.context() as patch:
        patch.setattr(c.os, "killpg", lambda pid, sig: seen.append((pid, sig)))
        original = subprocess.TimeoutExpired(["fixture"], 0.1)
        with pytest.raises(RuntimeError, match="child PID 4242 remains pending exit"):
            c.kill_and_reap(Pending(), original)
    assert seen == [(4242, c.signal.SIGKILL), 0.2]
    with pytest.raises(subprocess.TimeoutExpired):
        c.run([sys.executable, "-c", "import time; time.sleep(5)"], 0.05)


def test_symlinked_sqlite_uses_target_wal_path(tmp_path):
    import sqlite3
    target = tmp_path / "real.sqlite"
    cx = sqlite3.connect(target); cx.execute("CREATE TABLE x (v)"); cx.close()
    link = tmp_path / "link.sqlite"
    link.symlink_to(target)
    (tmp_path / "real.sqlite-wal").write_bytes(b"target wal")
    (tmp_path / "link.sqlite-wal").write_bytes(b"wrong wal")
    assert c.probe_worker("sqlite", str(link))["store_wal_bytes"] == len(b"target wal")


def test_malformed_cache_is_discarded_and_missing_store_is_probed(tmp_path):
    spec = ("demo", "store", "main", str(tmp_path / "missing.sqlite"), "sqlite")
    key = c.probe_key(spec)
    path = tmp_path / "state.json"
    fake_values = {"store_bytes": 100, "store_wal_bytes": 0,
                   "store_freelist_pages": 0, "store_page_size_bytes": 4096}
    for malformed in [[],
                      {"schema": "constellation.estate_probes/v1", "entries": {
                          key: {"success": True, "attempted_at": "bad", "observed_at": 1,
                                "values": fake_values}}},
                      {"schema": "constellation.estate_probes/v1", "entries": {
                          key: {"success": True, "attempted_at": time.time() + 3600,
                                "observed_at": time.time() + 3600, "values": fake_values}}},
                      {"schema": "constellation.estate_probes/v1", "entries": {
                          key: {"success": True, "attempted_at": time.time(),
                                "observed_at": time.time(), "values": dict(fake_values, store_bytes=float("nan"))}}}]:
        path.write_text(json.dumps(malformed))
        entry = c.collect_probes([spec], str(path), 1)[key]
        assert entry["success"] is False
        assert entry["values"] == {}


def _coverage_run(monkeypatch, services_running):
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl list-units --type=timer": (0, ""),
        "systemctl list-unit-files": (0, ""),
        "systemctl list-units --type=service": (0, "".join("%s loaded active running x\n" % u for u in services_running)),
        "docker ps": (0, "")}))


def test_expired_exclusion_stops_matching_and_is_reported_until_removed(monkeypatch):
    reg = {"services": [], "unsupervised": {"systemd": [
        {"match": "sampler.service", "reason": "temporary", "expires_at": "2034-02-03T04:05:06Z"}]}}
    _coverage_run(monkeypatch, ["sampler.service"])
    monkeypatch.setattr(c.time, "time", lambda: c.parse_utc("2034-02-03T04:05:05Z"))
    assert c.coverage(reg, 10) == []
    monkeypatch.setattr(c.time, "time", lambda: c.parse_utc("2034-02-03T04:05:06Z"))
    assert c.coverage(reg, 10) == ["expired-exclusion:systemd:sampler.service (expired 2034-02-03T04:05:06Z)",
                                   "systemd:sampler.service"]
    # The unit has gone, but the stale exclusion is still a visible coverage defect until removed.
    _coverage_run(monkeypatch, [])
    assert c.coverage(reg, 10) == ["expired-exclusion:systemd:sampler.service (expired 2034-02-03T04:05:06Z)"]


def test_registry_refuses_malformed_expiry_and_incomplete_holds():
    import pytest
    base = {"schema": c.REGISTRY_SCHEMA, "services": [{"name": "demo", "runtime": {"systemd": "demo.service"}}]}
    for bad in ("2034-02-03 04:05", "tomorrow", 12345):
        reg = dict(base, unsupervised={"systemd": [{"match": "x.service", "reason": "r", "expires_at": bad}]})
        with pytest.raises((ValueError, TypeError)):
            c.validate(reg)
    hold = {"since": "2034-02-01T08:00:00Z", "reason": "held", "ref": "demo-maintenance-test", "recovery": "restart after fix"}
    for missing in hold:
        reg = json.loads(json.dumps(base)); reg["services"][0]["hold"] = {k: v for k, v in hold.items() if k != missing}
        with pytest.raises(ValueError):
            c.validate(reg)
    reg = json.loads(json.dumps(base)); reg["services"][0]["hold"] = hold
    c.validate(reg)


def test_held_service_stays_down_with_its_hold_and_recovery_beside_the_verdict(monkeypatch):
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl show demo.service -p ActiveState,SubState,ActiveEnterTimestamp": (0, "ActiveState=inactive\nSubState=dead\n")}))
    hold = {"since": "2034-02-01T08:00:00Z", "reason": "paused for a fixture check", "ref": "demo-maintenance-test",
            "recovery": "remove the test sentinel and start demo.service"}
    out = c.evaluate({"name": "demo", "runtime": {"systemd": "demo.service"}, "hold": hold}, 10)
    assert out["verdict"] == "DOWN" and out["hold"] == hold
    assert out["reason"].startswith("HELD since 2034-02-01T08:00:00Z (demo-maintenance-test): paused for a fixture check; "
                                    "recovery: remove the test sentinel and start demo.service | systemd demo.service is inactive/dead")
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl show demo.service -p ActiveState,SubState,ActiveEnterTimestamp": (0, "ActiveState=active\nSubState=running\n")}))
    out = c.evaluate({"name": "demo", "runtime": {"systemd": "demo.service"}, "hold": hold}, 10)
    assert out["verdict"] == "OK" and "hold declared but service is OK" in out["reason"]


def _snapshot(path, last_sync_at, ok="1"):
    import sqlite3
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
    db.executemany("INSERT INTO meta VALUES (?, ?)", [("last_sync_at", last_sync_at), ("last_sync_ok", ok)])
    db.commit(); db.close()


def test_recent_publication_of_old_incident_knowledge_is_stale(tmp_path, monkeypatch):
    now = c.parse_utc("2026-12-07T01:00:00Z")
    monkeypatch.setattr(c.time, "time", lambda: now)
    snap = tmp_path / "incidents.sqlite"
    _snapshot(snap, "2026-12-07T00:59:00Z")
    os.utime(snap, (now - 30, now - 30))
    spec = {"kind": "incident-snapshot", "path": str(snap)}
    states = {x["id"]: x["state"] for x in c.incident_snapshot_status(spec)[0]}
    assert states == {"incident-snapshot.publication.fresh": "PRESENT", "incident-snapshot.source.fresh": "PRESENT",
                      "incident-snapshot.source.sync_ok": "PRESENT"}
    # Freshly republished, but the incident sync it carries is two hours old.
    snap.unlink(); _snapshot(snap, "2026-12-06T23:00:00Z"); os.utime(snap, (now - 30, now - 30))
    states = {x["id"]: x["state"] for x in c.incident_snapshot_status(spec)[0]}
    assert states["incident-snapshot.publication.fresh"] == "PRESENT"
    assert states["incident-snapshot.source.fresh"] == "STALE"
    # Current content that has not been republished for an hour is a publication failure.
    snap.unlink(); _snapshot(snap, "2026-12-07T00:59:00Z", ok="0"); os.utime(snap, (now - 3600, now - 3600))
    states = {x["id"]: x["state"] for x in c.incident_snapshot_status(spec)[0]}
    assert states["incident-snapshot.publication.fresh"] == "STALE"
    assert states["incident-snapshot.source.sync_ok"] == "DEGRADED"
    # A sync time in the future or missing is not evidence of freshness.
    snap.unlink(); _snapshot(snap, "2026-12-07T02:00:00Z"); os.utime(snap, (now, now))
    assert {x["id"]: x["state"] for x in c.incident_snapshot_status(spec)[0]}["incident-snapshot.source.fresh"] == "STALE"
    snap.unlink(); _snapshot(snap, "not-a-time"); os.utime(snap, (now, now))
    assert {x["id"]: x["state"] for x in c.incident_snapshot_status(spec)[0]}["incident-snapshot.source.fresh"] == "UNKNOWN"


def test_snapshot_status_kind_degrades_the_service(tmp_path, monkeypatch):
    now = time.time()
    snap = tmp_path / "incidents.sqlite"
    _snapshot(snap, "2000-01-01T00:00:00Z")
    monkeypatch.setattr(c, "run", fake_run({
        "systemctl show pub.timer -p ActiveState,SubState,ActiveEnterTimestamp": (0, "ActiveState=active\nSubState=waiting\n")}))
    out = c.evaluate({"name": "incident-snapshot", "runtime": {"systemd": "pub.timer"},
                      "status": {"kind": "incident-snapshot", "path": str(snap)}}, 10)
    assert out["verdict"] == "DEGRADED" and out["failing"] == ["incident-snapshot.source.fresh"]
