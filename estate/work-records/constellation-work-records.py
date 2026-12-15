#!/usr/bin/env python3
"""Read selected operational records and compare independent work observations."""

import argparse
from email.utils import parsedate_to_datetime
from hashlib import sha256
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import NamedTuple

UTC = timezone.utc
UNKNOWN = "UNKNOWN"
AXES = ("execution", "completion", "publication", "consumption", "dependency")
FINDINGS = (
    "BOARD_DISAGREES", "WORK_FAILED", "PROVIDER_FAILURE", "RESULT_UNPROVEN", "CONSUMER_REFUSED",
    "PUBLICATION_MISSING", "ACTION_OVERDUE", "OWNER_UNKNOWN", "IDENTITY_MISMATCH",
    "ABANDONED_SUSPECTED", "PROGRESS_STALE", "OBSERVATION_STALE",
    "SLOT_OVERRUN", "STORAGE_HEADROOM",
)
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}\Z")
EXIT = re.compile(r"exit ([0-9]{1,3}) at (.+)")
FILTER = re.compile(r"ERROR:\s*(?:This content was flagged for possible cybersecurity risk\b|(?:\[)?cyber_policy\b)", re.I)
BOARD = {"READY": "QUEUED", "HELD": "WAITING", "RUNNING": "RUNNING",
         "DONE": "COMPLETED", "COMPLETED": "COMPLETED", "FAILED": "FAILED"}
STATE_VALUES = {
    "execution": {UNKNOWN, "LIVE", "ABSENT", "IDENTITY_MISMATCH", "NOT_REQUIRED"},
    "completion": {UNKNOWN, "COMPLETED", "FAILED", "PROVIDER_FAILURE", "RESULT_UNPROVEN"},
    "publication": {UNKNOWN, "PUBLISHED", "MISSING"},
    "consumption": {UNKNOWN, "ACCEPTED", "REFUSED"},
    "dependency": {UNKNOWN, "WAITING", "OWED", "CLEAR"},
}
SOURCE_NAMES = set(AXES) | {"board", "progress", "handback", "auxiliary"}
MAX_BYTES = 32 * 1024 * 1024
EXIT_TIME = re.compile(r"([A-Za-z]{3} [A-Za-z]{3} +\d+) (\d{1,2}):(\d{2}:\d{2}) (AM|PM) UTC (\d{4})")
TIMESTAMP = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})")


def clock(value):
    match = TIMESTAMP.fullmatch(value)
    if not match:
        raise ValueError("a timestamp must include an explicit UTC offset")
    whole, fraction, offset = match.groups()
    fraction = (fraction or "").ljust(6, "0")[:6]
    offset = "+00:00" if offset == "Z" else offset
    return datetime.fromisoformat(f"{whole}.{fraction}{offset}").astimezone(UTC)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def read(path, limit=MAX_BYTES):
    # Do not follow a substituted symlink or block on a pipe/device.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("expected a bounded regular file")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if len(data) > limit or (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError("source changed during acquisition or exceeded its byte limit")
    return data.decode("utf-8"), datetime.fromtimestamp(before.st_mtime, UTC)


def observation(state, at, **details):
    return {"state": state, "at": iso(at) if at else None, **details}


def launcher(config, text, stamp, now, replay):
    entry = json.loads(text)
    at = clock(entry["at"])
    if at > now:
        return observation(UNKNOWN, None)
    pid, ticks = entry["pid"], entry["start_ticks"]
    if type(pid) is not int or pid <= 0 or type(ticks) is not int or ticks <= 0:
        raise ValueError("invalid recorded process incarnation")
    expected = entry["boot_id"]
    tagged = {"pid": pid, "start_ticks": ticks, "boot_id": expected}
    if "observed" in entry and replay:
        observed = entry["observed"]
        when = clock(observed["at"])
        if when > now or (now - when).total_seconds() > config.get("max_age_seconds", 300):
            return observation(UNKNOWN, None, **tagged)
        state = observed["state"]
        if state == "ABSENT":
            return observation("ABSENT", when, **tagged)
        if state != "PRESENT":
            raise ValueError("invalid sampled process state")
        valid = all(observed.get(key) == value for key, value in tagged.items())
        return observation("LIVE" if valid else "IDENTITY_MISMATCH", when, **tagged)
    if replay:
        return observation(UNKNOWN, None, **tagged)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if boot != expected:
        return observation("ABSENT", now, **tagged)
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except FileNotFoundError:
        return observation("ABSENT", now, **tagged)
    if int(fields[19]) != ticks:
        return observation("IDENTITY_MISMATCH", now, **tagged)
    return observation("ABSENT" if fields[0] in {"Z", "X"} else "LIVE", now, **tagged)


def exit_log(config, text, stamp, now, replay):
    since = clock(config["since"])
    matched = None
    marker = None
    for number, line in enumerate(text.splitlines(), 1):
        if FILTER.match(line):
            marker = number
        if found := EXIT.fullmatch(line):
            fields = EXIT_TIME.fullmatch(found[2])
            if not fields:
                raise ValueError("invalid UTC exit timestamp")
            date, hour, rest, meridian, year = fields.groups()
            if not 1 <= int(hour) <= 12:
                raise ValueError("invalid UTC exit hour")
            hour = int(hour) % 12 + (12 if meridian == "PM" else 0)
            when = parsedate_to_datetime(f"{date} {year} {hour:02d}:{rest} +0000")
            if since <= when <= now:
                code = int(found[1])
                state = "PROVIDER_FAILURE" if marker else ("FAILED" if code else "COMPLETED")
                matched = observation(state, when, exit_code=code, line=number, provider_line=marker)
            marker = None
    return matched or observation(UNKNOWN, None)


def session(config, text, stamp, now, replay):
    # A shared session can contain multiple turns. Only a bound turn can complete this work.
    since = clock(config["since"])
    wanted = config.get("turn_id")
    session_id = config.get("session_id")
    selected_session = session_id is None
    matching_turn = False
    latest = None
    completed = None
    for line in text.splitlines():
        try:
            item = json.loads(line)
            when = clock(item["timestamp"])
            payload = item.get("payload")
            if item.get("type") == "session_meta" and isinstance(payload, dict) and session_id:
                selected_session = payload.get("id") == session_id
                matching_turn = False
            if not selected_session:
                continue
            if item.get("type") != "event_msg" or not isinstance(payload, dict):
                continue
            if payload.get("type") == "task_started":
                matching_turn = bool(wanted and payload.get("turn_id") == wanted)
            if when < since or when > now:
                continue
            if wanted and not (matching_turn or payload.get("turn_id") == wanted):
                continue
            latest = max(when, latest or when)
            if wanted and payload.get("type") == "task_complete" and payload.get("turn_id") == wanted:
                completed = max(when, completed or when)
        except (TypeError, ValueError, KeyError):
            continue
    if config.get("purpose") == "completion":
        return observation("COMPLETED" if completed else UNKNOWN, completed)
    return observation("ADVANCING" if latest else UNKNOWN, latest)


def ready(config, text, stamp, now, replay):
    # The snapshot clock can contradict acquisition even without a matching row.
    if stamp > now:
        return observation(UNKNOWN, stamp)
    rows = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        keys = line.split("\t", 6)
        if len(keys) != 7 or keys[0] in rows:
            raise ValueError("invalid or duplicate READY row")
        rows[keys[0]] = keys
    row = rows.get(config["row"])
    if not row:
        return observation(UNKNOWN, None)
    return observation(BOARD.get(row[1], UNKNOWN), stamp, by_state={
        key: sum(1 for row in rows.values() if row[1] == key) for key in sorted(BOARD)
    })


def gate(config, text, stamp, now, replay):
    receipt = json.loads(text)
    when = clock(receipt["time"])
    if receipt["head"] != config["head"] or receipt["base"] != config["base"]:
        return observation(UNKNOWN, None, quality="REFUSED", reason="gate revision mismatch")
    rows = [row for row in receipt["gates"] if row["id"] == config["gate_id"]]
    if len(rows) != 1:
        return observation(UNKNOWN, None)
    row, = rows
    outcome, code = row["outcome"], row["rc"]
    state = "ACCEPTED" if outcome == "OK" and code == 0 else (
        "REFUSED" if type(code) is int and code != 0 and TOKEN.fullmatch(outcome) else UNKNOWN
    )
    return observation(state, when, gate=config["gate_id"], outcome=outcome,
                       head=receipt["head"], base=receipt["base"])


def structured(config, text, stamp, now, replay):
    payload = json.loads(text)
    at = clock(payload["at"])
    if payload.get("subject") != config["subject"]:
        return observation(UNKNOWN, None, quality="REFUSED", reason="subject mismatch")
    expected = config.get("revision")
    if expected is not None and payload.get("revision") != expected:
        return observation(UNKNOWN, None, quality="REFUSED", reason="revision mismatch")
    axis = config["axis"]
    state = payload.get("state", UNKNOWN)
    if state not in STATE_VALUES.get(axis, {UNKNOWN, "QUEUED", "RUNNING", "WAITING", "COMPLETED", "FAILED"}):
        raise ValueError("invalid structured state")
    details = {}
    if expected:
        details["revision"] = expected
    if axis == "dependency":
        for field in ("owner", "recipient", "wait_on", "action"):
            if field in payload:
                value = payload[field]
                if (not isinstance(value, str) or not value.isprintable() or len(value) > 160
                        or (field != "action" and not TOKEN.fullmatch(value))):
                    raise ValueError("invalid structured responsibility")
                details[field] = value
        if "due_at" in payload:
            details["due_at"] = iso(clock(payload["due_at"]))
    if axis == "publication":
        required = config["required"]
        checks = payload["checks"]
        if (not required or any(not TOKEN.fullmatch(name) for name in required)
                or not isinstance(checks, dict)):
            raise ValueError("invalid publication witnesses")
        statuses = {name: checks.get(name, UNKNOWN) for name in required}
        if set(statuses.values()).difference({"PRESENT", "MISSING", UNKNOWN}):
            raise ValueError("invalid publication witness state")
        state = "MISSING" if "MISSING" in statuses.values() else (
            "PUBLISHED" if set(statuses.values()) == {"PRESENT"} else UNKNOWN
        )
        details["checks"] = statuses
    if axis == "board" and "entered_at" in payload:
        entered = clock(payload["entered_at"])
        if entered <= at:
            details["state_age_seconds"] = (now - entered).total_seconds()
    return observation(state, at, **details)


def mapped_receipt(config, text, stamp, now, replay):
    """Bind a foreign structured receipt and translate only its declared outcome field."""
    payload = json.loads(text)

    def field(pointer):
        if not isinstance(pointer, str) or not pointer.startswith("/"):
            raise ValueError("expected a JSON pointer")
        value = payload
        for segment in pointer[1:].split("/"):
            part = segment.replace("~1", "/").replace("~0", "~")
            value = value[int(part)] if isinstance(value, list) and part.isdecimal() else value[part]
        return value

    if not config["match"] or any(field(pointer) != value for pointer, value in config["match"].items()):
        return observation(UNKNOWN, None, quality="REFUSED", reason="receipt binding mismatch")
    at = clock(field(config["timestamp"]))
    state = config["outcomes"].get(field(config["outcome"]), UNKNOWN)
    if state not in STATE_VALUES[config["axis"]]:
        raise ValueError("invalid mapped outcome")
    return observation(state, at)


def file_stamp(config, text, stamp, now, replay):
    after = clock(config["since"]) if "since" in config else datetime.min.replace(tzinfo=UTC)
    fresh = after <= stamp <= now
    return observation(config["state"] if fresh else UNKNOWN, stamp if fresh else None,
                       size=len(text.encode("utf-8")))


def capacity(config, text, stamp, now, replay):
    rows = json.loads(text)["samples"]
    points = sorted((clock(row["at"]), row["total_bytes"], row["free_bytes"]) for row in rows)
    points = [(at, total, free) for at, total, free in points if at <= now]
    if not points:
        return observation(UNKNOWN, None)
    at, total, free = points[-1]
    if not 0 <= free <= total or total <= 0 or len({p[0] for p in points}) != len(points):
        raise ValueError("invalid or duplicate capacity measurement")
    gib = free / 2**30
    used_percent = 100 * (total - free) / total
    prev = points[-2] if len(points) > 1 and points[-2][1] == total else None
    rate = (free - prev[2]) / (at - prev[0]).total_seconds() if prev else None
    days = free / -rate / 86400 if rate is not None and rate < 0 else None
    state = "LOW" if gib < config["min_free_gib"] or used_percent >= config["max_used_percent"] else "ADEQUATE"
    return observation(state, at, free_bytes=free, free_gib=gib, used_percent=used_percent,
                       free_bytes_per_second=rate, days_to_full=days)


def lease(config, text, stamp, now, replay):
    handle = config["lease"]
    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    rows = [row for row in rows if row.get("lease") == handle and row.get("at") and clock(row["at"]) <= now]
    if not rows:
        return observation(UNKNOWN, None)
    current = max(rows, key=lambda row: clock(row["at"]))
    stamp = clock(current["at"])
    if current.get("event") != "observation":
        # A launch receipt alone does not establish current occupancy.
        return observation(UNKNOWN, stamp, lease=handle)
    if current.get("identity_matches") is not True:
        return observation(UNKNOWN, stamp, lease=handle, identity_matches=current.get("identity_matches"))
    pid, ticks = current["main_pid"], current["main_pid_start_ticks"]
    release = clock(current["expected_release"])
    since = clock(current["since"])
    if (type(pid) is not int or pid <= 0 or type(ticks) is not int or ticks <= 0
            or since > stamp or release < since):
        raise ValueError("invalid current lease")
    overrun = max(0, (now - release).total_seconds())
    holder, purpose = current["holder"], current["purpose"]
    if not TOKEN.fullmatch(holder) or not purpose.isprintable() or len(purpose) > 120:
        raise ValueError("invalid lease holder or purpose")
    return observation("OVERRUN" if overrun > config.get("overrun_seconds", 0) else "HELD",
                       stamp, lease=handle, holder=holder, purpose=purpose,
                       pid=pid, start_ticks=ticks, since=iso(since), expected_release=iso(release),
                       overrun_seconds=overrun, identity_matches=True, waiters=UNKNOWN)


def cold_moves(config, text, stamp, now, replay):
    rows = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        _, _, count, _, verified, time = line.split("\t")
        if count == "bytes":
            continue
        when = clock(time)
        if when <= now and verified in {"verified", "true", "yes"}:
            rows.append((when, int(count)))
    rows.sort()
    if not rows:
        return observation(UNKNOWN, None)
    when, _ = rows[-1]
    elapsed = (when - rows[0][0]).total_seconds()
    moved = sum(count for _, count in rows[1:])
    if any(count < 0 for _, count in rows):
        raise ValueError("invalid moved bytes")
    return observation("OBSERVED", when, interval_bytes_per_second=moved / elapsed if elapsed > 0 else None,
                       shared_spindle=config.get("shared_spindle"), verified_moves=len(rows))


def retention(config, text, stamp, now, replay):
    classes = {}
    expired = 0
    indefinite = 0
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        _, category, deadline, *_ = line.split("\t", 3)
        if category == "class":
            continue
        if not TOKEN.fullmatch(category):
            raise ValueError("invalid retention class")
        classes[category] = classes.get(category, 0) + 1
        try:
            expired += clock(deadline) <= now
        except ValueError:
            indefinite += 1
    if stamp > now:
        return observation(UNKNOWN, None)
    return observation("OBSERVED", stamp, by_class=classes, expired=expired, no_dated_expiry=indefinite)


ADAPTERS = {"launch": launcher, "exit-log": exit_log, "session-jsonl": session,
            "ready-tsv": ready, "gate-json": gate, "record-json": structured,
            "mapped-json": mapped_receipt,
            "file-mtime": file_stamp, "capacity-json": capacity, "lease-jsonl": lease,
            "cold-moves-tsv": cold_moves, "retention-tsv": retention}


def acquire(spec, directory, now, replay):
    name = spec["format"]
    transport = spec.get("captured_at")
    label = spec.get("id", name)
    if not TOKEN.fullmatch(label):
        raise ValueError("invalid source identity")
    try:
        captured = clock(transport) if transport else now
        metadata = {"source": label, "read_at": iso(now), "captured_at": iso(captured)}
        options = spec.get("options", {})
        try:
            text, stamp = read(directory / spec["path"])
        except FileNotFoundError:
            if name != "file-mtime" or options.get("state") != "PRESENT" or replay:
                raise
            answer = observation("MISSING", now)
        else:
            answer = ADAPTERS[name](options, text, stamp, now, replay)
        observed = clock(answer["at"]) if answer["at"] else None
        if captured > now or (observed and observed > now):
            return {**metadata, "quality": "CONTRADICTORY", "reason": "future capture or source clock",
                    **observation(UNKNOWN, None)}
        if answer["state"] == UNKNOWN or observed is None:
            return {**metadata, "quality": "UNAVAILABLE", **answer}
        # Capture can shorten reliance on an observation, never renew it.
        age = (now - observed).total_seconds()
        max_age = spec.get("source_max_age_seconds", 300)
        expiry = min(observed, captured) + timedelta(seconds=max_age)
        expired = now > expiry
        return {
            **metadata, "source_age_seconds": age, "source_expires_at": iso(expiry),
            "quality": "STALE" if expired else "CURRENT",
            **(observation(UNKNOWN, observed, last_state=answer["state"]) if expired else answer),
        }
    except (OSError, TypeError, KeyError, IndexError, ValueError):
        return {"source": label, "quality": "UNAVAILABLE", "read_at": iso(now), **observation(UNKNOWN, None)}


class Decision(NamedTuple):
    value: bool | None
    evidence: tuple[str, ...]
    expires: datetime


def evaluate(spec, records, now, validity=300):
    """Join normalized observations. This predicate has no knowledge of source formats."""
    absent = {"quality": "UNSUPPORTED", **observation(UNKNOWN, None)}
    axes = {axis: records.get(axis, absent) for axis in AXES}
    execution, completion, publication, consumption, dependency = [axes[k] for k in AXES]
    board = records.get("board", absent)
    progress = records.get("progress", absent)
    findings = []
    publication_expiry = now + timedelta(seconds=validity)
    deadlines = {}
    current = {}
    for name, row in records.items():
        if row["quality"] != "CURRENT" or row["state"] == UNKNOWN or not row.get("at"):
            findings.append({"kind": "OBSERVATION_STALE", "evidence": [name]})
        else:
            current[name] = clock(row["source_expires_at"]) if row.get("source_expires_at") else publication_expiry

    # A single decisive input suffices for a true OR or a false AND. Otherwise
    # all inputs must be known and the first expiry ends reliance on the result.
    unknown = Decision(None, (), now)

    def test(value, *keys, until=publication_expiry):
        if not all(key in current for key in keys):
            return unknown
        expiry = min(publication_expiry, until, *(current[key] for key in keys))
        return Decision(bool(value), keys, expiry)

    def aged(key, eligible, seconds):
        if key not in current or not eligible:
            return test(False, key)
        threshold = clock(records[key]["at"]) + timedelta(seconds=seconds)
        return test(True, key) if now >= threshold else test(False, key, until=threshold)

    def combine(decisive, decisions):
        witnesses = [item for item in decisions if item.value is decisive]
        if witnesses:
            return max(witnesses, key=lambda item: item.expires)
        if any(item.value is None for item in decisions):
            return unknown
        keys = tuple(dict.fromkeys(key for item in decisions for key in item.evidence))
        return Decision(not decisive, keys, min(item.expires for item in decisions))

    def any_of(*decisions):
        return combine(True, decisions) if decisions else unknown

    def all_of(*decisions):
        return combine(False, decisions)

    def record(kind, decision):
        if decision.value:
            findings.append({"kind": kind, "evidence": list(decision.evidence)})
        deadlines[kind] = decision.expires

    running = execution["state"] == "LIVE"
    waiting = dependency["state"] == "WAITING" and bool(dependency.get("wait_on"))
    # Each terminal record can independently establish completion. Ruling it
    # out requires every declared alternative, each with its own clock.
    terminals = {key: records[key]["state"] for key in ("completion", "handback") if key in records}
    failures = {"FAILED", "PROVIDER_FAILURE", "RESULT_UNPROVEN"}
    done = {key: state in failures or state == "COMPLETED" for key, state in terminals.items()}
    finished = any_of(*(test(is_done, key) for key, is_done in done.items()))
    needs_result = {key for key, state in terminals.items()
                    if key in current and state == "COMPLETED" and spec.get("require_result")}
    if needs_result and "auxiliary" not in records:
        findings.append({"kind": "OBSERVATION_STALE", "evidence": ["auxiliary"]})
    deadlines["OBSERVATION_STALE"] = now if findings else min([publication_expiry, *current.values()])
    record("IDENTITY_MISMATCH", test(execution["state"] == "IDENTITY_MISMATCH", "execution"))
    for kind, failure in (("PROVIDER_FAILURE", "PROVIDER_FAILURE"), ("WORK_FAILED", "FAILED")):
        record(kind, any_of(*(test(state == failure, key) for key, state in terminals.items())))
    witness = records.get("auxiliary", absent)
    results = []
    for key, state in terminals.items():
        if key in needs_result:
            results.append(test(witness["state"] == "MISSING" or witness.get("size") == 0, key, "auxiliary"))
        else:
            results.append(test(state == "RESULT_UNPROVEN", key))
    result = any_of(*results)
    record("RESULT_UNPROVEN", result)

    grace = spec.get("board_grace_seconds", 900)
    disagreement = all_of(
        aged("board", board["state"] == "RUNNING", grace),
        any_of(*(aged(key, is_done, grace) for key, is_done in done.items())),
    )
    record("BOARD_DISAGREES", disagreement)
    active = [test(not is_done, key) for key, is_done in done.items()]
    if "dependency" in records:
        active.append(test(not waiting, "dependency"))
    if "progress_seconds" in spec:
        overdue = aged("progress", True, spec["progress_seconds"])
        record("PROGRESS_STALE", all_of(test(running, "execution"), overdue, *active))
    record("ABANDONED_SUSPECTED", all_of(test(execution["state"] == "ABSENT", "execution"), *active))

    refused = test(consumption["state"] == "REFUSED", "consumption")
    record("CONSUMER_REFUSED", refused)
    # A selected revision-bound gate must still be usable to compare revisions.
    gate = consumption.get("head") or spec.get("sources", {}).get("consumption", {}).get("options", {}).get("head")
    missing = all_of(test(publication["state"] == "MISSING", "publication"), any_of(finished, refused))
    if gate:
        missing = all_of(missing, test(publication.get("revision") == gate, "publication", "consumption"))
    record("PUBLICATION_MISSING", missing)
    owed = dependency["state"] == "OWED"
    due = clock(dependency["due_at"]) if dependency.get("due_at") else None
    if owed and due is None:
        record("ACTION_OVERDUE", unknown)
    elif owed and due > now:
        record("ACTION_OVERDUE", test(False, "dependency", until=due))
    else:
        record("ACTION_OVERDUE", test(owed, "dependency"))

    triggers = [test(waiting or owed, "dependency")]
    if "consumption" in records:
        triggers.append(refused)
    if "board" in records and terminals:
        triggers.append(disagreement)
    if "publication" in records and (terminals or "consumption" in records):
        triggers.append(missing)
    unowned = test(not dependency.get("owner"), "dependency")
    if gate:
        unowned = any_of(unowned, test(dependency.get("revision") != gate, "dependency", "consumption"))
    record("OWNER_UNKNOWN", all_of(any_of(*triggers), unowned))
    record("STORAGE_HEADROOM", test(records.get("storage", absent)["state"] == "LOW", "storage"))
    record("SLOT_OVERRUN", test(records.get("slot", absent)["state"] == "OVERRUN", "slot"))
    # A single summary axis must not mask a direct failure or select the
    # evidence used by the individual decisions above.
    if finished.value:
        key = next((key for key, state in terminals.items() if key in current and state in failures),
                   finished.evidence[0])
        completion = records[key]
        if result.value and completion["state"] == "COMPLETED":
            completion = {**completion, "state": "RESULT_UNPROVEN"}
        axes["completion"] = completion
    if completion["state"] in failures:
        lifecycle = "FAILED"
    elif finished.value:
        lifecycle = "COMPLETED"
    elif waiting:
        lifecycle = "WAITING"
    elif running:
        lifecycle = "RUNNING"
    elif board["state"] == "QUEUED" and execution["state"] != "ABSENT":
        lifecycle = "QUEUED"
    else:
        lifecycle = UNKNOWN
    return {
        "axes": axes, "board": board, "progress": progress, "lifecycle": lifecycle,
        "records": records, "findings": findings,
        "finding_expires_at": {kind.lower(): iso(deadlines.get(kind, now)) for kind in selected_findings(records)},
    }


def facts(spec, directory, now, replay, validity=300):
    records = {}
    for name, source in spec["sources"].items():
        if name not in SOURCE_NAMES | {"storage", "slot", "cold_moves", "retention"}:
            raise ValueError("unknown work record name")
        records[name] = acquire(source, directory, now, replay)
    return evaluate(spec, records, now, validity)


def check(manifest, configuration, directory, now, replay, *, acquire_sources=True):
    if manifest["schema"] != "project.concerns/v1" or configuration["schema"] != "constellation.work-records/v1":
        raise ValueError("unsupported work-record configuration")
    declared = {row["id"] for row in manifest["concerns"]}
    if (not 0 < len(declared) <= 64 or len(declared) != len(manifest["concerns"])
            or set(configuration["concerns"]) != declared
            or not TOKEN.fullmatch(manifest["project"]) or not TOKEN.fullmatch(configuration["producer"])):
        raise ValueError("invalid project work record declarations")
    validity = configuration.get("valid_for_seconds", 300)
    if type(validity) is not int or not 1 <= validity <= 86400:
        raise ValueError("invalid report lifetime")
    rows = []
    for declaration in manifest["concerns"]:
        if not TOKEN.fullmatch(declaration["id"]):
            raise ValueError("invalid concern identifier")
        spec = configuration["concerns"][declaration["id"]]
        if not spec["sources"]:
            raise ValueError("each work concern requires at least one source")
        configuration_error = None
        for name, source in spec["sources"].items():
            if (source["format"] not in ADAPTERS or not isinstance(source["path"], str)
                    or not source["path"] or not isinstance(source.get("options", {}), dict)):
                raise ValueError(f"invalid source declaration for {name}")
            if name not in SOURCE_NAMES | {"storage", "slot", "cold_moves", "retention"}:
                raise ValueError(f"unknown work record name {name}")
            if ("board" in spec["sources"] and {"completion", "handback"}.intersection(spec["sources"])
                    and name in {"board", "completion", "handback"} and not configuration_error
                    and source.get("source_max_age_seconds", 300) <= spec.get("board_grace_seconds", 900)):
                label = "READY" if source["format"] == "ready-tsv" else name
                configuration_error = (
                    f"invalid configuration: {label} source lifetime must exceed board_grace_seconds "
                    "to leave a positive disagreement window; increase source_max_age_seconds or "
                    "reduce board_grace_seconds"
                )
            if source["format"] in {"mapped-json", "record-json"} and source["options"]["axis"] != name:
                raise ValueError(f"source axis does not match {name}")
        if configuration_error:
            outcome = {"axes": {}, "records": {}, "findings": [
                {"kind": "OBSERVATION_STALE", "evidence": []},
            ], "finding_expires_at": {kind.lower(): iso(now) for kind in selected_findings(spec["sources"])}}
            rows.append({**declaration, "observation": {
                "observation_present": True, "local_state": UNKNOWN, "domain_state": UNKNOWN,
                "observed_at": iso(now), "valid_for_seconds": 0, "reason": configuration_error,
                "facts": outcome,
            }})
            continue
        if not acquire_sources:
            rows.append(declaration)
            continue
        outcome = facts(spec, directory, now, replay, validity)
        findings = outcome["findings"]
        observed = any(item["quality"] == "CURRENT" and item["state"] != UNKNOWN
                       for item in outcome["records"].values())
        expiries = [clock(item["source_expires_at"]) for item in outcome["records"].values()
                    if item.get("source_expires_at")]
        # A clear judgment may change at a due time or grace boundary before its inputs age out.
        expiries.extend(expiry for stamp in outcome["finding_expires_at"].values() if (expiry := clock(stamp)) > now)
        remaining = max(0, min([validity, *(int((expiry - now).total_seconds()) for expiry in expiries)]))
        local = "FINDING" if findings else ("OBSERVED" if observed and remaining else UNKNOWN)
        rows.append({**declaration, "observation": {
            "observation_present": True, "local_state": local, "domain_state": outcome["lifecycle"],
            "observed_at": iso(now), "valid_for_seconds": remaining,
            "reason": ", ".join(dict.fromkeys(item["kind"] for item in findings)) or "selected work record observations",
            "facts": outcome,
        }})
    return {
        "schema": "project.ops.status/v1", "project": manifest["project"], "generated_at": iso(now),
        "manifest": {"schema": "project.concerns/v1", "path": ".ops/concerns.toml"},
        "producer": {"id": configuration["producer"]}, "authority": {"kind": "producer-local"},
        "concerns": rows,
    }


# Rule selection only. The evidence for each decision is determined in evaluate().
FINDING_SOURCES = {
    "BOARD_DISAGREES": ("board", "completion"), "WORK_FAILED": ("completion",), "PROVIDER_FAILURE": ("completion",),
    "RESULT_UNPROVEN": ("completion", "auxiliary"), "CONSUMER_REFUSED": ("consumption",),
    "PUBLICATION_MISSING": ("completion", "publication"), "ACTION_OVERDUE": ("dependency",),
    "OWNER_UNKNOWN": ("dependency",), "IDENTITY_MISMATCH": ("execution",),
    "ABANDONED_SUSPECTED": ("execution", "completion"), "PROGRESS_STALE": ("execution", "progress"),
    "SLOT_OVERRUN": ("slot",), "STORAGE_HEADROOM": ("storage",),
}


def selected_findings(sources):
    names = set(sources)
    if "handback" in names:
        names.add("completion")
    return [kind for kind in FINDINGS if kind == "OBSERVATION_STALE" or names.intersection(FINDING_SOURCES[kind])]


def prometheus(document, now):
    for item in document["concerns"]:
        labels = f'project="{document["project"]}",concern="{item["id"]}"'
        observation = item["observation"]
        output = observation["facts"]
        issues = {row["kind"] for row in output["findings"]}
        yield f"constellation_work_records_timestamp_seconds{{{labels}}} {int(now.timestamp())}"
        fresh_until = clock(observation["observed_at"]) + timedelta(seconds=observation["valid_for_seconds"])
        yield f"constellation_work_records_fresh_until_seconds{{{labels}}} {int(fresh_until.timestamp())}"
        for name, deadline in output["finding_expires_at"].items():
            finding_fresh_until = clock(deadline)
            value = 1 if name.upper() in issues else (0 if finding_fresh_until > now else 3)
            yield f'constellation_work_record_fresh_until_seconds{{{labels},finding="{name}"}} {int(finding_fresh_until.timestamp())}'
            yield f'constellation_work_record_state{{{labels},finding="{name}"}} {value}'
        store = output["records"].get("storage", {})
        for field in ("free_bytes", "used_percent", "free_bytes_per_second", "days_to_full"):
            value = store.get(field)
            if value is not None:
                yield f"constellation_work_record_storage_{field}{{{labels}}} {value}"


def rules(document, configuration):
    settings = configuration["metrics"]
    site, job, instance = (settings[key] for key in ("site", "job", "instance"))
    project = document["project"]
    age = settings.get("stale_seconds", 180)
    interval = settings.get("interval_seconds", 30)
    if (not all(TOKEN.fullmatch(value) for value in (site, job, instance, project))
            or type(age) is not int or age <= 0 or type(interval) is not int or not 1 <= interval <= 3600):
        raise ValueError("invalid metrics selector, freshness limit or rule interval")
    entries = []
    for item in document["concerns"]:
        concern = item["id"]
        select = f'site="{site}",job="{job}",instance="{instance}",project="{project}",concern="{concern}"'
        timestamp = f"constellation_work_records_timestamp_seconds{{{select}}}"
        for finding in selected_findings(configuration["concerns"][concern]["sources"]):
            name = finding.lower()
            state = f'constellation_work_record_state{{{select},finding="{name}"}}'
            fresh_until = f'max without(finding) (constellation_work_record_fresh_until_seconds{{{select},finding="{name}"}})'
            elapsed = f"time() - {timestamp}"
            timely = f"(({elapsed} >= 0) and ({elapsed} < {age}) and (time() < {fresh_until}))"
            fallback = 1 if finding == "OBSERVATION_STALE" else 3
            # Drop scrape labels before applying stable rule labels. The fallback also
            # covers a producer or exporter that has never emitted a sample.
            expression = f"(max({state} and on(site,job,instance,project,concern) {timely}) or vector({fallback})) != 0"
            identity = json.dumps([project, concern, name], separators=(",", ":"))
            rule_id = "work_" + sha256(identity.encode()).hexdigest()[:16]
            if len(rule_id) + len(site) + 1 > 48:
                raise ValueError("site exceeds Attention's stable target limit for work record alerts")
            entries.append({"alert": rule_id, "expr": expression, "labels": {
                "site": site, "attention": "true", "constellation_value_codes": "v1",
                "runbook": settings["runbook"], "severity": "warning",
            }, "annotations": {"summary": f"{project}/{concern} {name.replace('_', ' ')}"}})
    if len({item["alert"] for item in entries}) != len(entries):
        raise ValueError("work record rule names collide after normalizing identifiers")
    return {"groups": [{"name": f"work-records-{project}", "interval": f"{interval}s", "rules": entries}]}


def publish(path, content):
    # A same-directory replacement keeps a concurrent reader on one generation.
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            os.fchmod(stream.fileno(), 0o640)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--manifest", default=Path(".ops/concerns.toml"), type=Path)
    parser.add_argument("--at", help="replay at an offset-bearing timestamp; live process reads are disabled")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--prometheus", action="store_true", help="write textfile exposition to stdout")
    output.add_argument("--rules", action="store_true", help="render vmalert rules to stdout")
    output.add_argument("--report-out", type=Path, help="publish a private Workbench report atomically")
    parser.add_argument("--metrics-out", type=Path, help="publish node_exporter textfile alongside --report-out")
    args = parser.parse_args()
    try:
        try:
            import tomllib
        except ImportError:
            import tomli as tomllib
        now = clock(args.at) if args.at else datetime.now(UTC)
        manifest = tomllib.loads(read(args.manifest, 262144)[0])
        configured = json.loads(read(args.config, 262144)[0])
        document = check(manifest, configured, args.config.absolute().parent, now, bool(args.at),
                         acquire_sources=not args.rules)
        if args.at and (args.prometheus or args.metrics_out or args.report_out):
            raise ValueError("historical replay cannot publish to an active destination")
        if args.metrics_out and (not args.report_out or args.metrics_out.suffix != ".prom"
                                 or args.metrics_out.resolve() == args.report_out.resolve()):
            raise ValueError("use distinct report and .prom paths with --report-out")
        if args.rules:
            print(json.dumps(rules(document, configured), indent=2))
        elif args.prometheus:
            print("\n".join(prometheus(document, now)))
        elif args.report_out:
            report = json.dumps(document, allow_nan=False) + "\n"
            metrics = "\n".join(prometheus(document, now)) + "\n" if args.metrics_out else None
            # Input and output paths are explicit. Refuse an accidental replacement of a source.
            directory = args.config.absolute().parent
            inputs = {args.config.resolve(), args.manifest.resolve()}
            inputs.update((directory / spec["path"]).resolve() for row in configured["concerns"].values()
                          for spec in row["sources"].values())
            if any(path and path.resolve() in inputs for path in (args.report_out, args.metrics_out)):
                raise ValueError("exports cannot replace source records")
            publish(args.report_out, report)
            if args.metrics_out:
                publish(args.metrics_out, metrics)
        else:
            print(json.dumps(document, allow_nan=False))
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(f"constellation-work-records: invalid configuration or output: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
