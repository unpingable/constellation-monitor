//! `--status`: one `project.ops.status/v1` document for the estate
//! collector's `project-ops-status` kind, read from the state directory
//! without the lock and without opening anything for writing: it reads
//! `last-pass.json`, lists `journal.sealed.*` and stats `journal.jsonl`.
//!
//! It answers whether the consumer has recently and successfully checked for
//! work (not whether there was work), whether sealed journal generations
//! still have headroom before operator custody is due, and whether a governed
//! attempt it dispatched still awaits an exact settlement (from `state.json`).

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::report::INPUT_FAILURES;
use crate::store::{
    LastPass, MAX_JOURNAL_BYTES, MAX_SEALED_JOURNALS, STATE_SCHEMA, State, live_journal_bytes,
    read_last_pass, sealed_journal_count, stamp,
};

pub const STATUS_SCHEMA: &str = "project.ops.status/v1";
pub const PROJECT: &str = "constellation-remediation-consumer";
/// A pass older than this is not fresh (the timer polls 10 s after a pass).
pub const PASS_FRESH_SECONDS: u64 = 120;
/// Operator custody is due once this many sealed segments are present.
pub const CUSTODY_DUE_SEGMENTS: usize = 12;
/// Critical once this many are present; the consumer refuses at
/// [`MAX_SEALED_JOURNALS`].
pub const CRITICAL_SEGMENTS: usize = 15;
/// A last pass stamped further than this in the future is not trusted.
const FUTURE_SKEW_MS: u64 = 5_000;

struct Observed {
    state: &'static str,
    reason: String,
    observed_at: String,
    facts: Value,
}

fn concern(id: &str, slug: &str, description: &str, observed: Observed) -> Value {
    json!({
        "id": id,
        "question": format!("remediation.consumer.question.{slug}/v1"),
        "profile": format!("remediation.consumer.profile.{slug}/v1"),
        "required": true,
        "description": description,
        "observation": {
            "observation_present": true,
            "local_state": observed.state,
            "domain_state": null,
            "observed_at": observed.observed_at,
            "valid_for_seconds": PASS_FRESH_SECONDS,
            "reason": observed.reason,
            "facts": observed.facts,
        },
    })
}

fn pass_fresh(last: &Result<LastPass, String>, now_ms: u64, generated: &str) -> Observed {
    let (state, reason, facts) = match last {
        Err(error) => (
            "ABSENT",
            format!("no readable last pass: {error}"),
            json!({}),
        ),
        Ok(last) if last.at_unix_ms > now_ms.saturating_add(FUTURE_SKEW_MS) => (
            "ABSENT",
            format!("last pass at {} is in the future", last.at),
            json!({"last_pass_at": last.at}),
        ),
        Ok(last) => {
            let age = now_ms.saturating_sub(last.at_unix_ms) / 1000;
            let fresh = age <= PASS_FRESH_SECONDS;
            (
                if fresh { "PRESENT" } else { "ABSENT" },
                format!(
                    "last pass {age} s ago ({}); fresh within {PASS_FRESH_SECONDS} s",
                    last.result
                ),
                json!({"last_pass_at": last.at, "age_seconds": age}),
            )
        }
    };
    Observed {
        state,
        reason,
        observed_at: generated.to_owned(),
        facts,
    }
}

fn pass_succeeding(last: &Result<LastPass, String>, generated: &str) -> Observed {
    match last {
        Err(error) => Observed {
            state: "ABSENT",
            reason: format!("no readable last pass: {error}"),
            observed_at: generated.to_owned(),
            facts: json!({}),
        },
        Ok(last) => {
            let judged = last.result != "fault";
            Observed {
                state: if judged { "PRESENT" } else { "ABSENT" },
                reason: if let (true, Some(reason)) = (judged, &last.repeat_reason) {
                    format!(
                        "last pass judged: {} ({reason}, {} passes since {})",
                        last.result,
                        last.repeat_count,
                        last.repeat_since.as_deref().unwrap_or("?")
                    )
                } else if judged {
                    format!("last pass judged: {}", last.result)
                } else {
                    format!(
                        "last pass failed on its own state: {}",
                        last.error.as_deref().unwrap_or("no error recorded")
                    )
                },
                observed_at: last.at.clone(),
                facts: json!({
                    "result": last.result,
                    "abstain_reason": last.abstain_reason,
                    "idle": last.idle,
                    "repeat_reason": last.repeat_reason,
                    "repeat_count": last.repeat_count,
                }),
            }
        }
    }
}

fn inputs_ok(last: &Result<LastPass, String>, generated: &str) -> Observed {
    let (state, reason, observed_at, facts) = match last {
        Err(error) => (
            "ABSENT",
            format!("no readable last pass: {error}"),
            generated.to_owned(),
            json!({}),
        ),
        Ok(last) if last.result == "fault" => (
            "UNKNOWN",
            "last pass failed on its own state before judging its inputs".to_owned(),
            last.at.clone(),
            json!({"result": last.result}),
        ),
        Ok(last) => {
            let failing = last
                .abstain_reason
                .as_deref()
                .filter(|reason| last.result == "abstained" && INPUT_FAILURES.contains(reason));
            let (state, reason) = match (failing, last.phase.as_deref()) {
                (Some(failure), _) => (
                    "ABSENT",
                    format!(
                        "inputs not read: {failure}{}",
                        last.repeat_since
                            .as_deref()
                            .map_or_else(String::new, |since| format!(
                                " since {since} ({} passes)",
                                last.repeat_count
                            ))
                    ),
                ),
                (None, Some("considered")) => (
                    "PRESENT",
                    "last pass read its report and NQ inputs".to_owned(),
                ),
                (None, Some(phase)) => (
                    "NOT_APPLICABLE",
                    format!("last pass did not read the report (phase {phase})"),
                ),
                (None, None) => ("NOT_APPLICABLE", "last pass recorded no phase".to_owned()),
            };
            (
                state,
                reason,
                last.at.clone(),
                json!({
                    "phase": last.phase,
                    "abstain_reason": last.abstain_reason,
                    "repeat_reason": last.repeat_reason,
                    "repeat_count": last.repeat_count,
                    "repeat_since": last.repeat_since,
                }),
            )
        }
    };
    Observed {
        state,
        reason,
        observed_at,
        facts,
    }
}

/// A dispatched attempt is unsettled until the consumer holds Docket's exact
/// settlement for it. A pass that judged `indeterminate` is still a judged
/// pass, so `pass-succeeding` cannot carry this; operators need it separately.
fn attempt_settled(dir: &Path, generated: &str, condition: Option<&str>) -> Observed {
    let path = dir.join("state.json");
    let state = match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // An empty directory has no evidence of prior use.
            // Even a damaged last pass or a lone journal is evidence of use.
            match std::fs::read_dir(dir) {
                Err(error) => Err(format!("read state directory: {error}")),
                Ok(mut entries) => {
                    if entries.next().is_none() {
                        Ok(None)
                    } else {
                        Err("state.json missing from initialized store".to_owned())
                    }
                }
            }
        }
        Err(error) => Err(format!("stat state.json: {error}")),
        Ok(info) if !info.is_file() => Err("state.json is not a regular file".to_owned()),
        Ok(_) => std::fs::read(&path)
            .map_err(|error| format!("read state.json: {error}"))
            .and_then(|bytes| {
                serde_json::from_slice::<State>(&bytes)
                    .map_err(|error| format!("state.json: {error}"))
            })
            .and_then(|state| {
                if state.schema == STATE_SCHEMA {
                    Ok(Some(state))
                } else {
                    Err(format!("state.json schema is not {STATE_SCHEMA}"))
                }
            }),
    };
    let (state, reason, facts) = match state {
        Err(error) => ("UNKNOWN", error, json!({})),
        Ok(state) => match state.as_ref().map(|s| (s.active.as_ref(), s.closed.last())) {
            Some((Some(episode), _)) if condition.is_some_and(|id| id != episode.condition_id) => (
                "UNKNOWN",
                "active episode differs from enrollment".to_owned(),
                json!({}),
            ),
            Some((Some(episode), _))
                if episode.dispatch_started && episode.settlement.is_none() =>
            {
                (
                    "ABSENT",
                    format!(
                        "dispatched attempt {} has no exact settlement (phase {}); its outcome is unknown until reconciled",
                        episode.attempt.as_deref().unwrap_or("not yet recorded"),
                        episode.phase
                    ),
                    json!({
                        "episode": episode.episode,
                        "campaign": episode.campaign,
                        "issuance": episode.issuance,
                        "attempt": episode.attempt,
                        "phase": episode.phase,
                        "window_until": episode.window_until,
                    }),
                )
            }
            Some((None, Some(episode)))
                if episode.outcome.as_deref() == Some("archived_indeterminate")
                    && condition.is_none_or(|id| id == episode.condition_id) =>
            {
                (
                    "PRESENT",
                    "operator archived the indeterminate attempt without settlement".to_owned(),
                    json!({"archived_indeterminate": {
                        "campaign": episode.campaign, "attempt": episode.attempt,
                        "closed_at_unix_ms": episode.closed_at_unix_ms,
                    }}),
                )
            }
            _ => (
                "PRESENT",
                "no dispatched attempt awaits settlement".to_owned(),
                json!({}),
            ),
        },
    };
    Observed {
        state,
        reason,
        observed_at: generated.to_owned(),
        facts,
    }
}

const ATTEMPT_SETTLED: &str = "remediation.consumer.attempt-settled";

fn publication_enabled(config: &crate::Config) -> bool {
    let packaged = Path::new("/var/lib/constellation-remediation/consumer");
    config
        .consumer
        .publish_attempt_status
        .unwrap_or(config.consumer.state_dir == packaged)
}

fn attempt_path(dir: &Path) -> Option<PathBuf> {
    let mut name = dir.file_name()?.to_owned();
    name.push(".status.json");
    Some(dir.with_file_name(name))
}

fn write_attempt(
    path: &Path,
    config: &crate::Config,
    state: &str,
    observed_at: &str,
    facts: Value,
) -> Result<(), String> {
    // Parser errors may quote private state. Keep diagnostics in --status.
    let mut report = json!({
        "schema": "constellation.remediation-consumer.attempt-status/v1",
        "site": config.enrollment.site,
        "id": ATTEMPT_SETTLED,
        "observation": {
            "observation_present": true,
            "local_state": state,
            "observed_at": observed_at,
            "valid_for_seconds": PASS_FRESH_SECONDS,
            "facts": facts,
        },
    });
    // The site treats PRESENT with pending-attempt facts as contradictory.
    // Keep the historical disposition separate from the pending facts.
    if let Some(archived) = facts.get("archived_indeterminate") {
        report["observation"]["facts"] = json!({});
        report["observation"]["archived_indeterminate"] = archived.clone();
    }
    crate::store::replace_atomic(path, report.to_string().as_bytes(), true)
}

/// Under the pass lock, retire any prior clear before saving the dispatch
/// fence. The attempt ID will only be known after AG accepts dispatch.
pub(crate) fn publish_dispatch_pending(
    config: &crate::Config,
    episode: &crate::store::Episode,
    now_ms: u64,
) -> Result<(), String> {
    let path = attempt_path(&config.consumer.state_dir)
        .ok_or("cannot determine dispatch pending status path")?;
    if !publication_enabled(config) {
        // The site still reads a leftover publication. An opted-out store
        // has no authority to replace or remove that sibling.
        return match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("cannot check {}: {e}", path.display())),
            Ok(_) => Err(format!(
                "publication disabled but {} remains",
                path.display()
            )),
        };
    }
    if episode.condition_id != config.condition_id() {
        return Err("cannot publish dispatch pending for another enrollment".into());
    }
    let facts = json!({
        "episode": episode.episode,
        "campaign": episode.campaign,
        "issuance": episode.issuance,
        "phase": "dispatch_pending",
        "window_until": episode.window_until,
    });
    if let Err(error) = write_attempt(&path, config, "ABSENT", &stamp(now_ms), facts) {
        // Even when replacement fails (e.g. out of space), try to leave
        // UNKNOWN. Removal never authorizes dispatch after a failed write.
        let fault = format!("cannot publish dispatch pending: {error}");
        match std::fs::remove_file(&path) {
            Ok(()) => {
                let parent = path.parent().ok_or_else(|| format!("{fault}; no parent"))?;
                crate::store::sync_dir(parent)
                    .map_err(|e| format!("{fault}; cannot sync removal: {e}"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{fault}; cannot remove previous status: {e}")),
        }
        return Err(fault);
    }
    Ok(())
}

/// After the fence, projection failures must never interrupt recovery.
pub(crate) fn publish_attempt(config: &crate::Config, now_ms: u64, pending_failed: bool) {
    if !publication_enabled(config) {
        return;
    }
    let Some(path) = attempt_path(&config.consumer.state_dir) else {
        return;
    };
    let at = stamp(now_ms);
    let (state, facts) = if pending_failed {
        ("UNKNOWN", json!({}))
    } else {
        let obs = attempt_settled(
            &config.consumer.state_dir,
            &at,
            Some(&config.condition_id()),
        );
        (obs.state, obs.facts)
    };
    if let Err(error) = write_attempt(&path, config, state, &at, facts) {
        eprintln!("cannot publish attempt status: {error}");
    }
}

fn generations(sealed: Option<usize>, bound: usize, generated: &str) -> Observed {
    let facts = json!({
        "sealed_segments": sealed,
        "threshold": bound,
        "max_sealed_journals": MAX_SEALED_JOURNALS,
    });
    let (state, reason) = match sealed {
        None => ("UNKNOWN", "state directory unreadable".to_owned()),
        Some(count) if count < bound => (
            "PRESENT",
            format!("{count} sealed segments present, below {bound}"),
        ),
        Some(count) => (
            "ABSENT",
            format!(
                "{count} sealed segments present (threshold {bound}, refusal at {MAX_SEALED_JOURNALS}); operator custody due"
            ),
        ),
    };
    Observed {
        state,
        reason,
        observed_at: generated.to_owned(),
        facts,
    }
}

/// The status document for the consumer state directory `dir` at `now_ms`.
#[must_use]
pub fn document(dir: &Path, now_ms: u64, version: &str) -> Value {
    let generated = stamp(now_ms);
    let last = read_last_pass(dir);
    let sealed = sealed_journal_count(dir);
    let journal_bytes = live_journal_bytes(dir);
    let concerns = vec![
        concern(
            "remediation.consumer.pass-fresh",
            "pass-fresh",
            "The consumer completed a pass that held its lock within the last 120 seconds.",
            pass_fresh(&last, now_ms, &generated),
        ),
        concern(
            "remediation.consumer.pass-succeeding",
            "pass-succeeding",
            "The consumer's last pass reached a judged result rather than failing on its own state.",
            pass_succeeding(&last, &generated),
        ),
        concern(
            "remediation.journal.generations-headroom",
            "generations-headroom",
            "Fewer than 12 sealed journal segments are present; at 12 operator custody is due.",
            generations(sealed, CUSTODY_DUE_SEGMENTS, &generated),
        ),
        concern(
            "remediation.journal.generations-critical",
            "generations-critical",
            "Fewer than 15 sealed journal segments are present; the consumer refuses at 16.",
            generations(sealed, CRITICAL_SEGMENTS, &generated),
        ),
        concern(
            "remediation.consumer.inputs-ok",
            "inputs-ok",
            "The consumer's last pass read a fresh, well-formed report whose NQ inputs were ok.",
            inputs_ok(&last, &generated),
        ),
        concern(
            ATTEMPT_SETTLED,
            "attempt-settled",
            "No active dispatched attempt awaits settlement. An archived attempt can remain indeterminate.",
            attempt_settled(dir, &generated, None),
        ),
    ];
    let last_pass = last.as_ref().ok();
    json!({
        "schema": STATUS_SCHEMA,
        "project": PROJECT,
        "generated_at": generated,
        "manifest": {"schema": "project.concerns/v1", "path": ".ops/concerns.toml"},
        "producer": {"id": format!("{PROJECT}.status"), "version": version},
        "authority": {"read_only": true, "lock_taken": false},
        "extensions": {
            "constellation.remediation-consumer": {
                "state_dir": dir,
                "last_pass_error": last.as_ref().err(),
                "last_pass_at": last_pass.map(|l| &l.at),
                "last_result": last_pass.map(|l| &l.result),
                "idle": last_pass.map(|l| l.idle),
                "consecutive_idle_passes": last_pass.map(|l| l.consecutive_idle_passes),
                "idle_since": last_pass.and_then(|l| l.idle_since.as_ref()),
                "repeat_reason": last_pass.and_then(|l| l.repeat_reason.as_ref()),
                "repeat_count": last_pass.map(|l| l.repeat_count),
                "repeat_since": last_pass.and_then(|l| l.repeat_since.as_ref()),
                "repeat_detail": last_pass.and_then(|l| l.repeat_detail.as_ref()),
                "sealed_segments": sealed,
                "journal_bytes": journal_bytes,
                "journal_max_bytes": MAX_JOURNAL_BYTES,
                "max_sealed_journals": MAX_SEALED_JOURNALS,
                "custody_due_segments": CUSTODY_DUE_SEGMENTS,
                "critical_segments": CRITICAL_SEGMENTS,
                "pass_fresh_seconds": PASS_FRESH_SECONDS,
            },
        },
        "concerns": concerns,
    })
}
