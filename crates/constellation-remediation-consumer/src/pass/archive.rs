//! Campaign retirement is a filesystem operation. It never changes the AG
//! program counter, Docket's record, or the executor's retained evidence.

use super::*;
use crate::store::sync_dir;
use std::os::unix::fs::DirBuilderExt as _;

const ARCHIVED: &str = "archived_indeterminate";

fn io(error: std::io::Error) -> String {
    error.to_string()
}

// The AG status/inspection process has closed SQLite. A remaining WAL or
// rollback journal could carry part of the campaign or mean another writer
// is active. Never split one during retirement. Only move AG's own sidecars,
// and rename the checkpointed campaign last.
fn require_checkpoint(database: &Path) -> Result<(), String> {
    let parent = database.parent().ok_or("no database directory")?;
    let name = database
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid database name")?;
    for base in [name.to_owned(), format!("{name}.intervention-receipts")] {
        for suffix in ["-wal", "-shm", "-journal"] {
            if parent
                .join(format!("{base}{suffix}"))
                .try_exists()
                .map_err(io)?
            {
                return Err("campaign database busy or not checkpointed".into());
            }
        }
    }
    Ok(())
}

pub(super) fn move_campaign(database: &Path, target: &Path) -> Result<Vec<String>, String> {
    let parent = database.parent().ok_or("no database directory")?;
    let name = database
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid database name")?;
    require_checkpoint(database)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(target)
        .map_err(io)?;
    sync_dir(target.parent().ok_or("no archive parent")?)?;
    let mut files = Vec::new();
    for suffix in [
        ".intervention-receipts",
        ".intervention-submissions.lock",
        "",
    ] {
        let file = format!("{name}{suffix}");
        let source = parent.join(&file);
        if !suffix.is_empty() && !source.try_exists().map_err(io)? {
            continue;
        }
        let dest = target.join(&file);
        if dest.try_exists().map_err(io)? {
            return Err(format!("refusing to overwrite {}", dest.display()));
        }
        fs::rename(source, dest).map_err(io)?;
        files.push(file);
    }
    sync_dir(target)?;
    sync_dir(parent)?;
    Ok(files)
}

/// Administrative close under the normal pass lock. The CLI requires root.
/// Repeating the same request can finish an interrupted archive, even after
/// the database rename but before state.json was committed.
pub fn archive_indeterminate(
    config: &Config,
    campaign: &str,
    attempt: &str,
    reason: &str,
    observed_unit_state: &str,
    now: u64,
) -> Result<Value, String> {
    if !is_digest(campaign)
        || !is_digest(attempt)
        || [reason, observed_unit_state]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 4096)
    {
        return Err(
            "require campaign and attempt digests, reason and observed unit state (1..4096 bytes)"
                .into(),
        );
    }
    let mut store =
        Store::open(&config.consumer.state_dir, random_hex(8)?).map_err(|e| match e {
            OpenError::Busy => "consumer busy".to_owned(),
            OpenError::Failed(error) | OpenError::Refused { error, .. } => error,
        })?;
    let mut state = store.load()?;
    let active = state.active.as_ref().ok_or("no active attempt")?;
    if active.condition_id != config.condition_id()
        || active.campaign != campaign
        || active.attempt.as_deref() != Some(attempt)
        || active.phase != "reconciliation_required"
        || !active.dispatch_started
        || active.settlement.is_some()
        || active.settled_at_unix_ms.is_some()
        || active.outcome.is_some()
        || active.closed_at_unix_ms.is_some()
    {
        return Err("not the enrolled indeterminate campaign and attempt".into());
    }
    let external = External { config };
    let plan = config
        .ag
        .plans
        .iter()
        .find(|p| p.path == active.plan && p.prestate == active.prestate)
        .ok_or("attempt plan is no longer enrolled")?;
    let chosen =
        Pass::verify_plan(&external, plan).map_err(|(why, detail)| format!("{why}: {detail}"))?;
    if (chosen.work, chosen.scope, chosen.subject)
        != (
            active.work.clone(),
            active.scope.clone(),
            active.subject.clone(),
        )
    {
        return Err("enrolled plan differs from active attempt".into());
    }
    let database = &config.ag.database;
    let parent = database.parent().ok_or("no campaign parent")?;
    let target = parent.join("archive").join(campaign);
    let archived_db = target.join(database.file_name().ok_or("no database name")?);
    let moved = archived_db.try_exists().map_err(io)?;
    if database.try_exists().map_err(io)? == moved {
        return Err("expected exactly one live or archived campaign".into());
    }
    let source = if moved { &archived_db } else { database };
    let inspection = external
        .inspect_indeterminate(source, &active.plan)
        .map_err(|failure| failure.summary())?;
    let current = &inspection["current"];
    let executor = &inspection["executor"];
    if program_counter(current).as_deref() != Some("reconciliation_required")
        || !matches_reconciliation(active, "reconciliation_required", current)
        || executor["attempt"] != attempt
        || executor["outcome"] != "indeterminate"
        || !executor["receipt"].as_str().is_some_and(is_digest)
    {
        return Err("AG did not confirm this indeterminate attempt".into());
    }

    require_checkpoint(source)?;
    let disposition = target.join("disposition.json");
    let mut evidence = json!({
        "outcome": ARCHIVED, "operator_uid": rustix::process::geteuid().as_raw(),
        "at_unix_ms": now, "unit": config.enrollment.unit, "episode": active,
        "reason": reason, "observed_unit_state": observed_unit_state, "inspection": inspection,
    });
    if disposition.try_exists().map_err(io)? {
        let prior: Value = serde_json::from_slice(&fs::read(&disposition).map_err(io)?)
            .map_err(|e| e.to_string())?;
        evidence["at_unix_ms"] = json!(
            prior["at_unix_ms"]
                .as_u64()
                .ok_or("missing disposition time")?
        );
        if prior != evidence {
            return Err("archive differs from original evidence or attestation".into());
        }
    } else {
        if moved {
            return Err("missing disposition for archived campaign".into());
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&target)
            .map_err(io)?;
        write_atomic(&disposition, evidence.to_string().as_bytes())?;
    }
    if !moved {
        move_campaign(database, &target)?;
    }
    let detail =
        json!({"archive": target, "outcome": ARCHIVED, "attempt": attempt, "campaign": campaign});
    store.event(now, "campaign_archived", Some(active), detail.clone())?;
    store.event(
        now,
        "episode_closed",
        Some(active),
        json!({
            "outcome": ARCHIVED, "detail": detail, "record": active,
        }),
    )?;
    state.close(ARCHIVED, now);
    store.save(&state)?;
    publish_attempt(config, now, false);
    Ok(detail)
}
