//! Campaign retirement is a filesystem operation. It never changes the AG
//! program counter, Docket's record, or the executor's retained evidence.

use super::*;
use crate::store::sync_dir;
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::DirBuilderExt as _;

const ARCHIVED: &str = "archived_indeterminate";

fn io(error: std::io::Error) -> String {
    error.to_string()
}

// For ordinary retirement only, the AG status process has closed SQLite. A remaining WAL or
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

fn present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        metadata => metadata.map(|_| true).map_err(io),
    }
}

// AG's disposition names each campaign file it retired with its SHA-256.
// Require the main database and every named sidecar in the archive at that
// digest, nothing left behind, and no unnamed sidecar in either place.
fn verify_archived_files(database: &Path, target: &Path, files: &Value) -> Result<(), String> {
    let parent = database.parent().ok_or("no database directory")?;
    let name = database
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid database name")?;
    let refuse = |file: &str| format!("AG did not retire campaign file {file} as recorded");
    let names = [
        name.to_owned(),
        format!("{name}.intervention-receipts"),
        format!("{name}.intervention-submissions.lock"),
    ];
    let files = files.as_object().ok_or_else(|| refuse("inventory"))?;
    if !files.contains_key(name) || files.keys().any(|file| !names.contains(file)) {
        return Err(refuse("inventory"));
    }
    for file in &names {
        let archived = target.join(file);
        if present(&parent.join(file))? {
            return Err(refuse(file));
        }
        let Some(recorded) = files.get(file) else {
            if present(&archived)? {
                return Err(refuse(file));
            }
            continue;
        };
        if !present(&archived)? || !fs::symlink_metadata(&archived).map_err(io)?.is_file() {
            return Err(refuse(file));
        }
        let mut hash = Sha256::new();
        std::io::copy(&mut fs::File::open(&archived).map_err(io)?, &mut hash).map_err(io)?;
        if recorded.as_str() != Some(format!("sha256:{:x}", hash.finalize()).as_str()) {
            return Err(refuse(file));
        }
    }
    Ok(())
}

// The first Docket evidence may describe transport loss. Bind the two
// records by custody and verify the receipt against its own digest.
fn confirms_unknowns(active: &Episode, inspection: &Value) -> bool {
    let current = &inspection["current"];
    let pending = &current["state"]["reconciliation_required"];
    let custody = &pending["dispatch"]["custody"];
    let first = &pending["indeterminate"];
    let executor = &inspection["executor"];
    let receipt = &inspection["executor_receipt"];
    program_counter(current).as_deref() == Some("reconciliation_required")
        && matches_reconciliation(active, "reconciliation_required", current)
        && first["issuance"] == custody["issuance"]
        && first["attempt"] == custody["attempt"]
        && first["evidence"].as_str().is_some_and(is_digest)
        && first["reconciliation"].as_str().is_some_and(is_digest)
        && custody["executor_marker"].as_str().is_some_and(is_digest)
        && executor["marker"] == custody["executor_marker"]
        && executor["attempt"] == custody["attempt"]
        && executor["outcome"] == "indeterminate"
        && receipt["attempt"] == executor["attempt"]
        && receipt["executor_marker"] == executor["marker"]
        && receipt["work"] == active.work
        && receipt["outcome"]["status"] == "indeterminate"
        && executor["receipt"] == format!("sha256:{:x}", Sha256::digest(jcs(receipt)))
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
    let request = json!({
        "campaign":campaign,"occurrence":active.occurrence,"issuance":active.issuance,
        "attempt":attempt,"work":active.work,"reason":reason,"observed_unit_state":observed_unit_state,
    });
    let response = external
        .archive_indeterminate(&active.plan, &request)
        .map_err(|failure| failure.summary())?;
    let ag = &response["evidence"];
    let recorded: Value =
        serde_json::from_slice(&fs::read(target.join("ag-disposition.json")).map_err(io)?)
            .map_err(|e| e.to_string())?;
    if response["outcome"] != ARCHIVED
        || ag != &recorded
        || ag["archive"] != json!(target)
        || ag["request"] != request
        || ag["operator_uid"] != rustix::process::geteuid().as_raw()
        || !ag["at_unix_ms"].is_u64()
        || database.try_exists().map_err(io)?
        || !archived_db.is_file()
    {
        return Err("AG did not archive this exact campaign and attestation".into());
    }
    verify_archived_files(database, &target, &ag["files"])?;
    let inspection = &ag["inspection"];
    if !confirms_unknowns(active, inspection) {
        return Err("AG did not confirm this indeterminate attempt".into());
    }

    let disposition = target.join("disposition.json");
    let mut evidence = json!({
        "outcome": ARCHIVED, "operator_uid": rustix::process::geteuid().as_raw(),
        "at_unix_ms": now, "unit": config.enrollment.unit, "episode": active,
        "reason": reason, "observed_unit_state": observed_unit_state, "inspection": inspection,
    });
    let resuming = disposition.try_exists().map_err(io)?;
    if resuming {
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
        write_atomic(&disposition, evidence.to_string().as_bytes())?;
    }
    let detail =
        json!({"archive": target, "outcome": ARCHIVED, "attempt": attempt, "campaign": campaign});
    for (name, event) in [
        ("campaign_archived", detail.clone()),
        (
            "episode_closed",
            json!({
                "outcome": ARCHIVED, "detail": detail, "record": active,
            }),
        ),
    ] {
        if !resuming || !store.has_archive_event(active, name, &event)? {
            store.event(now, name, Some(active), event)?;
        }
    }
    state.close(ARCHIVED, now);
    store.save(&state)?;
    publish_attempt(config, now, false);
    Ok(detail)
}
