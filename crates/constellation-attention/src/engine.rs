//! One evaluation pass: read inputs, reconcile conditions with state, emit
//! intents through NQ, write the report.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};

use crate::condition::ConditionKey;
use crate::config::{Config, EffectiveRule};
use crate::delivery::{self, Retry};
use crate::digest::{LONG_OPEN_SECONDS, PersistentIncident};
use crate::inputs::{
    self, ADMISSION_KINDS, Context, INPUT_CAUSES, InputReport, InputStatus, Observation, Observed,
    REJECTED_CAUSE,
};
use crate::intent::{self, Action, INTENT_V1, INTENT_V2, IntentInput, ResolveReason};
use crate::nq;
use crate::registry::{
    Class, NOTICE_RETRY_SECONDS, REGISTRY_VERSION, RESOLVE_CONFIRM_SECONDS, ResponseClass,
    UNKNOWN_GAP_SECONDS,
};
use crate::remediation::{self, PageDecision};
use crate::state::{ConditionState, LastIntent, State};
use crate::util::{format_seconds, read_bounded, truncate, write_atomic};

pub const REPORT_SCHEMA: &str = "constellation.attention_report.v1";
const INPUT_UNAVAILABLE: &str = "evaluator-input-unavailable";
const DEPENDENCY_NOTICE_RULES: [&str; 2] =
    ["service-not-doing-its-job", "service-endpoint-unavailable"];

pub struct PassOptions {
    pub dry_run: bool,
    /// Unix seconds and milliseconds of "now".
    pub now: i64,
    pub now_ms: i64,
}

pub struct PassResult {
    pub report: Value,
    /// 0 for a clean pass, 3 for missing inputs, input faults or delivery faults.
    pub exit_code: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    /// `nq notification submit` of a new intent file.
    Submit,
    /// `nq notification submit` of an already written file (idempotent: NQ
    /// returns the existing record if it retained this exact event).
    SubmitAgain,
    /// `nq notification resubmit` of the newest retained v2 record.
    Resubmit,
    /// The same bytes of a trigger NQ never retained, submitted before the
    /// resolve that replaced it.
    SubmitBeforeResolve,
}

struct Planned {
    condition_id: String,
    role: String,
    action: Action,
    operation: Operation,
}

#[derive(Serialize)]
struct IntentReport {
    condition_id: String,
    route_role: String,
    route: String,
    schema: String,
    action: String,
    operation: Operation,
    stable_event_id: String,
    transition_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_of: Option<String>,
    intent_file: String,
    outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    notification_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn rule_for<'a>(rules: &'a [EffectiveRule], id: &str) -> Option<&'a EffectiveRule> {
    rules.iter().find(|rule| rule.rule.id == id)
}

/// Lifecycle step for one condition. Returns the transition decided now.
pub fn step(
    condition: &mut ConditionState,
    observation: Observation,
    persistence_seconds: i64,
    now: i64,
) -> Option<Action> {
    // Time spent unknown never counts toward an interval, and never erases
    // the observed part of it either: a run of unknown observations longer
    // than one pass interval moves the interval's start forward by the run's
    // length. A condition that is present whenever it can be observed still
    // reaches its bound, on present observations only.
    let shift = condition
        .unknown_since
        .map(|since| now - since)
        .filter(|run| *run > UNKNOWN_GAP_SECONDS);
    if observation != Observation::Unknown {
        condition.unknown_since = None;
    }
    match observation {
        Observation::Present => {
            if let (Some(run), false) = (shift, condition.active)
                && let Some(first_seen) = condition.first_seen.as_mut()
            {
                *first_seen = (*first_seen + run).min(now);
            }
            let first_seen = *condition.first_seen.get_or_insert(now);
            condition.last_seen = Some(now);
            condition.clear_since = None;
            if !condition.active
                && (persistence_seconds == 0 || now - first_seen > persistence_seconds)
            {
                condition.active = true;
                condition.transition_at = Some(now);
                return Some(Action::Trigger);
            }
        }
        Observation::Clear => {
            if condition.active {
                if let (Some(run), Some(since)) = (shift, condition.clear_since.as_mut()) {
                    *since = (*since + run).min(now);
                }
                let since = *condition.clear_since.get_or_insert(now);
                if now - since >= RESOLVE_CONFIRM_SECONDS {
                    condition.active = false;
                    condition.first_seen = None;
                    condition.clear_since = None;
                    condition.transition_at = Some(now);
                    return Some(Action::Resolve);
                }
            } else {
                // Presence below the bound must be continuous; a clear pass restarts it.
                condition.first_seen = None;
                condition.clear_since = None;
            }
        }
        Observation::Unknown => {
            // Hold everything; remember when the unknown run began if an
            // interval is open.
            let open = if condition.active {
                condition.clear_since.is_some()
            } else {
                condition.first_seen.is_some()
            };
            if open {
                condition.unknown_since.get_or_insert(now);
            }
        }
        Observation::Removed => {
            condition.unknown_since = None;
            condition.first_seen = None;
            condition.clear_since = None;
            if condition.active {
                condition.active = false;
                condition.transition_at = Some(now);
                return Some(Action::Resolve);
            }
        }
    }
    None
}

/// Count definite short recoveries before step clears the service's first_seen.
/// The ordinary lifecycle owns notification, suspension and confirmed resolution.
fn observe_flaps(
    config: &Config,
    rules: &[EffectiveRule],
    state: &mut State,
    observed: &mut BTreeMap<String, Observed>,
    now: i64,
) {
    const LIMIT: usize = 3;
    const WINDOW: i64 = 600;
    const RULE: &str = "service-flapping";
    let enabled = rule_for(rules, RULE).is_some_and(|r| r.enabled);
    for condition in state.conditions.values_mut() {
        condition.short_recoveries.retain(|at| {
            enabled && config.inputs.nq_status.is_some() && now.saturating_sub(*at) < WINDOW
        });
    }
    if !enabled {
        return;
    }
    let mut flaps = Vec::new();
    for (id, source) in observed
        .iter()
        .filter(|(_, item)| item.rule == "service-down")
    {
        let mut key = source.key.clone();
        key.rule = RULE.into();
        let suspended = config
            .suspensions
            .iter()
            .any(|s| s.covers(&source.key) || s.covers(&key));
        let tracked = state.conditions.contains_key(&key.id());
        let times = if let Some(condition) = state.conditions.get_mut(id) {
            let times = &mut condition.short_recoveries;
            if !suspended
                && source.observation == Observation::Clear
                && !condition.active
                && condition
                    .first_seen
                    .is_some_and(|start| now.saturating_sub(start) < WINDOW)
            {
                times.push(now);
                if times.len() > LIMIT {
                    times.remove(0);
                }
            }
            times.as_slice()
        } else {
            &[]
        };
        if times.is_empty() && !tracked {
            continue;
        }
        let observation = if suspended || source.observation == Observation::Unknown {
            Observation::Unknown
        } else if times.len() >= LIMIT {
            Observation::Present
        } else {
            Observation::Clear
        };
        flaps.push(Observed {
            key,
            rule: RULE,
            input_label: source.input_label.clone(),
            observation,
            reference: json!({"short_recoveries": times, "window_seconds": WINDOW}),
            note: format!(
                "{} recent short recoveries (count capped at {LIMIT})",
                times.len()
            ),
        });
    }
    for flap in flaps {
        observed.insert(flap.key.id(), flap);
    }
}

/// Whether a retained intent still needs work, ignoring the resend interval.
/// Returns the operation and whether it waits for the interval.
fn follow_up(
    last: &LastIntent,
    condition: &ConditionState,
    config: &Config,
) -> Option<(Operation, bool)> {
    let relevant = match Action::parse(&last.action) {
        Some(Action::Trigger) => condition.active,
        Some(Action::Resolve) => !condition.active,
        None => false,
    };
    if !relevant {
        return None;
    }
    match (last.outcome.as_str(), &last.notification_id) {
        // A saved plan interrupted before the command result is distinct
        // from an actual unknown answer or timeout, even without an NQ id.
        ("unknown", None) if last.awaiting_result => Some((Operation::SubmitAgain, false)),
        ("command_error", None) => Some((Operation::SubmitAgain, false)),
        ("accepted", _) => None,
        // A deliberate refusal (no network) is final until network is enabled.
        (_, Some(_)) if !config.routes.delivers(&last.schema) => None,
        // Retained pending/unknown attempts belong to NQ reconciliation.
        // Even PagerDuty deduplication cannot justify a fresh dispatch.
        ("failed" | "refused", Some(_)) if last.schema == INTENT_V2 => {
            Some((Operation::Resubmit, true))
        }
        // Slack/Discord/local inbox: a new event only after a definite
        // non-delivery, never over an uncertain attempt.
        ("failed" | "refused", Some(_)) => Some((Operation::Submit, true)),
        _ => None,
    }
}

/// Only independent, currently reportable upstream notices can stand in for
/// a dependent's first notification. A fresh trigger goes through the normal
/// planner, and a previously attempted trigger needs confirmed acceptance.
fn dependency_sources<'a>(
    config: &Config,
    rules: &[EffectiveRule],
    observed: &BTreeMap<String, Observed>,
    state: &State,
    dependencies: &'a inputs::EstateDependencies,
    now: i64,
) -> BTreeSet<&'a str> {
    let mut sources = BTreeSet::new();
    if !config.routes.delivers(INTENT_V1) {
        return sources;
    }
    for parent in dependencies
        .down
        .values()
        .flatten()
        .collect::<BTreeSet<_>>()
    {
        // A direct child of another observed failure cannot act as a root.
        // This also ensures a cycle cannot mute all of its own alerts.
        if dependencies.down.contains_key(parent)
            || config
                .inputs
                .estate
                .as_ref()
                .is_some_and(|input| input.retired_services.contains(parent))
        {
            continue;
        }
        let visible = DEPENDENCY_NOTICE_RULES.iter().any(|&name| {
            let Ok(key) = ConditionKey::new(&config.site, "service", name, Some(parent)) else {
                return false;
            };
            let Some(rule) =
                rule_for(rules, name).filter(|rule| rule.enabled && rule.class == Class::Notice)
            else {
                return false;
            };
            let id = key.id();
            if config
                .suspensions
                .iter()
                .any(|suspension| suspension.covers(&key))
                || !observed
                    .get(&id)
                    .is_some_and(|item| item.observation == Observation::Present)
            {
                return false;
            }
            let Some(existing) = state.conditions.get(&id) else {
                return false;
            };
            if existing.active {
                return existing.last_intent.get("notice").is_some_and(|last| {
                    last.action == Action::Trigger.as_str()
                        && last.route == config.routes.notice_route
                        && last.outcome == "accepted"
                        && existing.transition_at.is_some_and(|at| {
                            intent::event_id(&key, Action::Trigger, at) == last.transition_id
                        })
                });
            }
            step(
                &mut existing.clone(),
                Observation::Present,
                rule.persistence_seconds(),
                now,
            ) == Some(Action::Trigger)
        });
        if visible {
            sources.insert(parent.as_str());
        }
    }
    sources
}

struct Lock {
    _file: Option<File>,
}

fn lock(config: &Config, dry_run: bool) -> Result<Lock, String> {
    let path = config.state_dir().join(format!(
        "{}.lock",
        config
            .state_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    if dry_run {
        // Never create the lock as a different account; share it when present.
        let Ok(file) = File::open(&path) else {
            return Ok(Lock { _file: None });
        };
        return match file.try_lock_shared() {
            Ok(()) => Ok(Lock { _file: Some(file) }),
            Err(_) => Err("another evaluation pass holds the state lock".into()),
        };
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Lock { _file: Some(file) }),
        Err(_) => Err("another evaluation pass holds the state lock".into()),
    }
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("cannot create {}: {error}", path.display()))
}

/// Errors before this pass prepares its report leave prior liveness untouched.
/// Publication can fail after rename, so retain the same-pass prepared report
/// for a best-effort fatal correction without inventing early observations.
pub fn evaluate(config: &Config, options: &PassOptions) -> Result<PassResult, String> {
    let _lock = lock(config, options.dry_run)?;
    let mut prepared = None;
    let result = evaluate_locked(config, options, &mut prepared);
    let output = if options.dry_run {
        config.state_dir().join("dry-run")
    } else {
        config.state_dir()
    };
    finish_pass(result, prepared, &output.join("report.json"))
}

fn finish_pass(
    result: Result<PassResult, String>,
    prepared: Option<Value>,
    path: &Path,
) -> Result<PassResult, String> {
    if let (Err(error), Some(mut report)) = (&result, prepared) {
        report["exit_code"] = json!(1);
        report["exit_class"] = json!("evaluator_error");
        report["first_error"] = json!(error.lines().next().unwrap_or_default());
        write_atomic(
            path,
            &serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
        )
        .map_err(|failure| format!("{error}; cannot correct prepared report: {failure}"))?;
    }
    result
}

#[allow(
    clippy::too_many_lines,
    reason = "The pass is one ordered sequence: read, reconcile, persist, submit, report."
)]
fn evaluate_locked(
    config: &Config,
    options: &PassOptions,
    prepared: &mut Option<Value>,
) -> Result<PassResult, String> {
    let rules = config.effective_rules();
    let digest =
        intent::policy_digest_with(&rules, &config.remediation.targets, &config.suspensions);
    let state_dir = config.state_dir();
    let output_dir = if options.dry_run {
        state_dir.join("dry-run")
    } else {
        state_dir.clone()
    };
    let mut state = State::load(&config.state_path, &config.site)?;
    let now = options.now;
    if now < state.updated_at {
        // Event identities carry the decision time; a pass earlier than the
        // last one could replay an identity NQ already holds for another
        // incident.
        return Err(format!(
            "refusing the pass: now ({}) is earlier than the last completed pass ({}); \
             the clock moved backwards. If an earlier forward step has been corrected, \
             check the clock and run `constellation-attention reset-clock --config FILE`",
            format_seconds(now),
            format_seconds(state.updated_at)
        ));
    }

    let mut read = inputs::read_all(&Context {
        config,
        rules: &rules,
        now,
        now_ms: options.now_ms,
        nq_watchers: config
            .inputs
            .nq_status
            .as_ref()
            // One NQ status input: its roster survives a relabel.
            .and_then(|input| {
                state
                    .nq_watchers
                    .get(&input.label)
                    .or_else(|| state.nq_watchers.values().next())
            }),
    });
    if let Some((label, roster)) = read.nq_watchers.take() {
        state.nq_watchers = BTreeMap::from([(label, roster)]);
    }
    let mut observed: BTreeMap<String, Observed> = BTreeMap::new();
    // One condition fed by two inputs (a host-posture label equal to an NQ
    // filesystem watcher id): neither source may silently win.
    let mut collisions: Vec<(String, String, String)> = Vec::new();
    for item in read.observed {
        match observed.entry(item.key.id()) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(item);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                if existing.input_label != item.input_label {
                    collisions.push((
                        entry.key().clone(),
                        entry.get().input_label.clone(),
                        item.input_label.clone(),
                    ));
                    let existing = entry.get_mut();
                    existing.observation = Observation::Unknown;
                    existing.note = format!(
                        "fed by two inputs ({}, {}); not evaluated",
                        existing.input_label, item.input_label
                    );
                }
            }
        }
    }
    for (id, first, second) in &collisions {
        for report in read
            .reports
            .iter_mut()
            .filter(|report| report.label == *first || report.label == *second)
        {
            report.fault(
                "unrecognised",
                InputStatus::NotCurrent,
                &format!("condition {id} is fed by inputs {first} and {second}; rename one"),
            );
        }
    }
    observe_flaps(config, &rules, &mut state, &mut observed, now);
    // An open condition that a current input no longer reports has not been
    // observed to recover. Hold it, and report the input as not current so
    // `evaluator-input-unavailable` tells the operator.
    // Inputs that were read at all: a lasting fault of another class must
    // not hide an open condition the input stopped reporting.
    let current_labels: BTreeSet<String> = read
        .reports
        .iter()
        .filter(|report| report.status != InputStatus::Unavailable)
        .map(|report| report.label.clone())
        .collect();
    for (id, condition) in &state.conditions {
        if !condition.active
            || observed.contains_key(id)
            || condition.key.rule == INPUT_UNAVAILABLE
            || !current_labels.contains(&condition.input_label)
            || retired_target(config, condition)
        {
            continue;
        }
        let Some(rule) = rule_for(&rules, &condition.key.rule) else {
            continue;
        };
        if !rule.enabled || !config.has_input(rule.rule.input) {
            continue;
        }
        if let Some(report) = read
            .reports
            .iter_mut()
            .find(|report| report.label == condition.input_label)
        {
            report.fault(
                "unreported",
                InputStatus::NotCurrent,
                &format!("open condition {id} is no longer reported; recovery not observed"),
            );
        }
    }
    if rule_for(&rules, INPUT_UNAVAILABLE).is_some_and(|rule| rule.enabled) {
        for report in &read.reports {
            for cause in INPUT_CAUSES {
                // A stale host-posture CURRENT is `host-posture-unknown`.
                if report.kind == "host_posture" && *cause == "stale" {
                    continue;
                }
                // Per-definition admission exists only for these kinds.
                if *cause == REJECTED_CAUSE && !ADMISSION_KINDS.contains(&report.kind) {
                    continue;
                }
                let Ok(key) = ConditionKey::new(
                    &config.site,
                    report.component,
                    INPUT_UNAVAILABLE,
                    Some(&format!("{}.{cause}", report.label)),
                ) else {
                    continue;
                };
                observed.entry(key.id()).or_insert(Observed {
                    key,
                    rule: INPUT_UNAVAILABLE,
                    input_label: report.label.clone(),
                    // A class the input is not showing now is clear only
                    // when the input is `ok`: while it has any fault, the
                    // others are unknown, so a fault that changes class
                    // from pass to pass still reaches the bound.
                    observation: if report.causes.contains(cause) {
                        Observation::Present
                    } else if report.status == InputStatus::Ok {
                        Observation::Clear
                    } else {
                        Observation::Unknown
                    },
                    reference: input_fault_reference(report, cause),
                    note: if *cause == REJECTED_CAUSE {
                        rejected_note(report)
                    } else if report.causes.contains(cause) {
                        report.error.clone().unwrap_or_default()
                    } else {
                        String::new()
                    },
                });
            }
        }
    }

    let input_status: BTreeMap<&str, InputStatus> = read
        .reports
        .iter()
        .map(|report| (report.label.as_str(), report.status))
        .collect();

    let dependencies = read.estate_dependencies.as_ref();
    let dependency_sources = dependencies.map_or_else(BTreeSet::new, |dependencies| {
        dependency_sources(config, &rules, &observed, &state, dependencies, now)
    });
    let ids: BTreeSet<String> = observed
        .keys()
        .cloned()
        .chain(state.conditions.keys().cloned())
        .collect();
    let mut transitions: Vec<(String, Action, ResolveReason)> = Vec::new();
    // Conditions whose deferred page is due this pass (page route only).
    let mut deferred_pages: BTreeSet<String> = BTreeSet::new();
    let mut dependency_released = BTreeSet::new();
    let mut dependency_unsent = BTreeSet::new();
    let mut condition_reports = Vec::new();
    let mut persistent_incidents = Vec::new();
    let mut suppressed = Vec::new();
    for id in &ids {
        let item = observed.get(id);
        let condition = state.conditions.entry(id.clone()).or_insert_with(|| {
            let item = item.expect("new conditions come from observations");
            ConditionState {
                key: item.key.clone(),
                rule_version: crate::registry::rule(item.rule).map_or(0, |rule| rule.version),
                input_label: item.input_label.clone(),
                first_seen: None,
                short_recoveries: Vec::new(),
                last_seen: None,
                clear_since: None,
                unknown_since: None,
                active: false,
                transition_at: None,
                last_intent: BTreeMap::new(),
                pending_trigger: BTreeMap::new(),
                page_deferred: false,
                dependency_trigger_held: false,
            }
        });
        if let Some(item) = item {
            // The input that reports a condition can be relabelled; follow it.
            condition.input_label.clone_from(&item.input_label);
        }
        let rule = rule_for(&rules, &condition.key.rule);
        let (observation, note) = if let Some(item) = item {
            (item.observation, item.note.clone())
        } else if retired_target(config, condition) {
            (
                Observation::Removed,
                "target retired from supervision by the operator".into(),
            )
        } else if condition.key.rule == INPUT_UNAVAILABLE {
            // Every configured input reports every fault class, so an
            // unreported one names a removed input or an older key format.
            (
                Observation::Removed,
                "input or fault class no longer evaluated".into(),
            )
        } else {
            match rule {
                Some(rule) if rule.enabled && config.has_input(rule.rule.input) => {
                    match input_status.get(condition.input_label.as_str()) {
                        // Absence is not recovery.
                        Some(InputStatus::Ok) => (
                            Observation::Unknown,
                            "not reported by a current input; recovery not observed".into(),
                        ),
                        Some(_) => (Observation::Unknown, "input not current".into()),
                        // The label names the condition (its target class):
                        // removing it is an explicit configuration removal.
                        None if condition.key.target_class.as_deref()
                            == Some(condition.input_label.as_str()) =>
                        {
                            (Observation::Removed, "input no longer configured".into())
                        }
                        // Conditions keyed on a unit, filesystem or nothing
                        // do not name the label; the input kind is still
                        // configured, so a relabel is not a removal.
                        None => (
                            Observation::Unknown,
                            "input label changed; not yet observed under the new label".into(),
                        ),
                    }
                }
                _ => (
                    Observation::Removed,
                    "rule disabled or its input kind not configured".into(),
                ),
            }
        };
        // A suspended definition is held, never evaluated: an open condition stays
        // open (no recovery is claimed) and nothing triggers.
        let suspension = config.suspensions.iter().find(|s| s.covers(&condition.key));
        let (observation, mut note) = match suspension {
            Some(s) => (
                Observation::Unknown,
                format!("suspended by {}: {}", s.owner, s.reason),
            ),
            None if condition.active
                && observation == Observation::Clear
                && item.is_some_and(|item| item.reference["pending_recovery"] == true) =>
            {
                // Pending breaks a clear interval. It cannot supply time
                // toward recovery when the producer next reports clear.
                condition.clear_since = None;
                condition.unknown_since = None;
                suppressed.push(json!({
                    "condition_id": id,
                    "transition_id": condition.transition_at.map(|at| intent::event_id(&condition.key, Action::Trigger, at)),
                    "reason": "metric_pending_holds_episode",
                }));
                (
                    Observation::Unknown,
                    "metric alert pending; recovery not confirmed".into(),
                )
            }
            None => (observation, note),
        };
        let persistence = rule.map_or(0, EffectiveRule::persistence_seconds);
        // A resolve clears first_seen and clear_since: keep when the window
        // ended and when the clear began, to name the resolve reason.
        let (opened_at, cleared_at) = (condition.first_seen, condition.clear_since.unwrap_or(now));
        let prior_transition = condition.transition_at;
        let transition = step(condition, observation, persistence, now);
        let upstream = dependencies
            .filter(|_| {
                condition.key.component == "service"
                    && condition.key.site == config.site
                    && DEPENDENCY_NOTICE_RULES.contains(&condition.key.rule.as_str())
                    && rule.is_some_and(|rule| rule.class == Class::Notice)
            })
            .and_then(|dependencies| {
                let target = condition.key.target_class.as_ref()?;
                let parent = dependencies
                    .down
                    .get(target)?
                    .iter()
                    .find(|parent| dependency_sources.contains(parent.as_str()))?;
                Some((dependencies, parent))
            });
        if transition == Some(Action::Trigger) && upstream.is_some() {
            condition.dependency_trigger_held = true;
        }
        if condition.dependency_trigger_held {
            if transition == Some(Action::Resolve) {
                condition.dependency_trigger_held = false;
                dependency_unsent.insert(id.clone());
                suppressed.push(json!({
                    "condition_id": id,
                    "transition_id": prior_transition.map(|at| intent::event_id(&condition.key, Action::Trigger, at)),
                    "reason": "dependency_trigger_never_sent",
                }));
            } else if let Some((evidence, parent)) = upstream {
                dependency_unsent.insert(id.clone());
                note.push_str(&format!(
                    "; first notification held while direct dependency {parent} is DOWN"
                ));
                suppressed.push(json!({
                    "condition_id": id,
                    "transition_id": condition.transition_at.map(|at| intent::event_id(&condition.key, Action::Trigger, at)),
                    "reason": "dependency_down",
                    "upstream_service": parent,
                    "estate_generated_at": evidence.generated_at,
                    "estate_registry_sha256": evidence.registry_sha256,
                }));
            } else if observation == Observation::Present {
                condition.dependency_trigger_held = false;
                dependency_released.insert(id.clone());
            }
        }
        let (policy, window) =
            config.response_policy(&condition.key.rule, condition.key.target_class.as_deref());
        let window_until =
            window.and_then(|window| remediation::window_until(condition.first_seen, window));
        if let Some(action) = transition {
            let reason = if observation == Observation::Removed {
                ResolveReason::NoLongerEvaluated
            } else if condition.page_deferred
                && window
                    .and_then(|window| remediation::window_until(opened_at, window))
                    .is_some_and(|until| cleared_at < until)
            {
                // Held page never sent and the clear began inside the window.
                ResolveReason::RecoveredWithinWindow
            } else {
                ResolveReason::Recovered
            };
            match action {
                Action::Resolve => condition.page_deferred = false,
                // The trigger's notice goes out now; its page may wait.
                Action::Trigger => {
                    condition.page_deferred = rule.is_some_and(|rule| rule.class == Class::Page)
                        && remediation::page_decision(policy, window_until, observation, now)
                            == PageDecision::Defer;
                }
            }
            transitions.push((id.clone(), action, reason));
        } else if condition.active
            && condition.page_deferred
            && remediation::page_decision(policy, window_until, observation, now)
                == PageDecision::Send
        {
            condition.page_deferred = false;
            deferred_pages.insert(id.clone());
        }
        if condition.active
            && let Some(opened) = condition.transition_at.or(condition.first_seen)
            && now.saturating_sub(opened) >= LONG_OPEN_SECONDS
        {
            persistent_incidents.push(PersistentIncident {
                condition_id: id.clone(),
                incident_ref: intent::incident_ref(id),
                rule: condition.key.rule.clone(),
                target_class: condition.key.target_class.clone(),
                opened_at: format_seconds(opened),
                open_seconds: now.saturating_sub(opened),
                observation,
                suspended: suspension.is_some(),
            });
        }
        condition_reports.push(json!({
            "id": id,
            "rule": condition.key.rule,
            "observation": observation,
            "note": note,
            "reference": item.map(|item| item.reference.clone()),
            "first_seen": condition.first_seen.map(format_seconds),
            "unknown_since": condition.unknown_since.map(format_seconds),
            "persisted_seconds": condition.first_seen.map(|first| now - first),
            "persistence_bound_seconds": persistence,
            "active": condition.active,
            "transition": transition.map(Action::as_str),
            "response_policy": policy.as_str(),
            "remediation_window_until": window_until,
            "page_deferred": condition.page_deferred,
            "dependency_trigger_held": condition.dependency_trigger_held,
            "suspended": suspension,
        }));
    }
    persistent_incidents.sort_by_key(|item| std::cmp::Reverse(item.open_seconds));

    // Plan: one intent per condition and route per pass.
    let intents_dir = output_dir.join("intents");
    ensure_dir(&intents_dir)?;
    let mut plan: Vec<Planned> = Vec::new();
    let mut superseded: Vec<Value> = Vec::new();
    let notice_route = config.routes.notice_route.clone();
    let work: Vec<(String, Action, ResolveReason, bool)> = transitions
        .iter()
        .filter(|(id, _, _)| !dependency_unsent.contains(id))
        .map(|(id, action, reason)| (id.clone(), *action, *reason, false))
        .chain(
            dependency_released
                .iter()
                .map(|id| (id.clone(), Action::Trigger, ResolveReason::Recovered, false)),
        )
        .chain(
            deferred_pages
                .iter()
                .map(|id| (id.clone(), Action::Trigger, ResolveReason::Recovered, true)),
        )
        .collect();
    for (id, action, reason, page_only) in &work {
        let (action, reason) = (*action, *reason);
        let condition = state
            .conditions
            .get_mut(id)
            .expect("transitioned condition");
        let Some(rule) = rule_for(&rules, &condition.key.rule) else {
            continue;
        };
        let mut roles: Vec<(String, String)> = Vec::new();
        match action {
            // The remediation window expired with the condition present: the
            // held page goes out now, under its own event id, bound to the
            // trigger's transition.
            Action::Trigger if *page_only => {
                if let Some(page) = &config.routes.page_route {
                    roles.push(("page".into(), page.clone()));
                }
            }
            Action::Trigger => {
                if rule.class == Class::Page
                    && !condition.page_deferred
                    && let Some(page) = &config.routes.page_route
                {
                    roles.push(("page".into(), page.clone()));
                }
                roles.push(("notice".into(), notice_route.clone()));
            }
            Action::Resolve => {
                for (role, last) in &condition.last_intent {
                    roles.push((role.clone(), last.route.clone()));
                }
                if roles.is_empty() {
                    roles.push(("notice".into(), notice_route.clone()));
                }
            }
        }
        let stable_event_id = intent::event_id(&condition.key, action, now);
        let transition_id = if *page_only || dependency_released.contains(id) {
            intent::event_id(
                &condition.key,
                Action::Trigger,
                condition.transition_at.unwrap_or(now),
            )
        } else {
            stable_event_id.clone()
        };
        let reference = observed
            .get(id)
            .map_or(Value::Null, |item| item.reference.clone());
        let persisted = condition.first_seen.map_or(0, |first| now - first);
        let input = IntentInput {
            config,
            rule,
            key: &condition.key,
            action,
            resolve_reason: reason,
            stable_event_id: &stable_event_id,
            transition_id: &transition_id,
            policy_digest: &digest,
            first_seen: condition.first_seen,
            persisted_seconds: persisted,
            reference: &reference,
        };
        let mut written = Vec::new();
        for (role, route) in roles {
            let (value, schema) = if role == "page" {
                (intent::v2(&input, &route), INTENT_V2)
            } else {
                (
                    intent::v1(
                        &input,
                        &route,
                        config.routes.notice_transport.destination_label(),
                    ),
                    INTENT_V1,
                )
            };
            let file = format!("{stable_event_id}.{role}.json");
            write_atomic(&intents_dir.join(&file), &intent::canonical(&value)?)?;
            written.push((
                role.clone(),
                LastIntent {
                    stable_event_id: stable_event_id.clone(),
                    transition_id: transition_id.clone(),
                    action: action.as_str().into(),
                    route,
                    schema: schema.into(),
                    notification_id: None,
                    retry_of: None,
                    outcome: "unknown".into(),
                    awaiting_result: true,
                    network: config.routes.delivers(schema),
                    at: now,
                    retry: Retry::default(),
                    intent_file: file,
                },
            ));
            plan.push(Planned {
                condition_id: id.clone(),
                role,
                action,
                operation: Operation::Submit,
            });
        }
        for (role, last) in written {
            let Some(previous) = condition.last_intent.insert(role.clone(), last) else {
                continue;
            };
            if previous.action != Action::Trigger.as_str() {
                continue;
            }
            if previous.notification_id.is_none()
                && (previous.awaiting_result || previous.outcome == "command_error")
            {
                // A resolve never replaces a trigger NQ did not retain: the
                // trigger goes first in this pass.
                condition.pending_trigger.insert(role, previous);
            } else if delivery::unresolved(&previous.outcome, previous.network) {
                // Never confirmed accepted: the destination may never
                // have opened the incident this resolve closes.
                superseded.push(json!({
                    "condition_id": id,
                    "route_role": role,
                    "route": previous.route,
                    "stable_event_id": previous.stable_event_id,
                    "notification_id": previous.notification_id,
                    "outcome": previous.outcome,
                    "error": "superseded by a resolve before it was accepted",
                }));
            }
        }
    }
    // Conditions that got an intent this pass: no follow-up besides it.
    let transitioned: BTreeSet<&String> = transitions
        .iter()
        .map(|(id, _, _)| id)
        .chain(deferred_pages.iter())
        .chain(dependency_released.iter())
        .collect();
    let mut unreadable: Vec<IntentReport> = Vec::new();
    for (id, condition) in &mut state.conditions {
        if transitioned.contains(id) {
            continue;
        }
        let snapshot = condition.clone();
        for (role, last) in &mut condition.last_intent {
            let Some((operation, waits)) = follow_up(last, &snapshot, config) else {
                continue;
            };
            if waits
                && now.saturating_sub(last.at)
                    < last.retry.delay(&last.stable_event_id, &last.route)
            {
                continue;
            }
            if operation == Operation::SubmitAgain
                && last.action == Action::Trigger.as_str()
                && role == "notice"
                && rule_for(&rules, &snapshot.key.rule).is_some_and(|rule| {
                    rule.class == Class::Notice && rule.rule.response_class != ResponseClass::Page
                })
                && now.saturating_sub(last.at) < NOTICE_RETRY_SECONDS
            {
                suppressed.push(json!({
                    "condition_id": id,
                    "route_role": role,
                    "route": last.route,
                    "transition_id": last.transition_id,
                    "stable_event_id": last.stable_event_id,
                    "retry_at": format_seconds(last.at.saturating_add(NOTICE_RETRY_SECONDS)),
                    "reason": "ordinary_notice_retry_wait",
                }));
                continue;
            }
            let Some(action) = Action::parse(&last.action) else {
                continue;
            };
            // A v2 intent retained before intents carried `response_class`
            // (builds before 784df43) would be refused by NQ's PagerDuty
            // route on every retry. Render it again as a page under a new
            // event id and submit it, so a page open across the upgrade is
            // delivered.
            let legacy_page = (last.schema == INTENT_V2 && last.outcome != "unknown")
                .then(|| {
                    read_bounded(
                        &state_dir.join("intents").join(&last.intent_file),
                        64 * 1024,
                    )
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                })
                .flatten()
                .filter(|prior| prior.get("response_class") != Some(&json!("page")));
            let (operation, rendered) = if let Some(prior) = legacy_page {
                let stable_event_id = intent::event_id(&snapshot.key, action, now);
                let mut fresh = intent::with_event_id(&prior, &stable_event_id);
                fresh["response_class"] = json!("page");
                let file = format!("{stable_event_id}.{role}.json");
                write_atomic(&intents_dir.join(&file), &intent::canonical(&fresh)?)?;
                eprintln!(
                    "follow-up condition={id} route={} intent without response_class re-rendered as a page under {stable_event_id}",
                    last.route
                );
                last.intent_file = file;
                last.stable_event_id = stable_event_id;
                last.retry_of = None;
                last.notification_id = None;
                (Operation::Submit, true)
            } else {
                (operation, false)
            };
            if rendered {
                // A fresh record: nothing to resubmit from.
            } else if operation != Operation::SubmitAgain {
                // A new record for the same condition: same bytes, new event id.
                let prior = match read_bounded(
                    &state_dir.join("intents").join(&last.intent_file),
                    64 * 1024,
                )
                .and_then(|bytes| {
                    serde_json::from_slice::<Value>(&bytes).map_err(|error| error.to_string())
                }) {
                    Ok(prior) => Some(prior),
                    // A PagerDuty resubmit needs only NQ's record id; NQ
                    // re-derives the intent from its own retained copy.
                    Err(error) if operation == Operation::Resubmit => {
                        eprintln!(
                            "follow-up condition={id} route={} intent file unreadable ({error}); resubmitting from {}",
                            last.route,
                            last.notification_id.as_deref().unwrap_or_default()
                        );
                        None
                    }
                    Err(error) => {
                        // Only this follow-up fails; the pass goes on.
                        eprintln!(
                            "follow-up condition={id} route={} outcome=intent_unreadable error={error}",
                            last.route
                        );
                        unreadable.push(IntentReport {
                            condition_id: id.clone(),
                            route_role: role.clone(),
                            route: last.route.clone(),
                            schema: last.schema.clone(),
                            action: last.action.clone(),
                            operation,
                            stable_event_id: last.stable_event_id.clone(),
                            transition_id: last.transition_id.clone(),
                            retry_of: last.notification_id.clone(),
                            intent_file: state_dir
                                .join("intents")
                                .join(&last.intent_file)
                                .display()
                                .to_string(),
                            outcome: "intent_unreadable".into(),
                            notification_id: None,
                            error: Some(error),
                        });
                        continue;
                    }
                };
                let stable_event_id = intent::event_id(&snapshot.key, action, now);
                let file = format!("{stable_event_id}.{role}.json");
                if let Some(prior) = prior {
                    write_atomic(
                        &intents_dir.join(&file),
                        &intent::canonical(&intent::with_event_id(&prior, &stable_event_id))?,
                    )?;
                }
                // Never point a new event at the previous file or record.
                last.intent_file = file;
                last.stable_event_id = stable_event_id;
                last.retry_of = last.notification_id.take();
            } else if options.dry_run {
                // The dry run reads the real intent file but writes nothing beside it.
                let source = state_dir.join("intents").join(&last.intent_file);
                if let Ok(bytes) = read_bounded(&source, 64 * 1024) {
                    write_atomic(&intents_dir.join(&last.intent_file), &bytes)?;
                }
            }
            last.retry
                .advance(last.at, operation != Operation::SubmitAgain);
            last.outcome = "unknown".into();
            last.awaiting_result = true;
            last.network = config.routes.delivers(&last.schema);
            last.at = now;
            plan.push(Planned {
                condition_id: id.clone(),
                role: role.clone(),
                action,
                operation,
            });
        }
    }
    for (id, condition) in &state.conditions {
        for (role, pending) in &condition.pending_trigger {
            if options.dry_run {
                let source = state_dir.join("intents").join(&pending.intent_file);
                if let Ok(bytes) = read_bounded(&source, 64 * 1024) {
                    write_atomic(&intents_dir.join(&pending.intent_file), &bytes)?;
                }
            }
            plan.push(Planned {
                condition_id: id.clone(),
                role: role.clone(),
                action: Action::Trigger,
                operation: Operation::SubmitBeforeResolve,
            });
        }
    }
    // Triggers before resolves; within each, condition order.
    plan.sort_by(|left, right| {
        (
            left.action == Action::Resolve,
            &left.condition_id,
            &left.role,
        )
            .cmp(&(
                right.action == Action::Resolve,
                &right.condition_id,
                &right.role,
            ))
    });

    // Persist the decisions and written intents before any submission, so a
    // crash leaves `unknown` records that the next pass submits again.
    if !options.dry_run {
        state.updated_at = now;
        state.save(&config.state_path)?;
    }

    for dropped in &superseded {
        eprintln!(
            "dropped_trigger condition={} route={} stable_event_id={} outcome={}",
            dropped["condition_id"].as_str().unwrap_or_default(),
            dropped["route"].as_str().unwrap_or_default(),
            dropped["stable_event_id"].as_str().unwrap_or_default(),
            dropped["outcome"].as_str().unwrap_or_default(),
        );
    }
    let mut delivery_problem = !unreadable.is_empty() || !superseded.is_empty();
    let mut intent_reports = unreadable;
    let mut dropped_triggers = superseded;
    for item in &plan {
        let condition = state
            .conditions
            .get_mut(&item.condition_id)
            .expect("planned condition");
        let before_resolve = item.operation == Operation::SubmitBeforeResolve;
        let slot = if before_resolve {
            &mut condition.pending_trigger
        } else {
            &mut condition.last_intent
        };
        let last = slot.get_mut(&item.role).expect("planned intent");
        let path = intents_dir.join(&last.intent_file);
        // Prefer exact submit on recovery. Once NQ has the new event,
        // it rejects resubmit from the superseded source. Without local
        // bytes only that guarded resubmit can recover a pre-custody crash.
        let operation = if last.schema == INTENT_V2 && last.retry_of.is_some() && !path.is_file() {
            Operation::Resubmit
        } else {
            item.operation
        };
        let (outcome, notification_id, error) = if options.dry_run {
            ("not_submitted".to_owned(), None, None)
        } else {
            let result = match (operation, &last.retry_of) {
                (Operation::Resubmit, Some(from)) => {
                    nq::resubmit(config, from, &last.stable_event_id)
                }
                _ if config.routes.local(&last.schema) => {
                    nq::deliver_local(config, &path, &last.route)
                }
                _ => nq::submit(config, &path, &last.route),
            };
            last.awaiting_result = false;
            last.outcome.clone_from(&result.outcome);
            last.at = now;
            last.notification_id.clone_from(&result.notification_id);
            (result.outcome, result.notification_id, result.error)
        };
        let last = last.clone();
        if before_resolve && !options.dry_run {
            // Retained or not, the pending trigger is settled by this attempt.
            condition.pending_trigger.remove(&item.role);
            if notification_id.is_none() {
                eprintln!(
                    "dropped_trigger condition={} route={} stable_event_id={} outcome={outcome}",
                    item.condition_id, last.route, last.stable_event_id
                );
                dropped_triggers.push(json!({
                    "condition_id": item.condition_id,
                    "route_role": item.role,
                    "route": last.route,
                    "stable_event_id": last.stable_event_id,
                    "outcome": outcome,
                    "error": error,
                }));
                delivery_problem = true;
            }
        }
        if !options.dry_run {
            state.save(&config.state_path)?;
        }
        // A refusal of a submission made without --enable-network is the
        // configured qualification mode, not a delivery failure.
        if !options.dry_run && delivery::unresolved(&outcome, last.network) {
            delivery_problem = true;
        }
        if let Some(error) = &error {
            eprintln!(
                "delivery condition={} route={} outcome={outcome} error={error}",
                item.condition_id, last.route
            );
        }
        intent_reports.push(IntentReport {
            condition_id: item.condition_id.clone(),
            route_role: item.role.clone(),
            route: last.route.clone(),
            schema: last.schema.clone(),
            action: item.action.as_str().into(),
            operation,
            stable_event_id: last.stable_event_id.clone(),
            transition_id: last.transition_id.clone(),
            retry_of: last.retry_of.clone(),
            intent_file: intents_dir.join(&last.intent_file).display().to_string(),
            outcome,
            notification_id,
            error,
        });
    }

    if !options.dry_run {
        // Forget settled, inactive conditions and unreferenced intent files.
        state.conditions.retain(|_, condition| {
            condition.active
                || condition.first_seen.is_some()
                || !condition.short_recoveries.is_empty()
                || condition.last_intent.values().any(|last| {
                    delivery::unresolved(&last.outcome, last.network)
                        || follow_up(last, condition, config).is_some()
                })
                || !condition.pending_trigger.is_empty()
        });
        state.updated_at = now;
        state.save(&config.state_path)?;
        prune_intents(&intents_dir, &state);
    }

    // Deliveries still not accepted (other than deliberate refusals) keep the
    // pass visible until a resend succeeds or the condition is forgotten.
    let mut unresolved: Vec<Value> = if options.dry_run {
        Vec::new()
    } else {
        state
            .conditions
            .iter()
            .flat_map(|(id, condition)| {
                condition
                    .last_intent
                    .iter()
                    .filter(|(_, last)| delivery::unresolved(&last.outcome, last.network))
                    .map(move |(role, last)| {
                        json!({
                            "condition_id": id,
                            "route_role": role,
                            "route": last.route,
                            "action": last.action,
                            "since": last.retry.since.unwrap_or(last.at),
                            "stable_event_id": last.stable_event_id,
                            "outcome": last.outcome,
                            "notification_id": last.notification_id,
                            "attempted_at": format_seconds(last.at),
                        })
                    })
            })
            .collect()
    };
    // After the state is saved: a failed digest never holds a transition back.
    let (digest_attempt, digest_failure) = if options.dry_run {
        (None, None)
    } else {
        crate::digest::send_if_due(
            config,
            &state,
            &rules,
            &read.reports,
            &persistent_incidents,
            &digest,
            now,
        )?
    };
    if let Some(entry) = digest_failure {
        unresolved.push(entry);
    }
    delivery_problem |= !unresolved.is_empty();
    // Crow consumes unresolved_deliveries independently of the failing route.
    // Never feed the escalation back into this evaluator's NQ submission plan.
    let delivery_failures: Vec<Value> = unresolved
        .iter()
        .filter_map(|entry| {
            let since = entry["since"].as_i64()?;
            if entry["outcome"] != "unknown"
                && now.saturating_sub(since) < config.delivery_failure_seconds
            {
                return None;
            }
            let mut failure = entry.clone();
            failure["rule"] = json!("delivery-failure");
            failure["site"] = json!(config.site);
            Some(failure)
        })
        .collect();
    // A rejected definition leaves its input `ok` but is still an input
    // problem: the pass exits 3, and the report tells the two apart (status
    // `ok`, cause `rejected`, `rejected_rules`).
    let input_problem = read
        .reports
        .iter()
        .any(|report| report.status != InputStatus::Ok || !report.causes.is_empty());
    // Include log failures in the same pass's durable outcome, retaining this
    // deployed line's process exit convention (0 clean, 3 input/delivery).
    let intent_log_error = if !options.dry_run && !intent_reports.is_empty() {
        append_intent_log(&state_dir, &format_seconds(now), &intent_reports)
            .err()
            .map(|error| format!("intent_log_unwritable {error}"))
    } else {
        None
    };
    if let Some(error) = &intent_log_error {
        eprintln!("{error}");
        delivery_problem = true;
    }
    let (exit_code, exit_class) = match (read.reports.is_empty(), input_problem, delivery_problem) {
        (true, _, _) => (3, "no_inputs"),
        (false, false, false) => (0, "clean"),
        (false, true, false) => (3, "input_error"),
        (false, false, true) => (3, "delivery_error"),
        (false, true, true) => (3, "input_and_delivery_error"),
    };
    let report = json!({
        "schema": REPORT_SCHEMA,
        "site": config.site,
        "evaluated_at": format_seconds(now),
        "dry_run": options.dry_run,
        "registry": REGISTRY_VERSION,
        "attention_policy_digest": digest,
        "network_enabled": config.routes.network_enabled,
        "rules": rules_report(&rules, config),
        "inputs": read.reports.iter().collect::<Vec<&InputReport>>(),
        "conditions": condition_reports,
        "persistent_incidents": persistent_incidents,
        "intents": intent_reports,
        "suppressed_notifications": {"count": suppressed.len(), "entries": suppressed},
        "unresolved_deliveries": unresolved,
        "delivery_failures": delivery_failures,
        "dropped_triggers": dropped_triggers,
        "exit_code": exit_code,
        "exit_class": exit_class,
        "intent_log_error": intent_log_error,
    });
    let mut report = report;
    if let Some(attempt) = digest_attempt {
        report["digest"] = attempt;
    }
    report["first_error"] = json!(first_pass_error(&report));
    let mut bytes = serde_json::to_vec_pretty(&report).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    ensure_dir(&output_dir)?;
    // The writer may rename successfully before parent open/fsync fails.
    // Save only this fully assembled evaluation, before attempting publication.
    *prepared = Some(report.clone());
    write_atomic(&output_dir.join("report.json"), &bytes)?;
    Ok(PassResult { report, exit_code })
}

/// First failure in report order, reduced to one line for status consumers.
fn first_pass_error(report: &Value) -> Option<String> {
    if report["exit_code"] == 0 {
        return None;
    }
    if report["exit_class"] == "no_inputs" {
        return Some("no attention inputs were evaluated".to_owned());
    }
    let input = report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|input| {
            input["status"] != "ok" || input["causes"].as_array().is_some_and(|c| !c.is_empty())
        });
    let error = input
        .map(|input| {
            format!(
                "input {}: {}",
                input["label"].as_str().unwrap_or("unknown"),
                input["error"]
                    .as_str()
                    .map_or_else(|| input["causes"].to_string(), str::to_owned)
            )
        })
        .or_else(|| {
            ["intents", "dropped_triggers", "unresolved_deliveries"]
                .into_iter()
                .flat_map(|key| report[key].as_array().into_iter().flatten())
                .find(|item| {
                    !(matches!(item["outcome"].as_str(), Some("accepted" | "not_submitted"))
                        || item["outcome"] == "refused" && report["network_enabled"] == false)
                })
                .map(|item| {
                    format!(
                        "delivery {}: {}",
                        item["condition_id"].as_str().unwrap_or("unknown"),
                        item["error"]
                            .as_str()
                            .unwrap_or_else(|| item["outcome"].as_str().unwrap_or("unknown"))
                    )
                })
        })
        .or_else(|| {
            (report["digest"]["settled"] == false).then(|| {
                format!(
                    "digest: {}",
                    report["digest"]["error"].as_str().unwrap_or_else(|| {
                        report["digest"]["outcome"].as_str().unwrap_or("unsettled")
                    })
                )
            })
        })
        .or_else(|| report["intent_log_error"].as_str().map(str::to_owned))
        .or_else(|| {
            Some(format!(
                "pass: {}",
                report["exit_class"].as_str().unwrap_or("error")
            ))
        });
    error.map(|error| error.lines().next().unwrap_or_default().to_owned())
}

/// The reference of an input-fault condition. For `rejected`, the refused
/// definitions by fault and the reason, so the notice names them.
fn input_fault_reference(report: &InputReport, cause: &str) -> Value {
    let mut reference = json!({
        "input": report.label,
        "kind": report.kind,
        "status": report.status,
        "cause": cause,
    });
    if cause == REJECTED_CAUSE && !report.rejected_rules.is_empty() {
        reference["rejected_rules"] = json!(
            report
                .rejected_rules
                .iter()
                .map(|rule| &rule["fault"])
                .collect::<Vec<_>>()
        );
        // Names first, so every rejected definition and the incident
        // reference fit the notice; the byte detail is in report.json.
        reference["reason"] = json!(truncate(&rejected_names(report), 400));
    }
    reference
}

/// `rejected rules: A, B (site); see report.json rejected_rules`.
pub fn rejected_names(report: &InputReport) -> String {
    let mut names: Vec<String> = report
        .rejected_rules
        .iter()
        .map(|rule| {
            let name = rule["rule"].as_str().unwrap_or_default();
            match rule["site"].as_str() {
                Some(site) => format!("{name} ({site})"),
                None => name.to_owned(),
            }
        })
        .collect();
    names.dedup();
    format!(
        "rejected rules: {}; see report.json {}.rejected_rules",
        names.join(", "),
        report.label
    )
}

/// `<fault>: <reason>` for every rejected definition of the input.
fn rejected_note(report: &InputReport) -> String {
    report
        .rejected_rules
        .iter()
        .map(|rule| {
            format!(
                "{}: {}",
                rule["fault"].as_str().unwrap_or_default(),
                rule["reason"].as_str().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// An exact condition obligation retired in its owning input declaration.
fn retired_target(config: &Config, condition: &ConditionState) -> bool {
    let Some(target) = &condition.key.target_class else {
        return false;
    };
    let metric_input = config
        .inputs
        .metric_alerts
        .as_ref()
        .filter(|input| condition.input_label == input.label);
    if condition.key.rule == "metric-alert-firing"
        && condition.key.component == "host_posture"
        && metric_input.is_some_and(|input| input.retired_targets.contains(target))
    {
        return true;
    }
    if condition.key.component == "service"
        && ((condition.key.rule == "service-not-doing-its-job"
            && condition.input_label == crate::inputs::ESTATE_LABEL)
            || (condition.key.rule == "service-endpoint-unavailable" && metric_input.is_some()))
        && config
            .inputs
            .estate
            .as_ref()
            .is_some_and(|input| input.retired_services.contains(target))
    {
        return true;
    }
    config.inputs.nq_status.as_ref().is_some_and(|input| {
        condition.input_label == input.label && input.retired_targets.contains(target)
    })
}

/// The newest 1 MiB of delivery outcomes, with one rotated predecessor.
const INTENT_LOG_MAX: u64 = 1024 * 1024;

fn append_intent_log(state_dir: &Path, at: &str, reports: &[IntentReport]) -> Result<(), String> {
    use std::io::Write as _;
    let path = state_dir.join("intents.jsonl");
    if fs::metadata(&path).is_ok_and(|meta| meta.len() > INTENT_LOG_MAX) {
        fs::rename(&path, state_dir.join("intents.jsonl.1")).map_err(|error| error.to_string())?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let mut lines = String::new();
    for report in reports {
        let mut value = serde_json::to_value(report).map_err(|error| error.to_string())?;
        value["at"] = json!(at);
        lines.push_str(&serde_json::to_string(&value).map_err(|error| error.to_string())?);
        lines.push('\n');
    }
    file.write_all(lines.as_bytes())
        .map_err(|error| error.to_string())
}

fn prune_intents(dir: &Path, state: &State) {
    let keep: BTreeSet<&str> = state
        .conditions
        .values()
        .flat_map(|condition| {
            condition
                .last_intent
                .values()
                .chain(condition.pending_trigger.values())
        })
        .map(|last| last.intent_file.as_str())
        .collect();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && !keep.contains(name.as_str()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[must_use]
pub fn rules_report(rules: &[EffectiveRule], config: &Config) -> Vec<Value> {
    rules
        .iter()
        .map(|rule| {
            json!({
                "id": rule.rule.id,
                "version": rule.rule.version,
                "enabled": rule.enabled,
                "disabled_reason": rule.rule.disabled,
                "class": rule.class.as_str(),
                "threshold_seconds": rule.threshold_seconds,
                "threshold_meaning": rule.rule.threshold_meaning,
                "persistence_seconds": rule.persistence_seconds(),
                "input": rule.rule.input,
                "input_configured": config.has_input(rule.rule.input),
                "condition": rule.rule.condition,
                "operator_response": rule.rule.operator_response,
                "runbook": {
                    "document": rule.rule.runbook_document,
                    "anchor": rule.rule.runbook_anchor,
                },
            })
        })
        .collect()
}

/// `reset-clock`: after a forward clock step has been corrected, clamp every
/// future timestamp in the state to `now` so passes proceed again. Refuses
/// nothing and deletes nothing; with no future timestamp it changes nothing.
pub fn reset_clock(config: &Config, now: i64) -> Result<Value, String> {
    let _lock = lock(config, false)?;
    let mut state = State::load(&config.state_path, &config.site)?;
    let previous = state.updated_at;
    let clamped = state.reset_clock(now);
    if clamped > 0 {
        state.save(&config.state_path)?;
    }
    Ok(json!({
        "now": format_seconds(now),
        "previous_updated_at": format_seconds(previous),
        "clamped_timestamps": clamped,
    }))
}

/// The state file path, for the `state` subcommand.
#[must_use]
pub fn state_path(config: &Config) -> PathBuf {
    config.state_path.clone()
}

#[cfg(test)]
mod tests {
    use super::first_pass_error;
    use serde_json::json;

    #[test]
    fn late_failure_corrects_only_this_pass_completed_report_exit_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.json");
        let completed = json!({
            "schema": super::REPORT_SCHEMA, "evaluated_at": "2026-10-02T12:00:00Z",
            "conditions": [{"id": "retained"}], "inputs": [], "intents": [],
            "exit_code": 0, "exit_class": "clean", "first_error": null,
        });
        std::fs::write(&path, serde_json::to_vec(&completed).unwrap()).unwrap();
        let prior = std::fs::read(&path).unwrap();
        assert!(super::finish_pass(Err("early failure".into()), None, &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), prior);
        assert!(
            super::finish_pass(
                Err("late failure\nmore".into()),
                Some(completed.clone()),
                &path
            )
            .is_err()
        );
        let mut expected = completed;
        expected["exit_code"] = json!(1);
        expected["exit_class"] = json!("evaluator_error");
        expected["first_error"] = json!("late failure");
        let actual: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn log_failure_is_reported_even_without_input_or_delivery_rows() {
        assert_eq!(
            first_pass_error(&json!({
                "exit_code": 3,
                "exit_class": "delivery_error",
                "intent_log_error": "intent_log_unwritable: permission denied\nmore detail",
            }))
            .as_deref(),
            Some("intent_log_unwritable: permission denied"),
        );
    }
}
