use super::*;

fn failing_routes(outcome: &str) -> Harness {
    let mut harness = Harness::new();
    harness.host_posture("root");
    harness.fake("next_state", outcome);
    set(&harness, "root", ProjectedStateV1::Unknown, T0);
    harness.evaluate(T0);
    harness
}

fn pass(harness: &Harness, elapsed: i64) -> Value {
    let now = T0 + 660 + elapsed;
    set(harness, "root", ProjectedStateV1::Unknown, now);
    harness.evaluate(now)
}

#[test]
fn four_hour_outage_bounds_new_custody_per_route() {
    let harness = failing_routes("failed");
    let mut attempts = std::collections::BTreeMap::<String, Vec<i64>>::new();
    let mut bytes = 0;
    for elapsed in (0..4 * 3600).step_by(120) {
        let report = pass(&harness, elapsed);
        for intent in report["intents"].as_array().unwrap() {
            assert_eq!(intent["outcome"], "failed");
            attempts
                .entry(intent["route_role"].as_str().unwrap().into())
                .or_default()
                .push(elapsed);
            bytes += fs::metadata(intent["intent_file"].as_str().unwrap())
                .unwrap()
                .len();
        }
    }
    let records = fs::read_dir(harness.path("fake/records")).unwrap().count();
    eprintln!(
        "4h: {} page, {} notice, {records} custody records, {bytes} intent bytes",
        attempts["page"].len(),
        attempts["notice"].len()
    );
    assert_eq!(records, attempts.values().map(Vec::len).sum::<usize>());
    for role in ["page", "notice"] {
        let times = &attempts[role];
        assert!((7..=10).contains(&times.len()), "{role}: {times:?}");
        assert!(times.windows(6).all(|six| six[5] - six[0] > 3600));
    }
}

#[test]
fn delivery_failure_is_visible_while_retries_wait() {
    let harness = failing_routes("failed");
    pass(&harness, 0);
    pass(&harness, 180);
    let report = pass(&harness, 240);
    assert!(intents(&report).is_empty());
    assert_eq!(
        report["delivery_failures"].as_array().map(Vec::len),
        Some(2)
    );
}

#[test]
fn pending_and_unknown_escalate_without_new_attempts() {
    for outcome in ["pending", "unknown"] {
        let harness = failing_routes(outcome);
        pass(&harness, 0);
        let report = pass(&harness, 3600);
        assert_eq!(
            report["delivery_failures"].as_array().map(Vec::len),
            Some(2),
            "{outcome}"
        );
        assert_eq!(harness.calls().len(), 2);
    }
}

fn unit_pass(harness: &Harness, path: &Path, elapsed: i64, down: bool) -> Value {
    let sample = if down {
        "cron-down.json"
    } else {
        "recovered.json"
    };
    write_status(path, &retimed(sample, T0 + elapsed, |_| {}));
    harness.evaluate(T0 + elapsed + 3)
}

#[test]
fn short_service_outages_raise_one_flap_notice() {
    let (harness, status) = nq_status_harness();
    for minute in 0..12 {
        unit_pass(&harness, &status, minute * 60, minute % 2 == 0);
    }
    let calls = harness.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls[0].contains("submit operations reference-service-flapping-cron.service-trigger"));
    assert_eq!(
        harness.state()["conditions"][CRON]["short_recoveries"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    for minute in [22, 23, 24, 25] {
        unit_pass(&harness, &status, minute * 60, false);
    }
    let calls = harness.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[1].contains("submit operations reference-service-flapping-cron.service-resolve"));
    assert!(harness.state()["conditions"][CRON].is_null());
}

#[test]
fn isolated_service_recoveries_stay_quiet() {
    let (harness, status) = nq_status_harness();
    for minute in [0, 60, 120] {
        unit_pass(&harness, &status, minute * 60, true);
        unit_pass(&harness, &status, minute * 60 + 60, false);
    }
    assert!(harness.calls().is_empty());
}

#[test]
fn uncertain_resolve_stays_visible_when_inactive() {
    let harness = failing_routes("accepted");
    pass(&harness, 0);
    harness.fake("next_state", "unknown");
    for offset in [720, 840, 1080, 7200] {
        set(&harness, "root", ProjectedStateV1::Healthy, T0 + offset);
        harness.evaluate(T0 + offset);
    }
    assert_eq!(harness.calls().len(), 4);
    let report = harness.report();
    assert_eq!(report["exit_code"], 3);
    let failures = report["delivery_failures"].as_array().unwrap();
    assert_eq!(failures.len(), 2);
    for failure in failures {
        assert_eq!(failure["rule"], "delivery-failure");
        assert_eq!(failure["site"], "reference");
        assert_eq!(failure["condition_id"], UNKNOWN_ROOT);
        assert_eq!(failure["action"], "resolve");
        assert_eq!(failure["outcome"], "unknown");
    }
}

#[test]
fn pending_escalates_at_configured_age() {
    let harness = failing_routes("pending");
    let path = harness.config_path();
    let config = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("delivery_failure_seconds = 240\n{config}")).unwrap();
    for offset in [0, 239, 240] {
        let now = T0 + 660 + offset;
        set(&harness, "root", ProjectedStateV1::Unknown, now);
        let output = harness.command(&[
            "evaluate",
            "--config",
            path.to_str().unwrap(),
            "--now",
            &rfc3339(now),
        ]);
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(
            harness.report()["delivery_failures"]
                .as_array()
                .unwrap()
                .len(),
            if offset == 240 { 2 } else { 0 }
        );
    }
    assert_eq!(harness.calls().len(), 2);
}

#[test]
fn digest_unknown_is_never_reissued_that_day() {
    let mut harness = Harness::new();
    harness
        .host_posture("root")
        .raw("[digest]\nat_utc = \"00:00\"\n");
    harness.fake("next_state", "unknown");
    for offset in [0, 900, 3600] {
        set(&harness, "root", ProjectedStateV1::Healthy, T0 + offset);
        harness.evaluate(T0 + offset);
    }
    assert_eq!(harness.calls().len(), 1);
    assert_eq!(
        harness.report()["delivery_failures"][0]["outcome"],
        "unknown"
    );
}

#[test]
fn interrupted_after_custody_replays_only_the_exact_event() {
    let harness = failing_routes("pending");
    harness.fake("crash_after", "");
    set(&harness, "root", ProjectedStateV1::Unknown, T0 + 660);
    assert_eq!(harness.evaluate_at(T0 + 660, &[]).status.code(), None);
    pass(&harness, 60);
    let report = pass(&harness, 180);
    assert_eq!(report["delivery_failures"].as_array().unwrap().len(), 2);
    let calls = harness.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(
        calls[0].strip_suffix(" new"),
        calls[1].strip_suffix(" existing")
    );
    assert_eq!(
        fs::read_dir(harness.path("fake/records")).unwrap().count(),
        2
    );
}

#[test]
fn missing_answer_cannot_start_a_fresh_dispatch() {
    let harness = failing_routes("accepted");
    harness.fake("lost_reply", "");
    pass(&harness, 0);
    let report = pass(&harness, 3600);
    assert_eq!(report["delivery_failures"].as_array().unwrap().len(), 2);
    assert_eq!(harness.calls().len(), 2);
    fs::remove_file(harness.path("fake/lost_reply")).unwrap();
    for offset in [4500, 4620] {
        set(&harness, "root", ProjectedStateV1::Healthy, T0 + offset);
        harness.evaluate(T0 + offset);
    }
    assert_eq!(harness.calls().len(), 4, "only the new resolves may go out");
}

#[test]
fn network_refusals_back_off_and_a_new_resolve_starts_fresh() {
    let harness = failing_routes("refused");
    for elapsed in [0, 180, 480] {
        assert_eq!(intents(&pass(&harness, elapsed)).len(), 2);
    }
    assert!(intents(&pass(&harness, 660)).is_empty());
    for offset in [1380, 1500] {
        set(&harness, "root", ProjectedStateV1::Healthy, T0 + offset);
        harness.evaluate(T0 + offset);
    }
    let resolve = harness.report();
    assert_eq!(intents(&resolve).len(), 2);
    assert_eq!(resolve["delivery_failures"], json!([]));
    harness.fake("next_state", "accepted");
    set(&harness, "root", ProjectedStateV1::Healthy, T0 + 1680);
    let settled = harness.evaluate(T0 + 1680);
    assert_eq!(intents(&settled).len(), 2);
    assert_eq!(settled["unresolved_deliveries"], json!([]));
    assert_eq!(settled["exit_code"], 0);
}

fn interrupt_retry(after_custody: bool) {
    let harness = failing_routes("failed");
    pass(&harness, 0);
    let initial = &harness.state()["conditions"][UNKNOWN_ROOT]["last_intent"];
    assert_eq!(initial["notice"]["notification_id"], "n1");
    assert_eq!(initial["page"]["notification_id"], "n2");
    harness.fake("next_state", "accepted");
    if after_custody {
        harness.fake("crash_after", "resubmit");
    } else {
        // Page resubmission can rely solely on NQ's retained failed record.
        let file = initial["page"]["intent_file"].as_str().unwrap();
        fs::remove_file(harness.path("state/intents").join(file)).unwrap();
        harness.fake("crash", "");
    }
    let at = T0 + 660 + 900;
    set(&harness, "root", ProjectedStateV1::Unknown, at);
    assert_eq!(harness.evaluate_at(at, &[]).status.code(), None);
    let plan = &harness.state()["conditions"][UNKNOWN_ROOT]["last_intent"];
    let event = plan["page"]["stable_event_id"].as_str().unwrap();
    assert_ne!(initial["page"]["stable_event_id"], event);
    assert!(plan["page"]["notification_id"].is_null());
    assert_eq!(harness.calls().len(), if after_custody { 4 } else { 2 });

    let recovered = pass(&harness, 960);
    pass(&harness, 4500);
    let calls = harness.calls();
    assert_eq!(calls.len(), if after_custody { 5 } else { 4 }, "{calls:?}");
    assert_eq!(
        calls[2],
        format!("submit operations {event} n3 accepted new")
    );
    assert_eq!(calls[3], format!("resubmit n2 {event} n4 accepted"));
    if after_custody {
        assert_eq!(
            calls[4],
            format!("submit pagerduty-ops {event} n4 accepted existing")
        );
    }
    assert_eq!(
        fs::read_dir(harness.path("fake/records")).unwrap().count(),
        4
    );
    let settled = &harness.state()["conditions"][UNKNOWN_ROOT]["last_intent"];
    for (role, id) in [("notice", "n3"), ("page", "n4")] {
        assert_eq!(settled[role]["stable_event_id"], event);
        assert_eq!(settled[role]["notification_id"], id);
        assert_eq!(settled[role]["retry"]["retries"], 1);
    }
    let page = recovered["intents"].as_array().unwrap().last().unwrap();
    assert_eq!(
        page["operation"],
        if after_custody {
            "submit_again"
        } else {
            "resubmit"
        }
    );
    assert_eq!(page["retry_of"], "n2");
    if !after_custody {
        assert_eq!(recovered["intents"][0]["retry_of"], "n1");
    }
    assert_eq!(page["notification_id"], "n4");
}

#[test]
fn interrupted_retry_before_custody_recovers_the_planned_event_without_local_page() {
    interrupt_retry(false);
}

#[test]
fn interrupted_retry_after_custody_reads_the_existing_record() {
    interrupt_retry(true);
}

#[test]
fn retry_without_an_answer_never_inherits_the_failed_record_id() {
    let harness = failing_routes("failed");
    pass(&harness, 0);
    harness.fake("lost_reply", "");
    let report = pass(&harness, 900);
    assert_eq!(intents(&report).len(), 2);
    for attempt in report["intents"].as_array().unwrap() {
        let role = attempt["route_role"].as_str().unwrap();
        let last = &harness.state()["conditions"][UNKNOWN_ROOT]["last_intent"][role];
        assert_eq!(last["outcome"], "unknown");
        assert!(last["notification_id"].is_null());
        assert_eq!(last["stable_event_id"], attempt["stable_event_id"]);
    }
    pass(&harness, 4500);
    assert_eq!(harness.calls().len(), 4);
}

#[test]
fn failed_or_refused_without_an_id_stays_visible_without_resubmission() {
    for outcome in ["failed", "refused"] {
        let harness = failing_routes(outcome);
        harness.fake("omit_id", "");
        let first = pass(&harness, 0);
        assert_eq!(intents(&first).len(), 2);
        for attempt in first["intents"].as_array().unwrap() {
            assert_eq!(attempt["outcome"], outcome);
            assert!(attempt.get("notification_id").is_none());
            assert!(Path::new(attempt["intent_file"].as_str().unwrap()).is_file());
        }
        let report = pass(&harness, 3600);
        assert!(intents(&report).is_empty());
        assert_eq!(harness.calls().len(), 2);
        assert_eq!(report["delivery_failures"].as_array().unwrap().len(), 2);
    }
}

#[test]
fn v8_failed_routes_resume_at_the_cap_across_restarts() {
    let harness = failing_routes("failed");
    pass(&harness, 0);
    let mut state = harness.state();
    for role in ["page", "notice"] {
        state["conditions"][UNKNOWN_ROOT]["last_intent"][role]
            .as_object_mut()
            .unwrap()
            .remove("retry");
    }
    fs::write(
        harness.path("state/state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    for elapsed in [180, 3239, 3600, 6839, 7200] {
        let report = pass(&harness, elapsed);
        let expected = if elapsed % 3600 == 0 { 2 } else { 0 };
        assert_eq!(intents(&report).len(), expected, "+{elapsed}");
    }
}

#[test]
fn v8_failed_digest_resumes_at_the_cap_until_day_change() {
    let mut harness = Harness::new();
    harness
        .host_posture("root")
        .raw("[digest]\nat_utc = \"00:00\"\n");
    harness.fake("next_state", "failed");
    set(&harness, "root", ProjectedStateV1::Healthy, T0);
    harness.evaluate(T0);
    let path = harness.path("state/digest.json");
    let mut record: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for field in ["retry", "route"] {
        record.as_object_mut().unwrap().remove(field);
    }
    fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
    for (elapsed, count) in [
        (3239, 1),
        (3600, 2),
        (6839, 2),
        (7200, 3),
        (43200, 4),
        (43350, 5),
    ] {
        set(&harness, "root", ProjectedStateV1::Healthy, T0 + elapsed);
        harness.evaluate(T0 + elapsed);
        assert_eq!(harness.calls().len(), count, "+{elapsed}");
    }
}
