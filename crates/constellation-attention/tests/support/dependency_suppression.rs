use super::*;

const API: &str = "constellation:reference:service:service-not-doing-its-job:api";
const DB: &str = "constellation:reference:service:service-not-doing-its-job:database";

fn service(name: &str, verdict: &str, parents: &[(&str, &str)]) -> Value {
    json!({
        "name": name,
        "verdict": verdict,
        "reason": format!("fixture evidence for {name}"),
        "dependencies": parents.iter().map(|(name, verdict)|
            json!({"service": name, "verdict": verdict})
        ).collect::<Vec<_>>(),
    })
}

fn publish_estate(h: &Harness, at: i64, site: &str, services: &[Value]) {
    fs::write(
        h.path("estate.json"),
        serde_json::to_vec(&json!({
            "schema": "constellation.estate/v1",
            "site": site,
            "generated_at": rfc3339(at),
            "registry_sha256": "a".repeat(64),
            "services": services,
        }))
        .unwrap(),
    )
    .unwrap();
}

fn down_api() -> Value {
    service("api", "DOWN", &[("database", "DOWN")])
}

fn down_db() -> Value {
    service("database", "DOWN", &[])
}

fn trigger(id: &str) -> (String, String, String) {
    (id.into(), "notice".into(), "trigger".into())
}

#[test]
fn dependency_hold_preserves_the_active_episode_across_processes_and_releases_on_parent_recovery() {
    let h = estate_harness();
    publish_estate(&h, T0, "reference", &[down_api(), down_db()]);
    assert!(intents(&h.evaluate(T0)).is_empty());

    publish_estate(&h, T0 + 660, "reference", &[down_api(), down_db()]);
    let triggered = h.evaluate(T0 + 660);
    assert_eq!(intents(&triggered), [trigger(DB)]);
    let api = condition(&triggered, API).unwrap();
    assert_eq!(api["active"], true);
    assert_eq!(api["observation"], "present");
    assert_eq!(api["transition"], "trigger");
    assert_eq!(api["reference"]["reason"], "fixture evidence for api");
    assert!(api["note"].as_str().unwrap().contains("database is DOWN"));
    let suppression = &triggered["suppressed_notifications"]["entries"][0];
    assert_eq!(suppression["condition_id"], API);
    assert_eq!(suppression["reason"], "dependency_down");
    assert_eq!(suppression["upstream_service"], "database");
    assert_eq!(suppression["estate_generated_at"], rfc3339(T0 + 660));
    let transition = suppression["transition_id"].clone();
    assert_eq!(
        h.state()["conditions"][API]["dependency_trigger_held"],
        true
    );

    publish_estate(&h, T0 + 720, "reference", &[down_api(), down_db()]);
    let restarted = h.evaluate(T0 + 720);
    assert!(intents(&restarted).is_empty());
    assert_eq!(
        condition(&restarted, API).unwrap()["first_seen"],
        rfc3339(T0)
    );

    let independent_api = service("api", "DOWN", &[("database", "OK")]);
    for offset in [780, 800] {
        publish_estate(
            &h,
            T0 + offset,
            "reference",
            &[independent_api.clone(), service("database", "OK", &[])],
        );
        let report = h.evaluate(T0 + offset);
        if offset == 780 {
            assert_eq!(intents(&report), [trigger(API)]);
            assert_eq!(report["intents"][0]["transition_id"], transition);
            assert_eq!(condition(&report, API).unwrap()["first_seen"], rfc3339(T0));
            assert_eq!(condition(&report, API).unwrap()["transition"], Value::Null);
        } else {
            assert!(intents(&report).is_empty());
        }
    }
    assert!(
        h.state()["conditions"][API]
            .get("dependency_trigger_held")
            .is_none()
    );
}

#[test]
fn dependency_hold_confirmed_child_recovery_does_not_send_a_notification_for_an_unsent_trigger() {
    let h = estate_harness();
    for offset in [0, 660] {
        publish_estate(&h, T0 + offset, "reference", &[down_api(), down_db()]);
        h.evaluate(T0 + offset);
    }
    for offset in [720, 840] {
        publish_estate(
            &h,
            T0 + offset,
            "reference",
            &[service("api", "OK", &[("database", "DOWN")]), down_db()],
        );
        let report = h.evaluate(T0 + offset);
        assert!(intents(&report).is_empty());
        if offset == 840 {
            let api = condition(&report, API).unwrap();
            assert_eq!(api["observation"], "clear");
            assert_eq!(api["active"], false);
            assert_eq!(api["transition"], "resolve");
            assert_eq!(
                report["suppressed_notifications"]["entries"][0]["reason"],
                "dependency_trigger_never_sent"
            );
        }
    }
    assert!(!h.calls().iter().any(|call| call.contains("its-job-api-")));
}

#[test]
fn dependency_hold_never_interferes_with_an_already_delivered_recovery() {
    let h = estate_harness();
    for offset in [0, 660] {
        publish_estate(
            &h,
            T0 + offset,
            "reference",
            &[service("api", "DOWN", &[]), down_db()],
        );
        h.evaluate(T0 + offset);
    }
    assert_eq!(
        h.state()["conditions"][API]["last_intent"]["notice"]["outcome"],
        "accepted"
    );
    for offset in [720, 840] {
        publish_estate(
            &h,
            T0 + offset,
            "reference",
            &[service("api", "OK", &[("database", "DOWN")]), down_db()],
        );
        let report = h.evaluate(T0 + offset);
        if offset == 840 {
            assert_eq!(
                intents(&report),
                [(API.into(), "notice".into(), "resolve".into())]
            );
        }
        assert_eq!(report["suppressed_notifications"]["count"], 0);
    }
}

#[test]
fn dependency_hold_releases_when_the_planned_upstream_notification_fails() {
    let h = estate_harness();
    h.fake("next_state", "failed");
    for offset in [0, 660, 720] {
        publish_estate(&h, T0 + offset, "reference", &[down_api(), down_db()]);
        let report = h.evaluate(T0 + offset);
        if offset == 660 {
            assert_eq!(intents(&report), [trigger(DB)]);
            assert_eq!(report["intents"][0]["outcome"], "failed");
            h.fake("next_state", "accepted");
        } else if offset == 720 {
            assert_eq!(intents(&report), [trigger(API)]);
            assert_eq!(report["suppressed_notifications"]["count"], 0);
        }
    }
}

#[test]
fn dependency_hold_uses_only_direct_upstreams_and_cycles_leave_notices_visible() {
    for (rows, eligible) in [
        (
            vec![
                down_api(),
                service("database", "DOWN", &[("disk", "DOWN")]),
                service("disk", "DOWN", &[]),
            ],
            vec![
                trigger(API),
                trigger("constellation:reference:service:service-not-doing-its-job:disk"),
            ],
        ),
        (
            vec![down_api(), service("database", "DOWN", &[("api", "DOWN")])],
            vec![trigger(API), trigger(DB)],
        ),
    ] {
        let h = estate_harness();
        for offset in [0, 660] {
            publish_estate(&h, T0 + offset, "reference", &rows);
            let report = h.evaluate(T0 + offset);
            if offset == 660 {
                assert_eq!(intents(&report), eligible, "{report}");
            }
        }
    }
}

fn endpoint_and_estate() -> Harness {
    let mut h = metric_alerts_harness();
    let path = h.path("estate.json");
    h.raw(&format!("[inputs.estate]\npath = {:?}\n", path.as_os_str()));
    h
}

fn endpoints_down(h: &Harness, at: i64) {
    write_endpoints(
        h,
        at,
        &[("api", "http", Some("1")), ("database", "tcp", Some("1"))],
        |_| {},
    );
}

#[test]
fn dependency_hold_endpoint_requires_current_local_corroborated_parent_failure() {
    for (site, age, parent, extra, should_hold) in [
        ("reference", 0, "DOWN", false, true),
        ("reference", 601, "DOWN", false, false),
        ("remote", 0, "DOWN", false, false),
        ("", 0, "DOWN", false, false),
        ("reference", 0, "DEGRADED", false, false),
        ("reference", 0, "PAUSED", false, false),
        ("reference", 0, "UNKNOWN", false, false),
        ("reference", 0, "DOWN", true, false),
    ] {
        let h = endpoint_and_estate();
        let mut rows = vec![down_api(), service("database", parent, &[])];
        if extra {
            rows.push(service("database", "DOWN", &[]));
        }
        for offset in [0, 90] {
            publish_estate(&h, T0 + offset - age, site, &rows);
            endpoints_down(&h, T0 + offset);
            let report = h.evaluate(T0 + offset);
            if offset == 90 {
                assert_eq!(
                    condition(&report, &endpoint_id("api")).unwrap()["dependency_trigger_held"],
                    should_hold,
                    "{site} age={age} parent={parent} duplicate={extra}"
                );
                assert_eq!(
                    intents(&report).contains(&trigger(&endpoint_id("api"))),
                    !should_hold
                );
                assert!(intents(&report).contains(&trigger(&endpoint_id("database"))));
            }
        }
    }
}

#[test]
fn dependency_hold_endpoint_expires_when_estate_becomes_stale_after_restart() {
    let h = endpoint_and_estate();
    for offset in [0, 90] {
        publish_estate(&h, T0 + offset, "reference", &[down_api(), down_db()]);
        endpoints_down(&h, T0 + offset);
        h.evaluate(T0 + offset);
    }
    let id = endpoint_id("api");
    assert_eq!(
        h.state()["conditions"][&id]["dependency_trigger_held"],
        true
    );
    endpoints_down(&h, T0 + 691);
    let result = h.evaluate(T0 + 691);
    assert_eq!(intents(&result), [trigger(&id)]);
    assert_eq!(condition(&result, &id).unwrap()["observation"], "present");
    assert_eq!(result["suppressed_notifications"]["count"], 0);
}

#[test]
fn dependency_hold_leaves_exact_unit_metrics_and_host_aggregates_independent() {
    let h = endpoint_and_estate();
    let mut app = down_api();
    app["runtime"] = json!({"kind": "systemd", "target": "api.service", "up": false});
    for offset in [0, 90] {
        publish_estate(&h, T0 + offset, "reference", &[app.clone(), down_db()]);
        write_endpoints(
            &h,
            T0 + offset,
            &[("api", "http", Some("1")), ("database", "tcp", Some("1"))],
            |document| {
                let base = document["rules"][0].clone();
                for (name, unit) in [("ApiOom", Some("api.service")), ("HostOom", None)] {
                    let mut rule = base.clone();
                    rule["name"] = json!(name);
                    let labels = rule["labels"].as_object_mut().unwrap();
                    for label in [
                        "constellation_service",
                        "probe",
                        "constellation_value_codes",
                    ] {
                        labels.remove(label);
                    }
                    if let Some(unit) = unit {
                        labels.extend([
                            ("attention_unit".into(), json!(unit)),
                            ("attention_site".into(), json!("reference")),
                            ("attention_signal".into(), json!("oom_kill")),
                        ]);
                    }
                    rule["instances"] = json!([{"value":"7", "state":"firing",
                        "labels":{"site":"reference", "instance":"fixture", "systemd_unit":unit}}]);
                    rule["firing_sites"] = json!({"reference": 1});
                    document["rules"].as_array_mut().unwrap().push(rule);
                }
            },
        );
        let evaluated = h.evaluate(T0 + offset);
        if offset == 90 {
            let unit = evaluated["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| {
                    row["rule"] == "metric-alert-firing"
                        && row["reference"]["systemd_unit"] == "api.service"
                })
                .unwrap();
            assert_eq!(unit["reference"]["signal"], "oom_kill");
            let calls = intents(&evaluated);
            assert!(calls.contains(&trigger(unit["id"].as_str().unwrap())));
            assert!(calls.contains(&trigger(
                "constellation:reference:host_posture:metric-alert-firing:host-oom"
            )));
            assert!(!calls.contains(&trigger(&endpoint_id("api"))));
            assert!(calls.contains(&trigger(&endpoint_id("database"))));
        }
    }
}
