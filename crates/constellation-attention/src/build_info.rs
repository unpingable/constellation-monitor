//! Build identity printed by `--version` and `--build-info`.

use serde::Serialize;

use crate::registry::REGISTRY_VERSION;

include!(concat!(env!("OUT_DIR"), "/build_identity.rs"));

/// The oldest NQ whose intent contract this build speaks (`response_class`).
pub const MINIMUM_NQ: &str = "0.2.2";
pub const BUILD_INFO_SCHEMA: &str = "constellation.attention_build_info.v1";

/// Final completion fields in published pass reports. This backport does not
/// advertise the newer route, delivery-exit-code or evaluator capabilities.
pub const REPORT_EXIT_FIELDS: &str = "report_exit_fields";
/// Metric alert acquisition codes hold open episodes through unavailable evidence.
pub const METRIC_VALUE_CODES_V1: &str = "metric_value_codes_v1";
/// Per-service notices for verified, statically declared endpoint probes.
pub const SERVICE_ENDPOINT_CONDITIONS_V1: &str = "service_endpoint_conditions_v1";
/// Opt-in historical closed-cycle support checks.
pub const NIGHTSHIFT_CYCLE_SUPPORT: &str = "nightshift_cycle_support";
/// Opt-in comparison with the boot clock of local Pulse filesystem support.
pub const NIGHTSHIFT_LOCAL_FILESYSTEM_BOOT: &str = "nightshift_local_filesystem_boot";
pub const CAPABILITIES: &[&str] = &[
    REPORT_EXIT_FIELDS,
    METRIC_VALUE_CODES_V1,
    SERVICE_ENDPOINT_CONDITIONS_V1,
    NIGHTSHIFT_CYCLE_SUPPORT,
    NIGHTSHIFT_LOCAL_FILESYSTEM_BOOT,
];

#[derive(Debug, Serialize)]
pub struct BuildInformation {
    pub schema: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    /// Explicit `MONITOR_SOURCE_COMMIT`, else `unavailable`.
    pub source_commit: &'static str,
    pub registry: &'static str,
    pub minimum_nq: &'static str,
    pub rustc: &'static str,
    pub build_id: Option<&'static str>,
    pub target: &'static str,
    pub debug_assertions: bool,
    /// Additive v1 field; older producers may omit it.
    pub capabilities: &'static [&'static str],
}

#[must_use]
pub const fn build_information() -> BuildInformation {
    BuildInformation {
        schema: BUILD_INFO_SCHEMA,
        name: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        source_commit: match SOURCE_COMMIT {
            Some(value) => value,
            None => "unavailable",
        },
        registry: REGISTRY_VERSION,
        minimum_nq: MINIMUM_NQ,
        rustc: match RUSTC {
            Some(value) => value,
            None => "unavailable",
        },
        build_id: BUILD_ID,
        target: TARGET,
        debug_assertions: cfg!(debug_assertions),
        capabilities: CAPABILITIES,
    }
}

/// `constellation-attention <version> (<source commit>)`.
#[must_use]
pub fn version_line() -> String {
    let info = build_information();
    format!("{} {} ({})", info.name, info.version, info.source_commit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_info_parses_and_names_the_minimum_nq() {
        let text = serde_json::to_string(&build_information()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["minimum_nq"], "0.2.2");
        assert_eq!(value["name"], "constellation-attention");
        assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(value["registry"], REGISTRY_VERSION);
        assert_eq!(
            value["capabilities"],
            serde_json::json!([
                "report_exit_fields",
                "metric_value_codes_v1",
                "service_endpoint_conditions_v1",
                "nightshift_cycle_support",
                "nightshift_local_filesystem_boot"
            ])
        );
        let commit = value["source_commit"].as_str().unwrap();
        assert!(
            commit == "unavailable"
                || (commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit())),
            "{commit}"
        );
        assert!(
            value["rustc"].as_str().unwrap().starts_with("rustc ")
                || value["rustc"] == "unavailable"
        );
        assert!(version_line().starts_with("constellation-attention "));
    }
}
