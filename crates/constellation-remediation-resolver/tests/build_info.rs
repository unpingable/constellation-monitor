//! Probes exercise the packaged executable before config, stdin or state.

use std::process::{Command, Stdio};

fn binaries() -> [(&'static str, &'static str); 1] {
    [(
        "constellation-nq-unit-resolver",
        env!("CARGO_BIN_EXE_constellation-nq-unit-resolver"),
    )]
}

#[test]
fn packaged_binaries_report_identity_before_enrollment_stdin_or_state_access() {
    for (name, binary) in binaries() {
        let output = Command::new(binary)
            .arg("--build-info")
            .current_dir("/")
            .env_clear()
            .env("MONITOR_SOURCE_COMMIT", "not-a-runtime-override")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert!(output.stderr.is_empty(), "{name}: {output:?}");
        let info: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(info["component"], name);
        assert_eq!(
            info["source_commit"].as_str(),
            constellation_remediation_resolver::build_info::SOURCE_COMMIT
        );
        assert_eq!(
            info["build_id"].as_str(),
            constellation_remediation_resolver::build_info::BUILD_ID
        );
        assert_eq!(info["debug_assertions"], cfg!(debug_assertions));
        for flag in ["--version", "-V"] {
            let output = Command::new(binary)
                .arg(flag)
                .current_dir("/")
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(output.status.success(), "{name} {flag}: {output:?}");
            assert!(output.stderr.is_empty(), "{name} {flag}: {output:?}");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!(
                    "{name} {}\n",
                    constellation_remediation_resolver::build_info::VERSION_STRING
                )
            );
        }
    }
}

#[test]
fn only_sole_probes_bypass_the_normal_parser() {
    const USAGE: &str = "usage: constellation-nq-unit-resolver --config NQ_CONFIG \
--instance-id ID --unit UNIT --machine-id HEX32 --resolver-id ID \
[--claim not-active|active] [--nq-program PATH] [--window-records N] [--max-age-ms MS] \
[--max-page-bytes N] [--timeout-seconds S] [--print-basis] < request.json\n       constellation-nq-unit-resolver --build-info | --version | -V";
    for (name, binary) in binaries() {
        let invoke = |args: &[&str]| {
            Command::new(binary)
                .args(args)
                .env_clear()
                .stdin(Stdio::null())
                .output()
                .unwrap()
        };
        let refused = |args: &[&str], reason: &str| {
            let output = invoke(args);
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            assert!(output.stdout.is_empty(), "{args:?}");
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                format!("{name} refused: {reason}\n{USAGE}\n"),
                "{args:?}"
            );
        };
        refused(&[], "--config is required");
        refused(&["--unit"], "--unit needs a value");
        for flag in ["--build-info", "--version", "-V"] {
            refused(&[flag, "extra"], &format!("unknown flag {flag}"));
            refused(&["--print-basis", flag], &format!("{flag} needs a value"));
            refused(&["--config", flag], "--resolver-id is required");
        }
        let basis = invoke(&[
            "--print-basis",
            "--instance-id",
            "example",
            "--unit",
            "example.service",
            "--machine-id",
            "0123456789abcdef0123456789abcdef",
        ]);
        assert!(basis.status.success(), "{basis:?}");
        assert!(basis.stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&basis.stdout).unwrap();
        assert!(value["basis"].is_object());
        assert!(value["normalized_preconditions"].is_string());
    }
}
