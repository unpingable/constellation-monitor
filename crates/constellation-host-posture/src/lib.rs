#![forbid(unsafe_code)]
//! Installed, single-profile host-posture runner.
//!
//! This crate composes the existing filesystem-capacity correspondence,
//! Pulse reactor, owner consequence adapter, and status projector. It owns no
//! diagnostic threshold or consequence rule.

mod publication_budget;
use publication_budget::PublicationBudget;

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use constellation_status_nq_filesystem_capacity::{
    CONSEQUENCE_SCHEMA_V1, FACT_OWNER, admit_live, fact_for, live_support_selector,
    operator_component_label, operator_detail, recommended_safe_reasons,
};
use constellation_status_projection::{
    AudienceClassV1, ComponentOutputFieldV1, ComponentPolicyV1, DisclosurePolicyV1,
    FactRequirementV1, LiveSupportSelectorV1, OutputComponentV1, PROJECTION_POLICY_SCHEMA_V1,
    ProjectedStateV1, ProjectionMomentV1, ProjectionPolicyV1, SourceFactClassV1,
    project_with_details, read_current_artifact,
};
use pulse_nq_load_correspondence::{
    Coproducer, CorrespondenceError, CorrespondenceProfileV1, DueExpiryAttemptV1,
    NQ_ARTIFACT_SCHEMA, NqEnrollmentV1, NqProducerV1, OccurrenceOutcomeV1, OccurrenceResultV1,
    PinnedNqExecutable, PulseEnrollmentV1, QuestionV1, SemanticIdentityV1,
    SubjectIncarnationWitness, VerifiedCorrespondenceV1, maintenance_admits_seal,
    read_regular_bounded, sha256_hex_of_file, write_create_new,
};
use pulse_runtime::{
    HistoricalJournal, JournalBoundsV1, JournalConfigV1, LocalCrashReactor,
    LocalQualificationInputsV1, MonotonicEpochV1, QualificationCorpusArtifactV1,
    QualificationResultsArtifactV1, ReactorConditionV1, ReactorConfigV1, ReactorSnapshotV1,
    ReceiverSchedulerRuntime, RuntimeBoundsV1, RuntimeConfigV1, build_local_qualification_package,
};
use pulse_types::{
    BuildIdentityV1, ClockId, DigestV1, IncarnationId, LocalActivationAcceptanceV1,
    QualificationCertificateV1, QualificationEvidenceReportV1, QualifiedArtifactManifestV1,
    ReceiverId, RuntimeBindingStateV1, RuntimeDependencyIdentityV1, SCHEMA_VERSION_V1,
    SourceIdentityV1, artifact_content_digest, canonical_artifact_bytes,
};
use rand_core::{OsRng, RngCore as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_CONFIG_BYTES: usize = 256 * 1_024;
const MAX_PROFILE_BYTES: usize = 64 * 1_024;
const MAX_PACKAGE_BYTES: usize = 2 * 1_024 * 1_024;
const MAX_NQ_ARTIFACT_BYTES: usize = 2 * 1_024 * 1_024;
const MAX_NQ_EXECUTABLE_BYTES: usize = 128 * 1_024 * 1_024;
const MAX_NQ_CONFIG_BYTES: usize = 256 * 1_024;
const CONDITION_KEY: &str = "nq.host_filesystem_capacity.pressure";
const CONDITION_OUTPUT: &str = "filesystem-capacity";
const FACT_ID: &str = "fact.nq.host_filesystem_capacity.pressure";
const BUILD_INFO_SCHEMA: &str = "constellation.host_posture.build_info.v1";
const UNAVAILABLE: &str = "unavailable";

/// Error code `run` returns when the Pulse reactor has latched a custody
/// failure. The reactor never returns to `Operational` in the same process,
/// so the runner publishes unknown, stops and leaves recovery to supervision.
pub const REACTOR_CUSTODY_LOST: &str = "reactor_custody_lost";

/// Process exit status for [`REACTOR_CUSTODY_LOST`] (`EX_TEMPFAIL`). It is
/// distinct from usage faults (2) and every other runner error (1), so the
/// service manager can restart this case and only this case.
pub const REACTOR_CUSTODY_EXIT_CODE: i32 = 75;

const SOURCE_REPOSITORY: &str = match option_env!("CONSTELLATION_HOST_POSTURE_SOURCE_REPOSITORY") {
    Some(value) => value,
    None => UNAVAILABLE,
};
const SOURCE_COMMIT: &str = match option_env!("CONSTELLATION_HOST_POSTURE_SOURCE_COMMIT") {
    Some(value) => value,
    None => UNAVAILABLE,
};
const SOURCE_TREE_DIGEST: &str = match option_env!("CONSTELLATION_HOST_POSTURE_SOURCE_TREE_DIGEST")
{
    Some(value) => value,
    None => UNAVAILABLE,
};
const TOOLCHAIN_IDENTITY: &str = match option_env!("CONSTELLATION_HOST_POSTURE_TOOLCHAIN_IDENTITY")
{
    Some(value) => value,
    None => UNAVAILABLE,
};
const TARGET_TRIPLE: &str = match option_env!("CONSTELLATION_HOST_POSTURE_TARGET_TRIPLE") {
    Some(value) => value,
    None => UNAVAILABLE,
};
const BUILD_PROFILE: &str = match option_env!("CONSTELLATION_HOST_POSTURE_BUILD_PROFILE") {
    Some(value) => value,
    None => UNAVAILABLE,
};
const ENABLED_FEATURES: &str = match option_env!("CONSTELLATION_HOST_POSTURE_ENABLED_FEATURES_JSON")
{
    Some(value) => value,
    None => UNAVAILABLE,
};
const CARGO_LOCK_DIGEST: &str = match option_env!("CONSTELLATION_HOST_POSTURE_CARGO_LOCK_DIGEST") {
    Some(value) => value,
    None => UNAVAILABLE,
};

#[derive(Debug, Serialize)]
pub struct BuildInformation {
    schema: &'static str,
    component: &'static str,
    version: &'static str,
    source_repository: &'static str,
    source_commit: &'static str,
    source_tree_digest: &'static str,
    toolchain_identity: &'static str,
    target_triple: &'static str,
    build_profile: &'static str,
    enabled_features_json: &'static str,
    cargo_lock_digest: &'static str,
}

#[must_use]
pub const fn build_information() -> BuildInformation {
    BuildInformation {
        schema: BUILD_INFO_SCHEMA,
        component: "constellation-host-posture",
        version: env!("CARGO_PKG_VERSION"),
        source_repository: SOURCE_REPOSITORY,
        source_commit: SOURCE_COMMIT,
        source_tree_digest: SOURCE_TREE_DIGEST,
        toolchain_identity: TOOLCHAIN_IDENTITY,
        target_triple: TARGET_TRIPLE,
        build_profile: BUILD_PROFILE,
        enabled_features_json: ENABLED_FEATURES,
        cargo_lock_digest: CARGO_LOCK_DIGEST,
    }
}

#[derive(Debug)]
pub struct HostPostureError {
    pub code: &'static str,
    pub detail: String,
}

impl HostPostureError {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for HostPostureError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for HostPostureError {}

type Result<T> = std::result::Result<T, HostPostureError>;

fn map_error(code: &'static str, error: impl std::fmt::Display) -> HostPostureError {
    HostPostureError::new(code, error.to_string())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPostureConfig {
    #[serde(skip)]
    loaded_from: PathBuf,
    #[serde(skip)]
    loaded_digest: Option<DigestV1>,
    pub service_uid: u32,
    pub profile_path: PathBuf,
    pub nq_executable: PathBuf,
    pub nq_config: PathBuf,
    pub qualification_package_dir: PathBuf,
    pub state_root: PathBuf,
    pub publication_root: PathBuf,
    pub receiver_id: String,
    pub mountpoint_label: String,
    pub acquisition_interval_ms: u64,
    pub projection_interval_ms: u64,
    pub withdrawal_publication_tolerance_ms: u64,
    pub maximum_trusted_lifetime_ms: u64,
    pub maximum_occurrences: u64,
    pub maximum_publications: u64,
    pub runtime_bounds: RuntimeBoundsV1,
    pub journal_bounds: JournalBoundsV1,
    pub reactor: ReactorConfigV1,
    pub enrollment: EnrollmentConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification: Option<QualificationPreparationConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentConfig {
    pub instance_id: String,
    pub observer_id: String,
    pub consumer_id: String,
    pub policy_generation: String,
    pub observation_policy_generation: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualificationPreparationConfig {
    pub corpus_path: PathBuf,
    pub results_path: PathBuf,
    pub source: SourceIdentityV1,
    pub build: BuildIdentityV1,
    pub platform_assumptions: Vec<String>,
    pub declared_claims: Vec<String>,
    pub nonclaims: Vec<String>,
    #[serde(default)]
    pub supersedes_manifest_digests: Vec<DigestV1>,
    pub lifecycle_authority_id: String,
    pub issuance_id: String,
    pub issuer_id: String,
}

impl HostPostureConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(HostPostureError::new(
                "relative_path",
                "runner configuration path must be absolute",
            ));
        }
        let bytes = read_regular_bounded(path, MAX_CONFIG_BYTES)
            .map_err(|error| map_error("config_read", error))?;
        let text =
            std::str::from_utf8(&bytes).map_err(|error| map_error("config_decode", error))?;
        let mut config: Self =
            toml::from_str(text).map_err(|error| map_error("config_decode", error))?;
        config.loaded_from = path.to_path_buf();
        config.loaded_digest = Some(artifact_content_digest(&bytes));
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        if self.service_uid == 0 {
            return Err(HostPostureError::new(
                "invalid_service_uid",
                "runner service uid must be a dedicated non-root identity",
            ));
        }
        for (name, path) in [
            ("profile_path", &self.profile_path),
            ("nq_executable", &self.nq_executable),
            ("nq_config", &self.nq_config),
            ("qualification_package_dir", &self.qualification_package_dir),
            ("state_root", &self.state_root),
            ("publication_root", &self.publication_root),
        ] {
            if !path.is_absolute() {
                return Err(HostPostureError::new(
                    "relative_path",
                    format!("{name} must be absolute"),
                ));
            }
        }
        if self.acquisition_interval_ms == 0
            || self.projection_interval_ms == 0
            || self.withdrawal_publication_tolerance_ms == 0
            || self.maximum_trusted_lifetime_ms == 0
            || self.maximum_occurrences == 0
            || self.maximum_publications == 0
        {
            return Err(HostPostureError::new(
                "invalid_bound",
                "intervals, trusted lifetime, and occurrence bound must be positive",
            ));
        }
        if self.projection_interval_ms > self.withdrawal_publication_tolerance_ms
            || self.withdrawal_publication_tolerance_ms > 5_000
        {
            return Err(HostPostureError::new(
                "invalid_projection_cadence",
                "projection cadence must meet the explicit withdrawal tolerance, which may not exceed 5000 ms for this installed profile",
            ));
        }
        let withdrawal_delay = self
            .projection_interval_ms
            .checked_add(self.reactor.command_response_timeout_ms)
            .ok_or_else(|| {
                HostPostureError::new(
                    "invalid_projection_cadence",
                    "projection interval plus reactor command timeout overflows",
                )
            })?;
        if self.reactor.command_response_timeout_ms == 0
            || withdrawal_delay > self.withdrawal_publication_tolerance_ms
        {
            return Err(HostPostureError::new(
                "invalid_projection_cadence",
                "projection interval plus reactor command timeout must fit the explicit withdrawal-publication tolerance",
            ));
        }
        if self.reactor.deliberate_deadline_delay_ms != 0
            || self.reactor.journal_durability != pulse_runtime::JournalDurabilityModeV1::FileSynced
        {
            return Err(HostPostureError::new(
                "invalid_reactor_config",
                "installed runner requires zero deliberate deadline delay and file-synced journal durability",
            ));
        }
        if self.publication_root != self.state_root.join("status") {
            return Err(HostPostureError::new(
                "invalid_publication_root",
                "publication_root must be the status child of state_root so one writer lock covers both stores",
            ));
        }
        if self.acquisition_interval_ms
            >= QuestionV1::HostFilesystemCapacityPressureV1.frame_validity_ms()
        {
            return Err(HostPostureError::new(
                "invalid_cadence",
                "acquisition cadence must be shorter than the Pulse frame-validity window",
            ));
        }
        self.runtime_bounds
            .validate()
            .map_err(|error| map_error("runtime_config", error))?;
        self.journal_bounds
            .validate()
            .map_err(|error| map_error("journal_config", error))?;
        if self.receiver_id.is_empty() || self.mountpoint_label.is_empty() {
            return Err(HostPostureError::new(
                "invalid_config",
                "receiver identity and mountpoint label must be nonempty",
            ));
        }
        if let Some(qualification) = &self.qualification {
            for (name, path) in [
                ("qualification.corpus_path", &qualification.corpus_path),
                ("qualification.results_path", &qualification.results_path),
            ] {
                if !path.is_absolute() {
                    return Err(HostPostureError::new(
                        "relative_path",
                        format!("{name} must be absolute"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn journal_path(&self) -> PathBuf {
        self.state_root.join("pulse.journal")
    }
    fn intent_dir(&self) -> PathBuf {
        self.state_root.join("intent")
    }
    fn audit_dir(&self) -> PathBuf {
        self.state_root.join("audit")
    }
    fn lock_path(&self) -> PathBuf {
        self.state_root.join("writer.lock")
    }
}

pub struct LinuxBootWitness;

impl SubjectIncarnationWitness for LinuxBootWitness {
    fn current(&self) -> std::result::Result<IncarnationId, CorrespondenceError> {
        let value = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| CorrespondenceError::new("boot_identity", error.to_string()))?;
        let value = value.trim();
        if value.is_empty() {
            return Err(CorrespondenceError::new(
                "boot_identity",
                "Linux boot identity is empty",
            ));
        }
        Ok(IncarnationId::new(format!("linux-boot:{value}")))
    }
}

#[derive(Clone)]
struct ProcessIdentity {
    receiver_incarnation: IncarnationId,
    clock_id: ClockId,
    epoch_id: IncarnationId,
    activation_id: String,
}

fn fresh_process_identity() -> Result<ProcessIdentity> {
    let mut random = [0_u8; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|error| map_error("process_identity_randomness", error))?;
    let suffix = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(ProcessIdentity {
        receiver_incarnation: IncarnationId::new(format!(
            "receiver-incarnation:host-posture:{suffix}"
        )),
        clock_id: ClockId::new(format!("clock:host-posture:{suffix}")),
        epoch_id: IncarnationId::new(format!("epoch:host-posture:{suffix}")),
        activation_id: format!("activation:host-posture:{suffix}"),
    })
}

fn load_profile(config: &HostPostureConfig) -> Result<CorrespondenceProfileV1> {
    let bytes = read_regular_bounded(&config.profile_path, MAX_PROFILE_BYTES)
        .map_err(|error| map_error("profile_read", error))?;
    let profile = CorrespondenceProfileV1::decode(&bytes)
        .map_err(|error| map_error("profile_decode", error))?;
    if profile
        .question()
        .map_err(|error| map_error("profile_decode", error))?
        != QuestionV1::HostFilesystemCapacityPressureV1
    {
        return Err(HostPostureError::new(
            "profile_question",
            "runner accepts only the filesystem-capacity-pressure question",
        ));
    }
    if profile.nq.executable_path != config.nq_executable
        || profile.nq.config_path != config.nq_config
        || profile.nq.instance_id != config.enrollment.instance_id
        || profile.pulse.observer_id != config.enrollment.observer_id
        || profile.pulse.consumer_id != config.enrollment.consumer_id
        || profile.pulse.policy_generation != config.enrollment.policy_generation
        || profile.pulse.observation_policy_generation
            != config.enrollment.observation_policy_generation
    {
        return Err(HostPostureError::new(
            "profile_enrollment",
            "profile NQ or Pulse enrollment differs from runner configuration",
        ));
    }
    Ok(profile)
}

fn embedded_source_and_build() -> Result<(SourceIdentityV1, BuildIdentityV1)> {
    for (name, value) in [
        ("source repository", SOURCE_REPOSITORY),
        ("source commit", SOURCE_COMMIT),
        ("source tree digest", SOURCE_TREE_DIGEST),
        ("toolchain identity", TOOLCHAIN_IDENTITY),
        ("target triple", TARGET_TRIPLE),
        ("build profile", BUILD_PROFILE),
        ("enabled features", ENABLED_FEATURES),
        ("Cargo.lock digest", CARGO_LOCK_DIGEST),
    ] {
        if value == UNAVAILABLE {
            return Err(HostPostureError::new(
                "build_identity_unavailable",
                format!("the executable was built without an embedded {name}"),
            ));
        }
    }
    let enabled_features = serde_json::from_str::<Vec<String>>(ENABLED_FEATURES)
        .map_err(|error| map_error("build_identity", error))?;
    let source = SourceIdentityV1 {
        repository_identity: SOURCE_REPOSITORY.to_owned(),
        commit: SOURCE_COMMIT.to_owned(),
        source_tree_digest: DigestV1(SOURCE_TREE_DIGEST.to_owned()),
        dirty: false,
    };
    let build = BuildIdentityV1 {
        toolchain_identity: TOOLCHAIN_IDENTITY.to_owned(),
        target_triple: TARGET_TRIPLE.to_owned(),
        build_profile: BUILD_PROFILE.to_owned(),
        enabled_features,
        runtime_dependencies: vec![RuntimeDependencyIdentityV1 {
            name: "workspace-cargo-lock".to_owned(),
            version: "Cargo.lock-v4".to_owned(),
            source_digest: DigestV1(CARGO_LOCK_DIGEST.to_owned()),
        }],
    };
    Ok((source, build))
}

/// Render the authoring example with the executable's actual embedded build
/// record. An unqualified development build prints explicit `unavailable`
/// values rather than inventing a source identity.
#[must_use]
pub fn example_config() -> String {
    let rendered_features = if ENABLED_FEATURES == UNAVAILABLE {
        "[\"unavailable\"]"
    } else {
        ENABLED_FEATURES
    };
    include_str!("../examples/host-posture.toml")
        .replace("REPLACE_SOURCE_REPOSITORY", SOURCE_REPOSITORY)
        .replace("REPLACE_WITH_CLEAN_40_HEX_COMMIT", SOURCE_COMMIT)
        .replace("REPLACE_SOURCE_TREE_DIGEST", SOURCE_TREE_DIGEST)
        .replace("REPLACE_TOOLCHAIN_IDENTITY", TOOLCHAIN_IDENTITY)
        .replace("REPLACE_TARGET_TRIPLE", TARGET_TRIPLE)
        .replace("REPLACE_BUILD_PROFILE", BUILD_PROFILE)
        .replace("REPLACE_ENABLED_FEATURES_JSON", rendered_features)
        .replace("REPLACE_CARGO_LOCK_DIGEST", CARGO_LOCK_DIGEST)
}

fn emit_runtime_identity(
    phase: &str,
    config: &HostPostureConfig,
    profile: &CorrespondenceProfileV1,
    process: &ProcessIdentity,
) -> Result<()> {
    let config_digest = config.loaded_digest.as_ref().ok_or_else(|| {
        HostPostureError::new(
            "config_identity",
            "configuration has no digest of its exact loaded bytes",
        )
    })?;
    println!(
        "identity phase={phase} pid={} config={} profile={} receiver_incarnation={} clock={} activation={}",
        std::process::id(),
        config_digest,
        profile.digest(),
        process.receiver_incarnation.as_str(),
        process.clock_id.as_str(),
        process.activation_id,
    );
    Ok(())
}

fn runtime_config(config: &HostPostureConfig, process: &ProcessIdentity) -> RuntimeConfigV1 {
    RuntimeConfigV1 {
        schema_version: SCHEMA_VERSION_V1,
        receiver: ReceiverId::new(config.receiver_id.clone()),
        receiver_incarnation: process.receiver_incarnation.clone(),
        clock_id: process.clock_id.clone(),
        transport_custody_policy: None,
        bounds: config.runtime_bounds,
    }
}

struct PackageBytes {
    manifest: Vec<u8>,
    report: Vec<u8>,
    certificate: Vec<u8>,
    acceptance: LocalActivationAcceptanceV1,
}

fn load_package(directory: &Path) -> Result<PackageBytes> {
    let manifest = read_regular_bounded(&directory.join("manifest.json"), MAX_PACKAGE_BYTES)
        .map_err(|error| map_error("qualification_package", error))?;
    QualifiedArtifactManifestV1::decode_canonical(&manifest)
        .map_err(|error| map_error("qualification_package", error))?;
    let report = read_regular_bounded(&directory.join("report.json"), MAX_PACKAGE_BYTES)
        .map_err(|error| map_error("qualification_package", error))?;
    QualificationEvidenceReportV1::decode_canonical(&report)
        .map_err(|error| map_error("qualification_package", error))?;
    let certificate = read_regular_bounded(&directory.join("certificate.json"), MAX_PACKAGE_BYTES)
        .map_err(|error| map_error("qualification_package", error))?;
    QualificationCertificateV1::decode_canonical(&certificate)
        .map_err(|error| map_error("qualification_package", error))?;
    let acceptance_bytes =
        read_regular_bounded(&directory.join("acceptance.json"), MAX_PACKAGE_BYTES)
            .map_err(|error| map_error("qualification_package", error))?;
    let acceptance: LocalActivationAcceptanceV1 = serde_json::from_slice(&acceptance_bytes)
        .map_err(|error| map_error("qualification_package", error))?;
    acceptance
        .validate()
        .map_err(|error| map_error("qualification_package", error))?;
    if canonical_artifact_bytes(&acceptance)
        .map_err(|error| map_error("qualification_package", error))?
        != acceptance_bytes
    {
        return Err(HostPostureError::new(
            "qualification_package",
            "acceptance bytes are not canonical",
        ));
    }
    Ok(PackageBytes {
        manifest,
        report,
        certificate,
        acceptance,
    })
}

fn json_field<'a>(value: &'a Value, pointer: &str) -> Result<&'a Value> {
    value.pointer(pointer).ok_or_else(|| {
        HostPostureError::new(
            "initial_artifact",
            format!("initial NQ artifact has no {pointer}"),
        )
    })
}

fn json_string(value: &Value, pointer: &str) -> Result<String> {
    json_field(value, pointer)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            HostPostureError::new(
                "initial_artifact",
                format!("initial NQ artifact {pointer} is not a string"),
            )
        })
}

fn json_identity(value: &Value, pointer: &str) -> Result<SemanticIdentityV1> {
    serde_json::from_value(json_field(value, pointer)?.clone())
        .map_err(|error| map_error("initial_artifact", error))
}

/// Seal the existing correspondence profile from one retained initial native
/// NQ diagnostic. NQ owns every copied diagnostic identity; the deployment
/// supplies only its Pulse enrollment identities.
pub fn enroll(config: &HostPostureConfig, initial_artifact: &Path) -> Result<String> {
    let bytes = read_regular_bounded(initial_artifact, MAX_NQ_ARTIFACT_BYTES)
        .map_err(|error| map_error("initial_artifact", error))?;
    let artifact: Value =
        serde_json::from_slice(&bytes).map_err(|error| map_error("initial_artifact", error))?;
    let question = QuestionV1::HostFilesystemCapacityPressureV1;
    if json_string(&artifact, "/schema")? != NQ_ARTIFACT_SCHEMA
        || json_identity(&artifact, "/profile")? != question.nq_profile_identity()
        || json_identity(&artifact, "/question")? != question.question_identity()
    {
        return Err(HostPostureError::new(
            "initial_artifact",
            "initial diagnostic does not name the filesystem-capacity question and profile",
        ));
    }
    let profile = CorrespondenceProfileV1::seal_for(
        question,
        NqEnrollmentV1 {
            instance_id: config.enrollment.instance_id.clone(),
            subject_id: json_string(&artifact, "/subject/id")?,
            subject_scope: json_identity(&artifact, "/subject/scope")?,
            vantage: json_identity(&artifact, "/vantage")?,
            profile_semantic_id: json_string(&artifact, "/profile_semantic_id")?,
            threshold_policy: json_identity(&artifact, "/threshold_policy")?,
            evaluator: json_identity(&artifact, "/evaluator")?,
            state_model: json_identity(&artifact, "/state_model")?,
            producer: serde_json::from_value::<NqProducerV1>(
                json_field(&artifact, "/producer")?.clone(),
            )
            .map_err(|error| map_error("initial_artifact", error))?,
            executable_path: config.nq_executable.clone(),
            executable_sha256: sha256_hex_of_file(&config.nq_executable, MAX_NQ_EXECUTABLE_BYTES)
                .map_err(|error| map_error("nq_executable", error))?,
            config_path: config.nq_config.clone(),
            config_sha256: sha256_hex_of_file(&config.nq_config, MAX_NQ_CONFIG_BYTES)
                .map_err(|error| map_error("nq_config", error))?,
        },
        PulseEnrollmentV1 {
            observer_id: config.enrollment.observer_id.clone(),
            consumer_id: config.enrollment.consumer_id.clone(),
            policy_generation: config.enrollment.policy_generation.clone(),
            observation_policy_generation: config.enrollment.observation_policy_generation.clone(),
        },
    )
    .map_err(|error| map_error("profile_enrollment", error))?;
    let profile_bytes =
        serde_jcs::to_vec(&profile).map_err(|error| map_error("profile_enrollment", error))?;
    write_create_new(&config.profile_path, &profile_bytes, 0o640)
        .map_err(|error| map_error("profile_write", error))?;
    Ok(profile.digest().to_owned())
}

fn qualification_inputs(config: &HostPostureConfig) -> Result<LocalQualificationInputsV1> {
    let qualification = config.qualification.as_ref().ok_or_else(|| {
        HostPostureError::new(
            "qualification_config",
            "offline preparation requires the qualification configuration section",
        )
    })?;
    let corpus_bytes = read_regular_bounded(&qualification.corpus_path, MAX_PACKAGE_BYTES)
        .map_err(|error| map_error("qualification_corpus", error))?;
    let corpus = QualificationCorpusArtifactV1::decode_canonical(&corpus_bytes)
        .map_err(|error| map_error("qualification_corpus", error))?;
    let results_bytes = read_regular_bounded(&qualification.results_path, MAX_PACKAGE_BYTES)
        .map_err(|error| map_error("qualification_results", error))?;
    let results = QualificationResultsArtifactV1::decode_canonical(&results_bytes)
        .map_err(|error| map_error("qualification_results", error))?;
    let (embedded_source, embedded_build) = embedded_source_and_build()?;
    if qualification.source != embedded_source || qualification.build != embedded_build {
        return Err(HostPostureError::new(
            "qualification_build_mismatch",
            "qualification source/build does not exactly match the executable's embedded clean-build record",
        ));
    }
    Ok(LocalQualificationInputsV1 {
        source: embedded_source,
        build: embedded_build,
        platform_assumptions: qualification.platform_assumptions.clone(),
        declared_claims: qualification.declared_claims.clone(),
        nonclaims: qualification.nonclaims.clone(),
        supersedes_manifest_digests: qualification.supersedes_manifest_digests.clone(),
        lifecycle_authority_id: qualification.lifecycle_authority_id.clone(),
        corpus_bytes,
        results_bytes,
        command_results: results.command_results,
        hostile_scenarios: corpus.hostile_scenarios,
        total_tests_passed: results.total_tests_passed,
        issuance_id: qualification.issuance_id.clone(),
        issuer_id: qualification.issuer_id.clone(),
    })
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(path)
        .map_err(|error| map_error("qualification_write", error))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| map_error("qualification_write", error))
}

/// Assemble a reusable exact package from retained, canonical, already-run
/// qualification evidence. This command executes no qualification command and
/// cannot turn a declared requirement into a passing observation.
pub fn prepare_qualification(config: &HostPostureConfig, output: &Path) -> Result<String> {
    if !output.is_absolute() {
        return Err(HostPostureError::new(
            "relative_path",
            "qualification output directory must be absolute",
        ));
    }
    let profile = load_profile(config)?;
    let process = fresh_process_identity()?;
    emit_runtime_identity("prepare-qualification", config, &profile, &process)?;
    let runtime_config = runtime_config(config, &process);
    let subject_incarnation = LinuxBootWitness
        .current()
        .map_err(|error| map_error("boot_identity", error))?;
    let registration = profile
        .consumer_registration(subject_incarnation, &process.activation_id)
        .map_err(|error| map_error("registration", error))?;
    let package = build_local_qualification_package(
        &runtime_config,
        &registration,
        qualification_inputs(config)?,
    )
    .map_err(|error| map_error("qualification_prepare", error))?;
    fs::create_dir(output).map_err(|error| map_error("qualification_write", error))?;
    fs::set_permissions(output, fs::Permissions::from_mode(0o700))
        .map_err(|error| map_error("qualification_write", error))?;
    write_new_file(
        &output.join("manifest.json"),
        &package
            .manifest_bytes()
            .map_err(|error| map_error("qualification_prepare", error))?,
    )?;
    write_new_file(
        &output.join("report.json"),
        &package
            .report_bytes()
            .map_err(|error| map_error("qualification_prepare", error))?,
    )?;
    write_new_file(
        &output.join("certificate.json"),
        &package
            .certificate_bytes()
            .map_err(|error| map_error("qualification_prepare", error))?,
    )?;
    write_new_file(
        &output.join("acceptance.json"),
        &canonical_artifact_bytes(&package.acceptance)
            .map_err(|error| map_error("qualification_prepare", error))?,
    )?;
    File::open(output)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| map_error("qualification_write", error))?;
    Ok(package.certificate.certificate_digest.as_str().to_owned())
}

fn validate_private_directory(path: &Path, name: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| map_error("path", error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(HostPostureError::new(
            "path",
            format!("{name} must be a real directory"),
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(HostPostureError::new(
            "path_permissions",
            format!("{name} must not grant group or other permissions"),
        ));
    }
    Ok(())
}

fn validate_service_directory(path: &Path, name: &str, service_uid: u32) -> Result<()> {
    validate_private_directory(path, name)?;
    let metadata = fs::symlink_metadata(path).map_err(|error| map_error("path", error))?;
    if metadata.uid() != service_uid {
        return Err(HostPostureError::new(
            "path_owner",
            format!("{name} must be owned by the configured service uid"),
        ));
    }
    Ok(())
}

fn ensure_service_store_directory(path: &Path, name: &str, service_uid: u32) -> Result<()> {
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(path)
            .map_err(|error| map_error("store_directory", error))?;
    }
    validate_service_directory(path, name, service_uid)
}

fn ensure_service_store_directories(config: &HostPostureConfig) -> Result<()> {
    ensure_service_store_directory(&config.intent_dir(), "intent store", config.service_uid)?;
    ensure_service_store_directory(&config.audit_dir(), "audit store", config.service_uid)
}

fn validate_service_readonly_path(
    path: &Path,
    name: &str,
    service_uid: u32,
    directory: bool,
) -> Result<()> {
    let mut current = Some(path);
    let mut leaf = true;
    while let Some(candidate) = current {
        let metadata = fs::symlink_metadata(candidate).map_err(|error| map_error("path", error))?;
        if metadata.file_type().is_symlink()
            || (leaf && directory && !metadata.is_dir())
            || (leaf && !directory && !metadata.is_file())
            || (!leaf && !metadata.is_dir())
        {
            return Err(HostPostureError::new(
                "path",
                format!("{name} and every ancestor must have the expected real file type"),
            ));
        }
        if metadata.uid() == service_uid || metadata.permissions().mode() & 0o022 != 0 {
            return Err(HostPostureError::new(
                "path_permissions",
                format!(
                    "{name} and every ancestor must be owned outside the service uid and not group- or other-writable"
                ),
            ));
        }
        current = candidate.parent();
        leaf = false;
    }
    Ok(())
}

fn validate_installed_custody(config: &HostPostureConfig) -> Result<()> {
    validate_service_readonly_path(
        &config.loaded_from,
        "runner config",
        config.service_uid,
        false,
    )?;
    validate_service_readonly_path(
        &config.profile_path,
        "correspondence profile",
        config.service_uid,
        false,
    )?;
    validate_service_readonly_path(
        &config.nq_executable,
        "NQ executable",
        config.service_uid,
        false,
    )?;
    validate_service_readonly_path(&config.nq_config, "NQ config", config.service_uid, false)?;
    validate_service_readonly_path(
        &config.qualification_package_dir,
        "qualification package directory",
        config.service_uid,
        true,
    )?;
    for name in [
        "manifest.json",
        "report.json",
        "certificate.json",
        "acceptance.json",
    ] {
        validate_service_readonly_path(
            &config.qualification_package_dir.join(name),
            "qualification package file",
            config.service_uid,
            false,
        )?;
    }
    let running_executable = fs::canonicalize("/proc/self/exe")
        .map_err(|error| map_error("running_executable", error))?;
    validate_service_readonly_path(
        &running_executable,
        "running executable",
        config.service_uid,
        false,
    )?;
    Ok(())
}

fn effective_uid() -> Result<u32> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|error| map_error("process_identity", error))?;
    let uid_line = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .ok_or_else(|| {
            HostPostureError::new("process_identity", "/proc/self/status has no Uid row")
        })?;
    uid_line
        .split_ascii_whitespace()
        .nth(2)
        .ok_or_else(|| HostPostureError::new("process_identity", "Uid row has no effective uid"))?
        .parse::<u32>()
        .map_err(|error| map_error("process_identity", error))
}

fn validate_service_identity(config: &HostPostureConfig) -> Result<()> {
    let effective = effective_uid()?;
    if effective != config.service_uid {
        return Err(HostPostureError::new(
            "process_identity",
            format!(
                "effective uid {effective} differs from configured service uid {}",
                config.service_uid
            ),
        ));
    }
    Ok(())
}

fn count_regular_store_entries(path: &Path, bound: u64, name: &str) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| map_error("store_bound", error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(HostPostureError::new(
            "store_bound",
            format!("{name} must be a real directory"),
        ));
    }
    let mut count = 0_u64;
    for entry in fs::read_dir(path).map_err(|error| map_error("store_bound", error))? {
        let entry = entry.map_err(|error| map_error("store_bound", error))?;
        // Use the directory's native type where available. The standard
        // library falls back to no-follow metadata when the type is unknown.
        let file_type = entry
            .file_type()
            .map_err(|error| map_error("store_bound", error))?;
        if file_type.is_symlink() || !file_type.is_file() {
            return Err(HostPostureError::new(
                "store_bound",
                format!("{name} contains a non-regular entry"),
            ));
        }
        count = count.saturating_add(1);
        if count > bound {
            return Err(HostPostureError::new(
                "store_bound",
                format!("{name} exceeds its configured aggregate entry bound"),
            ));
        }
    }
    Ok(count)
}

fn validate_store_bounds(config: &HostPostureConfig) -> Result<u64> {
    let intent_count = count_regular_store_entries(
        &config.intent_dir(),
        config.maximum_occurrences,
        "occurrence intent store",
    )?;
    let _ = count_regular_store_entries(
        &config.audit_dir(),
        config.maximum_occurrences,
        "correspondence audit store",
    )?;
    let objects = count_regular_store_entries(
        &config.publication_root.join("objects"),
        config.maximum_publications,
        "publication object store",
    )?;
    let temporary = count_regular_store_entries(
        &config.publication_root.join("tmp"),
        config.maximum_publications,
        "publication temporary store",
    )?;
    if objects.saturating_add(temporary) > config.maximum_publications {
        return Err(HostPostureError::new(
            "store_bound",
            "publication store exceeds its configured aggregate entry bound",
        ));
    }
    Ok(intent_count)
}

fn activate_package(
    runtime: &mut ReceiverSchedulerRuntime,
    registration: &pulse_runtime::ConsumerRegistrationV1,
    package: PackageBytes,
) -> Result<DigestV1> {
    let activation = runtime
        .activate_qualified_binding(
            registration,
            Some(&package.manifest),
            Some(&package.certificate),
            Some(&package.report),
            package.acceptance,
            runtime.current_monotonic_ms(),
        )
        .map_err(|error| map_error("qualification_activation", error))?;
    if activation.receipt.body.state != RuntimeBindingStateV1::QualifiedAndMatched {
        return Err(HostPostureError::new(
            "qualification_activation",
            format!(
                "accepted package remeasurement produced {:?}, not QualifiedAndMatched",
                activation.receipt.body.state
            ),
        ));
    }
    Ok(activation.receipt.receipt_digest)
}

/// Validate every non-mutating installed premise, including a fresh in-memory
/// exact-package activation. No journal, acquisition, or publication is made.
pub fn preflight(config: &HostPostureConfig) -> Result<()> {
    validate_service_identity(config)?;
    validate_service_directory(&config.state_root, "state_root", config.service_uid)?;
    validate_service_directory(
        &config.publication_root,
        "publication_root",
        config.service_uid,
    )?;
    validate_installed_custody(config)?;
    let _lock = StateLock::acquire(&config.lock_path())?;
    ensure_service_store_directories(config)?;
    let _ = validate_store_bounds(config)?;
    let profile = load_profile(config)?;
    PinnedNqExecutable::from_enrollment(&profile.nq).map_err(|error| map_error("nq_pin", error))?;
    let process = fresh_process_identity()?;
    emit_runtime_identity("preflight", config, &profile, &process)?;
    let runtime_config = runtime_config(config, &process);
    let incarnation = LinuxBootWitness
        .current()
        .map_err(|error| map_error("boot_identity", error))?;
    let registration = profile
        .consumer_registration(incarnation, &process.activation_id)
        .map_err(|error| map_error("registration", error))?;
    let mut runtime = ReceiverSchedulerRuntime::new(runtime_config)
        .map_err(|error| map_error("runtime", error))?;
    let activation_receipt = activate_package(
        &mut runtime,
        &registration,
        load_package(&config.qualification_package_dir)?,
    )?;
    println!("activation_receipt={activation_receipt}");
    require_clean_journal(config)
}

/// The journal premise of `preflight`: an existing journal must scan clean
/// and project its history. Any damage, including an uncommitted suffix, is
/// refused; nothing here repairs or truncates the journal.
fn require_clean_journal(config: &HostPostureConfig) -> Result<()> {
    if !config.journal_path().exists() {
        return Ok(());
    }
    let report = HistoricalJournal::scan(config.journal_path(), &journal_config(config))
        .map_err(|error| map_error("journal_recovery", error))?;
    if report.outcome != pulse_runtime::JournalRecoveryOutcomeV1::Clean {
        return Err(HostPostureError::new(
            "journal_recovery",
            format!(
                "journal is not clean: {:?} {:?}",
                report.outcome, report.damage
            ),
        ));
    }
    report
        .project_history()
        .map_err(|error| map_error("journal_recovery", error))?;
    Ok(())
}

struct StateLock {
    _file: File,
}

impl StateLock {
    fn acquire(path: &Path) -> Result<Self> {
        if path.exists() {
            let metadata =
                fs::symlink_metadata(path).map_err(|error| map_error("state_lock", error))?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(HostPostureError::new(
                    "state_lock",
                    "writer lock path must be a regular file",
                ));
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(|error| map_error("state_lock", error))?;
        file.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => HostPostureError::new(
                "concurrent_writer",
                "another runner owns the state directory",
            ),
            TryLockError::Error(error) => map_error("state_lock", error),
        })?;
        Ok(Self { _file: file })
    }
}

fn condition_policy(selector: LiveSupportSelectorV1, mountpoint: &str) -> ProjectionPolicyV1 {
    ProjectionPolicyV1 {
        schema: PROJECTION_POLICY_SCHEMA_V1.to_owned(),
        projection_id: "operator-filesystem-capacity".to_owned(),
        generation: "filesystem-capacity-v1".to_owned(),
        root_component: CONDITION_KEY.to_owned(),
        maximum_age_ms: QuestionV1::HostFilesystemCapacityPressureV1
            .spec()
            .reliance_window_ms,
        admitted_clock_uncertainty_ms: 250,
        timestamp_granularity_ms: 1_000,
        components: vec![ComponentPolicyV1 {
            key: CONDITION_KEY.to_owned(),
            output: Some(OutputComponentV1 {
                id: CONDITION_OUTPUT.to_owned(),
                display_name: operator_component_label(mountpoint),
            }),
            required_facts: vec![FactRequirementV1 {
                fact_id: FACT_ID.to_owned(),
                owner: FACT_OWNER.to_owned(),
                native_schema: CONSEQUENCE_SCHEMA_V1.to_owned(),
                class: SourceFactClassV1::DerivedAdmitted,
                live_support: selector,
            }],
            maintenance_assertion_ids: Vec::new(),
        }],
        dependencies: Vec::new(),
        disclosure: DisclosurePolicyV1 {
            audience: AudienceClassV1::Operator,
            component_fields: vec![
                ComponentOutputFieldV1::DisplayName,
                ComponentOutputFieldV1::State,
                ComponentOutputFieldV1::Mode,
                ComponentOutputFieldV1::Reason,
                ComponentOutputFieldV1::Detail,
            ],
            safe_reasons: recommended_safe_reasons(),
            include_basis_digest: true,
            include_observation_window: false,
        },
    }
}

fn journal_config(config: &HostPostureConfig) -> JournalConfigV1 {
    JournalConfigV1 {
        schema_version: SCHEMA_VERSION_V1,
        journal_id: format!("journal:{}", config.receiver_id),
        bounds: config.journal_bounds,
    }
}

/// A termination request (SIGTERM, SIGINT or SIGHUP) for `run`.
///
/// systemd stops the unit with SIGTERM. Until this handler is installed the
/// default disposition ends the process at once, and an end that falls between
/// a journal data frame and its commit marker leaves an uncommitted suffix
/// that `preflight` and the next `run` refuse. Opening the journal therefore
/// takes a `StopSignal`, so the handler exists before the first journal byte
/// is written. A stop that arrives during startup only sets the flag; the
/// runner then leaves through its ordinary clean shutdown, and every journal
/// append it began is committed.
struct StopSignal {
    requested: Arc<AtomicBool>,
}

impl StopSignal {
    fn install() -> Result<Self> {
        let requested = Arc::new(AtomicBool::new(false));
        let handler_flag = Arc::clone(&requested);
        ctrlc::set_handler(move || handler_flag.store(true, Ordering::SeqCst))
            .map_err(|error| map_error("signal_handler", error))?;
        Ok(Self { requested })
    }

    fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.requested)
    }
}

/// Open the existing clean journal, or create it. Requires the installed
/// `StopSignal`; see there for why.
fn open_service_journal(
    config: &HostPostureConfig,
    _stop: &StopSignal,
) -> Result<(
    HistoricalJournal,
    Option<pulse_runtime::JournalRecoveryReportV1>,
)> {
    let journal_path = config.journal_path();
    if journal_path.exists() {
        let (journal, recovery) =
            HistoricalJournal::open_clean(&journal_path, journal_config(config))
                .map_err(|error| map_error("journal_recovery", error))?;
        Ok((journal, Some(recovery)))
    } else {
        let journal = HistoricalJournal::create_new(&journal_path, journal_config(config))
            .map_err(|error| map_error("journal_create", error))?;
        Ok((journal, None))
    }
}

fn start_reactor(
    config: &HostPostureConfig,
    profile: &CorrespondenceProfileV1,
    incarnation: IncarnationId,
    process: &ProcessIdentity,
    stop: &StopSignal,
) -> Result<(LocalCrashReactor, DigestV1)> {
    let runtime_config = runtime_config(config, process);
    let registration = profile
        .consumer_registration(incarnation, &process.activation_id)
        .map_err(|error| map_error("registration", error))?;
    let package = load_package(&config.qualification_package_dir)?;
    let (journal, recovery) = open_service_journal(config, stop)?;
    let mut runtime = if let Some(recovery) = recovery {
        let projection = recovery
            .project_history()
            .map_err(|error| map_error("journal_recovery", error))?;
        let (runtime, _) = ReceiverSchedulerRuntime::recover(
            runtime_config.clone(),
            vec![registration.clone()],
            projection.history,
            0,
        )
        .map_err(|error| map_error("runtime_recovery", error))?;
        runtime
    } else {
        ReceiverSchedulerRuntime::new(runtime_config.clone())
            .map_err(|error| map_error("runtime", error))?
    };
    let activation_receipt = activate_package(&mut runtime, &registration, package)?;
    if runtime
        .current_certificate(&profile.subject(), &profile.consumer())
        .is_none()
    {
        runtime
            .register_consumer(registration, runtime.current_monotonic_ms())
            .map_err(|error| map_error("registration", error))?;
    }
    let epoch = MonotonicEpochV1 {
        schema_version: SCHEMA_VERSION_V1,
        epoch_id: process.epoch_id.clone(),
        receiver: runtime_config.receiver,
        receiver_incarnation: runtime_config.receiver_incarnation,
        clock_id: runtime_config.clock_id,
        origin_runtime_monotonic_ms: runtime.current_monotonic_ms(),
        clock_source: "std::time::Instant/process-local".to_owned(),
    };
    let reactor = LocalCrashReactor::start(runtime, journal, epoch, config.reactor)
        .map_err(|error| map_error("reactor_start", error))?;
    reactor
        .wait_until(Duration::from_secs(5), |snapshot| {
            snapshot.condition == ReactorConditionV1::Operational
        })
        .map_err(|error| map_error("reactor_start", error))?;
    Ok((reactor, activation_receipt))
}

fn unix_now_ms() -> Result<u64> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| map_error("wall_clock", error))?
        .as_millis();
    u64::try_from(millis)
        .map_err(|_| HostPostureError::new("wall_clock", "Unix millisecond timestamp exceeds u64"))
}

fn publish_projection(
    config: &HostPostureConfig,
    reactor: &LocalCrashReactor,
    policy: &ProjectionPolicyV1,
    verified: Option<&VerifiedCorrespondenceV1>,
    nonce_sequence: u64,
    last_published_unix_ms: &mut u64,
    budget: &mut PublicationBudget<'_>,
) -> Result<(String, ProjectedStateV1)> {
    budget.admit()?;
    let mut facts = Vec::new();
    let mut support = Vec::new();
    let mut details = Vec::new();
    if let Some(verified) = verified {
        facts.push(
            fact_for(verified, policy, CONDITION_KEY)
                .map_err(|error| map_error("consequence", error))?,
        );
        if let Some(detail) = operator_detail(verified, policy, CONDITION_KEY)
            .map_err(|error| map_error("consequence", error))?
        {
            details.push(detail);
        }
        match admit_live(
            verified,
            policy,
            CONDITION_KEY,
            reactor,
            &format!("nonce:host-posture:{nonce_sequence}"),
            config.maximum_trusted_lifetime_ms,
        ) {
            Ok(observation) => support.push(observation),
            Err(error) => eprintln!(
                "projection support unavailable code={} detail={}",
                error.code, error.detail
            ),
        }
    }
    let generated_at = unix_now_ms()?.max(*last_published_unix_ms);
    let moment = ProjectionMomentV1::now(generated_at);
    let artifact = project_with_details(policy, &facts, &support, &[], &details, moment)
        .map_err(|error| map_error("projection", error))?;
    let aggregate_state = artifact.aggregate_state;
    let artifact_id = budget.publish(&artifact)?;
    *last_published_unix_ms = generated_at;
    Ok((artifact_id, aggregate_state))
}

/// The reactor latches every custody failure for the life of its process: no
/// condition other than `Starting` ever returns to `Operational`. `Starting`
/// precedes the first `Operational` snapshot and `run` waits it out before the
/// loop, so it never ends the runner. Every other non-operational condition
/// does, because live standing cannot come back without a fresh process.
fn reactor_custody_lost(snapshot: &ReactorSnapshotV1) -> Option<HostPostureError> {
    match snapshot.condition {
        ReactorConditionV1::Starting | ReactorConditionV1::Operational => None,
        ReactorConditionV1::MailboxOverloaded
        | ReactorConditionV1::ExplicitBlindness
        | ReactorConditionV1::WakeupFailure
        | ReactorConditionV1::ActorTerminated
        | ReactorConditionV1::JournalFailure
        | ReactorConditionV1::CommandChannelClosed
        | ReactorConditionV1::ShuttingDown
        | ReactorConditionV1::Terminated => Some(HostPostureError::new(
            REACTOR_CUSTODY_LOST,
            format!(
                "reactor condition is {:?}: {}",
                snapshot.condition, snapshot.condition_detail
            ),
        )),
    }
}

struct ProjectionCycle {
    artifact: String,
    state: ProjectedStateV1,
    custody_lost: Option<HostPostureError>,
}

/// One periodic publication. The reactor condition is read before
/// publishing, so when it reports a latched custody failure the artifact
/// published in this same cycle is the unknown that records it.
fn projection_cycle(
    config: &HostPostureConfig,
    reactor: &LocalCrashReactor,
    policy: &ProjectionPolicyV1,
    verified: Option<&VerifiedCorrespondenceV1>,
    nonce_sequence: u64,
    last_published_unix_ms: &mut u64,
    budget: &mut PublicationBudget<'_>,
) -> Result<ProjectionCycle> {
    let custody_lost = reactor_custody_lost(&reactor.snapshot());
    let (artifact, state) = publish_projection(
        config,
        reactor,
        policy,
        verified,
        nonce_sequence,
        last_published_unix_ms,
        budget,
    )?;
    Ok(ProjectionCycle {
        artifact,
        state,
        custody_lost,
    })
}

fn initial_publication_time(root: &Path) -> Result<u64> {
    match read_current_artifact(root) {
        Ok(artifact) => Ok(artifact.generated_at_unix_ms),
        Err(error) if error.code == "not_found" => Ok(0),
        Err(error) => Err(map_error("publication", error)),
    }
}

/// Run the one installed filesystem-capacity vertical. This process owns the
/// selected NQ successor cadence; deployments must not also run `nqd` for the
/// same watcher obligation.
pub fn run(config: &HostPostureConfig) -> Result<()> {
    validate_service_identity(config)?;
    validate_service_directory(&config.state_root, "state_root", config.service_uid)?;
    validate_service_directory(
        &config.publication_root,
        "publication_root",
        config.service_uid,
    )?;
    validate_installed_custody(config)?;
    let _lock = StateLock::acquire(&config.lock_path())?;
    ensure_service_store_directories(config)?;
    let existing_occurrences = validate_store_bounds(config)?;
    let mut publication_budget = PublicationBudget::new(
        &config.publication_root,
        config.maximum_publications,
        &_lock,
    )?;
    let profile = load_profile(config)?;
    let port = PinnedNqExecutable::from_enrollment(&profile.nq)
        .map_err(|error| map_error("nq_pin", error))?;
    let witness = LinuxBootWitness;
    let incarnation = witness
        .current()
        .map_err(|error| map_error("boot_identity", error))?;
    let process = fresh_process_identity()?;
    emit_runtime_identity("run", config, &profile, &process)?;
    let stop = StopSignal::install()?;
    let (reactor, activation_receipt) =
        start_reactor(config, &profile, incarnation, &process, &stop)?;
    println!("activation_receipt={activation_receipt}");
    let selector = live_support_selector(&reactor.snapshot(), &profile.consumer())
        .map_err(|error| map_error("projection_selector", error))?;
    let policy = condition_policy(selector, &config.mountpoint_label);
    policy
        .validate()
        .map_err(|error| map_error("projection_policy", error))?;
    let stopping = stop.flag();

    let mut last_published = initial_publication_time(&config.publication_root)?;
    let mut nonce_sequence = 1_u64;
    let (initial, initial_state) = publish_projection(
        config,
        &reactor,
        &policy,
        None,
        nonce_sequence,
        &mut last_published,
        &mut publication_budget,
    )?;
    println!(
        "initial_state={} artifact={initial}",
        initial_state.as_str()
    );
    nonce_sequence = nonce_sequence.saturating_add(1);

    let acquisition_interval = Duration::from_millis(config.acquisition_interval_ms);
    let projection_interval = Duration::from_millis(config.projection_interval_ms);
    let mut next_projection = Instant::now() + projection_interval;
    let mut latest: Option<VerifiedCorrespondenceV1> = None;
    let mut terminal_error: Option<HostPostureError> = None;

    enum AcquisitionMessage {
        Verified {
            sequence: u64,
            state: String,
            record_path: PathBuf,
            value: Box<VerifiedCorrespondenceV1>,
        },
        AuditOnly {
            sequence: u64,
            refusal: String,
        },
        Refused {
            code: &'static str,
            detail: String,
        },
        MaintenanceRefused {
            code: &'static str,
            detail: String,
        },
        Exhausted,
        Stopped,
    }

    let worker_result = thread::scope(|scope| -> Result<()> {
        let (sender, receiver) = mpsc::sync_channel::<AcquisitionMessage>(1);
        let worker_stop = Arc::clone(&stopping);
        let intent_dir = config.intent_dir();
        let audit_dir = config.audit_dir();
        let maximum_occurrences = config.maximum_occurrences;
        let worker_profile = &profile;
        let worker_port = &port;
        let worker_witness = &witness;
        let worker_reactor = &reactor;
        let worker = scope.spawn(move || {
            let mut coproducer = match Coproducer::begin(
                worker_profile,
                worker_port,
                worker_witness,
                &intent_dir,
                &audit_dir,
            ) {
                Ok(value) => value,
                Err(error) => {
                    let _ = sender.send(AcquisitionMessage::Refused {
                        code: error.code,
                        detail: error.detail,
                    });
                    let _ = sender.send(AcquisitionMessage::Stopped);
                    return;
                }
            };
            let mut occurrences = existing_occurrences;
            while !worker_stop.load(Ordering::SeqCst) {
                if occurrences >= maximum_occurrences {
                    let _ = sender.send(AcquisitionMessage::Exhausted);
                    break;
                }
                occurrences = occurrences.saturating_add(1);
                let message = match run_maintained_occurrence(
                    || {
                        let report = worker_port.maintain_due_expiry()?;
                        if !matches!(report.attempt, DueExpiryAttemptV1::Deferred { .. }) {
                            eprintln!(
                                "due_expiry_maintenance attempt={:?} pending={} elapsed_ms={}",
                                report.attempt, report.scheduled_expiry_pending, report.elapsed_ms
                            );
                        }
                        maintenance_admits_seal(&report)
                    },
                    &mut coproducer,
                    worker_reactor,
                ) {
                    MaintainedOccurrence::MaintenanceRefused(error) => {
                        AcquisitionMessage::MaintenanceRefused {
                            code: error.code,
                            detail: error.detail,
                        }
                    }
                    MaintainedOccurrence::Occurred(Ok(result)) => {
                        let sequence = result.sequence;
                        match result.outcome {
                            OccurrenceOutcomeV1::Verified(value) => AcquisitionMessage::Verified {
                                sequence,
                                state: result.nq_detector_state.as_str().to_owned(),
                                record_path: result.record_path,
                                value,
                            },
                            OccurrenceOutcomeV1::AuditOnly { refusal } => {
                                AcquisitionMessage::AuditOnly {
                                    sequence,
                                    refusal: refusal.to_string(),
                                }
                            }
                        }
                    }
                    MaintainedOccurrence::Occurred(Err(error)) => AcquisitionMessage::Refused {
                        code: error.code,
                        detail: error.detail,
                    },
                };
                if sender.send(message).is_err() {
                    return;
                }
                let sleep_started = Instant::now();
                while !worker_stop.load(Ordering::SeqCst)
                    && sleep_started.elapsed() < acquisition_interval
                {
                    thread::sleep(
                        acquisition_interval
                            .saturating_sub(sleep_started.elapsed())
                            .min(Duration::from_millis(200)),
                    );
                }
            }
            let _ = sender.send(AcquisitionMessage::Stopped);
        });

        let mut worker_stopped = false;
        let mut loop_error = None;
        while !worker_stopped {
            let wait = next_projection
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(200));
            match receiver.recv_timeout(wait) {
                Ok(AcquisitionMessage::Verified {
                    sequence,
                    state,
                    record_path,
                    value,
                }) => {
                    println!(
                        "occurrence={sequence} state={state} record={}",
                        record_path.display()
                    );
                    latest = Some(*value);
                    next_projection = Instant::now();
                }
                Ok(AcquisitionMessage::AuditOnly { sequence, refusal }) => {
                    eprintln!("occurrence={sequence} audit_only refusal={refusal}");
                }
                Ok(AcquisitionMessage::Refused { code, detail }) => {
                    eprintln!("acquisition_refused code={code} detail={detail}");
                }
                Ok(AcquisitionMessage::MaintenanceRefused { code, detail }) => {
                    eprintln!("maintenance_refused code={code} detail={detail}");
                }
                Ok(AcquisitionMessage::Exhausted) => {
                    terminal_error = Some(HostPostureError::new(
                        "occurrence_capacity",
                        "configured occurrence capacity is exhausted",
                    ));
                    stopping.store(true, Ordering::SeqCst);
                }
                Ok(AcquisitionMessage::Stopped) => worker_stopped = true,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => worker_stopped = true,
            }
            // Force the custody-exit publication only while publishing is
            // still possible; after a publication error the cadence stops
            // advancing and forcing it would spin until the worker stops.
            if terminal_error.is_none()
                && loop_error.is_none()
                && reactor_custody_lost(&reactor.snapshot()).is_some()
            {
                next_projection = Instant::now();
            }
            if Instant::now() >= next_projection && loop_error.is_none() {
                match projection_cycle(
                    config,
                    &reactor,
                    &policy,
                    latest.as_ref(),
                    nonce_sequence,
                    &mut last_published,
                    &mut publication_budget,
                ) {
                    Ok(cycle) => {
                        println!(
                            "projection state={} artifact={}",
                            cycle.state.as_str(),
                            cycle.artifact
                        );
                        if let Some(error) = cycle.custody_lost
                            && terminal_error.is_none()
                        {
                            eprintln!(
                                "{error}; published {} as {}; terminating for supervision with exit status {REACTOR_CUSTODY_EXIT_CODE}",
                                cycle.artifact,
                                cycle.state.as_str()
                            );
                            terminal_error = Some(error);
                            stopping.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(error) => {
                        loop_error = Some(error);
                        stopping.store(true, Ordering::SeqCst);
                    }
                }
                nonce_sequence = nonce_sequence.saturating_add(1);
                next_projection = Instant::now() + projection_interval;
            }
        }
        worker.join().map_err(|_| {
            HostPostureError::new("acquisition_worker", "acquisition worker panicked")
        })?;
        if let Some(error) = loop_error {
            return Err(error);
        }
        Ok(())
    });
    let primary_error = worker_result.err().or(terminal_error);
    let blindness_result = reactor
        .declare_blindness("host-posture runner is stopping")
        .map_err(|error| map_error("reactor_blindness", error));
    let final_result = publish_projection(
        config,
        &reactor,
        &policy,
        None,
        nonce_sequence,
        &mut last_published,
        &mut publication_budget,
    );
    if let Ok((artifact, state)) = &final_result {
        println!("final_state={} artifact={artifact}", state.as_str());
    }
    let shutdown_result = match reactor.shutdown() {
        Ok(snapshot) if snapshot.clean_shutdown => Ok(()),
        Ok(_) => Err(HostPostureError::new(
            "reactor_shutdown",
            "reactor did not record a clean shutdown",
        )),
        Err(error) => Err(map_error("reactor_shutdown", error)),
    };
    if let Some(error) = primary_error {
        return Err(error);
    }
    blindness_result?;
    let (final_artifact, final_state) = final_result?;
    if final_state != ProjectedStateV1::Unknown {
        return Err(HostPostureError::new(
            "final_projection",
            format!(
                "terminal publication {final_artifact} projected {}, not unknown",
                final_state.as_str()
            ),
        ));
    }
    shutdown_result?;
    Ok(())
}

/// One acquisition turn. NQ's due-expiry maintenance runs first, under its
/// own bound and before anything is sealed. A maintenance failure or refusal
/// ends the turn with no intent, sequence, acquisition or delivery; existing
/// support then expires on its own schedule.
pub(crate) enum MaintainedOccurrence {
    MaintenanceRefused(CorrespondenceError),
    Occurred(std::result::Result<OccurrenceResultV1, CorrespondenceError>),
}

pub(crate) fn run_maintained_occurrence(
    maintain: impl FnOnce() -> std::result::Result<(), CorrespondenceError>,
    coproducer: &mut Coproducer<'_>,
    reactor: &LocalCrashReactor,
) -> MaintainedOccurrence {
    if let Err(error) = maintain() {
        return MaintainedOccurrence::MaintenanceRefused(error);
    }
    MaintainedOccurrence::Occurred(coproducer.run_occurrence(reactor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Command, ExitStatus};

    use pulse_runtime::{JournalDurabilityModeV1, JournalRecordBodyV1, JournalWriteStageV1};
    use pulse_types::{SparseDurableEventKindV1, SparseDurableEventV1, SparseEventId};

    const STOP_CHILD_MODE: &str = "CONSTELLATION_HOST_POSTURE_TEST_STOP_CHILD_MODE";
    const STOP_CHILD_STATE_ROOT: &str = "CONSTELLATION_HOST_POSTURE_TEST_STOP_CHILD_STATE_ROOT";
    const SIGTERM: i32 = 15;

    fn scratch_config(label: &str) -> HostPostureConfig {
        let root = std::env::temp_dir().join(format!(
            "host-posture-{label}-{}-{}",
            std::process::id(),
            unix_now_ms().expect("wall clock")
        ));
        fs::create_dir(&root).expect("create scratch state root");
        config_for_state_root(root)
    }

    fn config_for_state_root(state_root: PathBuf) -> HostPostureConfig {
        let mut config = toml::from_str::<HostPostureConfig>(&example_config())
            .expect("packaged example must decode as runner configuration");
        config.state_root = state_root;
        config
    }

    fn epoch() -> MonotonicEpochV1 {
        MonotonicEpochV1 {
            schema_version: SCHEMA_VERSION_V1,
            epoch_id: IncarnationId::new("epoch:stop-test"),
            receiver: ReceiverId::new("receiver:constellation-host-posture"),
            receiver_incarnation: IncarnationId::new("receiver-incarnation:stop-test"),
            clock_id: ClockId::new("clock:stop-test"),
            origin_runtime_monotonic_ms: 0,
            clock_source: "std::time::Instant/process-local".to_owned(),
        }
    }

    fn event(id: &str, at: u64) -> JournalRecordBodyV1 {
        JournalRecordBodyV1::SparseEvent {
            event: SparseDurableEventV1 {
                schema_version: SCHEMA_VERSION_V1,
                event_id: SparseEventId::new(id),
                at_monotonic_ms: at,
                event: SparseDurableEventKindV1::MonitorCapabilityChanged {
                    state: "fixture".to_owned(),
                    detail: format!("acquisition {id}"),
                },
            },
        }
    }

    fn append(journal: &mut HistoricalJournal, id: &str, at: u64) {
        journal
            .append(
                epoch(),
                at,
                None,
                event(id, at),
                JournalDurabilityModeV1::FileSynced,
            )
            .expect("fixture append commits");
    }

    /// Child process body: commit one record, then begin a second and deliver
    /// SIGTERM to this process after its data frame is synced but before its
    /// commit marker is written — the point at which the lw2/lw3 rehearsal
    /// stop left an uncommitted suffix. Mode `runner` opens the journal the
    /// way `run` does; mode `unhandled` writes it with no handler installed.
    #[test]
    #[ignore = "child process of the stop-during-append tests"]
    fn stop_during_append_child() {
        let (Ok(mode), Ok(state_root)) = (
            std::env::var(STOP_CHILD_MODE),
            std::env::var(STOP_CHILD_STATE_ROOT),
        ) else {
            return;
        };
        let config = config_for_state_root(PathBuf::from(state_root));
        let (mut journal, stop) = match mode.as_str() {
            "runner" => {
                let stop = StopSignal::install().expect("install stop signal");
                let (journal, _) = open_service_journal(&config, &stop).expect("open journal");
                (journal, Some(stop))
            }
            "unhandled" => (
                HistoricalJournal::create_new(config.journal_path(), journal_config(&config))
                    .expect("create journal"),
                None,
            ),
            other => panic!("unknown child mode {other}"),
        };
        append(&mut journal, "event:committed", 1);
        let pid = std::process::id().to_string();
        journal
            .append_with_qualification_hook(
                epoch(),
                2,
                None,
                event("event:in-flight", 2),
                JournalDurabilityModeV1::FileSynced,
                &mut |stage| {
                    if stage != JournalWriteStageV1::DataFrameSynced {
                        return Ok(());
                    }
                    let status = Command::new("kill").args(["-TERM", &pid]).status()?;
                    assert!(status.success(), "kill -TERM {pid} failed: {status}");
                    let sent = Instant::now();
                    while sent.elapsed() < Duration::from_secs(5) {
                        if stop
                            .as_ref()
                            .is_some_and(|stop| stop.requested.load(Ordering::SeqCst))
                        {
                            return Ok(());
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    panic!("SIGTERM was neither handled nor fatal within 5 s");
                },
            )
            .expect("in-flight append commits after the stop request");
        drop(journal);
    }

    fn run_stop_child(mode: &str, config: &HostPostureConfig) -> ExitStatus {
        Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "tests::stop_during_append_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(STOP_CHILD_MODE, mode)
            .env(STOP_CHILD_STATE_ROOT, &config.state_root)
            .status()
            .expect("spawn stop child")
    }

    fn committed_records(config: &HostPostureConfig) -> usize {
        HistoricalJournal::scan(config.journal_path(), &journal_config(config))
            .expect("scan journal")
            .records_recovered
    }

    #[test]
    fn sigterm_during_runner_journal_append_leaves_a_journal_preflight_accepts() {
        let config = scratch_config("stop-runner");
        let status = run_stop_child("runner", &config);
        assert!(
            status.success(),
            "runner child did not exit cleanly: {status}"
        );
        require_clean_journal(&config).expect("preflight journal premise after a stop");
        assert_eq!(committed_records(&config), 2);
        fs::remove_dir_all(&config.state_root).expect("remove scratch state root");
    }

    #[test]
    fn sigterm_without_a_handler_leaves_an_uncommitted_suffix_that_stays_refused() {
        let config = scratch_config("stop-unhandled");
        let status = run_stop_child("unhandled", &config);
        assert_eq!(status.signal(), Some(SIGTERM), "child status {status}");
        let error = require_clean_journal(&config).expect_err("uncommitted suffix is refused");
        assert_eq!(error.code, "journal_recovery");
        assert_eq!(
            error.detail,
            "journal is not clean: RecoveredThroughValidPrefix Some(UncommittedSuffix)"
        );
        assert_eq!(committed_records(&config), 1);
        fs::remove_dir_all(&config.state_root).expect("remove scratch state root");
    }

    fn committed_fixture(label: &str) -> (HostPostureConfig, Vec<u8>) {
        let config = scratch_config(label);
        let mut journal =
            HistoricalJournal::create_new(config.journal_path(), journal_config(&config))
                .expect("create journal");
        append(&mut journal, "event:first", 1);
        append(&mut journal, "event:second", 2);
        drop(journal);
        require_clean_journal(&config).expect("fixture journal is clean");
        let bytes = fs::read(config.journal_path()).expect("read journal");
        (config, bytes)
    }

    fn assert_refused(config: &HostPostureConfig, bytes: &[u8], damage: &str) {
        fs::write(config.journal_path(), bytes).expect("write damaged journal");
        let error = require_clean_journal(config).expect_err("damaged journal is refused");
        assert_eq!(error.code, "journal_recovery");
        assert!(
            error.detail.contains(damage),
            "expected {damage} in {}",
            error.detail
        );
    }

    #[test]
    fn corrupt_or_torn_committed_records_are_still_refused() {
        let (config, clean) = committed_fixture("corrupt");
        let needle = b"acquisition event:first";
        let at = clean
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("first payload is present");

        let mut payload = clean.clone();
        payload[at] ^= 0x01;
        assert_refused(&config, &payload, "Refused Some(InteriorCorruption)");

        let mut marker = clean.clone();
        let last = marker.len() - 1;
        marker[last] ^= 0x01;
        assert_refused(&config, &marker, "Some(InteriorCorruption)");

        let torn = &clean[..clean.len() - 1];
        assert_refused(&config, torn, "Some(TruncatedCommitMarker)");

        fs::remove_dir_all(&config.state_root).expect("remove scratch state root");
    }

    #[test]
    fn packaged_example_decodes_with_the_owner_schema() {
        let rendered = example_config();
        let parsed = toml::from_str::<HostPostureConfig>(&rendered)
            .expect("packaged example must decode as runner configuration");
        parsed
            .validate()
            .expect("packaged example must pass service-local bounds");
        assert_eq!(parsed.maximum_occurrences, 2_048);
        assert_eq!(parsed.maximum_publications, 65_536);
        assert_eq!(parsed.withdrawal_publication_tolerance_ms, 5_000);
        assert_eq!(
            parsed.reactor.journal_durability,
            pulse_runtime::JournalDurabilityModeV1::FileSynced
        );
    }

    #[test]
    fn service_local_custody_and_withdrawal_bounds_fail_closed() {
        let rendered = example_config();
        let baseline = toml::from_str::<HostPostureConfig>(&rendered)
            .expect("packaged example must decode as runner configuration");

        let mut separate_publication = baseline.clone();
        separate_publication.publication_root = PathBuf::from("/var/lib/other-status");
        assert_eq!(
            separate_publication.validate().unwrap_err().code,
            "invalid_publication_root"
        );

        let mut weak_durability = baseline.clone();
        weak_durability.reactor.journal_durability =
            pulse_runtime::JournalDurabilityModeV1::Written;
        assert_eq!(
            weak_durability.validate().unwrap_err().code,
            "invalid_reactor_config"
        );

        let mut delayed_deadline = baseline.clone();
        delayed_deadline.reactor.deliberate_deadline_delay_ms = 1;
        assert_eq!(
            delayed_deadline.validate().unwrap_err().code,
            "invalid_reactor_config"
        );

        let mut late_withdrawal = baseline;
        late_withdrawal.reactor.command_response_timeout_ms = 1_001;
        assert_eq!(
            late_withdrawal.validate().unwrap_err().code,
            "invalid_projection_cadence"
        );
    }

    /// A private scratch directory removed when the test ends.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "host-posture-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create scratch directory");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn store_census_counts_entries_and_deletions_at_the_exact_bound() {
        let root = ScratchDir::new("store-census-count");
        fs::write(root.path().join("a"), b"retained").unwrap();
        fs::write(root.path().join("b"), b"retained").unwrap();
        assert_eq!(
            count_regular_store_entries(root.path(), 2, "test").unwrap(),
            2
        );
        assert_eq!(
            count_regular_store_entries(root.path(), 1, "test")
                .unwrap_err()
                .code,
            "store_bound"
        );
        fs::remove_file(root.path().join("a")).unwrap();
        assert_eq!(
            count_regular_store_entries(root.path(), 1, "test").unwrap(),
            1
        );
        fs::remove_file(root.path().join("b")).unwrap();
        assert_eq!(
            count_regular_store_entries(root.path(), 0, "test").unwrap(),
            0
        );
    }

    #[test]
    fn store_census_refuses_symlinks_directories_and_fifos() {
        let root = ScratchDir::new("store-census-types");
        let store = root.path().join("store");
        fs::create_dir(&store).unwrap();
        fs::write(root.path().join("target"), b"retained").unwrap();
        let entry = store.join("unexpected");
        for target in ["../target", "../missing"] {
            std::os::unix::fs::symlink(target, &entry).unwrap();
            assert_eq!(
                count_regular_store_entries(&store, 1, "test")
                    .unwrap_err()
                    .code,
                "store_bound"
            );
            fs::remove_file(&entry).unwrap();
        }
        fs::create_dir(&entry).unwrap();
        assert_eq!(
            count_regular_store_entries(&store, 1, "test")
                .unwrap_err()
                .code,
            "store_bound"
        );
        fs::remove_dir(&entry).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&entry)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            count_regular_store_entries(&store, 1, "test")
                .unwrap_err()
                .code,
            "store_bound"
        );
        fs::remove_file(&entry).unwrap();
        let link = root.path().join("linked-store");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        assert_eq!(
            count_regular_store_entries(&link, 1, "test")
                .unwrap_err()
                .code,
            "store_bound"
        );
    }

    /// Explicit Linux performance regression; run with strace on a filesystem
    /// that supplies directory entry types. This observes the real census,
    /// without a wall-clock threshold or instrumentation in production code.
    #[test]
    #[ignore = "requires Linux strace and native directory entry types"]
    fn store_census_avoids_per_entry_metadata_syscalls() {
        const TRACE_PATH: &str = "CONSTELLATION_HOST_POSTURE_CENSUS_TRACE_PATH";
        if let Some(path) = std::env::var_os(TRACE_PATH) {
            assert_eq!(
                count_regular_store_entries(Path::new(&path), 256, "trace").unwrap(),
                256
            );
            return;
        }
        let root = ScratchDir::new("store-census-trace");
        let store = root.path().join("objects");
        fs::create_dir(&store).unwrap();
        for n in 0..256 {
            fs::write(store.join(format!("entry-{n}")), b"retained").unwrap();
        }
        let trace = root.path().join("syscalls");
        let output = std::process::Command::new("strace")
            .args(["-f", "-qq", "-e", "trace=statx,newfstatat", "-o"])
            .arg(&trace)
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "tests::store_census_avoids_per_entry_metadata_syscalls",
                "--nocapture",
            ])
            .env(TRACE_PATH, &store)
            .output()
            .expect("run the actual census under strace");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let child_path = format!("{}/entry-", store.display());
        let child_stats = fs::read_to_string(&trace)
            .unwrap()
            .lines()
            .filter(|line| {
                line.contains(&child_path)
                    && (line.contains("statx(") || line.contains("newfstatat("))
            })
            .count();
        println!("per-child metadata syscalls: {child_stats}");
        assert_eq!(
            child_stats, 0,
            "directory entry types must avoid one inode read per retained object"
        );
    }

    #[test]
    fn publication_budget_recounts_deleted_objects() {
        let root = ScratchDir::new("publication-delete");
        let status = root.path().join("status");
        fs::create_dir_all(status.join("objects")).unwrap();
        fs::create_dir(status.join("tmp")).unwrap();
        fs::write(status.join("objects/a"), b"retained").unwrap();
        let lock = StateLock::acquire(&root.path().join("writer.lock")).unwrap();
        let mut budget = PublicationBudget::new(&status, 1, &lock).unwrap();
        assert_eq!(budget.admit().unwrap_err().code, "publication_capacity");
        fs::remove_file(status.join("objects/a")).unwrap();
        assert!(
            budget.refresh().unwrap(),
            "deletion invalidates the prior census"
        );
        budget.admit().unwrap();
    }

    fn fixture_reactor(root: &Path, label: &str) -> (CorrespondenceProfileV1, LocalCrashReactor) {
        let profile = pulse_nq_load_correspondence::fixture::synthetic_profile_for(
            QuestionV1::HostFilesystemCapacityPressureV1,
        )
        .expect("synthetic filesystem-capacity profile");
        let reactor = pulse_nq_load_correspondence::fixture::start_reactor(
            &profile,
            IncarnationId::new(
                pulse_nq_load_correspondence::fixture::SYNTHETIC_SUBJECT_INCARNATION,
            ),
            label,
            &root.join(format!("{label}.journal")),
        )
        .expect("operational fixture reactor");
        (profile, reactor)
    }

    #[test]
    fn publication_budget_reuses_census_and_recounts_external_entries() {
        let root = ScratchDir::new("publication-budget");
        let status = root.path().join("status");
        fs::create_dir_all(status.join("objects")).unwrap();
        fs::create_dir(status.join("tmp")).unwrap();
        for n in 0..128 {
            fs::write(
                status.join("objects").join(format!("{n}.json")),
                b"retained",
            )
            .unwrap();
        }
        let lock = StateLock::acquire(&root.path().join("writer.lock")).unwrap();
        let mut budget = PublicationBudget::new(&status, 130, &lock).unwrap();
        assert!(
            !budget.refresh().unwrap(),
            "unchanged history needs no census"
        );
        fs::write(status.join("tmp/abandoned"), b"retained scratch").unwrap();
        assert!(
            budget.refresh().unwrap(),
            "foreign entries need a fresh census"
        );
        budget.admit().unwrap();
        fs::write(status.join("objects/last.json"), b"retained").unwrap();
        assert_eq!(budget.admit().unwrap_err().code, "publication_capacity");
    }

    #[test]
    fn publication_budget_refuses_symlinks_after_initial_census() {
        let root = ScratchDir::new("publication-symlink");
        let status = root.path().join("status");
        fs::create_dir_all(status.join("objects")).unwrap();
        fs::create_dir(status.join("tmp")).unwrap();
        let lock = StateLock::acquire(&root.path().join("writer.lock")).unwrap();
        let mut budget = PublicationBudget::new(&status, 10, &lock).unwrap();
        std::os::unix::fs::symlink("missing", status.join("objects/unexpected")).unwrap();
        assert_eq!(budget.admit().unwrap_err().code, "store_bound");
        fs::remove_file(status.join("objects/unexpected")).unwrap();
        fs::remove_dir(status.join("tmp")).unwrap();
        std::os::unix::fs::symlink("objects", status.join("tmp")).unwrap();
        assert_eq!(budget.admit().unwrap_err().code, "store_bound");
    }

    #[test]
    fn publication_budget_latches_lost_event_continuity() {
        let root = ScratchDir::new("publication-event-bound");
        let status = root.path().join("status");
        fs::create_dir(&status).unwrap();
        let lock = StateLock::acquire(&root.path().join("writer.lock")).unwrap();
        let mut budget = PublicationBudget::new(&status, 10000, &lock).unwrap();
        // More than the finite 16 * 4096-byte drain allowance, regardless of
        // the host's larger kernel queue setting. An event-loss disposition
        // must remain refused after the overflowing batch has been consumed.
        for n in 0..5000 {
            fs::write(status.join("objects").join(format!("external-{n:05}")), b"").unwrap();
        }
        assert_eq!(budget.admit().unwrap_err().code, "publication_changed");
        assert_eq!(budget.admit().unwrap_err().code, "publication_changed");
        drop(budget);
        let mut reconstructed = PublicationBudget::new(&status, 10000, &lock).unwrap();
        reconstructed.admit().unwrap();
    }

    #[test]
    fn publication_budget_counts_commits_and_reconstructs_after_restart() {
        let root = ScratchDir::new("publication-commits");
        let (profile, reactor) = fixture_reactor(root.path(), "publication-commits");
        let mut config = toml::from_str::<HostPostureConfig>(&example_config()).unwrap();
        config.state_root = root.path().to_owned();
        config.publication_root = root.path().join("status");
        config.maximum_publications = 2;
        fs::create_dir_all(config.publication_root.join("objects")).unwrap();
        fs::set_permissions(&config.publication_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            config.publication_root.join("objects"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::create_dir(config.publication_root.join("tmp")).unwrap();
        fs::set_permissions(
            config.publication_root.join("tmp"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let lock = StateLock::acquire(&config.lock_path()).unwrap();
        assert!(
            StateLock::acquire(&config.lock_path()).is_err(),
            "one writer owns the count"
        );
        let mut budget = PublicationBudget::new(&config.publication_root, 2, &lock).unwrap();
        let selector = live_support_selector(&reactor.snapshot(), &profile.consumer()).unwrap();
        let policy = condition_policy(selector, "/");
        let mut last_published = 0;
        publish_projection(
            &config,
            &reactor,
            &policy,
            None,
            1,
            &mut last_published,
            &mut budget,
        )
        .unwrap();
        assert!(
            !budget.refresh().unwrap(),
            "own commit reconciles namespace events without recensus"
        );
        // A repeated identical artifact reuses its object and consumes no slot.
        budget
            .publish(&read_current_artifact(&config.publication_root).unwrap())
            .unwrap();
        budget.admit().unwrap();
        last_published += policy.timestamp_granularity_ms;
        publish_projection(
            &config,
            &reactor,
            &policy,
            None,
            2,
            &mut last_published,
            &mut budget,
        )
        .unwrap();
        assert_eq!(budget.admit().unwrap_err().code, "publication_capacity");
        drop(budget);
        drop(lock);
        let restarted_lock = StateLock::acquire(&config.lock_path()).unwrap();
        let mut restarted =
            PublicationBudget::new(&config.publication_root, 2, &restarted_lock).unwrap();
        assert_eq!(restarted.admit().unwrap_err().code, "publication_capacity");
        reactor.shutdown().unwrap();
    }

    #[test]
    fn publication_budget_recounts_object_retained_by_failed_commit() {
        let root = ScratchDir::new("publication-failed-commit");
        let (profile, reactor) = fixture_reactor(root.path(), "publication-failed-commit");
        let mut config = toml::from_str::<HostPostureConfig>(&example_config()).unwrap();
        config.state_root = root.path().to_owned();
        config.publication_root = root.path().join("status");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&config.publication_root)
            .unwrap();
        let lock = StateLock::acquire(&config.lock_path()).unwrap();
        let mut budget = PublicationBudget::new(&config.publication_root, 2, &lock).unwrap();
        let selector = live_support_selector(&reactor.snapshot(), &profile.consumer()).unwrap();
        let policy = condition_policy(selector, "/");
        publish_projection(&config, &reactor, &policy, None, 1, &mut 0, &mut budget).unwrap();
        let mut wrong_projection = read_current_artifact(&config.publication_root).unwrap();
        wrong_projection.projection_id = "different-projection".to_owned();
        wrong_projection.artifact_id = wrong_projection.compute_id().unwrap();
        assert_eq!(
            budget.publish(&wrong_projection).unwrap_err().code,
            "publication"
        );
        assert_eq!(
            budget.admit().unwrap_err().code,
            "publication_capacity",
            "failed commit retained an immutable object; it still consumes a slot"
        );
        reactor.shutdown().unwrap();
    }

    #[test]
    fn only_a_latched_reactor_condition_ends_the_runner() {
        let root = ScratchDir::new("custody-classifier");
        let (_, reactor) = fixture_reactor(root.path(), "custody-classifier");
        let operational = reactor.snapshot();
        assert_eq!(operational.condition, ReactorConditionV1::Operational);
        assert!(reactor_custody_lost(&operational).is_none());

        let mut starting = operational.clone();
        starting.condition = ReactorConditionV1::Starting;
        assert!(reactor_custody_lost(&starting).is_none());

        for condition in [
            ReactorConditionV1::MailboxOverloaded,
            ReactorConditionV1::ExplicitBlindness,
            ReactorConditionV1::WakeupFailure,
            ReactorConditionV1::ActorTerminated,
            ReactorConditionV1::JournalFailure,
            ReactorConditionV1::CommandChannelClosed,
            ReactorConditionV1::ShuttingDown,
            ReactorConditionV1::Terminated,
        ] {
            let mut latched = operational.clone();
            latched.condition = condition;
            latched.condition_detail =
                "command response timeout made timer custody unavailable".to_owned();
            let error = reactor_custody_lost(&latched).expect("latched condition ends the runner");
            assert_eq!(error.code, REACTOR_CUSTODY_LOST);
            assert!(error.detail.contains(&format!("{condition:?}")));
            assert!(error.detail.contains("timer custody unavailable"));
        }
        reactor.shutdown().expect("clean fixture shutdown");
    }

    #[test]
    fn maintenance_precedes_the_seal_and_a_refusal_burns_no_sequence() {
        let root = ScratchDir::new("preseal-maintenance");
        let (profile, reactor) = fixture_reactor(root.path(), "preseal-maintenance");
        let nq = pulse_nq_load_correspondence::fixture::FakeNq::new(
            profile.clone(),
            pulse_nq_load_correspondence::fixture::SyntheticOutcome::Present,
        );
        let witness = pulse_nq_load_correspondence::FixedSubjectIncarnation(IncarnationId::new(
            pulse_nq_load_correspondence::fixture::SYNTHETIC_SUBJECT_INCARNATION,
        ));
        let intent_dir = root.path().join("intent");
        let audit_dir = root.path().join("audit");
        let mut coproducer = Coproducer::begin(&profile, &nq, &witness, &intent_dir, &audit_dir)
            .expect("coproducer");
        let entries = |directory: &Path| fs::read_dir(directory).map_or(0, Iterator::count);
        let occurred = |turn: MaintainedOccurrence| match turn {
            MaintainedOccurrence::Occurred(Ok(result)) => result,
            MaintainedOccurrence::Occurred(Err(error)) => panic!("occurrence failed: {error:?}"),
            MaintainedOccurrence::MaintenanceRefused(error) => {
                panic!("maintenance unexpectedly refused: {error:?}")
            }
        };

        // Maintenance runs before anything is sealed or acquired.
        let first = occurred(run_maintained_occurrence(
            || {
                assert_eq!(entries(&intent_dir), 0, "maintenance precedes the seal");
                assert_eq!(nq.acquire_attempt_count(), 0);
                Ok(())
            },
            &mut coproducer,
            &reactor,
        ));
        assert!(matches!(first.outcome, OccurrenceOutcomeV1::Verified(_)));
        assert_eq!(entries(&intent_dir), 1);

        // A failed maintenance step ends the turn: no intent, audit record,
        // acquisition, or delivery.
        let audits = entries(&audit_dir);
        match run_maintained_occurrence(
            || {
                Err(CorrespondenceError::new(
                    "nq_maintenance_timeout",
                    "fixture: maintenance exceeded its bound",
                ))
            },
            &mut coproducer,
            &reactor,
        ) {
            MaintainedOccurrence::MaintenanceRefused(error) => {
                assert_eq!(error.code, "nq_maintenance_timeout");
            }
            MaintainedOccurrence::Occurred(_) => {
                panic!("a maintenance failure must not reach the occurrence")
            }
        }
        assert_eq!(entries(&intent_dir), 1);
        assert_eq!(entries(&audit_dir), audits);
        assert_eq!(nq.acquire_attempt_count(), 1);

        // The next turn continues the lineage without a gap; a burned
        // sequence would make the certificate DEGRADED (audit only).
        let next = occurred(run_maintained_occurrence(
            || Ok(()),
            &mut coproducer,
            &reactor,
        ));
        assert_eq!(next.sequence, first.sequence + 1, "no sequence was burned");
        assert!(
            matches!(next.outcome, OccurrenceOutcomeV1::Verified(_)),
            "continuous lineage keeps CURRENT support"
        );
        reactor.shutdown().expect("clean fixture shutdown");
    }

    #[test]
    fn latched_reactor_publishes_unknown_in_the_cycle_that_ends_the_runner() {
        let root = ScratchDir::new("custody-cycle");
        let (profile, reactor) = fixture_reactor(root.path(), "custody-cycle");
        let nq = pulse_nq_load_correspondence::fixture::FakeNq::new(
            profile.clone(),
            pulse_nq_load_correspondence::fixture::SyntheticOutcome::Present,
        );
        let witness = pulse_nq_load_correspondence::FixedSubjectIncarnation(IncarnationId::new(
            pulse_nq_load_correspondence::fixture::SYNTHETIC_SUBJECT_INCARNATION,
        ));
        let intent_dir = root.path().join("intent");
        let audit_dir = root.path().join("audit");
        let mut coproducer = Coproducer::begin(&profile, &nq, &witness, &intent_dir, &audit_dir)
            .expect("coproducer");
        let verified = match coproducer
            .run_occurrence(&reactor)
            .expect("occurrence")
            .outcome
        {
            OccurrenceOutcomeV1::Verified(verified) => *verified,
            OccurrenceOutcomeV1::AuditOnly { refusal } => panic!("audit only: {refusal}"),
        };

        let mut config = toml::from_str::<HostPostureConfig>(&example_config())
            .expect("packaged example decodes");
        config.publication_root = root.path().join("status");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&config.publication_root)
            .expect("publication root");
        let selector =
            live_support_selector(&reactor.snapshot(), &profile.consumer()).expect("selector");
        let policy = condition_policy(selector, "/");
        policy.validate().expect("runner policy");
        let mut last_published = 0;

        let publication_lock = StateLock::acquire(&root.path().join("writer.lock")).unwrap();
        let mut publication_budget = PublicationBudget::new(
            &config.publication_root,
            config.maximum_publications,
            &publication_lock,
        )
        .unwrap();
        let healthy = projection_cycle(
            &config,
            &reactor,
            &policy,
            Some(&verified),
            1,
            &mut last_published,
            &mut publication_budget,
        )
        .expect("operational cycle publishes");
        assert!(healthy.custody_lost.is_none());
        assert_ne!(healthy.state, ProjectedStateV1::Unknown);

        reactor
            .declare_blindness("fixture latch")
            .expect("blindness is confirmed");
        reactor
            .wait_until(Duration::from_secs(5), |snapshot| {
                snapshot.condition == ReactorConditionV1::ExplicitBlindness
            })
            .expect("reactor latches");

        let latched = projection_cycle(
            &config,
            &reactor,
            &policy,
            Some(&verified),
            2,
            &mut last_published,
            &mut publication_budget,
        )
        .expect("latched cycle still publishes");
        let error = latched
            .custody_lost
            .expect("latched reactor ends the runner");
        assert_eq!(error.code, REACTOR_CUSTODY_LOST);
        assert!(error.detail.contains("ExplicitBlindness"));
        assert_eq!(latched.state, ProjectedStateV1::Unknown);
        let current = read_current_artifact(&config.publication_root).expect("current artifact");
        assert_eq!(current.aggregate_state, ProjectedStateV1::Unknown);
        assert_eq!(
            current.artifact_id, latched.artifact,
            "the latched cycle's unknown is the current publication"
        );
        assert_ne!(latched.artifact, healthy.artifact);
        reactor.shutdown().expect("clean fixture shutdown");
    }

    const BUILD_IDENTITY_FIELDS: &[(&str, &str)] = &[
        ("source_repository", "SOURCE_REPOSITORY"),
        ("source_commit", "SOURCE_COMMIT"),
        ("source_tree_digest", "SOURCE_TREE_DIGEST"),
        ("toolchain_identity", "TOOLCHAIN_IDENTITY"),
        ("target_triple", "TARGET_TRIPLE"),
        ("build_profile", "BUILD_PROFILE"),
        ("enabled_features_json", "ENABLED_FEATURES_JSON"),
        ("cargo_lock_digest", "CARGO_LOCK_DIGEST"),
    ];

    #[test]
    #[ignore = "requires a separate build with the host-posture identity inputs unset"]
    fn build_probe_never_invents_an_unset_identity() {
        let encoded =
            serde_json::to_value(build_information()).expect("serialize build information");
        for &(field, _) in BUILD_IDENTITY_FIELDS {
            assert_eq!(encoded[field], "unavailable", "unstamped {field}");
        }
    }

    #[test]
    #[ignore = "requires the release builder's complete host-posture identity"]
    fn build_probe_preserves_supplied_identity() {
        let encoded =
            serde_json::to_value(build_information()).expect("serialize build information");
        for &(field, input) in BUILD_IDENTITY_FIELDS {
            let name = format!("CONSTELLATION_HOST_POSTURE_{input}");
            let expected = std::env::var(&name).unwrap_or_else(|_| panic!("missing {name}"));
            assert!(!expected.is_empty() && expected != "unavailable", "{name}");
            assert_eq!(encoded[field], expected, "stamped {field}");
        }
    }

    #[test]
    #[ignore = "requires the freshly executed package qualification receipt"]
    fn packaged_qualification_evidence_decodes_for_enrollment() {
        let root = std::path::PathBuf::from(
            std::env::var_os("HOST_POSTURE_QUALIFICATION_INPUT_DIR")
                .expect("qualification input directory"),
        );
        QualificationCorpusArtifactV1::decode_canonical(
            &std::fs::read(root.join("hostile-corpus.json")).expect("qualification corpus"),
        )
        .expect("enrollment corpus");
        QualificationResultsArtifactV1::decode_canonical(
            &std::fs::read(root.join("results.json")).expect("qualification results"),
        )
        .expect("enrollment command results");
    }
}
