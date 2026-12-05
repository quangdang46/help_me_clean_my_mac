//! HMCM policy layer — guardian.yaml schema/load, mode state machine,
//! regret calibration (beads uh1/rd0/edv/vwa/8mp).
//!
//! ```text
//! guardian.yaml (~/.config/hmcm/guardian.yaml — THE single user file)
//!        │  loader.rs: serde_yaml, warn-on-unknown, template expansion,
//!        │  canonicalization, §44 validation, sha256 policy_version
//!        ▼
//!   GuardianConfig + ResolvedPaths + ClassesConfig + warnings
//!        │
//!        ├── mode.rs    ModeMachine (observe/canary/enforce/fallback_safe)
//!        ├── regret.rs  RegretTracker (Beta-posterior cell suspension)
//!        └── Policy     PolicyView impl → hmcm-scan veto/decide
//! ```
//!
//! Fallback ladder (SI-12, §27.1): invalid config → keep LAST-GOOD;
//! no last-good → OBSERVE-ONLY + alert. NEVER a default-enforce state.

pub mod loader;
pub mod mode;
pub mod regret;
pub mod regret_events;
pub mod rollout;
pub mod schema;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use hmcm_core::{Mode, ReviewLevel};
use hmcm_scan::veto::PolicyView;

pub use loader::{load_default, load_file, load_from_str, LoadError, LoadedConfig, ResolvedPaths};
pub use mode::{
    FallbackTrigger, ModeMachine, ModeTransition, PromotionEvidence, Reject, TransitionCause,
    TransitionRequest,
};
pub use regret::{
    betainc, CellKey, NoSuspend, PosteriorParams, RegretTracker, Suspension, WatchOutcome,
};
pub use regret_events::{cell_for, record_outcome as record_regret_outcome, RegretSignal};
pub use rollout::{
    canary_scope_allows, ledger_records, phase2_exit_report, soak_report, GateCheck,
    Phase2Criteria, Phase2Report, SoakReport, SOAK_REQUIRED_DAYS,
};
pub use schema::{
    parse_byte_size, AgentConfig, CanaryConfig, ClassesConfig, ClassifyConfig, ExecConfig,
    ForecastConfig, GuardianConfig, HysteresisConfig, LeaseConfig, ModeConfig, NotifyConfig,
    PolicyMetaConfig, PressureConfig, PressureLevels, QuarantineConfig, RegretConfig, ReviewConfig,
    ScanConfig, SelfMonitorConfig, WorktreeConfig,
};

// ---------------------------------------------------------------------------
// Policy — the object scan/exec consume.
// ---------------------------------------------------------------------------

/// Op kinds that can mutate state (§21.9 per-kind caps + decide.rs
/// `op_kind_for`). Anything else is report-only and `op_allowed` returns
/// false for it even in enforce — GAP: §28 defines no explicit op
/// allowlist; this whitelist + `exec.disabled_ops`/`classes.disabled_ops`
/// is the conservative reading of "guardian.yaml decides what's enabled".
pub const MUTATING_OP_KINDS: &[&str] = &[
    "delete_tree",
    "quarantine_move",
    "prune_tool_cache",
    "truncate_log",
    "git_worktree_remove",
    "purge_quarantine_entry",
];

/// The live policy: loaded config + mode machine + regret tracker.
///
/// `PolicyView` is implemented on a snapshot view ([`PolicySnapshot`]) so
/// scan threads hold an `Arc<dyn PolicyView>` that is swapped atomically
/// on reload — decisions always see ONE consistent policy_version.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The validated, resolved config (or §44 defaults for observe-only).
    pub config: GuardianConfig,
    /// Resolved/canonicalized paths + warnings + policy_version.
    /// `None` only for the observe-only bootstrap (no file ever loaded).
    pub loaded: Option<LoadedConfig>,
    /// Per-class overrides (`classes:` block; empty by default).
    pub classes: ClassesConfig,
    /// Mode state machine — journaled, stamped on every record.
    pub mode_machine: ModeMachine,
    /// Regret calibration — suspensions feed `suspended_categories`.
    pub regret: RegretTracker,
}

/// Immutable snapshot handed to scan as `Arc<dyn PolicyView>`.
#[derive(Clone, Debug)]
pub struct PolicySnapshot {
    pub mode: Mode,
    pub policy_version: String,
    pub classes: ClassesConfig,
    pub disabled_ops: HashSet<String>,
    /// Regret-suspended artifact categories (H9).
    pub suspended_categories: HashSet<String>,
}

impl Policy {
    /// Build a Policy from a successfully loaded file. The machine starts
    /// at the config's `mode:` value (validated; observe is floor default).
    pub fn from_loaded(loaded: LoadedConfig) -> Self {
        let mode = loaded.config.mode().unwrap_or(Mode::Observe);
        Policy {
            regret: RegretTracker::new(loaded.config.regret.clone()),
            mode_machine: ModeMachine::new(mode),
            classes: loaded.classes.clone(),
            config: loaded.config.clone(),
            loaded: Some(loaded),
        }
    }

    /// OBSERVE-ONLY bootstrap — no config file, or invalid config with no
    /// last-good (SI-12). §44 defaults + Mode::Observe + empty regret
    /// config defaults. NEVER defaults to enforce.
    pub fn observe_only() -> Self {
        Policy {
            config: GuardianConfig::default(),
            loaded: None,
            classes: ClassesConfig::default(),
            mode_machine: ModeMachine::new(Mode::Observe),
            regret: RegretTracker::new(RegretConfig::default()),
        }
    }

    /// Current effective mode.
    pub fn mode(&self) -> Mode {
        self.mode_machine.mode()
    }

    /// `policy_version` stamp: real sha256 when a file loaded, else a
    /// sentinel so audit records still carry a traceable value.
    pub fn policy_version(&self) -> String {
        self.loaded
            .as_ref()
            .map(|l| l.policy_version.clone())
            .unwrap_or_else(|| "sha256:observe-only-bootstrap".into())
    }

    /// Resolved data root (canonicalized) or a sensible fallback.
    pub fn data_root(&self) -> PathBuf {
        self.loaded
            .as_ref()
            .map(|l| l.paths.data_root.clone())
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/"));
                home.join("Library/Application Support/hmcm")
            })
    }

    /// Take an immutable snapshot for `Arc<dyn PolicyView>`.
    pub fn snapshot(&self) -> PolicySnapshot {
        let mut disabled_ops: HashSet<String> =
            self.config.exec.disabled_ops.iter().cloned().collect();
        disabled_ops.extend(self.classes.disabled_ops.iter().cloned());
        PolicySnapshot {
            mode: self.mode(),
            policy_version: self.policy_version(),
            classes: self.classes.clone(),
            disabled_ops,
            suspended_categories: self.regret.suspended_categories(),
        }
    }

    /// `Arc<dyn PolicyView>` for `DecisionCtx.policy`.
    pub fn policy_view(&self) -> Arc<dyn PolicyView> {
        Arc::new(self.snapshot())
    }

    /// Suspended categories for `DecisionCtx::suspended_categories` (H9).
    pub fn suspended_categories(&self) -> HashSet<String> {
        self.regret.suspended_categories()
    }
}

// ---------------------------------------------------------------------------
// Load-or-fallback ladder (§27.1, SI-12)
// ---------------------------------------------------------------------------

/// Which rung of the fallback ladder produced the live policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySource {
    /// Fresh load from disk.
    Loaded,
    /// Last-good retained config (load failed).
    LastGood,
    /// Observe-only bootstrap (no file, or invalid + no last-good).
    ObserveOnly,
}

/// Outcome of `Policy::load_or_fallback`.
#[derive(Clone, Debug)]
pub struct PolicyBoot {
    pub policy: Policy,
    pub source: PolicySource,
    /// Non-fatal warnings from the winning load (unknown keys etc.).
    pub warnings: Vec<String>,
    /// Fatal load error when source != Loaded (for alerting).
    pub load_error: Option<String>,
}

impl Policy {
    /// §27.1 load ladder:
    ///   1. try `path` (or first default location);
    ///   2. on failure → `last_good` if provided;
    ///   3. on failure with no last-good → observe-only + alert signal.
    ///
    /// `last_good` is typically the previously-running `LoadedConfig`
    /// (persisted by the store/daemon layer across restarts).
    pub fn load_or_fallback(
        path: Option<&std::path::Path>,
        last_good: Option<LoadedConfig>,
    ) -> PolicyBoot {
        // 1. explicit path or default search.
        let attempt = match path {
            Some(p) => loader::load_file(p).map(Some),
            None => loader::load_default(),
        };
        match attempt {
            Ok(Some(loaded)) => PolicyBoot {
                warnings: loaded.warnings.clone(),
                policy: Policy::from_loaded(loaded),
                source: PolicySource::Loaded,
                load_error: None,
            },
            Ok(None) => {
                // No config file at all → observe-only bootstrap.
                PolicyBoot {
                    policy: Policy::observe_only(),
                    source: PolicySource::ObserveOnly,
                    warnings: vec!["no guardian.yaml found; observe-only bootstrap".into()],
                    load_error: None,
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if let Some(lg) = last_good {
                    PolicyBoot {
                        warnings: lg.warnings.clone(),
                        policy: Policy::from_loaded(lg),
                        source: PolicySource::LastGood,
                        load_error: Some(msg),
                    }
                } else {
                    // invalid config + NO last-good → observe-only + alert.
                    // NEVER falls back to any enforce-ish default.
                    PolicyBoot {
                        policy: Policy::observe_only(),
                        source: PolicySource::ObserveOnly,
                        warnings: vec![format!(
                            "ALERT: guardian.yaml invalid and no last-good; observe-only: {msg}"
                        )],
                        load_error: Some(msg),
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PolicyView impl — the bridge into hmcm-scan veto.rs/decide.rs.
// ---------------------------------------------------------------------------

impl PolicyView for PolicySnapshot {
    /// guardian.yaml enables this artifact class for management.
    /// `classes.disabled` is the only explicit off-switch; everything else
    /// is enabled (adapter registry + mode/suspension gates do the rest).
    fn class_enabled(&self, class: &str) -> bool {
        !self.classes.disabled.iter().any(|d| d == class)
    }

    /// Review level for this class (SI-8: advisory only — can move
    /// UNCERTAIN→plan/preserve, NEVER upgrades protected/vetoed).
    /// `classes.review.<class>` = "none"|"single"|"dual"; default None.
    fn review_for(&self, class: &str) -> ReviewLevel {
        match self.classes.review.get(class).map(|s| s.as_str()) {
            Some("single") => ReviewLevel::Single,
            Some("dual") => ReviewLevel::Dual,
            _ => ReviewLevel::None,
        }
    }

    /// H12: mode permits mutation AND the op kind is a known mutating op
    /// AND not disabled via exec.disabled_ops/classes.disabled_ops.
    /// Observe/FallbackSafe → false for everything (SI floor).
    fn op_allowed(&self, op_kind: &str) -> bool {
        if !self.mode.allows_mutation() {
            return false;
        }
        if self.disabled_ops.iter().any(|d| d == op_kind) {
            return false;
        }
        MUTATING_OP_KINDS.contains(&op_kind)
    }
}

// Also implement directly on Policy for convenience (delegates to snapshot).
impl PolicyView for Policy {
    fn class_enabled(&self, class: &str) -> bool {
        self.snapshot().class_enabled(class)
    }
    fn review_for(&self, class: &str) -> ReviewLevel {
        self.snapshot().review_for(class)
    }
    fn op_allowed(&self, op_kind: &str) -> bool {
        self.snapshot().op_allowed(op_kind)
    }
}

// ---------------------------------------------------------------------------
// Tests (bead 8mp): mode reachability, regret math, config validation.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::mode::{FallbackTrigger, ModeMachine, PromotionEvidence, TransitionRequest};
    use super::schema::ModeConfig;
    use super::*;
    use hmcm_core::Timestamp;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_millis(secs * 1000)
    }
    fn cfg_modes() -> ModeConfig {
        ModeConfig::default() // auto_promote=false, auto_recover_to=observe
    }
    fn ev() -> PromotionEvidence {
        PromotionEvidence {
            shadow_days_met: true,
            shadow_clean: true,
            canary_cycles_met: true,
            regret_rate_ok: true,
            zero_safety_incidents: true,
            clean_windows_met: true,
        }
    }
    fn req(to: Mode, manual: bool) -> TransitionRequest {
        TransitionRequest {
            to,
            manual,
            evidence: ev(),
        }
    }

    // ---- mode reachability -------------------------------------------------

    #[test]
    fn observe_to_canary_requires_shadow_evidence() {
        let mut m = ModeMachine::new(Mode::Observe);
        let c = cfg_modes();
        // Manual but shadow evidence missing → reject.
        let mut bad = ev();
        bad.shadow_days_met = false;
        assert!(m
            .try_transition(
                &c,
                TransitionRequest {
                    to: Mode::Canary,
                    manual: true,
                    evidence: bad
                },
                ts(1)
            )
            .is_err());
        // Auto (manual=false) with criteria but auto_promote=false → reject.
        assert!(m
            .try_transition(&c, req(Mode::Canary, false), ts(1))
            .is_err());
        // Manual + criteria → ok.
        m.try_transition(&c, req(Mode::Canary, true), ts(1))
            .unwrap();
        assert_eq!(m.mode(), Mode::Canary);
    }

    #[test]
    fn auto_promote_flag_enables_auto_promotion() {
        let mut c = cfg_modes();
        c.auto_promote = true;
        let mut m = ModeMachine::new(Mode::Observe);
        m.try_transition(&c, req(Mode::Canary, false), ts(1))
            .unwrap();
        assert_eq!(m.mode(), Mode::Canary);
        // canary→enforce auto also needs all criteria (evidence all true).
        m.try_transition(&c, req(Mode::Enforce, false), ts(2))
            .unwrap();
        assert_eq!(m.mode(), Mode::Enforce);
    }

    #[test]
    fn canary_to_enforce_gate_is_strict() {
        let c = cfg_modes();
        let mut m = ModeMachine::new(Mode::Canary);
        // Each missing criterion blocks even manual.
        for (field, name) in [
            ("canary_cycles_met", "cycles"),
            ("regret_rate_ok", "regret"),
            ("zero_safety_incidents", "incidents"),
        ] {
            let mut e = ev();
            match field {
                "canary_cycles_met" => e.canary_cycles_met = false,
                "regret_rate_ok" => e.regret_rate_ok = false,
                _ => e.zero_safety_incidents = false,
            }
            let r = TransitionRequest {
                to: Mode::Enforce,
                manual: true,
                evidence: e,
            };
            assert!(
                m.try_transition(&c, r, ts(1)).is_err(),
                "{name} missing must block"
            );
            assert_eq!(m.mode(), Mode::Canary);
        }
        // All criteria + manual → enforce.
        m.try_transition(&c, req(Mode::Enforce, true), ts(2))
            .unwrap();
        assert_eq!(m.mode(), Mode::Enforce);
    }

    #[test]
    fn observe_cannot_skip_to_enforce() {
        let c = cfg_modes();
        let mut m = ModeMachine::new(Mode::Observe);
        assert!(m
            .try_transition(&c, req(Mode::Enforce, true), ts(1))
            .is_err());
        assert!(m
            .try_transition(&c, req(Mode::Enforce, false), ts(1))
            .is_err());
        assert_eq!(m.mode(), Mode::Observe);
    }

    #[test]
    fn fallback_safe_from_any_state_automatic() {
        for start in [
            Mode::Observe,
            Mode::Canary,
            Mode::Enforce,
            Mode::FallbackSafe,
        ] {
            let mut m = ModeMachine::new(start);
            if start == Mode::FallbackSafe {
                continue; // already there
            }
            let t = m.enter_fallback_safe(
                FallbackTrigger::ExecFailures,
                ts(1),
                "3 consecutive failures",
            );
            assert_eq!(t.from, start);
            assert_eq!(m.mode(), Mode::FallbackSafe);
            assert_eq!(
                t.cause,
                TransitionCause::Fallback(FallbackTrigger::ExecFailures)
            );
        }
        // Even manual try_transition to fallback_safe is permitted.
        let c = cfg_modes();
        let mut m = ModeMachine::new(Mode::Enforce);
        m.try_transition(&c, req(Mode::FallbackSafe, true), ts(1))
            .unwrap();
        assert_eq!(m.mode(), Mode::FallbackSafe);
    }

    #[test]
    fn fallback_safe_never_auto_to_enforce() {
        let c = cfg_modes(); // auto_recover_to=observe
        let mut m = ModeMachine::new(Mode::Enforce);
        m.enter_fallback_safe(FallbackTrigger::LedgerUnhealthy, ts(1), "journal fault");
        // Auto request to enforce → reject.
        assert!(m
            .try_transition(&c, req(Mode::Enforce, false), ts(2))
            .is_err());
        // Manual request to enforce → reject (HARD RULE).
        assert!(m
            .try_transition(&c, req(Mode::Enforce, true), ts(2))
            .is_err());
        assert_eq!(m.mode(), Mode::FallbackSafe);
        // Auto recover to observe (auto_recover_to=observe + clean windows).
        m.try_transition(&c, req(Mode::Observe, false), ts(3))
            .unwrap();
        assert_eq!(m.mode(), Mode::Observe);
        // From observe must re-earn canary→enforce — no shortcut.
        assert!(m
            .try_transition(&c, req(Mode::Enforce, false), ts(4))
            .is_err());
    }

    #[test]
    fn fallback_safe_manual_recovery_blocked_without_clean_windows() {
        let c = cfg_modes();
        let mut m = ModeMachine::new(Mode::Canary);
        m.enter_fallback_safe(FallbackTrigger::GuardrailBreach, ts(1), "breach");
        let mut e = ev();
        e.clean_windows_met = false;
        assert!(m
            .try_transition(
                &c,
                TransitionRequest {
                    to: Mode::Observe,
                    manual: true,
                    evidence: e
                },
                ts(2)
            )
            .is_err());
        assert_eq!(m.mode(), Mode::FallbackSafe);
    }

    #[test]
    fn enforce_downgrade_manual_only() {
        let c = cfg_modes();
        let mut m = ModeMachine::new(Mode::Enforce);
        // Auto downgrade → reject.
        assert!(m
            .try_transition(&c, req(Mode::Observe, false), ts(1))
            .is_err());
        assert!(m
            .try_transition(&c, req(Mode::Canary, false), ts(1))
            .is_err());
        // Manual downgrade → ok.
        m.try_transition(&c, req(Mode::Canary, true), ts(2))
            .unwrap();
        assert_eq!(m.mode(), Mode::Canary);
    }

    #[test]
    fn no_sequence_reaches_enforce_without_gate() {
        // Exhaustive BFS over (mode, trigger-kind) space: from any mode,
        // any sequence of legal transitions must pass through the
        // canary→enforce evidence gate to reach Enforce, and can never
        // reach Enforce from FallbackSafe directly.
        let c = cfg_modes();
        let modes = [
            Mode::Observe,
            Mode::Canary,
            Mode::Enforce,
            Mode::FallbackSafe,
        ];
        // BFS: state = mode; edges = all (to, manual, evidence-variant)
        // combos we consider "available triggers".
        let evidence_variants = [
            PromotionEvidence::default(), // nothing met
            PromotionEvidence {
                shadow_days_met: true,
                shadow_clean: true,
                ..Default::default()
            },
            PromotionEvidence {
                canary_cycles_met: true,
                regret_rate_ok: true,
                zero_safety_incidents: true,
                ..Default::default()
            },
            PromotionEvidence {
                clean_windows_met: true,
                ..Default::default()
            },
            ev(), // everything met
        ];
        let mut visited: HashSet<Mode> = HashSet::new();
        let mut stack = vec![Mode::Observe];
        let mut reached_enforce_legal = false;
        let mut illegal_enforce_edges = 0;
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            for &to in &modes {
                for manual in [true, false] {
                    for e in evidence_variants {
                        let mut m = ModeMachine::new(cur);
                        let r = m.try_transition(
                            &c,
                            TransitionRequest {
                                to,
                                manual,
                                evidence: e,
                            },
                            ts(1),
                        );
                        if r.is_ok() {
                            if to == Mode::Enforce {
                                // Legal arrival at enforce: only via
                                // canary with full evidence + manual
                                // (auto_promote=false ⇒ auto impossible).
                                let legal = cur == Mode::Canary
                                    && manual
                                    && e.canary_cycles_met
                                    && e.regret_rate_ok
                                    && e.zero_safety_incidents;
                                if legal {
                                    reached_enforce_legal = true;
                                } else {
                                    illegal_enforce_edges += 1;
                                }
                            }
                            if !visited.contains(&to) {
                                stack.push(to);
                            }
                        }
                    }
                }
                // fallback_safe entry is always legal — model it too.
                if cur != Mode::FallbackSafe {
                    let mut m = ModeMachine::new(cur);
                    m.enter_fallback_safe(FallbackTrigger::InternalFault, ts(1), "fault");
                    if !visited.contains(&Mode::FallbackSafe) {
                        stack.push(Mode::FallbackSafe);
                    }
                }
            }
        }
        assert!(
            reached_enforce_legal,
            "canary→enforce manual path must exist"
        );
        assert_eq!(
            illegal_enforce_edges, 0,
            "no illegal edge may reach enforce"
        );
        // And explicitly: FallbackSafe→Enforce rejected for ALL evidence.
        for e in evidence_variants {
            for manual in [true, false] {
                let mut m = ModeMachine::new(Mode::FallbackSafe);
                assert!(m
                    .try_transition(
                        &c,
                        TransitionRequest {
                            to: Mode::Enforce,
                            manual,
                            evidence: e
                        },
                        ts(1)
                    )
                    .is_err());
            }
        }
    }

    #[test]
    fn transitions_journaled_with_mode_stamp() {
        let c = cfg_modes();
        let mut m = ModeMachine::new(Mode::Observe);
        m.try_transition(&c, req(Mode::Canary, true), ts(10))
            .unwrap();
        m.enter_fallback_safe(FallbackTrigger::PolicyInvalidNoGood, ts(20), "bad config");
        m.try_transition(&c, req(Mode::Observe, true), ts(30))
            .unwrap();
        let h = m.history();
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].from, Mode::Observe);
        assert_eq!(h[0].to, Mode::Canary);
        assert_eq!(h[0].at, ts(10));
        assert_eq!(h[1].to, Mode::FallbackSafe);
        assert_eq!(h[2].to, Mode::Observe);
        assert_eq!(m.transition_count(), 3);
    }

    #[test]
    fn allows_mutation_mapping() {
        for (mode, expect) in [
            (Mode::Observe, false),
            (Mode::Canary, true),
            (Mode::Enforce, true),
            (Mode::FallbackSafe, false),
        ] {
            let m = ModeMachine::new(mode);
            assert_eq!(m.allows_mutation(), expect, "{mode:?}");
            assert_eq!(mode.allows_mutation(), expect);
        }
    }

    // ---- config validation ---------------------------------------------------

    #[test]
    fn minimal_config_is_valid() {
        // {} — every §44 default applies; observe floor default.
        let l = load_from_str("version: 2\n", std::path::Path::new("test")).unwrap();
        assert_eq!(l.config.mode(), Ok(Mode::Observe));
        assert!(l.policy_version.starts_with("sha256:"));
        assert_eq!(l.config.scan.max_parallel_walkers, 3);
        assert_eq!(l.config.pressure.hysteresis.up_ticks, 4);
        assert_eq!(l.config.regret.min_samples, 10);
        // quarantine_root auto-added to exclude_roots.
        assert!(l
            .paths
            .exclude_roots
            .iter()
            .any(|p| p.ends_with("hmcm/quarantine")));
    }

    #[test]
    fn external_volume_observation_is_opt_in() {
        let off = load_from_str("version: 2\n", std::path::Path::new("test")).unwrap();
        assert!(!off.config.scan.observe_external_volumes);
        let on = load_from_str(
            "version: 2\nscan:\n  observe_external_volumes: true\n",
            std::path::Path::new("test"),
        )
        .unwrap();
        assert!(on.config.scan.observe_external_volumes);
        assert!(on.warnings.is_empty(), "{:?}", on.warnings);
    }

    #[test]
    fn unknown_key_warns_not_rejects() {
        let yaml = "version: 2\nbogus_key: 1\npressure:\n  frobnicate: true\n";
        let l = load_from_str(yaml, std::path::Path::new("test")).unwrap();
        assert!(
            l.warnings.iter().any(|w| w.contains("bogus_key")),
            "{:?}",
            l.warnings
        );
        assert!(
            l.warnings.iter().any(|w| w.contains("frobnicate")),
            "{:?}",
            l.warnings
        );
    }

    #[test]
    fn invalid_yaml_fails_load() {
        assert!(matches!(
            load_from_str("version: [unclosed\n", std::path::Path::new("t")),
            Err(LoadError::Yaml(_)) | Err(LoadError::Schema(_))
        ));
    }

    #[test]
    fn type_error_fails_load() {
        let yaml = "version: two\n"; // string where u32 expected
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Schema(_))
        ));
    }

    #[test]
    fn hysteresis_and_levels_validation() {
        // up >= down → reject.
        let yaml = "pressure:\n  hysteresis: {up_ticks: 8, down_ticks: 4}\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
        // non-monotonic levels → reject.
        let yaml = "pressure:\n  levels: {green_min_free_pct: 10, yellow_min_free_pct: 15, orange_min_free_pct: 10, red_min_free_pct: 5, critical_min_free_pct: 3}\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
    }

    #[test]
    fn quorum_must_not_exceed_reviewers() {
        let yaml = "review:\n  enabled: true\n  quorum: 3\n  reviewers: [claude]\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
    }

    #[test]
    fn reviewers_must_be_unique_whitelisted() {
        // Bead 0ho: duplicates inflate the pool without an independent
        // vote; unknown ids are not dispatchable CLIs.
        let dup = "review:\n  enabled: true\n  quorum: 2\n  reviewers: [claude, claude]\n";
        assert!(matches!(
            load_from_str(dup, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
        let unknown = "review:\n  enabled: true\n  quorum: 1\n  reviewers: [gpt-9]\n";
        assert!(matches!(
            load_from_str(unknown, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
        // Disabled review skips reviewer validation (default OFF path).
        let off = "review:\n  quorum: 3\n  reviewers: [gpt-9]\n";
        assert!(load_from_str(off, std::path::Path::new("t")).is_ok());
    }

    #[test]
    fn lease_ttl_and_caps_validation() {
        let yaml = "leases:\n  default_ttl_secs: 90000\n  max_ttl_secs: 86400\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
        let yaml = "exec:\n  per_kind_hourly_cap: {delete_tree: 0}\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
    }

    #[test]
    fn floor_weaken_attempt_rejected() {
        // A managed root inside floor-protected system area → reject.
        let yaml = "roots:\n  - \"/System/Library/Caches\"\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
        // a roots entry naming .git internals → reject.
        let yaml = "roots:\n  - \"~/.git\"\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
        // .github must NOT false-positive on the .git floor glob.
        let yaml = "roots:\n  - \"~/projects/.github\"\n";
        assert!(load_from_str(yaml, std::path::Path::new("t")).is_ok());
        // exclude_roots naming floor REPORT_ONLY dirs is ALLOWED — it can
        // only restrict further (example file does exactly this).
        let yaml = "exclude_roots:\n  - \"~/Library/Mail\"\n  - \"/System\"\n";
        assert!(load_from_str(yaml, std::path::Path::new("t")).is_ok());
    }

    #[test]
    fn auto_recover_to_enforce_rejected() {
        let yaml = "modes:\n  auto_recover_to: enforce\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
    }

    #[test]
    fn re_enable_nonmanual_rejected() {
        let yaml = "regret:\n  re_enable: auto\n";
        assert!(matches!(
            load_from_str(yaml, std::path::Path::new("t")),
            Err(LoadError::Validation(_))
        ));
    }

    #[test]
    fn byte_size_parsing() {
        assert_eq!(parse_byte_size("20GB"), Some(20_000_000_000));
        assert_eq!(parse_byte_size("512MB"), Some(512_000_000));
        assert_eq!(parse_byte_size("1024"), Some(1024));
        assert_eq!(parse_byte_size("1tb"), Some(1_000_000_000_000));
        assert_eq!(parse_byte_size("bogus"), None);
        // Config path: volume_reserve_bytes as string.
        let l = load_from_str(
            "exec:\n  volume_reserve_bytes: 10GB\n",
            std::path::Path::new("t"),
        )
        .unwrap();
        assert_eq!(l.config.exec.volume_reserve_bytes, 10_000_000_000);
    }

    #[test]
    fn template_expansion() {
        let yaml =
            "roots:\n  - \"{tmpdir}\"\nexclude_roots:\n  - \"{env:HMCM_TEST_QROOT|/tmp/qroot}\"\n";
        let l = load_from_str(yaml, std::path::Path::new("t")).unwrap();
        assert_eq!(l.paths.roots.len(), 1);
        assert!(l.paths.roots[0].is_absolute());
        // env fallback used (var unset in test env almost surely).
        assert!(l
            .paths
            .exclude_roots
            .iter()
            .any(|p| p.starts_with("/tmp/qroot")));
    }

    #[test]
    fn example_file_loads() {
        // policies/guardian.example.yaml is schema ground truth.
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../policies/guardian.example.yaml");
        let p = p.canonicalize().unwrap_or(p);
        if p.exists() {
            let l = load_file(&p).expect("example must load");
            assert!(l.warnings.is_empty(), "warnings: {:?}", l.warnings);
            assert_eq!(l.config.mode(), Ok(Mode::Observe)); // example sets mode: observe
            assert_eq!(l.config.roots.len(), 39); // 31 dev/agent + 8 full-Mac coverage
        }
    }

    // ---- PolicyView bridge ---------------------------------------------------

    #[test]
    fn policy_view_bridges_guardian_config() {
        let yaml = r#"
version: 2
mode: enforce
classes:
  disabled: [user_data]
  review: {npm_cache: dual}
exec:
  disabled_ops: [truncate_log]
"#;
        let l = load_from_str(yaml, std::path::Path::new("t")).unwrap();
        let pol = Policy::from_loaded(l);
        assert_eq!(pol.mode(), Mode::Enforce);
        let view = pol.snapshot();
        // class_enabled
        assert!(view.class_enabled("npm_cache"));
        assert!(!view.class_enabled("user_data"));
        // review_for
        assert_eq!(view.review_for("npm_cache"), ReviewLevel::Dual);
        assert_eq!(view.review_for("other"), ReviewLevel::None);
        // op_allowed: enforce allows mutating ops minus disabled.
        assert!(view.op_allowed("delete_tree"));
        assert!(!view.op_allowed("truncate_log"));
        assert!(!view.op_allowed("not_an_op"));
        // observe mode → nothing allowed.
        let mut pol2 = Policy::observe_only();
        assert!(!pol2.op_allowed("delete_tree"));
        assert!(pol2.class_enabled("anything"));
        pol2.mode_machine
            .enter_fallback_safe(FallbackTrigger::SelfMonitor, ts(1), "rss");
        assert!(!pol2.op_allowed("delete_tree"));
    }

    #[test]
    fn fallback_ladder_observe_only_on_invalid() {
        // Invalid YAML + no last-good → observe-only.
        let boot = Policy::load_or_fallback(
            Some(std::path::Path::new("/nonexistent/hmcm-test.yaml")),
            None,
        );
        assert_eq!(boot.source, PolicySource::ObserveOnly);
        assert_eq!(boot.policy.mode(), Mode::Observe);
        assert!(!boot.policy.policy_view().op_allowed("delete_tree"));
    }
}
