//! Mode state machine — spec §27.3/S51.4, bead edv.
//!
//! The transitions are DELIBERATELY ASYMMETRIC — a core safety property:
//!
//! ```text
//! observe → canary:     min_shadow_days && shadow clean
//!                        (manual OR auto flag if criteria met)
//! canary → enforce:     min_canary_cycles verified && regret_rate < alpha
//!                        && zero safety incidents (manual OR auto flag)
//! ANY → fallback_safe:  guardrail/calibration breach | 3 consecutive exec
//!                        failures | internal fault | ledger_unhealthy |
//!                        policy_invalid_no_good — AUTOMATIC, from ANY
//!                        state including enforce, no manual decision needed
//! fallback_safe → prev: N clean windows && (manual OR auto_recover_to=observe)
//!                        NEVER auto to enforce — always lands at observe
//! enforce → canary|observe: MANUAL ONLY — no automatic downgrade except
//!                        via fallback_safe
//! ```
//!
//! HARD RULE (enforced in code, not just docs): mode NEVER auto-promotes
//! past the canary→enforce gate, and `auto_promote` defaults to false.
//! Every accepted transition is journaled into `history` for stamping on
//! decision/clean_op/heartbeat records (E2.3).

use hmcm_core::{Mode, Timestamp};

use super::schema::ModeConfig;

/// Why a transition happened — recorded for audit (E2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionCause {
    /// Operator-initiated (`hmcm policy mode …`).
    Manual,
    /// Automatic promotion/demotion permitted by `modes.auto_promote` /
    /// `modes.auto_recover_to`.
    Automatic,
    /// ANY-mode → fallback_safe trigger (§27.3).
    Fallback(FallbackTrigger),
}

/// fallback_safe entry triggers — effectively automatic, allowed from ANY
/// state including enforce, immediately (§27.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackTrigger {
    /// Guardrail breach (pressure/volume/self-monitor threshold).
    GuardrailBreach,
    /// Regret-calibration breach.
    CalibrationBreach,
    /// 3 consecutive exec failures (circuit breaker).
    ExecFailures,
    /// Internal daemon fault.
    InternalFault,
    /// Ledger/journal unhealthy — no mutate-before-audit possible.
    LedgerUnhealthy,
    /// policy_invalid_no_good: config invalid AND no last-good.
    PolicyInvalidNoGood,
    /// Self-monitor critical threshold (e.g. RSS → fallback_safe, §47).
    SelfMonitor,
}

/// One journaled transition. `at` is caller-supplied (core is clock-free).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeTransition {
    pub from: Mode,
    pub to: Mode,
    pub at: Timestamp,
    pub cause: TransitionCause,
    /// Human-readable justification (guards that were satisfied/failed).
    pub note: String,
}

/// Evidence the CALLER must supply for promotion gates. The machine
/// combines these with `ModeConfig` (auto_promote / auto_recover_to) —
/// it never trusts a bare "please promote" request.
#[derive(Clone, Copy, Debug, Default)]
pub struct PromotionEvidence {
    /// observe→canary: shadow period ≥ modes.min_shadow_days elapsed.
    pub shadow_days_met: bool,
    /// observe→canary: shadow period was clean (no safety incidents).
    pub shadow_clean: bool,
    /// canary→enforce: ≥ modes.min_canary_cycles verified canary cycles.
    pub canary_cycles_met: bool,
    /// canary→enforce: aggregate regret_rate < alpha (E11.4).
    pub regret_rate_ok: bool,
    /// canary→enforce: zero safety incidents during canary.
    pub zero_safety_incidents: bool,
    /// fallback_safe→prev AND enforce→downgrade: N clean windows elapsed
    /// with no faults/regrets.
    pub clean_windows_met: bool,
}

/// A transition request. `manual` = operator-initiated; automatic requests
/// must additionally satisfy the auto flags in `ModeConfig`.
#[derive(Clone, Copy, Debug)]
pub struct TransitionRequest {
    pub to: Mode,
    /// true = manual (`hmcm policy mode`); false = automatic attempt.
    pub manual: bool,
    pub evidence: PromotionEvidence,
}

/// Why a transition was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Rule summary, e.g. "canary→enforce requires canary_cycles_met &&
    /// regret_rate_ok && zero_safety_incidents (manual OR auto_promote)".
    Guard(&'static str),
    /// Target equals current mode — treated as Ok(idempotent) by callers;
    /// exposed for completeness.
    Noop,
}

/// The mode state machine. Pure logic + journal; no I/O, no clock.
#[derive(Clone, Debug)]
pub struct ModeMachine {
    mode: Mode,
    /// Mode stamped on every decision/clean_op/heartbeat (E2.3).
    history: Vec<ModeTransition>,
}

impl ModeMachine {
    /// Bootstrap mode. Observe-only / fallback_safe callers construct with
    /// those modes directly (SI-12: invalid config + no last-good →
    /// observe-only + alert).
    pub fn new(initial: Mode) -> Self {
        ModeMachine {
            mode: initial,
            history: Vec::new(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Full audit journal, oldest first.
    pub fn history(&self) -> &[ModeTransition] {
        &self.history
    }

    /// Number of journaled transitions.
    pub fn transition_count(&self) -> usize {
        self.history.len()
    }

    /// Attempt a guarded transition. On success the journal gains one
    /// entry; on `Err` NOTHING changes (atomic reject).
    ///
    /// `now` is caller-supplied for testability (FakeClock-friendly).
    pub fn try_transition(
        &mut self,
        cfg: &ModeConfig,
        req: TransitionRequest,
        now: Timestamp,
    ) -> Result<ModeTransition, Reject> {
        let from = self.mode;
        if from == req.to {
            return Err(Reject::Noop);
        }

        let (allowed, note) = match (from, req.to) {
            // ---- promotions -------------------------------------------------
            (Mode::Observe, Mode::Canary) => {
                // Requires min_shadow_days && shadow clean — the evidence
                // flags encode the day/cycle math done by the caller
                // against `cfg.min_shadow_days`. Manual always allowed once
                // criteria met; automatic requires `auto_promote`.
                let criteria = req.evidence.shadow_days_met && req.evidence.shadow_clean;
                let auto_ok = req.manual || (cfg.auto_promote && criteria);
                (
                    criteria && auto_ok,
                    "observe→canary: shadow_days_met && shadow_clean && (manual || auto_promote)",
                )
            }
            (Mode::Canary, Mode::Enforce) => {
                // THE gate: min_canary_cycles verified && regret_rate <
                // alpha && zero safety incidents — manual OR auto flag.
                // auto_promote defaults false; HARD RULE: never auto past
                // this gate unless explicitly enabled AND criteria met.
                let criteria = req.evidence.canary_cycles_met
                    && req.evidence.regret_rate_ok
                    && req.evidence.zero_safety_incidents;
                let auto_ok = req.manual || (cfg.auto_promote && criteria);
                (
                    criteria && auto_ok,
                    "canary→enforce: canary_cycles_met && regret_rate_ok && zero_safety_incidents && (manual || auto_promote)",
                )
            }

            // ---- fallback_safe: ANY → fallback_safe, automatic ------------
            // Not reachable via try_transition (no evidence model); use
            // `enter_fallback_safe`. Explicit arm for completeness: manual
            // request to fallback_safe is also permitted (operator panic).
            (_, Mode::FallbackSafe) => (true, "any→fallback_safe always permitted"),

            // ---- recovery from fallback_safe -------------------------------
            (Mode::FallbackSafe, target) => {
                // NEVER auto to enforce. Auto path exists ONLY when
                // auto_recover_to names the target (default observe) AND
                // N clean windows elapsed. Manual may pick observe|canary;
                // enforce is refused outright (§27.3).
                match target {
                    Mode::Enforce | Mode::FallbackSafe => {
                        (false, "fallback_safe NEVER recovers to enforce")
                    }
                    Mode::Observe | Mode::Canary => {
                        if req.manual {
                            (
                                req.evidence.clean_windows_met,
                                "fallback_safe→prev manual: clean_windows_met",
                            )
                        } else {
                            let auto_target_ok = Mode::parse(&cfg.auto_recover_to)
                                .map(|m| m == target)
                                .unwrap_or(false);
                            (
                                auto_target_ok && req.evidence.clean_windows_met,
                                "fallback_safe→prev auto: auto_recover_to==target && clean_windows_met",
                            )
                        }
                    }
                }
            }

            // ---- enforce downgrades: MANUAL ONLY ---------------------------
            // No automatic path from enforce except via fallback_safe.
            (Mode::Enforce, Mode::Observe | Mode::Canary) => (
                req.manual,
                "enforce→canary|observe: MANUAL ONLY (no auto downgrade except fallback_safe)",
            ),

            // ---- canary manual downgrade (GAP: §27.3 lists only
            // enforce→canary|observe explicitly; symmetric manual downgrade
            // canary→observe is permitted — it is strictly MORE restrictive
            // and can never bypass a gate) -------------------------------
            (Mode::Canary, Mode::Observe) => (req.manual, "canary→observe: MANUAL ONLY"),

            // ---- everything else is illegal --------------------------------
            // observe→enforce, observe→fallback_safe handled above,
            // canary→observe handled, enforce→enforce noop, etc.
            (from, to) => (
                false,
                match (from, to) {
                    (Mode::Observe, Mode::Enforce) => {
                        "observe→enforce ILLEGAL: must pass through canary gate"
                    }
                    (Mode::Canary, Mode::Canary) => "noop",
                    _ => "no legal transition for this (from,to) pair",
                },
            ),
        };

        if !allowed {
            return Err(Reject::Guard(note));
        }

        let cause = if req.manual {
            TransitionCause::Manual
        } else {
            TransitionCause::Automatic
        };
        let t = ModeTransition {
            from,
            to: req.to,
            at: now,
            cause,
            note: note.to_string(),
        };
        self.mode = req.to;
        self.history.push(t.clone());
        Ok(t)
    }

    /// Enter fallback_safe — ALWAYS succeeds from ANY state including
    /// enforce, immediately, without a manual decision (§27.3). This is
    /// the only path that should be wired to guardrail/calibration
    /// breaches, exec-failure breakers, ledger faults, and
    /// policy_invalid_no_good.
    pub fn enter_fallback_safe(
        &mut self,
        trigger: FallbackTrigger,
        now: Timestamp,
        note: impl Into<String>,
    ) -> ModeTransition {
        let from = self.mode;
        let t = ModeTransition {
            from,
            to: Mode::FallbackSafe,
            at: now,
            cause: TransitionCause::Fallback(trigger),
            note: format!("{}: {}", trigger_name(trigger), note.into()),
        };
        self.mode = Mode::FallbackSafe;
        self.history.push(t.clone());
        t
    }

    /// Convenience: is the machine currently allowed to mutate at all?
    /// Delegates to `hmcm_core::Mode::allows_mutation` — Observe and
    /// FallbackSafe NEVER mutate (SI floor).
    pub fn allows_mutation(&self) -> bool {
        self.mode.allows_mutation()
    }
}

fn trigger_name(t: FallbackTrigger) -> &'static str {
    match t {
        FallbackTrigger::GuardrailBreach => "guardrail_breach",
        FallbackTrigger::CalibrationBreach => "calibration_breach",
        FallbackTrigger::ExecFailures => "exec_failures",
        FallbackTrigger::InternalFault => "internal_fault",
        FallbackTrigger::LedgerUnhealthy => "ledger_unhealthy",
        FallbackTrigger::PolicyInvalidNoGood => "policy_invalid_no_good",
        FallbackTrigger::SelfMonitor => "self_monitor",
    }
}
