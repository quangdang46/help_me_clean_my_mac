//! Lease timing configuration (spec §14.2, guardian.yaml `leases:` +
//! `worktrees:` sections).
//!
//! No guardian.yaml loader exists in the workspace yet (policy-loading beads
//! are still in flight), so this module owns the spec defaults and a tolerant
//! YAML-subset parser. The daemon should call `LeaseConfig::from_guardian_yaml`
//! once at startup once a canonical policy loader lands; until then
//! `LeaseConfig::default()` IS the spec.

use std::time::Duration;

use hmcm_core::error::HmcmError;

/// Lease/sweeper timing knobs. All TTL math is monotonic (`Clock::mono_ms`);
/// these durations are only ever added to monotonic deadlines.
#[derive(Clone, Debug)]
pub struct LeaseConfig {
    /// `leases.default_ttl_secs` — 900s. TTL granted per heartbeat/acquire.
    pub default_ttl: Duration,
    /// `leases.max_ttl_secs` — 24h cap per lease_id; beyond → rotation.
    pub max_ttl: Duration,
    /// `leases.heartbeat_debounce_secs` — ≥60s between effective heartbeats
    /// per session (hyperactive agents must not spam lease writes).
    pub heartbeat_debounce: Duration,
    /// `leases.sweep_interval_secs` — 30s sweeper cadence.
    pub sweep_interval: Duration,
    /// `worktrees.grace_after_lease_expiry_days` — 7d SUSPECTED_IDLE grace
    /// before STALE_CANDIDATE. Shared knob with the worktree pipeline (E7.2).
    pub grace_after_expiry: Duration,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        LeaseConfig {
            default_ttl: Duration::from_secs(900),
            max_ttl: Duration::from_secs(24 * 3600),
            heartbeat_debounce: Duration::from_secs(60),
            sweep_interval: Duration::from_secs(30),
            grace_after_expiry: Duration::from_secs(7 * 24 * 3600),
        }
    }
}

impl LeaseConfig {
    /// Parse the `leases:` and `worktrees.grace_after_lease_expiry_days` keys
    /// out of a guardian.yaml document. Missing keys keep spec defaults;
    /// malformed values are ignored rather than fatal (policy validation is
    /// the policy loader's job, not the lease manager's).
    pub fn from_guardian_yaml(yaml: &str) -> Result<Self, HmcmError> {
        let mut cfg = LeaseConfig::default();
        let doc: serde_yaml::Value = serde_yaml::from_str(yaml)?;

        if let Some(leases) = doc.get("leases") {
            if let Some(secs) = yaml_u64(leases, "default_ttl_secs") {
                cfg.default_ttl = Duration::from_secs(secs);
            }
            if let Some(secs) = yaml_u64(leases, "max_ttl_secs") {
                cfg.max_ttl = Duration::from_secs(secs);
            }
            if let Some(secs) = yaml_u64(leases, "sweep_interval_secs") {
                cfg.sweep_interval = Duration::from_secs(secs);
            }
            if let Some(secs) = yaml_u64(leases, "heartbeat_debounce_secs") {
                cfg.heartbeat_debounce = Duration::from_secs(secs);
            }
        }
        if let Some(worktrees) = doc.get("worktrees") {
            // grace is expressed in DAYS in guardian.yaml.
            if let Some(days) = yaml_u64(worktrees, "grace_after_lease_expiry_days") {
                cfg.grace_after_expiry = Duration::from_secs(days.saturating_mul(86_400));
            }
        }
        Ok(cfg)
    }
}

fn yaml_u64(v: &serde_yaml::Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| x.as_u64())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec() {
        let c = LeaseConfig::default();
        assert_eq!(c.default_ttl, Duration::from_secs(900));
        assert_eq!(c.max_ttl, Duration::from_secs(86_400));
        assert_eq!(c.heartbeat_debounce, Duration::from_secs(60));
        assert_eq!(c.sweep_interval, Duration::from_secs(30));
        assert_eq!(c.grace_after_expiry, Duration::from_secs(7 * 86_400));
    }

    #[test]
    fn parses_guardian_yaml_subset() {
        let yaml = r#"
leases:
  default_ttl_secs: 300
  max_ttl_secs: 3600
  sweep_interval_secs: 10
  heartbeat_debounce_secs: 30
worktrees:
  grace_after_lease_expiry_days: 3
"#;
        let c = LeaseConfig::from_guardian_yaml(yaml).unwrap();
        assert_eq!(c.default_ttl, Duration::from_secs(300));
        assert_eq!(c.max_ttl, Duration::from_secs(3600));
        assert_eq!(c.sweep_interval, Duration::from_secs(10));
        assert_eq!(c.heartbeat_debounce, Duration::from_secs(30));
        assert_eq!(c.grace_after_expiry, Duration::from_secs(3 * 86_400));
    }

    #[test]
    fn missing_keys_keep_defaults() {
        let c = LeaseConfig::from_guardian_yaml("leases:\n  default_ttl_secs: 120\n").unwrap();
        assert_eq!(c.default_ttl, Duration::from_secs(120));
        assert_eq!(c.max_ttl, Duration::from_secs(86_400));
        assert_eq!(c.grace_after_expiry, Duration::from_secs(7 * 86_400));
    }
}
