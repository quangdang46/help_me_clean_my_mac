//! SI-5 phrase gate — every Verdict.basis must justify the decision with
//! concrete evidence references, not vague claims. A verdict whose basis
//! fails the gate is invalid and must be downgraded to Unknown.

/// Minimum length and required content classes for a valid basis string.
const MIN_BASIS_LEN: usize = 20;

/// Phrases that indicate hand-waving — their presence FAILS the gate.
const BANNED_PHRASES: &[&str] = &[
    "probably",
    "seems",
    "might be",
    "i think",
    "likely safe",
    "looks old",
    "appears unused",
    "should be fine",
    "trust me",
    "obviously",
];

/// Does this basis string satisfy SI-5?
/// Requirements: non-trivial length, no banned hedging, and at least one
/// concrete evidence reference (a path, a number+unit, a flag name, or a
/// SkipReason token).
pub fn basis_ok(basis: &str) -> bool {
    let b = basis.trim();
    if b.len() < MIN_BASIS_LEN {
        return false;
    }
    let lower = b.to_lowercase();
    if BANNED_PHRASES.iter().any(|p| lower.contains(p)) {
        return false;
    }
    has_concrete_evidence(b)
}

fn has_concrete_evidence(b: &str) -> bool {
    // path-like token
    if b.contains('/') && b.chars().any(|c| c.is_ascii_alphanumeric()) {
        return true;
    }
    // number with unit (bytes/mb/gb/entries/days/%/ms/s)
    let bytes = b.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let rest = b[j..].trim_start();
            if rest.starts_with("bytes")
                || rest.starts_with("MB")
                || rest.starts_with("GB")
                || rest.starts_with("KB")
                || rest.starts_with("entries")
                || rest.starts_with("days")
                || rest.starts_with("%")
                || rest.starts_with("ms")
                || rest.starts_with('s')
                || rest.starts_with('B')
            {
                return true;
            }
        }
    }
    // SCREAMING or snake_case flag/reason token
    if b.split_whitespace().any(|tok| {
        let t = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        (t.contains('_') && t.chars().any(|c| c.is_ascii_uppercase()))
            || t.chars().all(|c| c.is_ascii_uppercase() || c == '_') && t.len() > 3
    }) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_vague() {
        assert!(!basis_ok("probably old"));
        assert!(!basis_ok("looks unused"));
        assert!(!basis_ok("short"));
    }

    #[test]
    fn accepts_concrete() {
        assert!(basis_ok(
            "adapter rust.toml: target/ + Cargo.toml marker, 1.2GB allocated, CACHEDIR.TAG present"
        ));
        assert!(basis_ok(
            "veto FLOOR_MATCH on /Users/x/.ssh/id_rsa — floor glob **/*.pem"
        ));
        assert!(basis_ok(
            "DeterministicDeleteTree: 3 entries, mtime_ns=1720000000000000000"
        ));
    }
}
