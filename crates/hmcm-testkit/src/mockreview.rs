//! mockreview — scripted reviewer responses for quorum tests (bead gyn).
//! Covers approve/reject/abstain/timeout/garbage-output per reviewer slot.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// One scripted reviewer turn.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MockReviewOutcome {
    /// clean approve with confidence + reasons
    Approve { confidence: f64, reasons: String },
    /// reject with reasons
    Reject { confidence: f64, reasons: String },
    /// abstain — counts toward quorum as non-vote
    Abstain { reason: String },
    /// reviewer never responds (timeout path)
    Timeout,
    /// unparseable output (garbage) — must not count as a vote
    Garbage(String),
}

/// A scripted reviewer: pops one outcome per `next()` call.
#[derive(Clone, Debug)]
pub struct MockReviewer {
    pub name: String,
    pub script: VecDeque<MockReviewOutcome>,
    /// default when script exhausted
    pub default: MockReviewOutcome,
}

impl MockReviewer {
    pub fn new(name: impl Into<String>) -> Self {
        MockReviewer {
            name: name.into(),
            script: VecDeque::new(),
            default: MockReviewOutcome::Abstain {
                reason: "no script".into(),
            },
        }
    }
    pub fn then(mut self, outcome: MockReviewOutcome) -> Self {
        self.script.push_back(outcome);
        self
    }
    pub fn next(&mut self) -> MockReviewOutcome {
        self.script
            .pop_front()
            .unwrap_or_else(|| self.default.clone())
    }
}

/// A review panel: N scripted reviewers behind one queue.
#[derive(Clone, Debug, Default)]
pub struct MockReviewPanel {
    pub reviewers: Vec<MockReviewer>,
}

impl MockReviewPanel {
    pub fn new() -> Self {
        MockReviewPanel::default()
    }
    pub fn reviewer(mut self, r: MockReviewer) -> Self {
        self.reviewers.push(r);
        self
    }
    /// Next outcome from reviewer `idx` (round-robin safe for tests).
    pub fn next_from(&mut self, idx: usize) -> Option<MockReviewOutcome> {
        self.reviewers.get_mut(idx).map(|r| r.next())
    }
    pub fn len(&self) -> usize {
        self.reviewers.len()
    }
}
