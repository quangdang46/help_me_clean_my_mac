-- hmcm.db — REBUILDABLE INDEX ONLY (spec §22.2).
-- Authority is JSONL journal+ledger; this schema may be dropped and rebuilt.
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA fullfsync=ON;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA wal_autocheckpoint=1000;
PRAGMA temp_store=MEMORY;

CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS candidates (
  id TEXT PRIMARY KEY, path TEXT NOT NULL, canonical TEXT NOT NULL,
  fingerprint TEXT NOT NULL, category TEXT NOT NULL,
  tier TEXT NOT NULL, certainty TEXT NOT NULL,
  size_bytes INTEGER NOT NULL, allocated_bytes INTEGER NOT NULL,
  reclaimable_est INTEGER NOT NULL, verdict_json TEXT NOT NULL,
  evidence_hash TEXT NOT NULL, coverage_json TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  cycle_id INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cand_tier ON candidates(tier);
CREATE INDEX IF NOT EXISTS idx_cand_cycle ON candidates(cycle_id);

CREATE TABLE IF NOT EXISTS decisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL, cycle_id INTEGER NOT NULL, candidate_id TEXT NOT NULL,
  tier TEXT NOT NULL, action TEXT NOT NULL, op_kind TEXT,
  policy_version TEXT NOT NULL, mode TEXT NOT NULL,
  reason_codes TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dec_ts ON decisions(ts);

CREATE TABLE IF NOT EXISTS review_requests (
  id TEXT PRIMARY KEY, ts INTEGER NOT NULL, evidence_hash TEXT NOT NULL,
  candidate_ids TEXT NOT NULL, bundle_json TEXT NOT NULL,
  status TEXT NOT NULL, quorum_needed INTEGER NOT NULL DEFAULT 2,
  expires_at INTEGER NOT NULL,
  -- bead 54y step 2 binding columns: `id` IS the binding (sha256 over
  -- candidate/evidence/verdict/op/policy/prompts/reviewers/quorum).
  -- Nullable so pre-54y rows read back as None instead of failing; the
  -- daemon migration in db.rs adds these to live indexes the same way.
  policy_version TEXT, prompt_sha256 TEXT, binding TEXT,
  reviewers_json TEXT, approved_at INTEGER,
  assurance TEXT NOT NULL DEFAULT 'same_host'
);
CREATE TABLE IF NOT EXISTS review_verdicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL REFERENCES review_requests(id),
  reviewer TEXT NOT NULL, session_id TEXT, model_label TEXT,
  decision TEXT NOT NULL, confidence REAL, reasons TEXT,
  missing_evidence TEXT, latency_ms INTEGER, ts INTEGER NOT NULL,
  binding TEXT,
  UNIQUE(request_id, reviewer)
);

CREATE TABLE IF NOT EXISTS quarantine_entries (
  id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, seq INTEGER NOT NULL,
  original_path TEXT NOT NULL, quarantine_path TEXT NOT NULL,
  volume_key TEXT NOT NULL, bytes INTEGER NOT NULL, reason TEXT NOT NULL,
  tier_at_scan TEXT NOT NULL, evidence_hash TEXT NOT NULL,
  manifest_json TEXT NOT NULL, state TEXT NOT NULL,
  journal_seqs TEXT NOT NULL,
  quarantined_at INTEGER, expires_at INTEGER,
  restored_at INTEGER, purged_at INTEGER,
  -- §8.2 v2 fields (absorbed from hmcm-quarantine index.rs workaround)
  fs_fsid INTEGER, src_parent_dev INTEGER, src_parent_ino INTEGER,
  volume_id TEXT, entry_json TEXT,
  UNIQUE(plan_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_q_state ON quarantine_entries(state, expires_at);

-- FIXED: session_id NOT NULL '' — SQLite bans expressions in PK
CREATE TABLE IF NOT EXISTS leases (
  path TEXT NOT NULL, owner TEXT NOT NULL,
  session_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, agent_meta TEXT,
  acquired_at INTEGER NOT NULL, heartbeat_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (path, owner, session_id)
);
CREATE INDEX IF NOT EXISTS idx_lease_exp ON leases(expires_at);

CREATE TABLE IF NOT EXISTS agent_sessions (
  agent TEXT NOT NULL, session_id TEXT NOT NULL,
  state TEXT NOT NULL, worktree TEXT,
  registry TEXT, last_activity INTEGER NOT NULL,
  PRIMARY KEY (agent, session_id)
);

CREATE TABLE IF NOT EXISTS clean_ops (
  id TEXT PRIMARY KEY, ts INTEGER NOT NULL, cycle_id INTEGER NOT NULL,
  op_kind TEXT NOT NULL, target TEXT NOT NULL,
  status TEXT NOT NULL,
  bytes_freed_measured INTEGER,
  quarantined_bytes INTEGER,
  duration_ms INTEGER, detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ops_ts ON clean_ops(ts);

CREATE TABLE IF NOT EXISTS regret_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
  category TEXT NOT NULL, kind TEXT NOT NULL,
  candidate_id TEXT, detail_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS category_stats (
  category TEXT PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0,
  successes INTEGER NOT NULL DEFAULT 0, suspensions INTEGER NOT NULL DEFAULT 0,
  last_suspension INTEGER
);

CREATE TABLE IF NOT EXISTS plans (
  plan_id TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, mode TEXT NOT NULL,
  policy_version TEXT NOT NULL, fingerprint TEXT NOT NULL,
  item_count INTEGER NOT NULL, total_bytes INTEGER NOT NULL
);

-- §46 reconciliation sweep index: (dev,ino,file_id) → path+attrs per root.
-- Rebuildable derived state; one full walk repopulates after loss.
CREATE TABLE IF NOT EXISTS sweep_index (
  root TEXT NOT NULL,
  dev INTEGER NOT NULL,
  ino INTEGER NOT NULL,
  file_id INTEGER NOT NULL,
  path TEXT NOT NULL,
  kind TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  mtime_ns INTEGER NOT NULL,
  nlink INTEGER NOT NULL,
  fs_flags INTEGER NOT NULL,
  PRIMARY KEY (root, dev, ino, file_id)
);
CREATE INDEX IF NOT EXISTS idx_sweep_root ON sweep_index(root);

-- Agent lease records (opaque JSON payload — richer than the spec `leases`
-- view; payload preserves generation/state/state_changed_wall fields the
-- agent lease manager needs). expires_at column is indexed for the sweeper.
CREATE TABLE IF NOT EXISTS lease_records (
  lease_id TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lease_records_exp ON lease_records(expires_at);
