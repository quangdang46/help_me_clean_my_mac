#!/bin/bash
# S49 fixture generator — builds the fixture catalog under fixtures/.
# Idempotent: safe to re-run; uses only POSIX tools + git.
set -euo pipefail
cd "$(dirname "$0")"

echo "== fs fixtures =="
mkdir -p fs/deep/nest/level1/level2/level3/level4/level5
mkdir -p fs/symlink_farm/real_dir
dd if=/dev/zero of=fs/symlink_farm/real_dir/big.bin bs=1024 count=64 2>/dev/null
ln -sfn real_dir fs/symlink_farm/link_to_dir
ln -sfn /nonexistent-target fs/symlink_farm/dangling
printf 'x' > fs/marker.txt
# hardlink web
mkdir -p fs/hardlinks && printf 'shared' > fs/hardlinks/orig && ln fs/hardlinks/orig fs/hardlinks/alias1 && ln fs/hardlinks/orig fs/hardlinks/alias2
# dataless flag simulation note: real SF_DATALESS can't be set unprivileged —
# FakeFs.set_flags() covers it in tests.

echo "== quarantine fixtures =="
mkdir -p quarantine/entries
echo '{"entry_id":"q-fixture-1","state":"quarantined"}' > quarantine/entries/sample.json

echo "== agent fixtures =="
mkdir -p agents
cat > agents/sample-session.json <<'EOF'
{"agent":"devin","session_id":"sess-fixture-1","state":"active","worktree":"/tmp/wt-fixture","registry":"herdcluster"}
EOF

echo "== review fixtures =="
mkdir -p review
cat > review/approve.json <<'EOF'
{"decision":"approve","confidence":0.9,"reasons":"deterministic adapter, all vetoes clear"}
EOF
cat > review/reject.json <<'EOF'
{"decision":"reject","confidence":0.8,"reasons":"user data class, not regenerable"}
EOF
cat > review/abstain.json <<'EOF'
{"decision":"abstain","reason":"insufficient evidence bundle"}
EOF
cat > review/garbage.txt <<'EOF'
this is not json at all {{{
EOF

echo "== policy fixtures =="
mkdir -p policy
cat > policy/observe.yaml <<'EOF'
mode: observe
EOF
cat > policy/enforce-min.yaml <<'EOF'
mode: enforce
quarantine:
  retention_days: 30
EOF

echo "== git fixtures =="
# real git repos are built by GitFixture in tests; this dir holds expected
# porcelain-output snapshots for diff assertions.
cat > git/worktree-list-expected.txt <<'EOF'
worktree /path/to/repo
HEAD deadbeef
branch refs/heads/main

worktree /path/to/wt1
HEAD cafebabe
branch refs/heads/feature
EOF

echo "done — fixtures tree:"
find . -type f | sort
