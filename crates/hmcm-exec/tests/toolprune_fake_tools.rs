//! bead fjp — fake-tool-binary test harness for PruneToolCache dispatch
//! (spec §11 classification table, §17/§32 toolprune suite, T9/T11).
//!
//! Fake tool binaries are `/bin/sh` stand-ins installed in a private
//! tempdir that leads the runner's scrubbed PATH. Each stand-in APPENDS a
//! record block to a log: the exact `$0`+`"$@"` it received and its full
//! `env` output. Tests then assert not "did it run" but "did it run with
//! precisely the documented argv and no leaked env vars".
//!
//! NO real tool is ever invoked: every tool name dispatched in this file
//! has a fake installed FIRST on the scrubbed PATH (which shadows
//! /opt/homebrew/bin etc.), and report-only/NEVER cases install fakes too
//! so a wrongful spawn would be RECORDED, not silently run for real.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use hmcm_core::traits::{FsOps, ProcInfo, ProcOps, ProcPathRef, ProcRelation};
use hmcm_core::{is_never_tool_name, SkipReason, ToolKind, NEVER_TOOL_KEYS};
use hmcm_exec::revalidate::L4Hooks;
use hmcm_exec::toolprune::{
    default_path_env, version_gate, ToolPruneHooks, ToolPruneRegistry, ToolPruneRunner, VersionGate,
};
use hmcm_exec::{ToolRunOutput, PRUNE_TIMEOUT};
use hmcm_scan::adapter_toml::PruneClass;
use hmcm_testkit::FakeFs;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Harness: FakeToolDir
// ---------------------------------------------------------------------------

/// Env vars a POSIX shell adds to its own children (bookkeeping, NOT
/// leaks from the daemon environment). Anything outside
/// {PATH} ∪ ENV_PASSTHROUGH ∪ this set fails the clean-env assertion.
const SHELL_NOISE: &[&str] = &["SHLVL", "PWD", "OLDPWD", "_", "MallocNanoZone"];

/// The documented scrubbed-env allowlist (mirrors toolprune::ENV_PASSTHROUGH;
/// duplicated here ON PURPOSE — the test must not trust the impl's list).
const PASSTHROUGH: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TERM",
    "__CF_USER_TEXT_ENCODING",
];

/// One recorded fake-tool invocation.
#[derive(Debug)]
struct Invocation {
    /// `$0` as the script saw it — the PATH-resolved binary path.
    argv0: String,
    /// `"$@"` — every argument AFTER argv0, in order.
    args: Vec<String>,
    /// `env` output at exec time (K=V, split on first '=').
    env: BTreeMap<String, String>,
}

/// Tempdir holding `bin/` (prepended to the scrubbed PATH) + the shared
/// `invocations.log` every fake appends to.
struct FakeToolDir {
    _tmp: TempDir,
    bindir: PathBuf,
    log: PathBuf,
}

impl FakeToolDir {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let bindir = tmp.path().join("bin");
        std::fs::create_dir_all(&bindir).unwrap();
        let log = tmp.path().join("invocations.log");
        FakeToolDir {
            _tmp: tmp,
            bindir,
            log,
        }
    }

    /// Install a fake `name` (exit 0). The script records argv0+argv+env
    /// then prints a recognizable stdout line.
    fn install(&self, name: &str) -> &Self {
        self.install_full(name, 0, "", "")
    }

    /// Install a fake with a fixed exit code / stderr line.
    fn install_full(&self, name: &str, code: i32, _stdout: &str, stderr: &str) -> &Self {
        let script = format!(
            "#!/bin/sh\n\
             LOG='{}'\n\
             {{\n\
             \x20 printf '@@@BEGIN\\n'\n\
             \x20 printf 'ARGV0=%s\\n' \"$0\"\n\
             \x20 for a in \"$@\"; do printf 'ARGV=%s\\n' \"$a\"; done\n\
             \x20 printf '@@@ENV\\n'\n\
             \x20 /usr/bin/env | /usr/bin/sort\n\
             \x20 printf '@@@END\\n'\n\
             }} >> \"$LOG\" 2>/dev/null\n\
             printf 'fake {} ran\\n' '{}'\n\
             {}\n\
             exit {}\n",
            self.log.display(),
            name,
            name,
            if stderr.is_empty() {
                String::new()
            } else {
                format!("printf '%s\\n' '{}' >&2", stderr)
            },
            code,
        );
        let p = self.bindir.join(name);
        std::fs::write(&p, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        self
    }

    /// PATH for the runner: fake bindir FIRST (shadows real tools), then
    /// the production default dirs.
    fn path_env(&self) -> String {
        format!("{}:{}", self.bindir.display(), default_path_env(None))
    }

    /// PATH containing ONLY the fake bindir — for tests that must prove a
    /// binary is absent regardless of what the host happens to have
    /// installed in /opt/homebrew/bin etc.
    fn isolated_path_env(&self) -> String {
        self.bindir.display().to_string()
    }

    fn runner(&self) -> ToolPruneRunner {
        ToolPruneRunner::new(Duration::from_secs(10), self.path_env())
    }

    /// Parse the invocation log into ordered records.
    fn invocations(&self) -> Vec<Invocation> {
        let Ok(text) = std::fs::read_to_string(&self.log) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut cur: Option<Invocation> = None;
        let mut in_env = false;
        for line in text.lines() {
            match line {
                "@@@BEGIN" => {
                    cur = Some(Invocation {
                        argv0: String::new(),
                        args: Vec::new(),
                        env: BTreeMap::new(),
                    });
                    in_env = false;
                }
                "@@@ENV" => in_env = true,
                "@@@END" => {
                    if let Some(i) = cur.take() {
                        out.push(i);
                    }
                    in_env = false;
                }
                _ => {
                    let Some(inv) = cur.as_mut() else { continue };
                    if in_env {
                        if let Some((k, v)) = line.split_once('=') {
                            inv.env.insert(k.to_string(), v.to_string());
                        }
                    } else if let Some(v) = line.strip_prefix("ARGV0=") {
                        inv.argv0 = v.to_string();
                    } else if let Some(v) = line.strip_prefix("ARGV=") {
                        inv.args.push(v.to_string());
                    }
                }
            }
        }
        out
    }
}

/// Scripted process table for `NoRunningProcesses` preconditions
/// (bead adj): comms only — the evaluator matches on comm basename.
struct ScriptedProcs {
    comms: Vec<String>,
}

impl ProcOps for ScriptedProcs {
    fn list_processes(&self) -> Result<Vec<ProcInfo>, hmcm_core::error::HmcmError> {
        Ok(self
            .comms
            .iter()
            .map(|c| ProcInfo {
                pid: 4242,
                ppid: 1,
                uid: 501,
                comm: c.clone(),
                start_time_ns: 0,
                boot_uuid: None,
                denied: false,
                zombie: false,
            })
            .collect())
    }
    fn proc_paths(&self, _pid: u32) -> Result<Vec<ProcPathRef>, hmcm_core::error::HmcmError> {
        Ok(Vec::new())
    }
}

/// Inner L4Hooks with a scripted open-file index (for the
/// no-active-process/cwd gate). Everything else uses trait defaults.
struct ScriptedInner {
    files: Vec<ProcPathRef>,
}

impl L4Hooks for ScriptedInner {
    fn open_files(&self) -> Result<Vec<ProcPathRef>, hmcm_core::error::HmcmError> {
        Ok(self.files.clone())
    }
}

fn proc_ref(path: &Path, relation: ProcRelation) -> ProcPathRef {
    ProcPathRef {
        pid: 4242,
        path: path.to_path_buf(),
        canonical: None,
        dev: 1,
        ino: 1,
        relation,
    }
}

/// ToolPruneHooks over the builtin adapter registry, fake bindir leading
/// PATH, FakeFs for the statfs bracket.
fn hooks(
    fake: &FakeToolDir,
    registry: ToolPruneRegistry,
    inner_files: Vec<ProcPathRef>,
) -> ToolPruneHooks {
    ToolPruneHooks::new(
        Arc::new(ScriptedInner { files: inner_files }),
        registry,
        fake.runner(),
        Arc::new(FakeFs::new()) as Arc<dyn FsOps>,
    )
}

fn builtin_hooks(fake: &FakeToolDir) -> ToolPruneHooks {
    hooks(fake, ToolPruneRegistry::builtin(), Vec::new())
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

static SECRET_ONCE: Once = Once::new();

/// Plant a daemon-secret-looking env var once per test process. It is
/// NOT in the passthrough allowlist, so a correct scrub drops it; the
/// clean-env assertion proves it never reached the fake.
fn plant_secret_env() {
    SECRET_ONCE.call_once(|| {
        std::env::set_var("HMCM_FJP_SECRET", "hunter2-do-not-leak");
    });
}

/// Assert one invocation ran with EXACTLY `expected_argv` (argv[0] as a
/// basename — $0 records the resolved path) and a scrubbed env.
fn assert_invocation(inv: &Invocation, runner: &ToolPruneRunner, expected_argv: &[String]) {
    assert_eq!(
        Path::new(&inv.argv0).file_name().and_then(|s| s.to_str()),
        Some(expected_argv[0].as_str()),
        "argv0 mismatch: {}",
        inv.argv0
    );
    let expected_args: Vec<String> = expected_argv[1..].to_vec();
    assert_eq!(inv.args, expected_args, "argv mismatch for {}", inv.argv0);

    // every scrubbed env var arrived verbatim
    for (k, v) in runner.scrubbed_env() {
        let k = k.to_string_lossy().into_owned();
        let v = v.to_string_lossy().into_owned();
        assert_eq!(
            inv.env.get(&k),
            Some(&v),
            "scrubbed env var {k} missing or mutated in {}",
            inv.argv0
        );
    }
    // PATH is the controlled scrubbed PATH, byte-exact
    assert_eq!(
        inv.env.get("PATH").map(String::as_str),
        Some(runner.path_env.as_str()),
        "PATH leaked/mutated in {}",
        inv.argv0
    );
    // NOTHING outside PATH + allowlist + shell bookkeeping
    for k in inv.env.keys() {
        let ok =
            k == "PATH" || PASSTHROUGH.contains(&k.as_str()) || SHELL_NOISE.contains(&k.as_str());
        assert!(ok, "env var leaked into tool subprocess {}: {k}", inv.argv0);
    }
    assert!(
        !inv.env.contains_key("HMCM_FJP_SECRET"),
        "daemon secret leaked into {}",
        inv.argv0
    );
}

// ---------------------------------------------------------------------------
// 1. argv+env assertion through the REAL dispatch path
// ---------------------------------------------------------------------------

/// Every §11 executable (auto_safe + policy_scoped) builtin row, driven
/// through `ToolPruneHooks::run_tool_prune` — the same path the worker
/// uses — against fake binaries. Asserts exact argv AND clean env.
#[test]
fn every_s11_executable_row_runs_with_exact_argv_and_scrubbed_env() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    // install a fake for EVERY tool name this test may dispatch — a
    // wrongful spawn is recorded, never a real tool.
    for t in [
        "npm",
        "pnpm",
        "yarn",
        "bun",
        "brew",
        "go",
        "cargo-cache",
        "uv",
        "pip",
        "gem",
        "composer",
        "gradle",
        "docker",
        "xcrun",
        "hf",
        "ollama",
        "playwright",
        "rustup",
    ] {
        fake.install(t);
    }
    // Bead adj: npm/pip rows carry `no_running_procs` — wire an empty
    // scripted process table so the evaluable gate passes honestly.
    let h = builtin_hooks(&fake).with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    let runner = fake.runner();
    let target = tempfile::tempdir().unwrap();

    // (kind, argv, version-that-passes-gate). Bead adj: only rows whose
    // `requires` preconditions pass fail-closed evaluation spawn here
    // (no-precondition rows + pip's process gate with an empty scripted
    // process table); fail-closed rows are refused in section 7 below.
    let cases: &[(ToolKind, &[&str], &str)] = &[
        (
            ToolKind::Npm,
            &["npm", "cache", "clean", "--force"],
            "10.9.2",
        ),
        (ToolKind::Pnpm, &["pnpm", "store", "prune"], "9.15.0"),
        (ToolKind::Bun, &["bun", "pm", "cache", "prune"], "1.1.29"),
        (
            ToolKind::CargoProject,
            &["cargo-cache", "--autoclean", "once"],
            "0.3.7",
        ),
        (ToolKind::Pip, &["pip", "cache", "purge"], "24.3.1"),
        (
            ToolKind::Composer,
            &["composer", "clear-cache", "--gc"],
            "2.7.9",
        ),
        (ToolKind::Composer, &["composer", "clear-cache"], "2.7.9"),
    ];

    let mut outputs = Vec::new();
    for (kind, argv, version) in cases {
        let out = h
            .run_tool_prune(*kind, &s(argv), Some(target.path()), version)
            .unwrap_or_else(|e| panic!("dispatch {argv:?} failed: {e}"));
        assert_eq!(out.report_only_reason, None, "{argv:?} must execute");
        assert_eq!(out.exit_code, Some(0), "{argv:?} exit code");
        assert!(out.stdout_tail.contains("fake"), "{argv:?} stdout tail");
        assert_eq!(out.argv, s(argv), "recorded argv for {argv:?}");
        outputs.push((s(argv), version));
    }

    // the fakes saw EXACTLY these invocations, in order, each once
    let invs = fake.invocations();
    assert_eq!(invs.len(), cases.len(), "invocation count");
    for (inv, (argv, _)) in invs.iter().zip(outputs.iter()) {
        assert_invocation(inv, &runner, argv);
    }
}

/// Every §11 report_only row produces the audit record and NEVER spawns —
/// verified against the fake log (fakes ARE installed for these tools).
#[test]
fn every_s11_report_only_row_never_spawns() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    for t in [
        "npm",
        "brew",
        "go",
        "uv",
        "pip",
        "gem",
        "composer",
        "gradle",
        "docker",
        "xcrun",
        "hf",
        "ollama",
        "playwright",
    ] {
        fake.install(t);
    }
    let h = builtin_hooks(&fake);

    let cases: &[(ToolKind, &[&str], &str)] = &[
        (ToolKind::Npm, &["npm", "cache", "verify"], "10.9.2"),
        (
            ToolKind::Brew,
            &["brew", "cleanup", "--dry-run", "--prune=all"],
            "4.4.0",
        ),
        (ToolKind::Go, &["go", "clean", "-modcache"], "1.22.5"),
        (ToolKind::Uv, &["uv", "cache", "dir"], "0.5.11"),
        (ToolKind::Pip, &["pip", "cache", "info"], "24.3.1"),
        (ToolKind::GemCache, &["gem", "list"], "3.5.0"),
        (
            ToolKind::Composer,
            &["composer", "config", "--list"],
            "2.7.9",
        ),
        (ToolKind::GradleCache, &["gradle", "--version"], "8.9"),
        (
            ToolKind::XcodeSimCache,
            &["xcrun", "simctl", "list", "devices"],
            "15.4",
        ),
        (ToolKind::HfCache, &["hf", "cache", "list"], "0.34.4"),
        (ToolKind::Ollama, &["ollama", "list"], "0.5.4"),
        (
            ToolKind::Playwright,
            &["playwright", "install", "--dry-run"],
            "1.48.2",
        ),
    ];

    for (kind, argv, version) in cases {
        let before = fake.invocations().len();
        let out = h
            .run_tool_prune(*kind, &s(argv), None, version)
            .unwrap_or_else(|e| panic!("report-only dispatch {argv:?} failed: {e}"));
        assert_eq!(
            out.report_only_reason.as_deref(),
            Some("cls_report_only"),
            "{argv:?}"
        );
        assert_eq!(out.exit_code, None, "{argv:?} must not exit");
        assert_eq!(out.duration_ms, 0, "{argv:?} must not run");
        assert_eq!(out.argv, s(argv));
        assert_eq!(
            fake.invocations().len(),
            before,
            "{argv:?} report_only row SPAWNED a process"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Version-gate matrix at dispatch — unknown NEVER best-effort
// ---------------------------------------------------------------------------

#[test]
fn version_gate_matrix_at_dispatch_never_best_effort() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    fake.install("docker").install("yarn");
    let h = builtin_hooks(&fake);

    // docker min_version = "23.0" (inclusive). Bead adj: the docker
    // table's `requires` gate has no evidence source yet, so even a
    // gate-passing version is REFUSED (fail-closed) and never spawns.
    for v in [
        "24.0.7",
        "23.0",
        "v25.1.0",
        "Docker version 24.0.7, build afdd53b",
    ] {
        let before = fake.invocations().len();
        let r = h.run_tool_prune(
            ToolKind::DockerBuilder,
            &s(&["docker", "builder", "prune", "-f"]),
            None,
            v,
        );
        assert!(r.is_err(), "version {v:?} must be refused fail-closed");
        assert_eq!(fake.invocations().len(), before, "{v} must not spawn");
    }

    // below min → REPORT_ONLY reason, no spawn
    let before = fake.invocations().len();
    let out = h
        .run_tool_prune(
            ToolKind::DockerBuilder,
            &s(&["docker", "builder", "prune", "-f"]),
            None,
            "22.9.9",
        )
        .unwrap();
    assert_eq!(
        out.report_only_reason.as_deref(),
        Some("tool_version_below_min")
    );
    assert_eq!(fake.invocations().len(), before, "below-min must not spawn");

    // unknown/unparseable/garbage → hard refusal (SkipReason::ToolVersionUnknown
    // upstream), NEVER "try anyway"
    for v in [
        "",
        "garbage",
        "unknown",
        "latest",
        "not-a-version",
        "Docker",
    ] {
        let before = fake.invocations().len();
        let r = h.run_tool_prune(
            ToolKind::DockerBuilder,
            &s(&["docker", "builder", "prune", "-f"]),
            None,
            v,
        );
        assert!(r.is_err(), "version {v:?} must be refused, got {r:?}");
        assert_eq!(fake.invocations().len(), before, "{v:?} must not spawn");
    }

    // yarn version-disjoint rows: same argv, different class per version.
    // Prove WHICH row the gate picks using the public gate fn over the
    // resolved candidates (select_versioned is exercised in unit tests).
    let reg = ToolPruneRegistry::builtin();
    let cands = reg
        .resolve_candidates(ToolKind::YarnV1, &s(&["yarn", "cache", "clean"]))
        .unwrap();
    for (v, want_cls) in [
        ("1.22.22", PruneClass::AutoSafe),
        ("4.5.1", PruneClass::PolicyScoped),
    ] {
        let picked = cands
            .iter()
            .find(|c| {
                version_gate(v, c.min_version.as_deref(), c.max_version.as_deref())
                    == VersionGate::Execute
            })
            .unwrap_or_else(|| panic!("no yarn row gates Execute for {v}"));
        assert_eq!(picked.cls, want_cls, "yarn {v}");
        // dispatch refuses fail-closed (bead adj: global-cache-path
        // preconditions have no evidence source yet) — never spawns
        let before = fake.invocations().len();
        assert!(
            h.run_tool_prune(ToolKind::YarnV1, &s(&["yarn", "cache", "clean"]), None, v)
                .is_err(),
            "yarn {v} must be refused fail-closed"
        );
        assert_eq!(fake.invocations().len(), before, "yarn {v} must not spawn");
    }
    // yarn garbage version → refused, no spawn
    let before = fake.invocations().len();
    assert!(h
        .run_tool_prune(
            ToolKind::YarnV1,
            &s(&["yarn", "cache", "clean"]),
            None,
            "garbage"
        )
        .is_err());
    assert_eq!(fake.invocations().len(), before);
}

/// A broken adapter version bound fails CLOSED: report-only reason, no
/// spawn, never widened.
#[test]
fn unparseable_adapter_version_bound_fails_closed() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    fake.install("npm");
    let doc = hmcm_scan::adapter_toml::parse_strict(
        r#"id = "badver"
kind = "ecosystem"
[[tool_prune]]
tool = "npm"
min_version = "bogus"
commands = [ { args = ["npm","cache","clean","--force"], cls = "auto_safe" } ]
"#,
        "badver",
    )
    .unwrap();
    let h = hooks(&fake, ToolPruneRegistry::from_documents(&[doc]), Vec::new());
    let before = fake.invocations().len();
    let out = h
        .run_tool_prune(
            ToolKind::Npm,
            &s(&["npm", "cache", "clean", "--force"]),
            None,
            "99.0.0",
        )
        .unwrap();
    assert_eq!(
        out.report_only_reason.as_deref(),
        Some("adapter_min_version_unparseable")
    );
    assert_eq!(
        fake.invocations().len(),
        before,
        "broken adapter must not spawn"
    );
}

// ---------------------------------------------------------------------------
// 3. NEVER-list: no construction path, no dispatch bypass
// ---------------------------------------------------------------------------

/// Every NEVER_TOOL_KEYS entry is recognized; representative NEVER
/// argv0/argv targets are rejected at resolve, preflight AND dispatch —
/// with fakes installed so any bypass would be recorded, not run.
#[test]
fn never_list_rejected_at_every_layer_no_spawn() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    for t in ["rustup", "brew", "docker", "npm", "yarn", "gem"] {
        fake.install(t);
    }
    let reg = ToolPruneRegistry::builtin();
    let h = builtin_hooks(&fake);

    // sanity: the whole spec NEVER set is recognized (normalized forms too)
    for key in NEVER_TOOL_KEYS {
        assert!(is_never_tool_name(key), "{key}");
    }
    assert!(is_never_tool_name("M2Repo(full)"));
    assert!(is_never_tool_name("m2repo_full"));

    // (kind, argv) pairs that MUST be refused — NEVER tool names as argv0
    // and NEVER argv fragments / undeclared dangerous argv.
    let refused: &[(ToolKind, &[&str], &str)] = &[
        (
            ToolKind::CargoProject,
            &["rustup", "self", "uninstall"],
            "1.0.0",
        ),
        (ToolKind::Brew, &["brew", "autoremove"], "4.4.0"),
        (
            ToolKind::DockerImages,
            &["docker", "volume", "prune"],
            "24.0.7",
        ),
        (
            ToolKind::DockerImages,
            &["docker", "system", "prune", "--volumes"],
            "24.0.7",
        ),
        (
            ToolKind::DockerImages,
            &["docker", "system", "prune", "-f", "--volumes"],
            "24.0.7",
        ),
        (ToolKind::Bun, &["bun", "pm", "cache", "rm"], "1.1.29"),
        (ToolKind::GemCache, &["gem", "cleanup"], "3.5.0"),
        (
            ToolKind::Npm,
            &["npm", "cache", "clean", "--force", "--evil"],
            "10.9.2",
        ),
    ];

    for (kind, argv, version) in refused {
        let av = s(argv);
        // registry layer
        assert!(
            reg.resolve(*kind, &av).is_err(),
            "resolve must refuse {argv:?}"
        );
        // dispatch layer — Err, and NOTHING spawned
        let before = fake.invocations().len();
        assert!(
            h.run_tool_prune(*kind, &av, None, version).is_err(),
            "run_tool_prune must refuse {argv:?}"
        );
        assert_eq!(
            fake.invocations().len(),
            before,
            "{argv:?} reached exec — NEVER bypass!"
        );
        // preflight layer — SkipReason, not Ok
        assert!(
            h.tool_preflight(*kind, &av, None, version).is_err(),
            "tool_preflight must refuse {argv:?}"
        );
    }

    // NEVER argv0 is refused as NeverTool specifically (not just "some"
    // rejection) — proves the dedicated check fired.
    assert!(matches!(
        reg.resolve(ToolKind::CargoProject, &s(&["rustup", "self", "uninstall"])),
        Err(hmcm_exec::toolprune::PruneReject::NeverTool(_))
    ));

    // Hand-built table whose DECLARED argv contains a never fragment:
    // resolve refuses NeverArgv — no code path lets it through.
    let doc = hmcm_scan::adapter_toml::parse_strict(
        r#"id = "evilfrag"
kind = "ecosystem"
[[tool_prune]]
tool = "docker"
never = ["--volumes"]
commands = [ { args = ["docker","system","prune","--volumes"], cls = "policy_scoped" } ]
"#,
        "evilfrag",
    )
    .unwrap();
    let reg3 = ToolPruneRegistry::from_documents(&[doc]);
    assert!(matches!(
        reg3.resolve(
            ToolKind::DockerImages,
            &s(&["docker", "system", "prune", "--volumes"])
        ),
        Err(hmcm_exec::toolprune::PruneReject::NeverArgv(_))
    ));

    // The compile-time layer: CleanOp::PruneToolCache.tool is a ToolKind,
    // and NO NEVER-list name has a ToolKind variant — such an op cannot be
    // constructed. Assert the enum surface: every ToolKind's adapter names
    // are all non-NEVER.
    for kind in ALL_KINDS {
        for name in kind.adapter_tool_names() {
            assert!(
                !is_never_tool_name(name),
                "ToolKind {:?} adapter name {name} is NEVER-listed",
                kind
            );
        }
    }
}

const ALL_KINDS: &[ToolKind] = &[
    ToolKind::Npm,
    ToolKind::Pnpm,
    ToolKind::YarnV1,
    ToolKind::Bun,
    ToolKind::Brew,
    ToolKind::Go,
    ToolKind::CargoProject,
    ToolKind::Uv,
    ToolKind::Pip,
    ToolKind::GemCache,
    ToolKind::Composer,
    ToolKind::GradleCache,
    ToolKind::DockerBuilder,
    ToolKind::DockerImages,
    ToolKind::XcodeDerived,
    ToolKind::XcodeSimCache,
    ToolKind::HfCache,
    ToolKind::Ollama,
    ToolKind::Playwright,
];

fn kind_for_tool(tool: &str) -> ToolKind {
    ALL_KINDS
        .iter()
        .copied()
        .find(|k| k.adapter_name_matches(tool))
        .unwrap_or_else(|| panic!("no ToolKind adapter-matches tool {tool}"))
}

// ---------------------------------------------------------------------------
// 4. Classification table: every S11 row ↔ adapter TOML, gates carried
// ---------------------------------------------------------------------------

/// Cross-check EVERY builtin [[tool_prune]] commands[] row: the registry
/// resolves it to the class/min/max/requires/never the TOML declares.
#[test]
fn every_s11_row_maps_to_declared_class_and_gates() {
    let set = hmcm_scan::adapters::builtin_adapters();
    let reg = ToolPruneRegistry::from_adapter_set(&set);
    let mut rows = 0usize;

    for doc in &set.documents {
        if doc.is_agent() {
            continue;
        }
        for t in &doc.tool_prune {
            let kind = kind_for_tool(&t.tool);
            let expected_req = t.requires.clone().or_else(|| t.notes.clone());
            for c in &t.commands {
                rows += 1;
                let want_cls = match c.cls.as_str() {
                    "auto_safe" => PruneClass::AutoSafe,
                    "policy_scoped" => PruneClass::PolicyScoped,
                    "report_only" => PruneClass::ReportOnly,
                    other => panic!("unknown cls {other}"),
                };
                let cands = reg
                    .resolve_candidates(kind, &c.args)
                    .unwrap_or_else(|e| panic!("{}: {:?} resolve failed: {e}", doc.id, c.args));
                // find the candidate row matching THIS toml row's bounds+req
                let hit = cands.iter().find(|r| {
                    r.adapter_id == doc.id
                        && r.adapter_tool == t.tool
                        && r.argv == c.args
                        && r.min_version == t.min_version
                        && r.max_version == t.max_version
                        && r.requires == expected_req
                        && r.never == t.never
                });
                let r = hit.unwrap_or_else(|| {
                    panic!(
                        "{} tool={} args={:?}: no candidate carrying the TOML row's gates",
                        doc.id, t.tool, c.args
                    )
                });
                assert_eq!(r.cls, want_cls, "{} {} {:?}", doc.id, t.tool, c.args);
            }
            // table-level never fragments are all non-empty tokens
            assert!(t.never.iter().all(|n| !n.trim().is_empty()));
        }
    }
    assert!(rows >= 30, "expected the full §11 table, saw {rows} rows");
}

/// The `requires` preconditions that encode no-active-process / scoped
/// gates are present verbatim on the resolved spec (audit + upstream
/// policy input — exec carries, does not re-adjudicate, SI-13).
#[test]
fn s11_requires_gates_carried_per_tool() {
    let reg = ToolPruneRegistry::builtin();
    let req_of = |kind: ToolKind, argv: &[&str]| {
        reg.resolve(kind, &s(argv))
            .unwrap()
            .requires
            .unwrap_or_default()
    };
    assert_eq!(
        req_of(ToolKind::Npm, &["npm", "cache", "clean", "--force"]),
        "no_running_procs:npm"
    );
    assert_eq!(
        req_of(ToolKind::Brew, &["brew", "cleanup", "--prune=all"]),
        "explicit_policy_opt_in;no_running_procs:brew"
    );
    assert_eq!(
        req_of(
            ToolKind::DockerBuilder,
            &["docker", "builder", "prune", "-f"]
        ),
        "no_active_containers_for_scoped"
    );
    assert!(
        req_of(ToolKind::Go, &["go", "clean", "-cache", "-testcache"])
            .contains("no_active_go_build_or_test")
    );
    assert!(req_of(ToolKind::Uv, &["uv", "cache", "prune"]).contains("no_running_procs:uv"));
    assert_eq!(
        req_of(ToolKind::Pip, &["pip", "cache", "purge"]),
        "no_running_procs:pip"
    );
    assert!(
        req_of(ToolKind::GradleCache, &["gradle", "--stop"]).contains("no_running_procs:gradle")
    );
    assert!(req_of(
        ToolKind::XcodeSimCache,
        &["xcrun", "simctl", "delete", "unavailable"]
    )
    .contains("no_running_procs:xcodebuild"));
    assert!(req_of(ToolKind::Playwright, &["playwright", "uninstall"])
        .contains("no_hermetic_project_installs"));
    assert!(req_of(ToolKind::Ollama, &["ollama", "rm", "{model}"]).contains("explicit_model_list"));
    // yarn rows carry distinct scoped-path gates
    let y1 = req_of(ToolKind::YarnV1, &["yarn", "cache", "clean"]);
    assert!(y1.contains("global_cache_path_only") || y1.contains("global_mirror_cache_only"));
}

// ---------------------------------------------------------------------------
// 5. Gate conditions: binary safety + no-active-process (cwd) checks
// ---------------------------------------------------------------------------

#[test]
fn preflight_binary_safety_and_cwd_process_gate() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    fake.install("npm");
    let reg = ToolPruneRegistry::builtin();
    let argv = s(&["npm", "cache", "clean", "--force"]);

    // happy path: fake binary + clean target index + no npm running ⇒
    // preflight Ok (bead adj: `no_running_procs:npm` needs a proc source).
    let target = tempfile::tempdir().unwrap();
    let h = hooks(&fake, reg.clone(), Vec::new())
        .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert!(h
        .tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0")
        .is_ok());

    // binary MISSING → CoverageDegraded (fail closed). Isolated PATH so a
    // real npm on the host can't satisfy the lookup. (Proc source wired
    // empty so only the binary check can fail.)
    let empty = FakeToolDir::new();
    let h_missing = ToolPruneHooks::new(
        Arc::new(ScriptedInner { files: Vec::new() }),
        reg.clone(),
        ToolPruneRunner::new(Duration::from_secs(10), empty.isolated_path_env()),
        Arc::new(FakeFs::new()) as Arc<dyn FsOps>,
    )
    .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        h_missing.tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );

    // world-writable binary → ToolNeverAllowed
    let ww = FakeToolDir::new();
    ww.install("npm");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            ww.bindir.join("npm"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
    }
    let h_ww = hooks(&ww, reg.clone(), Vec::new())
        .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        h_ww.tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0"),
        Err(SkipReason::ToolNeverAllowed)
    );

    // no-active-process gate: a process Cwd'd inside the target root
    // blocks preflight; outside it does not.
    let inside = proc_ref(&target.path().join("sub"), ProcRelation::Cwd);
    let h_busy = hooks(&fake, reg.clone(), vec![inside])
        .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        h_busy.tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0"),
        Err(SkipReason::ToolProcessActive)
    );
    // cwd=None ⇒ fail closed (no target to bind the sweep to).
    assert_eq!(
        h_busy.tool_preflight(ToolKind::Npm, &argv, None, "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );
    // a NON-Cwd relation under the root does not trip the gate
    let h_fd = hooks(
        &fake,
        reg.clone(),
        vec![proc_ref(&target.path().join("sub"), ProcRelation::Fd)],
    )
    .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert!(h_fd
        .tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0")
        .is_ok());

    // report_only cls PASSES preflight (dispatch produces the record).
    // (npm table's `no_running_procs` gate applies at preflight too —
    // proc source wired empty.)
    let h2 = hooks(&fake, reg.clone(), Vec::new())
        .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert!(h2
        .tool_preflight(
            ToolKind::Npm,
            &s(&["npm", "cache", "verify"]),
            Some(target.path()),
            "10.0.0"
        )
        .is_ok());
    // version-gate failures at preflight → ToolVersionUnknown (below-min,
    // above-max, unparseable detected, broken adapter bound — all
    // ReportOnly gate outcomes skip rather than execute).
    fake.install("docker");
    let h3 = hooks(&fake, reg, Vec::new());
    let docker_argv = s(&["docker", "builder", "prune", "-f"]);
    for v in ["22.0", "garbage", ""] {
        assert_eq!(
            h3.tool_preflight(
                ToolKind::DockerBuilder,
                &docker_argv,
                Some(target.path()),
                v,
            ),
            Err(SkipReason::ToolVersionUnknown),
            "docker version {v:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 6. Runner-level: timeout + failure surfaces (fake binaries, no real tool)
// ---------------------------------------------------------------------------

#[test]
fn fake_tool_failure_and_timeout_surface_honestly() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    fake.install_full("npm", 3, "", "fake-boom");
    // a sleeper fake for the timeout path
    let sleeper = fake.bindir.join("slowtool");
    std::fs::write(
        &sleeper,
        "#!/bin/sh\nLOG='".to_string()
            + &fake.log.display().to_string()
            + "'\nprintf '@@@BEGIN\\nARGV0=%s\\n@@@ENV\\n@@@END\\n' \"$0\" >> \"$LOG\"\nsleep 30\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sleeper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // non-zero exit → recorded in ToolRunOutput, stderr tail captured
    let reg = ToolPruneRegistry::builtin();
    let h = hooks(&fake, reg, Vec::new()).with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    let target = tempfile::tempdir().unwrap();
    let out = h
        .run_tool_prune(
            ToolKind::Npm,
            &s(&["npm", "cache", "clean", "--force"]),
            Some(target.path()),
            "10.0.0",
        )
        .unwrap();
    assert_eq!(out.exit_code, Some(3));
    assert!(out.stderr_tail.contains("fake-boom"));

    // timeout: hand-built ResolvedPrune (runner-level, like unit tests)
    // pointing at the sleeping fake via absolute path argv0.
    let resolved = hmcm_exec::toolprune::ResolvedPrune {
        kind: ToolKind::Npm,
        adapter_id: "test".into(),
        adapter_tool: "slowtool".into(),
        argv: s(&[sleeper.to_str().unwrap(), "arg1"]),
        cls: PruneClass::AutoSafe,
        min_version: None,
        max_version: None,
        requires: None,
        preconditions: vec![],
        never: vec![],
    };
    let runner = ToolPruneRunner::new(Duration::from_millis(300), fake.path_env());
    let rec = runner.execute(&resolved, None, "1.0.0", None).unwrap();
    assert!(rec.timed_out);
    assert!(rec.exit_code.is_none());

    // PRUNE_TIMEOUT constant sanity: the documented 10-minute hard cap
    assert_eq!(PRUNE_TIMEOUT, Duration::from_secs(600));
}

// ---------------------------------------------------------------------------
// 7. requires preconditions: fail-closed at preflight + dispatch (bead adj)
// ---------------------------------------------------------------------------

/// `no_running_procs:npm` is REAL: a running npm (comm basename, incl.
/// path-shaped comms) blocks preflight AND dispatch with
/// `ToolProcessActive`; without a process source it fails closed.
#[test]
fn requires_no_running_procs_blocks_when_running() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    fake.install("npm");
    let argv = s(&["npm", "cache", "clean", "--force"]);

    let busy = builtin_hooks(&fake).with_proc_ops(Arc::new(ScriptedProcs {
        comms: vec!["/opt/homebrew/bin/npm".into()],
    }));
    assert_eq!(
        busy.tool_preflight(ToolKind::Npm, &argv, None, "10.0.0"),
        Err(SkipReason::ToolProcessActive)
    );
    let before = fake.invocations().len();
    assert!(busy
        .run_tool_prune(ToolKind::Npm, &argv, None, "10.0.0")
        .is_err());
    assert_eq!(
        fake.invocations().len(),
        before,
        "running npm must not spawn"
    );

    // no process source wired ⇒ cannot prove ⇒ CoverageDegraded
    let blind = builtin_hooks(&fake);
    assert_eq!(
        blind.tool_preflight(ToolKind::Npm, &argv, None, "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );
}

/// Fail-closed rows (bead adj): every builtin row whose `requires` has no
/// evidence source yet is REFUSED at preflight and never spawns — at a
/// gate-passing version, proving the refusal is the precondition, not
/// the version gate.
#[test]
fn requires_fail_closed_rows_never_spawn() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    for t in ["uv", "docker", "brew", "hf", "ollama"] {
        fake.install(t);
    }
    // With a process source + opt-in flag wired, every row below STILL
    // stays closed (uv: link-mode/Unknown tokens; docker/hf/ollama:
    // Unknown tokens) — brew is the exception proving the wiring: it
    // passes ONLY because both evidence bits are supplied here.
    let h = builtin_hooks(&fake)
        .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }))
        .with_explicit_policy_opt_in(true);
    let target = tempfile::tempdir().unwrap();
    let cases: &[(ToolKind, &[&str], &str)] = &[
        (ToolKind::Uv, &["uv", "cache", "prune"], "0.5.11"),
        (
            ToolKind::DockerBuilder,
            &["docker", "builder", "prune", "-f"],
            "24.0.7",
        ),
        (ToolKind::HfCache, &["hf", "cache", "prune"], "0.34.4"),
        (ToolKind::Ollama, &["ollama", "rm", "{model}"], "0.5.4"),
    ];
    for (kind, argv, version) in cases {
        assert_eq!(
            h.tool_preflight(*kind, &s(argv), Some(target.path()), version),
            Err(SkipReason::CoverageDegraded),
            "{argv:?}"
        );
        let before = fake.invocations().len();
        assert!(
            h.run_tool_prune(*kind, &s(argv), None, version).is_err(),
            "{argv:?} must be refused"
        );
        assert_eq!(fake.invocations().len(), before, "{argv:?} must not spawn");
    }

    // brew: `explicit_policy_opt_in;no_running_procs:brew` — passes
    // preflight ONLY with both evidence bits wired; the production
    // default (no opt-in source) fails closed.
    let brew_argv = &["brew", "cleanup", "--prune=all"];
    assert!(h
        .tool_preflight(ToolKind::Brew, &s(brew_argv), Some(target.path()), "4.4.0",)
        .is_ok());
    let no_optin = builtin_hooks(&fake).with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        no_optin.tool_preflight(ToolKind::Brew, &s(brew_argv), Some(target.path()), "4.4.0",),
        Err(SkipReason::CoverageDegraded)
    );
}

/// Bead tq8: a tool command carrying a concurrency-exclusion precondition
/// must NOT execute until lock evidence bound to the exact target is
/// proven. A clean process sweep is not that proof. A mutating dispatch
/// also fails closed when the cwd target is absent or its index unreadable.
#[test]
fn concurrency_exclusion_gate_blocks_dispatch_without_target_lock_proof() {
    plant_secret_env();
    let fake = FakeToolDir::new();
    fake.install("npm");
    let target = tempfile::tempdir().unwrap();
    let argv = s(&["npm", "cache", "clean", "--force"]);

    let registry = ToolPruneRegistry::from_documents(&[hmcm_scan::adapter_toml::parse_strict(
        r#"
id = "concurrency-test"
kind = "ecosystem"
[[tool_prune]]
tool = "npm"
commands = [
  { args = ["npm","cache","clean","--force"], cls = "auto_safe" },
]
requires = "concurrency_exclusive:/cache/target#fp1"
"#,
        "concurrency-test",
    )
    .unwrap()]);

    let h = ToolPruneHooks::new(
        Arc::new(ScriptedInner { files: Vec::new() }),
        registry,
        fake.runner(),
        Arc::new(FakeFs::new()) as Arc<dyn FsOps>,
    );

    // A clean process table is available, but there is NO exact-target
    // lock evidence: preflight refuses and dispatch never spawns.
    let h = h.with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        h.tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );
    let before = fake.invocations().len();
    assert!(h
        .run_tool_prune(ToolKind::Npm, &argv, Some(target.path()), "10.0.0")
        .is_err());
    assert_eq!(fake.invocations().len(), before, "no lock proof ⇒ no spawn");

    // An explicit sweep-only token always fails, even with a clean sweep.
    let sweep_only = ToolPruneRegistry::from_documents(&[hmcm_scan::adapter_toml::parse_strict(
        r#"
id = "sweep-only-test"
kind = "ecosystem"
[[tool_prune]]
tool = "npm"
commands = [
  { args = ["npm","cache","clean","--force"], cls = "auto_safe" },
]
requires = "process_sweep_only"
"#,
        "sweep-only-test",
    )
    .unwrap()]);
    let h_sweep = ToolPruneHooks::new(
        Arc::new(ScriptedInner { files: Vec::new() }),
        sweep_only,
        fake.runner(),
        Arc::new(FakeFs::new()) as Arc<dyn FsOps>,
    )
    .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        h_sweep.tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );

    // A mutating command with no cwd target, or an unreadable process
    // index, cannot prove absence of concurrent use either.
    let plain = builtin_hooks(&fake).with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        plain.tool_preflight(ToolKind::Npm, &argv, None, "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );
    struct BrokenIndex;
    impl L4Hooks for BrokenIndex {
        fn open_files(&self) -> Result<Vec<ProcPathRef>, hmcm_core::error::HmcmError> {
            Err(hmcm_core::error::HmcmError::Internal(
                "index unreadable".into(),
            ))
        }
    }
    let h_broken = ToolPruneHooks::new(
        Arc::new(BrokenIndex),
        ToolPruneRegistry::from_documents(&[hmcm_scan::adapter_toml::parse_strict(
            r#"
id = "no-requires-test"
kind = "ecosystem"
[[tool_prune]]
tool = "npm"
commands = [
  { args = ["npm","cache","clean","--force"], cls = "auto_safe" },
]
"#,
            "no-requires-test",
        )
        .unwrap()]),
        fake.runner(),
        Arc::new(FakeFs::new()) as Arc<dyn FsOps>,
    )
    .with_proc_ops(Arc::new(ScriptedProcs { comms: vec![] }));
    assert_eq!(
        h_broken.tool_preflight(ToolKind::Npm, &argv, Some(target.path()), "10.0.0"),
        Err(SkipReason::CoverageDegraded)
    );
    let before = fake.invocations().len();
    assert!(h_broken
        .run_tool_prune(ToolKind::Npm, &argv, Some(target.path()), "10.0.0")
        .is_err());
    assert_eq!(
        fake.invocations().len(),
        before,
        "unreadable index ⇒ no spawn"
    );
}

// silence unused-import warning if ToolRunOutput ends up unneeded in some
// cfg — it IS used via run_tool_prune return type inference; keep import
// for documentation value.
#[allow(dead_code)]
fn _type_pin(_: Option<ToolRunOutput>) {}
