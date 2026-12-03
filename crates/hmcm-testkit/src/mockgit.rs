//! mockgit — scripted git repo/worktree fixture builder (bead gyn).
//! Wraps REAL `git init/commit/worktree` against disposable tempdirs —
//! NEVER touches real repositories (spec S49 fixture rule).

use hmcm_core::error::HmcmError;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A disposable git fixture. Drop removes the tempdir.
pub struct GitFixture {
    pub root: PathBuf,
    pub repo: PathBuf,
    _tmp: tempfile::TempDir,
}

impl GitFixture {
    /// Create tempdir + `git init` + initial commit on `main`.
    pub fn new() -> Result<Self, HmcmError> {
        let tmp = tempfile::tempdir()?;
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo)?;
        git(&repo, &["init", "-b", "main"])?;
        git(&repo, &["config", "user.email", "test@hmcm.local"])?;
        git(&repo, &["config", "user.name", "hmcm-testkit"])?;
        std::fs::write(repo.join("README.md"), "fixture\n")?;
        git(&repo, &["add", "-A"])?;
        git(&repo, &["commit", "-m", "init"])?;
        Ok(GitFixture {
            root: tmp.path().to_path_buf(),
            repo,
            _tmp: tmp,
        })
    }

    /// Write a file and commit it; returns commit count via `rev-list`.
    pub fn commit_file(&self, rel: &str, content: &str, msg: &str) -> Result<(), HmcmError> {
        let p = self.repo.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, content)?;
        git(&self.repo, &["add", "-A"])?;
        git(&self.repo, &["commit", "-m", msg])
    }

    /// `commit_file` against an arbitrary worktree/dir inside the fixture
    /// (linked worktrees share the object store — commits land on that
    /// worktree's checked-out branch).
    pub fn commit_file_in(
        &self,
        dir: &Path,
        rel: &str,
        content: &str,
        msg: &str,
    ) -> Result<(), HmcmError> {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, content)?;
        git(dir, &["add", "-A"])?;
        git(dir, &["commit", "-m", msg])
    }

    /// Bare-repo fixture: tempdir + `git init --bare bare.git`. `repo`
    /// points at the bare dir; `root` is the tempdir parent.
    pub fn bare() -> Result<Self, HmcmError> {
        let tmp = tempfile::tempdir()?;
        let repo = tmp.path().join("bare.git");
        std::fs::create_dir_all(&repo)?;
        git(tmp.path(), &["init", "--bare", "bare.git"])?;
        Ok(GitFixture {
            root: tmp.path().to_path_buf(),
            repo,
            _tmp: tmp,
        })
    }

    /// `git worktree add <path> [-b <branch>]` — real worktree for E7 tests.
    pub fn add_worktree(&self, name: &str, branch: Option<&str>) -> Result<PathBuf, HmcmError> {
        let wt = self.root.join(name);
        let mut args = vec![
            "worktree".to_string(),
            "add".to_string(),
            wt.to_string_lossy().into_owned(),
        ];
        if let Some(b) = branch {
            args.push("-b".into());
            args.push(b.to_string());
        }
        let argrefs: Vec<&str> = args.iter().map(String::as_str).collect();
        git(&self.repo, &argrefs)?;
        Ok(wt)
    }

    /// `git init --bare <root>/<name>` — bare remote/repo fixture.
    /// Returns the bare repo path.
    pub fn init_bare(&self, name: &str) -> Result<PathBuf, HmcmError> {
        let bare = self.root.join(name);
        git(&self.root, &["init", "--bare", name])?;
        Ok(bare)
    }

    /// `git remote add <name> <url>` in the main repo.
    pub fn add_remote(&self, name: &str, url: &Path) -> Result<(), HmcmError> {
        let u = url.to_string_lossy().into_owned();
        git(&self.repo, &["remote", "add", name, &u])
    }

    /// `git -C <dir> push -u origin <branch>` — establishes upstream so
    /// `@{u}`/`cherry` probes resolve (needed by unpushed/squash fixtures).
    pub fn push_upstream(&self, dir: &Path, branch: &str) -> Result<(), HmcmError> {
        git(dir, &["push", "-u", "origin", branch])
    }

    /// Generic `git -C <dir> <args>` — escape hatch for fixture steps the
    /// named helpers don't cover (merge --squash, submodule add, config…).
    /// Args are passed verbatim, so `-c k=v` flags work when placed before
    /// the subcommand.
    pub fn git_in(&self, dir: &Path, args: &[&str]) -> Result<(), HmcmError> {
        git(dir, args)
    }

    /// `git -C <dir> <args>` returning trimmed stdout; `Err` on nonzero
    /// exit (unlike `git_in`, which callers use for expected-failure ops).
    pub fn git_out(&self, dir: &Path, args: &[&str]) -> Result<String, HmcmError> {
        let out = Command::new("git").args(args).current_dir(dir).output()?;
        if !out.status.success() {
            return Err(HmcmError::Internal(format!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// `git worktree lock [--reason <r>] <worktree>` — USER-side lock;
    /// hmcm must treat it as absolute (never remove, never unlock).
    pub fn worktree_lock(&self, worktree: &Path, reason: Option<&str>) -> Result<(), HmcmError> {
        let mut args: Vec<String> = vec!["worktree".into(), "lock".into()];
        if let Some(r) = reason {
            args.push("--reason".into());
            args.push(r.to_string());
        }
        args.push(worktree.to_string_lossy().into_owned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        git(&self.repo, &refs)
    }

    /// `git worktree unlock <worktree>` — test cleanup counterpart.
    pub fn worktree_unlock(&self, worktree: &Path) -> Result<(), HmcmError> {
        let p = worktree.to_string_lossy().into_owned();
        git(&self.repo, &["worktree", "unlock", &p])
    }

    /// `git worktree remove <worktree>` — plain, never --force. Exposed
    /// for fixture teardown/assertions; production code paths go through
    /// `hmcm_scan::worktree::worktree_remove`.
    pub fn worktree_remove(&self, worktree: &Path) -> Result<(), HmcmError> {
        let p = worktree.to_string_lossy().into_owned();
        git(&self.repo, &["worktree", "remove", &p])
    }

    /// Delete `<root>/<rel>` recursively — simulates an externally
    /// deleted/orphaned worktree dir (stale_prunable fixture) or general
    /// fixture teardown.
    pub fn remove_dir(&self, rel: &str) -> Result<(), HmcmError> {
        let p = self.root.join(rel);
        if p.exists() {
            std::fs::remove_dir_all(&p)?;
        }
        Ok(())
    }

    /// `git worktree list --porcelain` output for assertions.
    pub fn worktree_list(&self) -> Result<String, HmcmError> {
        let out = Command::new("git")
            .args(["worktree", "list", "--porcelain"])
            .current_dir(&self.repo)
            .output()?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// HEAD commit sha.
    pub fn head(&self) -> Result<String, HmcmError> {
        let out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&self.repo)
            .output()?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Dirty-file list (`git status --porcelain`).
    pub fn status(&self) -> Result<String, HmcmError> {
        let out = Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(&self.repo)
            .output()?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn git(dir: &Path, args: &[&str]) -> Result<(), HmcmError> {
    let out = Command::new("git").args(args).current_dir(dir).output()?;
    if !out.status.success() {
        return Err(HmcmError::Internal(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}
