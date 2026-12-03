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
        Ok(GitFixture { root: tmp.path().to_path_buf(), repo, _tmp: tmp })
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

    /// `git worktree add <path> [-b <branch>]` — real worktree for E7 tests.
    pub fn add_worktree(&self, name: &str, branch: Option<&str>) -> Result<PathBuf, HmcmError> {
        let wt = self.root.join(name);
        let mut args = vec!["worktree".to_string(), "add".to_string(), wt.to_string_lossy().into_owned()];
        if let Some(b) = branch {
            args.push("-b".into());
            args.push(b.to_string());
        }
        let argrefs: Vec<&str> = args.iter().map(String::as_str).collect();
        git(&self.repo, &argrefs)?;
        Ok(wt)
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
