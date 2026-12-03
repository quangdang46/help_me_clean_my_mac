//! Error type for the platform layer.

use std::ffi::NulError;
use std::io;

/// Platform-layer error. `errno`-carrying variants keep the raw OS error
/// so callers can map to spec failure-taxonomy classes (S24.5).
#[derive(Debug, thiserror::Error)]
pub enum MacOsError {
    /// A syscall failed; carries errno.
    #[error("{context}: errno {errno} ({msg})")]
    Syscall {
        context: &'static str,
        errno: i32,
        msg: String,
    },
    /// FFI buffer sizing/parsing failure — a kernel/API contract violation.
    #[error("parse failure in {0}: {1}")]
    Parse(&'static str, String),
    /// CString construction failed (interior NUL).
    #[error("nul byte in path/arg")]
    Nul(#[from] NulError),
    /// Subprocess (launchctl/lsof/osascript) failed.
    #[error("{context}: {source}")]
    Process {
        context: &'static str,
        #[source]
        source: io::Error,
    },
    /// Feature required by code path is absent on this OS (probe-detected).
    #[error("unsupported on this system: {0}")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, MacOsError>;

/// Build a Syscall error from the current errno.
pub(crate) fn last_errno(context: &'static str) -> MacOsError {
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    MacOsError::Syscall {
        context,
        errno,
        msg: std::io::Error::from_raw_os_error(errno).to_string(),
    }
}

/// Convenience: run a libc call returning -1 on failure.
pub(crate) fn check(ret: i32, context: &'static str) -> Result<i32> {
    if ret < 0 {
        Err(last_errno(context))
    } else {
        Ok(ret)
    }
}
