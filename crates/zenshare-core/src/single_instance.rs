//! Cross-platform single-instance process guard via OS file locks.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::PathBuf;

use thiserror::Error;
use tracing::debug;

use crate::paths::{self, PathsError};

const LOCK_FILE: &str = "zenshare.lock";

/// Held by `main` for the duration of the process; OS releases on exit/crash.
pub struct InstanceGuard {
    _handle: File,
}

/// Failure acquiring a single-instance lock.
#[derive(Debug, Error)]
pub enum InstanceError {
    #[error("could not resolve lock path")]
    Path(#[from] PathsError),
    #[error("could not open lock file at {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("another instance already holds the lock at {path}")]
    AlreadyRunning { path: PathBuf },
    #[error("lock attempt at {path} failed")]
    LockFailed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Acquire the exclusive non-blocking lock for ZenShare.
pub fn acquire() -> Result<InstanceGuard, InstanceError> {
    let path = paths::config_dir()?.join(LOCK_FILE);
    acquire_at(&path)
}

/// Acquire an exclusive non-blocking lock at an explicit file path (used by tests too).
pub fn acquire_at(path: &std::path::Path) -> Result<InstanceGuard, InstanceError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| InstanceError::Open {
            path: path.to_path_buf(),
            source,
        })?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|source| InstanceError::Open {
            path: path.to_path_buf(),
            source,
        })?;
    match file.try_lock() {
        Ok(()) => {
            debug!(path = %path.display(), "single-instance lock acquired");
            Ok(InstanceGuard { _handle: file })
        }
        Err(TryLockError::WouldBlock) => Err(InstanceError::AlreadyRunning {
            path: path.to_path_buf(),
        }),
        Err(TryLockError::Error(source)) => Err(InstanceError::LockFailed {
            path: path.to_path_buf(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_in_same_dir_is_rejected_until_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock = dir.path().join("zenshare.lock");

        let guard = acquire_at(&lock).expect("first lock succeeds");
        let err = acquire_at(&lock)
            .err()
            .expect("second lock must fail while held");
        assert!(matches!(err, InstanceError::AlreadyRunning { .. }));

        drop(guard);
        acquire_at(&lock).expect("lock succeeds again after drop");
    }
}
