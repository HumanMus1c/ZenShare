//! Bounded transfer history persisted in `history.toml`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zenshare_mta::OemBrand;

use crate::config::atomic_write_text;
use crate::paths::{self, PathsError};

const MAX_HISTORY_ENTRIES: usize = 100;

/// Direction of a transfer record. Variants are append-only (crosses IPC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Send,
    Receive,
}

/// Terminal outcome of a transfer record. Variants are append-only (crosses IPC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferOutcome {
    Completed,
    Rejected,
    Cancelled,
    Failed { message: String },
}

/// One finished transfer entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    pub id: u64,
    pub direction: TransferDirection,
    pub peer_key: String,
    pub peer_name: String,
    pub peer_brand: OemBrand,
    pub file_names: Vec<String>,
    pub file_count: usize,
    pub total_bytes: u64,
    pub started_unix: u64,
    pub finished_unix: u64,
    pub outcome: TransferOutcome,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HistoryDoc {
    #[serde(default)]
    records: Vec<TransferRecord>,
}

/// Errors loading or persisting `history.toml`.
#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("could not resolve history path")]
    Paths(#[from] PathsError),
    #[error("failed reading history {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed parsing history {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("failed serializing history: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("failed writing history {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Bounded newest-first transfer history store.
#[derive(Debug, Clone)]
pub struct TransferHistoryStore {
    path: PathBuf,
    records: Vec<TransferRecord>,
}

impl TransferHistoryStore {
    pub fn load_or_default() -> Result<Self, HistoryError> {
        Self::load_or_default_at(paths::history_path()?)
    }

    pub fn load_or_default_at(path: impl Into<PathBuf>) -> Result<Self, HistoryError> {
        let path = path.into();
        let records = match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let mut doc: HistoryDoc =
                    toml::from_str(&raw).map_err(|source| HistoryError::Parse {
                        path: path.clone(),
                        source: Box::new(source),
                    })?;
                doc.records.truncate(MAX_HISTORY_ENTRIES);
                doc.records
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(source) => return Err(HistoryError::Read { path, source }),
        };
        Ok(Self { path, records })
    }

    #[must_use]
    pub fn records(&self) -> &[TransferRecord] {
        &self.records
    }

    /// Prepend a record and clamp to [`MAX_HISTORY_ENTRIES`].
    pub fn push(&mut self, record: TransferRecord) {
        self.records.insert(0, record);
        self.records.truncate(MAX_HISTORY_ENTRIES);
    }

    pub fn save(&self) -> Result<(), HistoryError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| HistoryError::Write {
                path: self.path.clone(),
                source,
            })?;
        }
        let doc = HistoryDoc {
            records: self.records.clone(),
        };
        let body = toml::to_string_pretty(&doc)?;
        atomic_write_text(&self.path, &body).map_err(|source| HistoryError::Write {
            path: self.path.clone(),
            source,
        })
    }
}
