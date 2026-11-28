//! Debounced coalescing of rapid Windows Explorer right-click launches into one send intent.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};
use zenshare_ipc::PendingSendIntent;

const COALESCE_WINDOW: Duration = Duration::from_millis(220);

/// Coalesces rapid `enqueue_paths` calls (e.g. Explorer classic shell invoking one process per
/// selected file) into a single [`PendingSendIntent`].
#[derive(Clone)]
pub struct IntentBatcher {
    next_id: Arc<AtomicU64>,
    state: Arc<Mutex<BatchState>>,
    notify_tx: mpsc::UnboundedSender<()>,
}

#[derive(Default)]
struct BatchState {
    pending_paths: BTreeSet<PathBuf>,
}

impl IntentBatcher {
    /// Spawn the batcher worker. `on_flush` runs whenever a burst settles.
    #[must_use]
    pub fn spawn<F>(mut on_flush: F) -> Self
    where
        F: FnMut(PendingSendIntent) + Send + 'static,
    {
        let next_id = Arc::new(AtomicU64::new(1));
        let state = Arc::new(Mutex::new(BatchState::default()));
        let (notify_tx, mut notify_rx) = mpsc::unbounded_channel::<()>();

        let state_bg = Arc::clone(&state);
        let id_bg = Arc::clone(&next_id);
        tokio::spawn(async move {
            while notify_rx.recv().await.is_some() {
                loop {
                    tokio::select! {
                        more = notify_rx.recv() => {
                            if more.is_none() {
                                return;
                            }
                        }
                        () = tokio::time::sleep(COALESCE_WINDOW) => break,
                    }
                }
                let paths: Vec<PathBuf> = {
                    let guard = state_bg.lock().await;
                    guard.pending_paths.iter().cloned().collect::<Vec<_>>()
                };
                if paths.is_empty() {
                    continue;
                }
                {
                    let mut guard = state_bg.lock().await;
                    guard.pending_paths.clear();
                }

                let intent_id = id_bg.fetch_add(1, Ordering::AcqRel);
                let paths_clone = paths.clone();
                let (file_count, total_bytes) =
                    tokio::task::spawn_blocking(move || compute_selection_stats(&paths_clone))
                        .await
                        .unwrap_or((paths.len(), 0));

                if file_count > 0 {
                    on_flush(PendingSendIntent {
                        id: intent_id,
                        files: paths,
                        total_bytes,
                        file_count,
                    });
                }
            }
        });

        Self {
            next_id,
            state,
            notify_tx,
        }
    }

    /// Enqueue one or more paths and return a provisional intent ID.
    pub async fn enqueue(&self, paths: Vec<PathBuf>) -> u64 {
        let mut guard = self.state.lock().await;
        for p in paths {
            if p.exists() {
                let canonical = std::fs::canonicalize(&p).unwrap_or(p);
                guard.pending_paths.insert(canonical);
            }
        }
        let id = self.next_id.load(Ordering::Acquire);
        let _ = self.notify_tx.send(());
        id
    }
}

fn compute_selection_stats(paths: &[PathBuf]) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    for path in paths {
        accumulate_path(path, &mut count, &mut bytes);
    }
    (count, bytes)
}

fn accumulate_path(path: &std::path::Path, count: &mut usize, bytes: &mut u64) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.is_file() {
        *count = count.saturating_add(1);
        *bytes = bytes.saturating_add(meta.len());
    } else if meta.is_dir()
        && let Ok(entries) = std::fs::read_dir(path)
    {
        for entry in entries.flatten() {
            accumulate_path(&entry.path(), count, bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn coalesces_multiple_rapid_invocations_into_one_intent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f1 = dir.path().join("a.txt");
        let f2 = dir.path().join("b.txt");
        std::fs::write(&f1, b"12345").expect("write");
        std::fs::write(&f2, b"678901").expect("write");

        let (tx, mut rx) = mpsc::unbounded_channel();
        let batcher = IntentBatcher::spawn(move |intent| {
            let _ = tx.send(intent);
        });

        batcher.enqueue(vec![f1]).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        batcher.enqueue(vec![f2]).await;

        let intent = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout")
            .expect("intent");
        assert_eq!(intent.file_count, 2);
        assert_eq!(intent.total_bytes, 11);
        assert_eq!(intent.files.len(), 2);
    }
}
