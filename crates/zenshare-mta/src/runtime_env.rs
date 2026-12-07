//! Process-wide runtime overrides for temporary live diagnostics.
//!
//! Debug switches are normally passed as `ZENSHARE_*` environment variables. Restarting the
//! desktop app just to flip one of them is impractical while probing MiShare v2 behaviour, so
//! this module keeps an in-memory override layer that takes precedence over the OS environment.
//! It lives in the Sans-IO crate so both `zenshare-transport` (which reads the switches) and
//! `zenshare-desktop` (which exposes them in the debug console) can share it without adding a
//! dependency edge to `zenshare-core`.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

static OVERRIDES: OnceLock<RwLock<HashMap<&'static str, String>>> = OnceLock::new();

fn store() -> &'static RwLock<HashMap<&'static str, String>> {
    OVERRIDES.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Read a diagnostic switch, preferring a runtime override over the process environment.
#[must_use]
pub fn get(name: &str) -> Option<String> {
    if let Ok(map) = store().read()
        && let Some(value) = map.get(name)
    {
        return Some(value.clone());
    }
    std::env::var(name).ok()
}

/// Whether a switch is enabled (`1` or `true`, case-insensitive) after applying overrides.
#[must_use]
pub fn is_enabled(name: &str) -> bool {
    get(name)
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .is_some_and(|value| matches!(value.as_str(), "1" | "true"))
}

/// Set or clear one runtime override. `None` removes the override and restores the environment value.
pub fn set(name: &'static str, value: Option<String>) -> Result<(), String> {
    let mut map = store()
        .write()
        .map_err(|_| "runtime environment override lock poisoned".to_owned())?;
    match value {
        Some(value) => {
            map.insert(name, value);
        }
        None => {
            map.remove(name);
        }
    }
    Ok(())
}

/// Apply a batch of runtime overrides atomically from the caller's perspective.
pub fn apply(entries: &[(&'static str, Option<String>)]) -> Result<(), String> {
    let mut map = store()
        .write()
        .map_err(|_| "runtime environment override lock poisoned".to_owned())?;
    for (name, value) in entries {
        match value {
            Some(value) => {
                map.insert(name, value.clone());
            }
            None => {
                map.remove(name);
            }
        }
    }
    Ok(())
}

/// Remove every runtime override and fall back to the process environment again.
pub fn clear() -> Result<usize, String> {
    let mut map = store()
        .write()
        .map_err(|_| "runtime environment override lock poisoned".to_owned())?;
    let removed = map.len();
    map.clear();
    Ok(removed)
}

/// Snapshot the effective values of the named switches for display in the debug console.
#[must_use]
pub fn snapshot(names: &[&'static str]) -> Vec<(&'static str, Option<String>)> {
    names.iter().map(|&name| (name, get(name))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_takes_precedence_and_can_be_cleared() {
        let key = "ZENSHARE_TEST_RUNTIME_ENV_OVERRIDE";
        assert!(std::env::var(key).is_err(), "test key must be unset");
        set(key, Some("from-runtime".to_owned())).expect("set override");
        assert_eq!(get(key).as_deref(), Some("from-runtime"));
        set(key, None).expect("clear override");
        assert!(get(key).is_none());
    }

    #[test]
    fn enabled_recognizes_common_true_spellings() {
        let key = "ZENSHARE_TEST_RUNTIME_ENV_ENABLED";
        set(key, Some(" TRUE ".to_owned())).expect("set override");
        assert!(is_enabled(key));
        set(key, Some("0".to_owned())).expect("set override");
        assert!(!is_enabled(key));
        set(key, None).expect("clear override");
    }

    #[test]
    fn apply_and_clear_batch_updates() {
        let first = "ZENSHARE_TEST_RUNTIME_ENV_A";
        let second = "ZENSHARE_TEST_RUNTIME_ENV_B";
        apply(&[
            (first, Some("p2p".to_owned())),
            (second, Some("9".to_owned())),
        ])
        .expect("apply overrides");
        assert_eq!(get(first).as_deref(), Some("p2p"));
        let previous = snapshot(&[first, second]);
        assert_eq!(previous.len(), 2);
        assert!(clear().expect("clear overrides") >= 2);
        assert!(get(first).is_none());
        assert!(get(second).is_none());
    }
}
