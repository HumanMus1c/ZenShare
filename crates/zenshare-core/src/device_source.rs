//! Launch-time device source selection: real radios vs. scripted `--mock` demo.

/// Environment variable overriding the device source (`1`/`true` for mock, `0`/`false` for hardware).
pub const MOCK_DEVICES_ENV: &str = "ZENSHARE_MOCK_DEVICES";

/// Version suffix carried by a mock agent so clients can align sources over IPC.
pub const MOCK_VERSION_SUFFIX: &str = "-mock";

/// Where the agent obtains nearby devices and executes transfers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceSource {
    #[default]
    Hardware,
    Mock,
}

impl DeviceSource {
    /// Resolve the requested device source from `--mock` CLI flag or `ZENSHARE_MOCK_DEVICES`.
    #[must_use]
    pub fn requested(mock_flag: bool) -> Self {
        if mock_flag {
            return Self::Mock;
        }
        match std::env::var(MOCK_DEVICES_ENV) {
            Ok(val)
                if matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                ) =>
            {
                Self::Mock
            }
            _ => Self::Hardware,
        }
    }

    #[must_use]
    pub const fn is_mock(self) -> bool {
        matches!(self, Self::Mock)
    }
}
