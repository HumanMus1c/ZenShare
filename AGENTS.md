# ZenShare — Windows Mutual Transfer Alliance (MTA) Client

ZenShare pairs its upstream Android MTA implementation (`app/`) with a lightweight, local-first Windows desktop suite written in Rust (`crates/`).

## Architecture

ZenShare uses a streamlined **5-crate, 3-artifact** architecture modeled on single-process tray utilities (`packet` / `rquickshare`): **`ZenShare.exe`** is the single resident process owning GPUI Kit UI (dynamically attaching/detaching DirectX GPU via `WindowingRequest::Windowed ↔ Headless`), Win32 tray icon, BLE scanning, Wi-Fi Direct, and HTTPS/WSS transfers in-process.

| Crate | Role |
|---|---|
| `crates/zenshare-mta` | Zero-internal-dep Sans-IO MTA protocol engine & shared domain enums (`OemBrand`, `ProtocolKind`, `TransferPhase`, `PeerPresence`, `ScanHealth`, `RadioStatus`), BLE adv/scan-response accumulator, ECDH P-256 + AES-256-CTR, WSS framing & state machines, streaming ZIP |
| `crates/zenshare-transport` | Pluggable `ProtocolAdapter` trait, TLS/WSS/HTTPS sender server, Windows WinRT BLE (incl. raw diagnostic scan) & Wi-Fi Direct Autonomous GO drivers, `--mock` adapter, LAN/Huawei extension stubs |
| `crates/zenshare-core` | Persistence (`config.toml`, `devices.toml`, `history.toml`), `Orchestrator`, `ObservableState`, Explorer `IntentBatcher`, synchronous/async `wake_pipe` (`\\.\pipe\zenshare-wake`), single-instance lock, context-menu registration, and thin console diagnostic CLI (`zenshare-cli.exe`) |
| `crates/zenshare-desktop` | Single resident app (`ZenShare.exe`): GPUI Kit (`0.11`) with dynamic `Headless ↔ Windowed` lifecycle, Win32 tray (`Shell_NotifyIconW`), HKCU autostart, `zh-CN`/`en` locales (`rust-i18n`), and compact scanner/memory/quick-send/history/settings views |
| `crates/zenshare-shell-ext` | Zero-Tokio Windows 11 modern top-level context menu COM DLL (`IExplorerCommand`) paired with `packaging/windows/AppxManifest.xml`; writes paths directly to `\\.\pipe\zenshare-wake` or spawns `ZenShare.exe --quick-send` |

## Contracts

1. **Zero-internal-dep protocol core**: `zenshare-mta` has no dependencies on WinRT, Tokio, GPUI, or other workspace crates; `zenshare-transport` depends only on `zenshare-mta`.
2. **One-way wake pipe**: External triggers (`zenshare_shell_ext.dll`, secondary `ZenShare.exe` single-instance launches, `zenshare-cli send`) push JSON lines over `\\.\pipe\zenshare-wake`; there is no bidirectional RPC or schema versioning layer.
3. **Dynamic GPU release on close**: `ZenShare.exe` uses `QuitMode::Explicit` and switches to `WindowingRequest::Headless` after all windows close (deferred past `on_window_closed` so `Box<Window>` drops before `detach_gpu()`).
4. **Localized unsafe**: `unsafe_code = "deny"` workspace-wide; only Win32/COM boundary modules opt in locally with `#[expect(unsafe_code, reason = "...")]` and `// SAFETY:` comments.
5. **Android tree untouched**: `app/` and `gradle/` remain clean upstream-compatible Android sources.

## Build & Verify

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
```

Run in mock mode without hardware radios:
```sh
cargo run -p zenshare-desktop --bin ZenShare -- --mock
cargo run -p zenshare-core --bin zenshare-cli -- --mock diag
```
