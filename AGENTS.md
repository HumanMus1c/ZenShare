# ZenShare — Windows Mutual Transfer Alliance (MTA) Client

ZenShare pairs its upstream Android MTA implementation (`app/`) with a lightweight, local-first Windows desktop suite written in Rust (`crates/`).

## Architecture

For runtime radio, discovery, Wi-Fi Direct, and file transfer state, the **GUI (`zenshare-desktop`)** and **CLI / right-click bridge (`zenshare-cli`, `zenshare-send`)** are pure IPC clients; **`zenshare-agent`** owns BLE scanning, GATT handshakes, Wi-Fi Direct Group Owner lifecycle, and HTTPS/WSS file transfer.

| Crate | Role |
|---|---|
| `crates/zenshare-core` | Pure types & persistence: TOML config, remembered device store, transfer history, OEM brand taxonomy, paths, singleton locks, logging |
| `crates/zenshare-mta` | Sans-IO MTA protocol engine: BLE adv/scan-response accumulation & parser, ECDH P-256 + AES-256-CTR, WSS framing & state machines, streaming ZIP |
| `crates/zenshare-transport` | Pluggable `ProtocolAdapter` trait, TLS/WSS/HTTPS sender server, Windows WinRT BLE & Wi-Fi Direct drivers, `--mock` adapter, LAN/Huawei extension stubs |
| `crates/zenshare-ipc` | Append-only `tarpc` + `bincode` contract over Named Pipe (`\\.\pipe\zenshare-agent.sock`), handshake policy, `Observer<Observation>` |
| `crates/zenshare-agent-core` | `ObservableState` (generation-driven), live+remembered device fusion, Explorer multi-select `IntentBatcher`, transfer `Orchestrator` |
| `crates/zenshare-agent` | Headless background agent: Windows tray icon (`Shell_NotifyIconW`), HKCU autostart, GUI launcher, IPC server |
| `crates/zenshare-ui` | Shared icons, brand badges, and `zh-CN`/`en` locale catalogs (`rust-i18n`) |
| `crates/zenshare-desktop` | Lightweight GPUI Kit (`0.11`) pure IPC client: compact scanner/memory panel + quick-send picker + history + settings |
| `crates/zenshare-cli` | CLI (`zenshare.exe`) + windowless right-click/SendTo bridge (`zenshare-send.exe`) + HKCU context-menu installer |
| `crates/zenshare-shell-ext` | Windows 11 modern top-level context menu COM DLL (`IExplorerCommand`) paired with `packaging/windows/AppxManifest.xml` |

## Contracts

1. **Pure IPC client boundary**: `zenshare-desktop`, `zenshare-cli`, and `zenshare-shell-ext` never touch WinRT Bluetooth or Wi-Fi Direct APIs directly; every runtime action goes through `zenshare_ipc::client`.
2. **Append-only wire format**: `zenshare_ipc::Agent` methods and enums crossing `bincode` are append-only (`protocol_version` stays method 0 forever).
3. **Single source of truth for IPC handshake**: Consumers call `zenshare_ipc::client::connect_as(kind)` and `Observer::state(client)` rather than re-implementing version checks or observe loops.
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
cargo run -p zenshare-agent -- --mock
cargo run -p zenshare-desktop -- --mock
```
