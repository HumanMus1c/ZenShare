# ZenShare for Windows (互传联盟桌面端)

ZenShare Windows 客户端采用精简 5-Crate 单主进程架构（`zenshare-mta` / `zenshare-transport` / `zenshare-core` / `zenshare-desktop` / `zenshare-shell-ext`），面向 Windows 10/11 提供轻量、免登录、本地优先的**互传联盟（Mutual Transfer Alliance, MTA）**文件高速传输体验。

## 兼容协议与设备矩阵

- **主引擎（原生 MTA）**：WinRT BLE Active Scan 发现（`00003331` + `0x01XX` + `0xFFFF`）+ BLE GATT ECDH P-256 / AES-256-CTR 鉴权（`00009955`）+ Wi-Fi Direct Autonomous GO (`DIRECT-XXXXXXXX`) + TLS/WSS/HTTPS 流式 ZIP 传输。
- **支持品牌**：小米 / Redmi、OPPO / 一加 / realme、vivo / iQOO、荣耀、魅族、联想、中兴 / 努比亚、三星、华硕 / ROG，以及安装 ZenShare/CatShare 的类原生/海外 Android 设备。
- **扩展插槽**：`zenshare-transport` 已通过 `ProtocolAdapter` 预留同局域网 mDNS 直连（`LanDirectStubAdapter`）与华为分享（`HuaweiShareStubAdapter`）接入点。

## 构建与本地运行

### 编译全部二进制与 Shell 扩展 DLL

```powershell
cargo build --workspace
```

最终产出 3 个核心产物（位于 `target\debug\` 或 `--release` 下的 `target\release\`）：
- `ZenShare.exe`：唯一常驻桌面主程序（GPUI Kit 界面 + Win32 托盘图标 + BLE/Wi-Fi Direct 引擎；关窗后自动切入 `Headless` 模式释放 DirectX GPU 资源）
- `zenshare-cli.exe`：轻量命令行诊断与直发工具（`diag` / `scan` / `send` / `context-menu`）
- `zenshare_shell_ext.dll`：Windows 11 现代一级右键菜单 COM 扩展（`IExplorerCommand`，零 Tokio 直写 Named Pipe 唤醒）

### 无硬件 `--mock` 演示模式

```powershell
cargo run -p zenshare-desktop --bin ZenShare -- --mock
```

或使用诊断命令行：
```powershell
zenshare-cli.exe --mock diag
zenshare-cli.exe --mock scan --secs 3
zenshare-cli.exe --mock send C:\path\to\file.txt --direct --to "Xiaomi 15 Pro"
```

## Windows 右键菜单集成

### 1. 免管理员开箱即用（经典右键菜单 +「发送到」）

在设置页点击**「一键注册」**，或运行：

```powershell
zenshare-cli.exe context-menu install
```

将在当前用户注册表（`HKCU\Software\Classes\*\shell\ZenShareSend` 与 `Directory\shell\ZenShareSend`）及 `%APPDATA%\Microsoft\Windows\SendTo\ZenShare.lnk` 注册**「使用 ZenShare 发送」**，支持多选文件防抖聚合为单次快速发送任务。卸载执行：

```powershell
zenshare-cli.exe context-menu uninstall
```

### 2. Windows 11 现代一级右键菜单（Sparse MSIX + `IExplorerCommand`）

1. 执行 Release 构建：`cargo build --release --workspace`
2. 信任脚本生成的自签名证书（或开启 Windows 开发人员模式在设置页一键注册），运行：

```powershell
.\packaging\windows\register-win11-menu.ps1
```

卸载执行：

```powershell
.\packaging\windows\unregister-win11-menu.ps1
```

## 配置文件与日志位置

遵循统一 XDG 规范：
- 配置目录默认位于 `%USERPROFILE%\.config\zenshare\`（可通过 `ZENSHARE_CONFIG_DIR` 覆盖）：
  - `config.toml`：本机设备名称、外观、5 GHz 偏好、开机自启开关
  - `devices.toml`：已记忆设备（别名、置顶状态、最后传输时间与次数）
  - `history.toml`：最近 100 条传输记录
- 运行日志位于本地状态目录（可通过 `zenshare-cli diag` 查看精确 `zenshare.log` 路径）。
