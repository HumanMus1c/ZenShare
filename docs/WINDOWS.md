# ZenShare for Windows (互传联盟桌面端)

ZenShare Windows 客户端采用精简 5-Crate 单主进程架构（`zenshare-mta` / `zenshare-transport` / `zenshare-core` / `zenshare-desktop` / `zenshare-shell-ext`），面向 Windows 10/11 提供轻量、免登录、本地优先的**互传联盟（Mutual Transfer Alliance, MTA）**文件高速传输体验。

## 兼容协议与设备矩阵

- **主引擎（原生 MTA）**：WinRT BLE Active Scan 发现（`00003331` + `0x01XX` + `0xFFFF`）+ BLE GATT ECDH P-256 / AES-256-CTR 鉴权（`00009955`）+ Wi-Fi Direct Autonomous GO (`DIRECT-XXXXXXXX`) + TLS/WSS/HTTPS 流式 ZIP 传输。
- **支持品牌**：小米 / Redmi、OPPO / 一加 / realme、vivo / iQOO、荣耀、Google Pixel / 类原生 Android（Quick Share LAN）、魅族、联想、中兴 / 努比亚、三星、华硕 / ROG，以及安装 ZenShare/CatShare 的设备。
- **同局域网直连引擎**：`LanDirectAdapter`（LocalSend Protocol v2，UDP `224.0.0.167:53317` + HTTPS）与 `NearbyShareAdapter`（Google Nearby Share / Quick Share，mDNS `_FC9F5ED42C8A._tcp.local.` + UKEY2 ECDH-P256 + AES-256-CBC / HMAC-SHA256）。

## 构建与本地运行

### 编译全部二进制与 Shell 扩展 DLL

```powershell
cargo build --workspace
```

最终产出 3 个核心产物（位于 `target\debug\` 或 `--release` 下的 `target\release\`）：
- `ZenShare.exe`：唯一常驻桌面主程序（GPUI Kit 界面 + Win32 托盘图标 + BLE/Wi-Fi Direct 引擎；关窗后自动切入 `Headless` 模式释放 DirectX GPU 资源）
- `zenshare-cli.exe`：轻量命令行诊断、直发与一次性 Wi-Fi Direct 配对工具（`diag` / `scan` / `send` / `pair` / `context-menu`）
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

### 控制台调试面板

桌面端顶部「控制台」标签集中提供 MiShare v2 临时调试：v2 无感通道开关、WFD IE 注入、RadioOpt 同信道、热点信道与 WFD 启动模式均通过 `zenshare-mta::runtime_env` 的进程内覆盖层即时生效，不写配置文件、不需要重启；「恢复默认」可清除覆盖回落到环境变量/默认值。面板还提供 10 秒有界扫描、临时 Trace 日志切换、手写断点标记、仅列出 `mishare:*` 设备的测试发送，以及日志尾部就地刷新和定位当前日志文件。

面板还提供「逐档位一键切换」：按 1→5 循环应用隔离预设（档位 1 为 v1 可用基线；档位 2–5 为 v2 实验：仅小米 IE / 仅 P2P IE / 仅 RadioOpt / 双注入+RadioOpt），每次自动同步面板开关并写入 `PRESET_APPLY` 断点，用于逐档定位 Wi-Fi Direct 发布器被中止的问题。

> **v2 发送的 Windows 平台限制（2026-12-05 小米 10S 实测）**
> 手机端 MiShare v2 会按 `DIRECT-{pc_id}` 做 P2P group join；Windows WinRT 生成的 P2P GO SSID 是 `DIRECT-<随机前缀><计算机名><随机后缀>`，无法固定为派生值。Legacy SoftAP 不是 P2P group，手工注入 WFA P2P IE 会被 Windows 直接 Abort。因此 PC→手机 v2 发送当前不可用，请保持 `ZENSHARE_MISHARE_V2=0` 使用 v1 `ap_mishare_xxxx` 通道；v2 仅保留给接收侧/后续原生 P2P 方案验证。
>
> **v1 热点二维码**：向小米手机发送并进入等待接收阶段后，活动传输卡片会显示当前 `ap_mishare_xxxx` 的 Wi-Fi 入网二维码（`WIFI:T:WPA;S:...;P:...;;`）；手机扫码加入该热点，再回到小米互传通知点「接收」，传输仍走原生 MiShare HTTPS，不创建网页服务。v1 是普通 SoftAP，手机主 Wi-Fi 会切到该热点。标准 MTA 的 `P2pMacAutoGo` 通道可以在手机已有 Wi-Fi Direct 持久组时静默 `REINVOKE`，不切主网；未配对的手机首次仍会回退到这个热点。
>
> **一次性免切网配对**：对从未与电脑建立 Wi-Fi Direct 持久组的手机（例如 Xiaomi 15 Pro），可在桌面端设备页点击**「免切网配对」**（或设置页「开始配对引导」），或运行命令行 `zenshare-cli.exe pair --secs 120`。默认使用 `P2pMacAutoGo` 广播本机名称，只需在手机「设置 → WLAN → WLAN 直连」点选本机一次即可完成 Invitation 建组，**全程无需输入 PIN**；建好持久组后，后续发送将自动走不切主网的直连通道。若仅需针对旧款需要 WPS PIN 的设备兼容输入，命令行仍保留可选 `--pin` 参数，详见 `docs/WINDOWS_TROUBLESHOOTING.md` §13.10–§13.13。
>
> 稳定性细节：二维码使用 WinRT 回读的实际 SoftAP SSID/密码（派生值被驱动改写时会告警）；HTTPS 服务绑定成功后才发出热点事件；二维码在「等待接收」和「等待手机入网」两个阶段都保持显示；v1 接受等待 120 秒、入网等待 90 秒；连续发送时若上一轮 Wi-Fi Direct 虚拟网卡尚未释放，会先等待其下线，并在发布器被中止时重试一次；软 AP 无 IPv4 时会额外等待 DHCP 就绪。

所有调试动作都会向 `zenshare.log` 同步写入带时间戳的 `[BREAKPOINT]` 标记（`MISHARE_DEBUG_APPLY` / `PRESET_APPLY` / `MISHARE_DEBUG_RESET` / `SCAN_START` / `SCAN_STOP` / `DEBUG_SEND` / `TRACE_TOGGLE` / `MANUAL` / `LOG_TAIL_READ`），即使日志级别为 `Info` 也不会被过滤。Trace 模式下，`windows_ble` 会输出全部 Manufacturer Data（`mfg=[company:hex]`）并对 `0x038F` 载荷给出诊断判定（如 `unexpected-second-byte`、`unsupported-tlv-tag`、`missing-device-id`），便于区分“手机未广播”与“载荷变体未被解析器接受”。`zenshare-cli scan --raw` 同样已补全厂商帧输出。
