# HyperConnect 白盒分析：可复刻实现与"驱动覆盖"可行性

> 状态：分析稿（技术结论，非法律意见；不含反编译产物、密钥或二进制）
> 日期：2026-12-13
> 对象：`C:\Program Files\MI\HyperConnect\`（HUMANMUSIC 实机装有 `2.0.4.577` 与 `2.0.5.610`）
> 方法：**白盒优先** —— 只读取 HyperConnect 自己打印的日志、配置、网络监听与系统状态；仅在白盒无法给出确定逻辑时，才把该问题列入"待逆向清单"（本文不执行逆向，只界定边界）
> 与 `CLEAN_ROOM_MISHARE_ANALYSIS.md` 的关系：那篇分析的是**系统小米互传（MTA/BLE 0x038F）**；本文分析的是**小米电脑管家 HyperConnect 客户端**，两者是不同通道

---

## 0. 一句话结论

HyperConnect 的"秒发现、秒传、不切热点"**不是靠 Wi-Fi Direct**，而是靠**同账号 + 局域网 mDNS 直连**（本文称通道 1）。ZenShare 已有等价的局域网直传通道（`lan_direct.rs`，LocalSend v2 组播），所以真正值得借鉴的不是链路实现，而是三点**白盒可确证的设计**：① 双通道自动择优（有同局域网就绝不碰 SoftAP）；② 用 `uid_hash` 做免输入的同账号判定；③ 用厂商私有 DLL（PIE）操作网卡的"驱动覆盖"机制。第 ③ 点被日志直接证实存在，但它解决的是**信道/扫描过滤**，**并不能突破 Windows 建不了标准 P2P GO 的硬限制**——不应作为 ZenShare 的投入方向。

---

## 1. 方法论：为什么这次先白盒，何时才逆向

| 手段 | 本次是否使用 | 得到什么 | 风险 |
|---|---|---|---|
| 运行时日志（`micont_service` / `smart_share_log` / `midropservice_log` / `concurrent_session`） | ✅ 主力 | 通道选择、medium 枚举、账号判定、服务名、驱动加载路径 | 无 |
| 系统网络状态（`netstat` / `netsh wlan` / `tasklist`） | ✅ | 监听端口、WFD 网卡、常驻进程、profile | 无 |
| 明文配置（`Channel.ini` / `manifest.json` / `storage.lyra`） | ✅ 辅助 | 组件清单 | 无 |
| 受控抓包（mDNS/TLS） | ⏸ 未做 | 可补充 appdata TXT 字段布局 | 低 |
| 反编译二进制（Ghidra） | ⛔ 本次不做 | 历史会话做过（`RadioOpt.dll` 等），本文只引用其**已被日志印证**的结论 | 高 |

**转入逆向的触发条件**（满足才做，且只看确定逻辑、不抽取再分发）：白盒日志只说明"调用了某能力"，但不给出**参数语义或数据结构**，且该参数对复刻是必需的。当前唯一命中这一条的是 `uid_hash` 的计算输入与 mDNS TXT 的 `appdata` 字段布局——但两者都属账号/云信任边界，按 clean-room 约定本就不复刻，故**当前无必须逆向的项**。

---

## 2. 证据等级

- **O（Observed）**：本次从 HUMANMUSIC 实机日志/系统状态直接读出，附出处。
- **H（Historical）**：历史 Antigravity 会话中经 Ghidra 反编译得到、且被本次日志**独立印证**存在的结论。
- **I（Inferred）**：基于 O/H 的推断，标注需验证。

日志样本保存在 `dist/hyperconnect-whitebox/`（本地副本），远端原始路径见各条证据。

---

## 3. 双通道架构（核心结论）

HyperConnect 内部有两条互不依赖的互传通道，界面上的"秒发现秒传"走通道 1：

```
                    ┌─ 通道 1（默认/首选）：同账号局域网直连 ─────────────┐
设备发现 ─┤                                                              ├─ 文件传输
          │  micont_service.exe  +  MiSmartShareDLL.dll                  │  MiLyraShareTransfer
          │  UDP 5353 mDNS `_lyra-mdns._udp.local`  → uid_hash 判定同账号 │  （局域网 TCP/HTTPS）
          └──────────────────────────────────────────────────────────────┘
                    ┌─ 通道 2（回退）：传统 MiDrop SoftAP ────────────────┐
          └─  RadioOpt.dll + MiDropTransfer.dll                          │
             WiFiDirectAdvertisementPublisher(Legacy) → HTTP/HTTPS       │
             （Boost.Beast + OpenSSL）                                    ┘
```

### 3.1 通道 1：Lyra 局域网直连（O）

| 事实 | 证据（出处） |
|---|---|
| 常驻服务 `micont_service.exe`（PID 7452）+ `MiPcContinuityService.exe`（7476） | `tasklist`，本次实机 |
| 监听 UDP 5353（多个 socket，License 属于 micont/PID 28952/36528 等 Lyra 组件）与 TCP 127.0.0.1:8080 | `netstat -ano`，本次实机 |
| BLE 广播被环境策略关闭，不靠 BLE 发现 | `micont_1213.log`：`AdvertisingPowerPolicy::IsAllowAdvertising not allow, medium_type=2` / `code=12016 "adv not allow by env"` |
| 设备由 mDNS 发现，发现类型 medium=4 | `smart_share_log.txt`：`OnDeviceFound ... uid_hash=5194 disc_medium_types=4 conn_medium_types=266403` |
| 传输服务名是 Lyra 服务，`dscv_medium_types=128` | `smart_share_log.txt`：`MiLyraShareTransferServiceListener OnServiceOnline service_name=com.miui.mishare.connectivity:miLyraShareTransfer ... dscv_medium_types=128 trusted_types=1` |
| 客户端侧同样注册 `com.xiaomi.hyperConnect:miLyraShareTransfer` 监听器 | `smart_share_log.txt`：`AddServiceListener com.xiaomi.hyperConnect:miLyraShareTransfer err_code=0` |
| 同账号判定用 uid_hash 比对，不走输入 | `smart_share_log.txt`：`ResolveSameAccount ... sameAccount=1 source=uidHashComparison reason=uidHashMatched` |
| 有 Wi-Fi Direct 虚拟网卡的启停事件，但属于网络监控，不是传输链路 | `micont_1213.log`：`NetworkMonitor::OnHotspotDisconnected name:Microsoft Wi-Fi Direct Virtual Adapter #6` |

**判读**：通道 1 全程无 BLE、无 SoftAP、无 P2P GO。它把"发现"和"传输"都放在**已存在的局域网**上，这正是它稳且快的根因——绕开了 Windows WDI/Wi-Fi Direct 的全部不确定性。

### 3.2 通道 2：传统 SoftAP 回退（O + H）

| 事实 | 证据 | 等级 |
|---|---|---|
| `midropservice_log.txt` 由 `SubService\wifi_config.cpp` 打印 `[RadioOpt] GetAllComponentId`、`GetVendor type`、`[RadioOpt Intel WIFI]ResetScanFilter` | 本次日志 | O |
| 通过 `PIEDllLoader` / `GetFullDllLoadPathFromPieRegistry` 加载厂商 DLL；日志里 `Couldn't find dev instance`、`module is null or can not get intel adapter` | 本次日志 | O |
| 与子服务通过命名管道通信（`SubService\pipe_helper.cpp` pipe connected/disconnected） | 本次日志 | O |
| 历史上 Ghidra 反编译 `RadioOpt.dll` 得到：5GHz 信道锁 149、注入小米 OUI IE `80:AD:16` | 历史会话 | H（本次日志证实 RadioOpt 确实在跑，但未独立证实信道值） |
| 传输用 `MiDropTransfer.dll`（Boost.Beast + OpenSSL） | 历史会话 | H |

**判读**：通道 2 才是 ZenShare 一直在攻克的 SoftAP 路线。HyperConnect 也走它，但只在没有同局域网时才用。

---

## 4. Medium 编码表（白盒可直接读出，O）

日志里 `medium_type` 是位域。本次样本中分解如下，可作为解析 Lyra 行为的字典：

| 值（十进制） | 十六进制 | 位 | 本次日志含义 |
|---|---|---|---|
| 2 | 0x2 | bit1 | BLE（`medium_type=ble`，被策略禁用） |
| 4 | 0x4 | bit2 | mDNS（`disc_medium_types=4`） |
| 64 | 0x40 | bit6 | Wi-Fi Direct Virtual Adapter / `wifi_hotspot`（`medium type: 0x40`，网卡 `本地连接* 14`） |
| 128 | 0x80 | bit7 | Wi-Fi STA / 一般 Wi-Fi（`GetWifiNetworkType ... medium_type = 0x80`） |
| 2000 | 0x7D0 | — | 以太网 `以太网:2000`（`SetNetworkAddress if_name_map`） |
| 4096 + 262144 = 266240 | 0x41000 | bit12+bit18 | `conn_medium_types` 的高位部分 |
| 266403 | 0x410A3 | bit0,1,5,7,12,18 | 完整 `conn_medium_types`（链路能力集合，精确枚举待逆向/抓包确认） |

> `if_name_map={[以太网:2000]->[以太网:2000, 本地连接* 14:40]}` 直接给出"介质名→编码"映射，可作为上表的交叉验证。

---

## 5. 对 ZenShare 的可借鉴点（按投入产出排序）

ZenShare 现状（代码核对，2026-12-13）：
- 已有 `lan_direct.rs`：LocalSend v2 同局域网双向直传（`UDP 224.0.0.167:53317` 组播发现 + HTTPS），支持品牌识别 `infer_brand_from_lan_info`。
- `LanDirectAdapter` 已在 `build_default_windows_adapter` 默认注册且默认开启组播；**协议择优也已存在**：`orchestrator.rs::protocol_priority` 中 `LanDirect=4` 为最高，同一逻辑设备的多协议 sighting 合并时自动选 LAN。`CompositeAdapter::send_files` 按 peer.protocol 路由。
- 已有 `windows_wifi_sta.rs`：PC 作 STA 加入手机热点的接收路径。
- 已有 `windows_wfd.rs`：PC 作 SoftAP 的发送路径（切热点）。

### 建议 1（**已否决，仅记录**）：把"同 LAN 直传"提升为自动首选
- 初判以为"缺择优策略"，代码核对后证实**择优已存在**（见上）。真正缺的不是择优，而是**对端**：LocalSend v2 组播要求手机端装有 LocalSend/ZenShare 兼容 App；系统原生小米互传不响应 `224.0.0.167:53317`。
- **用户产品约束（2026-12-13 明确）：不接受"要稳定直传就得让手机装 App"，必须完全兼容 MTA 互传联盟及各国产厂商的系统原生互传。** 因此 LAN 直传通道保留为已有兜底，但**不作为核心投入方向**。
- 结论：本建议不实施。通道 1 对 ZenShare 的价值仅为"印证不切热点可走局域网"的思路，其 mDNS/账号机制不迁移。
- 证据支撑：§3.1 全部为 O；产品约束来自用户决策。

### 建议 2（中价值、中成本）：mDNS 互操作以对接官方客户端
- 若目标是"与 HyperConnect/系统小米互传互通"，需在 ZenShare 侧实现 `_lyra-mdns._udp.local`（UDP 5353）服务广播/查询与 `appdata` TXT 字段。
- 字段名/布局白盒拿不到（服务名可从日志确定），属于 §1 的抓包补充项；**但账号校验（uid_hash）不复刻**，因此最多做到"被发现 + 传输能力通告"，不能做到"同账号自动接受"。
- 落地位置：可与现有 LocalSend 组播并行新增一个 mDNS 适配器，不改 LAN 传输内核。

### 建议 3（低优先级、不建议投入）："驱动覆盖"复刻
- 什么是"驱动覆盖"：HyperConnect 通过 `RadioOpt.dll` 动态加载 Intel/Realtek/Qualcomm/MediaTek 的厂商私有 DLL（`PIEDllLoader` + 注册表 PIE 路径），对网卡做信道锁定、扫描过滤（`ResetScanFilter`）。这是**用户态调用厂商扩展**，不是内核驱动。
- 白盒已确证该机制存在（§3.2，O）；历史逆向给出信道 149（H）。
- **为什么不建议 ZenShare 复刻**：
  1. 它解决的是"SoftAP 信道/扫描"，而 ZenShare 的死结是"Windows WinRT 发不出标准 WFA P2P GO 帧 / 禁止注入 `50:6F:9A`"（见 `CLEAN_ROOM_MISHARE_ANALYSIS.md` §5、`WINDOWS_TROUBLESHOOTING.md` §3/§13），两者不是同一个问题——锁信道救不了 P2P IE。
  2. 厂商 PIE DLL 接口无公开规格、逐型号适配、易随驱动升级失效，违背 ZenShare "零内核依赖、跨品牌"的架构约束。
  3. 分发/再分发第三方驱动组件有合规风险（clean-room 边界 §2.2）。
- 结论：**认知上借鉴（知道小米也没突破 WDI），工程上不复制**。

### 5.4 特别澄清：复刻 HyperConnect「电脑名」无法解决「未识别的设备」（2026-12-13）

用户核心诉求：能否复刻 HyperConnect 识别电脑端设备名的能力，解决 ZenShare 手机端显示「未识别的设备」。**结论：不能——两条通道不在一个层面。**

- ZenShare 的「未识别的设备」出现在**手机系统原生小米互传的发现列表**（未连接阶段）。名字必须由 BLE `0xFFFF` service data（scan response，27 字节）广播。Windows `GattServiceProvider.SetServiceData` 强制 18B UUID 头 + 4 个 provider 超 31B，`0xFFFF` 被系统丢弃（`StartedWithoutAllAdvertisementData`）；raw `BluetoothLEAdvertisementPublisher` 又只允许 `0xFF` ManufacturerData，service data 类型被系统保留禁止（详见 `WINDOWS_TROUBLESHOOTING.md` §13.11 与 `windows_ble_peripheral.rs` 的 NOTE）。这是 Windows API 硬限制。
- HyperConnect 的「电脑名」是它**自己 App 内的 mDNS + 账号体系**。白盒实锤：本机 BLE 广播被策略关闭（`micont_1213.log`: `AdvertisingPowerPolicy::IsAllowAdvertising not allow, medium_type=2` / `code=12016 "adv not allow by env"`）；名字来自 `_lyra-mdns._udp.local` + `uid_hash`（`smart_share_log.txt` 的 `OnDeviceFound uid_hash=5194` / `ResolveSameAccount ... reason=uidHashMatched`）。它从不走系统互传的 BLE 名字广播，且需手机装 HyperConnect + 同账号。
- 因此复刻 HyperConnect 名字机制 = 复刻账号 + mDNS，既违反「免装 App、兼容系统原生互传」硬约束，也**不会让名字出现在系统互传发现列表**——该列表只认 BLE 广播里的 MTA 名字字段。此路不通。
- 硬约束内**唯一未试的白盒方向**：标准 BLE GAP Local Name（`BluetoothLEAdvertisementPublisher.Advertisement.LocalName()`，标准设备名字段，非 service data，不受保留类型限制）。前提疑问：小米互传发现列表的名字到底读 GAP Local Name 还是只读协议规定的 service data？从 MTA 协议把名字放在 service data、且 OPPO 用 `0x0703` 承载名字看，**大概率只读 service data**，故 GAP Local Name 很可能也不显示——需验证。
- 验证方法（§13.11 遗留路径 2）：抓一台在小米互传里能正常显示名字的设备的 BLE 广播，确认名字所在字段（GAP Local Name vs 某个 service data UUID），再决定是否有可行实现。

---

## 6. 待逆向清单（当前为空，记录触发条件）

| 项 | 白盒缺口 | 是否值得逆向 | 理由 |
|---|---|---|---|
| `uid_hash` 计算输入 | 日志只给结果 `5194`，不给算法 | ❌ 不逆向 | 属账号/云信任边界，clean-room 明确不复刻 |
| mDNS `appdata` 60B TXT 字段布局 | 日志未打印字段结构 | ⏸ 先抓包 | 受控抓包即可白盒拿到，不必逆向 |
| `conn_medium_types=266403` 精确枚举 | 日志给位域不给定义 | ⏸ 抓包/多场景观察 | 可从不同链路组合的日志反推，无需逆向 |
| `RadioOpt` 信道 IOCTL 参数 | 日志证实调用，不给参数 | ❌ 不逆向 | 见 §5 建议 3，对 ZenShare 无价值 |

---

## 7. Clean-room 边界

- 本文所有结论来自程序自身日志、系统状态与公开行为，不分发任何 HyperConnect 二进制、DLL、图标、文案、密钥。
- 数值（service_id、uid_hash、端口、medium 编码）为**观察所得的行为参数**，引用时注明证据等级；不把历史反编译得到的常量（如 OUI IE 字节）搬入 ZenShare 实现。
- 若后续确需抓包/逆向，先做 provenance 审计，遵循 `CLEAN_ROOM_MISHARE_ANALYSIS.md` §2 的团队隔离与法务确认流程。

---

## 8. 证据与出处索引

| 证据 | 远端原始路径 | 本地副本 |
|---|---|---|
| Lyra 核心日志（2026-12-13） | `C:\ProgramData\MI\Lyra\Log\micont_service_micont_202612130000_007452_000.log` | `dist/hyperconnect-whitebox/micont_1213.log` |
| 互传业务日志 | `C:\ProgramData\MI\AIoT\Log\smart_share_log.txt` | `dist/hyperconnect-whitebox/smart_share_log.txt` |
| MiDrop 服务日志 | `C:\ProgramData\MI\AIoT\Log\midropservice_log.txt` | `dist/hyperconnect-whitebox/midropservice_log.txt` |
| 并发会话日志 | `C:\ProgramData\MI\AIoT\Log\concurrent_session.txt` | `dist/hyperconnect-whitebox/concurrent_session.txt` |
| 组件清单 | `C:\Program Files\MI\HyperConnect\2.0.5.610\resources\native-interconnect\win32\` | 仅列目录，未复制二进制 |
| 网络/进程状态 | `netstat -ano` / `netsh wlan show profiles` / `tasklist` | 本次终端输出 |

> 本文是技术可行性分析，不构成法律意见。任何涉及账号、设备认证或第三方驱动组件的实现，实施前需按 `CLEAN_ROOM_MISHARE_ANALYSIS.md` §2 走法务确认。
