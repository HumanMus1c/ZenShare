# Clean-room 协议分析：小米互传 / HyperConnect 可复刻行为与复杂度

> 状态：分析稿（不是法律意见）
> 日期：2026-12-05
> 范围：Windows PC → 小米/Redmi 手机的原生互传；对比官方“小米电脑管家/澎湃互联”的不切热点行为
> 原则：只做黑盒观察与行为规格，不抽取、反编译、再分发官方二进制/驱动/密钥

---

## 1. 结论摘要

| 能力 | 能否复刻 | 当前状态 | 复杂度 |
|---|---|---|---|
| BLE `0x038F` 发现、请求、手机接受/拒绝 | ✅ 可以 | 已实现并实测 | 低 |
| v1 `ap_mishare_<pcid>` SoftAP + HTTPS 文件传输 | ✅ 可以 | 已实现并实测完成 | 低–中 |
| v2 `DIRECT-<pcid>` 请求、响应、`/api/1.0/*` DTO | ✅ 可以 | 已实现，链路未通 | 中 |
| v2 真 P2P GO（手机 `p2p0` 并发、不切主 Wi-Fi） | ⚠️ 可以，但要可控 P2P GO | 缺底层 | 中–高 |
| 同小米账号自动发现/自动接受 | ❌ 不建议复刻 | 未实现 | 高–极高 |
| 官方 MiLink/XSF 全量行为 | ❌ 无公开规格 | 未实现 | 极高 |
| 官方 FileShare Kit | ✅ 官方 SDK | 未接入 | 中（需手机伴侣 App） |

**一句话**：协议层大部分可以 clean-room 复刻；真正卡住“和官方客户端一致”的不是协议，而是 **Windows 侧可控的 Wi-Fi Direct P2P GO** 和 **账号/设备信任**。前者可用 Linux helper 或自研驱动解决，后者不应逆向。

---

## 2. Clean-room 边界

### 2.1 允许

- 黑盒观察：BLE 广播、手机 logcat、Windows WLAN-AutoConfig 事件、自己服务器收到的 HTTP 请求。
- 公开资料：小米官方 FAQ、澎湃 OS 开发者平台文档、Wi-Fi Direct/WPA2 标准。
- 行为规格：字段、状态机、时序、错误码、重试策略。
- 独立实现：按规格重写，不复制官方代码/常量/资源。

### 2.2 不允许

- 反编译、反汇编、脱壳、Hook 官方客户端。
- 抽取官方 DLL/驱动/服务/证书/密钥/Token。
- 绕过账号、设备认证、签名校验、DRM。
- 再分发小米二进制、图标、商标、文案。
- 把“观察到的常量”直接搬进新实现而不做 provenance 审计。

### 2.3 团队隔离

- **观察组**：只写规格，不写实现；保留原始证据与时间戳。
- **实现组**：只读规格，不接触官方二进制、反编译产物、原始抓包中的密钥材料。
- **法务**：在实现前签署 clean-room 记录；确认 EULA、反向工程/互操作例外、驱动签名与再分发条款。

> 现有 ZenShare 代码包含早期黑盒观察得到的协议常量。若要宣称“clean-room”，需要先做 provenance 审计，把“观察得到的字段”和“从二进制提取的常量”分开；后者不应进入新实现。

### 2.4 证据等级

| 等级 | 含义 | 本报告示例 |
|---|---|---|
| O | 本项目实测/抓包 | v1 传输完成、v2 `DIRECT-3b0c` group join 失败、Windows GO SSID 自动生成 |
| P | 官方公开文档 | 小米 FAQ“蓝牙 + Wi-Fi Direct”、FileShare Kit 文档 |
| I | 基于 O/P 的推断 | 官方客户端使用真 P2P GO + 手机 `p2p0` 并发；需在 Phase 1 用官方客户端抓包验证 |

报告中标注“官方客户端”的行为，若未标 O，均属于 P/I，不应直接当作已证实的实现细节。

### 2.5 不在范围

- 手机 → PC 接收链路（另有 BLE GATT + WLAN STA 实现）；
- 投屏/多屏协同/剪贴板/应用接力；
- 小米账号云同步、设备查找、远程控制；
- 官方客户端二进制/驱动分析。

---

## 3. 系统分层

```text
┌─────────────────────────────────────────────────────────────┐
│ 4. 账号/信任层：小米账号、设备证书、MiLink/XSF、自动接受     │  ← 不建议逆向
├─────────────────────────────────────────────────────────────┤
│ 3. 会话/文件层：HTTPS /api/1.0/*、JSON、MD5、Range           │  ← 可复刻
├─────────────────────────────────────────────────────────────┤
│ 2. 链路层：v1 SoftAP / v2 P2P GO、SSID/PSK、信道             │  ← v1 可；v2 需 P2P GO
├─────────────────────────────────────────────────────────────┤
│ 1. 发现层：BLE 0x038F 广播、请求、接受/拒绝                  │  ← 可复刻
└─────────────────────────────────────────────────────────────┘
```

官方客户端的“不切热点”推断发生在第 2 层：真正的 P2P GO + 手机 `p2p0` 并发（证据等级 P/I，需在 Phase 1 对官方客户端做独立抓包验证）。我们的 v1 是普通 SoftAP，手机必须切 `wlan0`；v2 协议正确，但 Windows WinRT 不能把 GO SSID 固定为 `DIRECT-<pcid>`（证据等级 O）。

---

## 4. 发现层：BLE `0x038F`

### 4.1 手机空闲广播（actionType = 0）

手机开启“小米互传”后广播小米厂商数据（company ID `0x038F`），包含：

- 手机 `device_id`（u16）
- 手机名称（UTF-8，长度受限）
- busy/状态位

ZenShare 已能解析并显示为 `MTA Mi 10S`。

### 4.2 PC 请求包（actionType = 1）

PC 通过 BLE 厂商数据发送请求，关键字段：

| 字段 | 长度 | 说明 |
|---|---|---|
| total_len | 1 | 包总长 |
| company/type | 2 | `0x11 0x00` 等固定头 |
| action/flags | 2 | `0x02 0x24`，actionType=1 |
| pc_id | 2 | PC 设备 ID，小端 |
| app/flags | 1 | 名称长度 + 标志位 |
| action_flags | 1 | v1=`0x01`，v2=`0x11`（bit4=isSupport2_0） |
| file_count | 1 | 最多 255 |
| channel | 1 | 0=自动，或固定信道 |
| phone_id | 2 | 目标手机 ID，小端 |
| task_id | 2 | 任务 ID，小端 |
| nonce | 2 | 会话随机数，小端 |
| short_name | ≤5B | PC 短名，UTF-8 |

> 注意：请求包**不包含 SSID/PSK**。手机根据 `pc_id` + `nonce` 本地派生。

### 4.3 手机响应（actionType = 3）

| 字段 | 说明 |
|---|---|
| phone_id | 手机 ID |
| target_pc_id | 回显 PC ID |
| task_id | 回显任务 ID |
| accepted | 是否接受 |
| error_code | 32=接受；16=拒绝/忙等 |

### 4.4 复刻结论

- 可完全复刻；已有实现。
- 复杂度：低；主要风险是不同 MIUI/HyperOS 版本的广播变体与厂商数据长度限制。
- 测试矩阵：小米 10S、HyperOS 2/3、不同“所有人/同账号”设置、亮屏/锁屏。

---

## 5. 链路层：v1 SoftAP 与 v2 P2P

### 5.1 凭据派生（行为级）

- v1 SSID：`ap_mishare_<pc_id:04x>`
- v2 SSID：`DIRECT-<pc_id:04x>`
- PSK：8 字符；由 `pc_id`、`nonce`、短名（v1）经固定密钥 AES-128 + Base64 截断派生。
- v1 短名为空时与 v2 一致。

> 本报告不复述密钥/IV。clean-room 实现应把“派生算法”写成规格，密钥材料单独做安全评估；不要把二进制常量直接搬入新代码。

### 5.2 v1：普通 SoftAP

- Windows `WiFiDirectAdvertisementPublisher` + `LegacySettings` 创建 `ap_mishare_<pcid>`。
- 手机用 `WifiManager` 作为普通 Wi-Fi 客户端接入。
- 结果：手机会把主 Wi-Fi 切到该 SoftAP；可完成传输。
- 已实测：`ap_mishare_f5de` → 手机接受 → TCP `192.168.137.3` → `Transfer completed`。

### 5.3 v2：P2P group join

手机 logcat 证据（脱敏）：

```text
MiShare:WifiP2pConnection [CONNECT]connect device=... 
  extras={p2p_freq=5180, psk=<redacted>, support_2.0=true, ssid=DIRECT-3b0c}
wpa_supplicant: P2P: Failed to find the group with network name DIRECT-3b0c - stop join attempt
removeGroup onFailure reason=2
```

说明手机执行的是 **P2P group join**，要求存在一个 SSID 精确为 `DIRECT-<pcid>` 的真实 P2P group。

Windows 侧实测：

- `LegacyCustom`：可控 SSID/PSK，但只是 Legacy SoftAP，不是 P2P group → 手机找不到组。
- `P2pMacAutoGo`：真 P2P GO，但 SSID 由 Windows 生成 `DIRECT-<随机2><计算机名><随机4>`，无法指定。
- 强制 `LegacySettings.SetSsid`：实测无效。
- 手工注入 WFA P2P IE：Windows 直接 `Aborted`（修正 IE 结构后仍 Abort）。

### 5.4 复刻 v2 的必要条件

1. 可控 SSID/PSK 的真 P2P GO；
2. 合法 P2P IE / GO 可发现；
3. 手机 `p2p0` 并发接入（手机侧支持，PC 侧必须是真 GO）；
4. 信道匹配（手机可能带 `p2p_freq=5180`）；
5. 不要求手机切主 Wi-Fi。

### 5.5 可行实现

| 实现 | 可行性 | 代价 |
|---|---|---|
| Linux VM/小盒子 + `wpa_supplicant` `p2p_group_add` | ✅ 高 | 需额外硬件/VM |
| 自写 Windows WDI/Wi-Fi Direct 驱动 | ⚠️ 理论 | 驱动签名/WHQL/硬件适配，极高 |
| 官方客户端/服务复用 | ⚠️ 无公开 API | 需安装，版本脆弱 |
| Windows WinRT | ❌ | GO SSID 不可控 |

---

## 6. 会话/文件层：HTTPS `/api/1.0/*`

### 6.1 时序

```text
Phone                         PC
  |  GET /api/1.0/fileinfo     |
  |--------------------------->|  返回文件列表
  |  GET /api/1.0/file?id=...  |
  |--------------------------->|  文件流（支持 Range）
  |  POST /api/1.0/fileverify  |
  |--------------------------->|  MD5 校验
  |  POST /api/1.0/report      |
  |--------------------------->|  进度/结果
  |  POST /api/1.0/taskcomplete|
  |--------------------------->|  任务完成
```

### 6.2 DTO

`MiShareResponse<T>`：

```json
{ "status": 0, "data": ... }
```

`MiShareFileInfo`：

```json
{ "id": "...", "name": "...", "size": 123, "type": 0, "path": "..." }
```

`fileverify` / `report` 请求：

```json
{ "status": 0, "data": { "id": "...", "md5": "...", "code": 0, "cur": 0, "total": 0, "reason": "" } }
```

`taskcomplete` 返回：

```json
{ "status": 0, "data": { "nexttaskid": "...", "nexttaskfilecnt": 0 } }
```

### 6.3 复刻结论

- 可完全复刻；已有实现与测试。
- 复杂度：中；主要风险是字段可选性、不同 MIShare.apk 版本的 JSON 变体、Range/MD5 边界。
- 不需要账号；本地会话即可完成。

---

## 7. 账号/信任层：不要逆向

官方客户端的“同账号自动发现/自动接受”属于：

- 小米账号 OAuth/设备证书；
- MiLink/XSF 设备身份与签名；
- 云端设备注册/信任；
- 可能的端到端加密密钥协商。

这些没有公开规格，逆向会触及账号/设备认证边界，法律与安全风险都高。**建议只通过官方 OAuth/FileShare Kit/合作接入，不自行复刻。**

---

## 8. 官方 FileShare Kit 的定位

官方文档：`https://dev.mi.com/console/doc/detail?pId=2381`

- C++/Java SDK；Windows x64、Linux、Android；
- 基于 TCP 的 server/client 文件传输；
- 支持多文件、进度回调、MD5；
- 需要两端都集成 SDK；
- 原生“小米互传”App 不会自动支持该 TCP 协议；
- 不提供官方客户端的 P2P GO/不切热点能力。

**结论**：FileShare Kit 是“官方应用层传输 SDK”，不是“官方 P2P 链路 SDK”。它能降低协议风险，但需要手机伴侣 App，且不保证不切热点。

---

## 9. 可复刻行为矩阵

| 行为 | 复刻方式 | 依赖 | 复杂度 | 建议 |
|---|---|---|---|---|
| BLE 发现/请求/响应 | 按字段重写 | BLE Peripheral | 低 | 已做 |
| v1 SoftAP + HTTPS | 按 DTO 重写 | WinRT Legacy AP | 低–中 | 已做 |
| v2 请求/响应/DTO | 按字段重写 | 无 | 中 | 已做 |
| v2 真 P2P GO | `wpa_supplicant`/自研驱动 | 硬件/驱动 | 中–高 | 若允许 helper |
| 手机 `p2p0` 并发 | 真 P2P GO 后自然具备 | 同上 | 中–高 | 同上 |
| 同账号自动接受 | 官方 OAuth/合作 | 账号/云 | 高–极高 | 不逆向 |
| 官方 MiLink 全量 | 官方合作 | 无公开规格 | 极高 | 不建议 |
| 不切热点 + 零额外依赖 | 无解 | — | — | 只能放宽约束 |

---

## 10. 复杂度与工期

以 2 名工程师 + 兼职法务估算：

| 阶段 | 工作 | 工期 |
|---|---|---|
| 0. 法务/范围 | EULA、互操作例外、驱动/再分发评估 | 1–2 周 |
| 1. 证据与规格 | 黑盒抓包、字段表、状态机、provenance | 2–3 周 |
| 2. 协议实现 | BLE + HTTPS + 错误处理 + 测试 | 3–4 周（已有基础可缩短） |
| 3. P2P GO PoC | Linux `wpa_supplicant`、SSID/PSK/信道 | 3–4 周 |
| 4. Windows 集成 | helper 进程、IPC、文件流、UI | 4–6 周 |
| 5. 硬化/测试 | 多机型、休眠/唤醒、防火墙、回归 | 4–6 周 |

- **仅 v1 + 热点二维码**：已基本完成，剩余 1–2 周打磨。
- **v2 + Linux helper**：约 3–5 个月到可测试版本。
- **Windows 原生 P2P 驱动**：9–18 个月，且需要签名/硬件适配，不建议。
- **账号/MiLink 复刻**：不建议排期。

---

## 11. 测试计划

### 11.1 设备矩阵

- 手机：小米 10S（MIUI/HyperOS）、HyperOS 2/3 新机、Redmi；
- PC：Windows 10 22H2、Windows 11 23H2/24H2；
- 网卡：Intel AX200/AX210、MediaTek、Realtek；
- 频段：2.4GHz / 5GHz（含 5180）；
- 设置：所有人 10 分钟 / 仅同账号 / 关闭互传；
- 场景：亮屏/锁屏、已有 VPN/虚拟机/移动热点、防火墙公用/专用。

### 11.2 证据点

- BLE 原始厂商数据（脱敏）；
- 手机 `logcat`：`MiShare:WifiP2pConnection`、`wpa_supplicant`；
- Windows `WLAN-AutoConfig/Operational`：8001/8003/8006/8008；
- PC HTTPS 访问日志：路径、状态码、Range、MD5；
- 传输结果：字节数、耗时、MD5、失败阶段。

### 11.3 验收标准

- 手机接受后 5s 内加入链路；
- `fileinfo` 返回正确文件列表；
- 文件 MD5 一致；
- 断开/重连/取消可恢复；
- 不修改手机系统、不绕过账号/权限。

---

## 12. 风险清单

| 风险 | 影响 | 缓解 |
|---|---|---|
| EULA 禁止反向工程 | 法律 | 法务评估；优先官方 SDK/合作 |
| 协议随 MIUI/HyperOS 变化 | 兼容性 | 版本探测、灰度、回退 v1 |
| P2P GO 驱动兼容性 | 稳定性 | Linux helper/认证网卡；多机型测试 |
| 账号/设备认证 | 无法复刻 | 不做；走官方 OAuth |
| 驱动签名/杀软 | 分发 | 不写内核驱动；用用户态/helper |
| 商标/UI 仿冒 | 法律 | 自有品牌/文案，不复制官方资源 |

---

## 13. 建议路线

### 路线 A：不加任何依赖（当前约束）

- 保留 v1 + 热点二维码；
- 可选加“同 LAN 直传”作为不切热点兜底；
- 不做 v2 P2P/账号复刻；
- 成本最低，体验上限明确。

### 路线 B：允许 Linux helper（技术最优）

- 先做 `wpa_supplicant` P2P GO PoC，验证 `DIRECT-<pcid>` + PSK + 5180；
- 通过后做 Windows helper 集成；
- 账号自动接受仍不做，保留手机“接收”确认；
- 3–5 个月，能实现“不切热点”的核心体验。

### 路线 C：官方合作/FileShare Kit（合规最优）

- 申请小米开发者/商务合作；
- 评估 FileShare Kit + 手机伴侣 App；
- 接受“需装 App”或“官方服务依赖”；
- 风险最低，但产品形态受约束。

---

## 14. 待确认问题（给小米/法务）

1. FileShare Kit 是否对第三方 Windows 应用开放？是否需要企业资质/App ID？
2. 是否允许随便携版分发 SDK？是否允许非小米 PC？
3. Android 端是否必须自带 App？能否与系统小米互传互通？
4. SDK 是否包含 BLE/Wi-Fi 自动发现？是否加密？
5. 官方客户端的不切热点能力是否有对外 SDK/合作计划？
6. 反向工程/互操作例外在目标司法辖区的边界？
7. 驱动/服务再分发与签名要求？

---

## 15. 证据与出处

- 本项目实测：BLE `0x038F`、v1 `ap_mishare_f5de` 完成传输、v2 `DIRECT-3b0c` group join 失败、Windows GO SSID 自动生成。
- 手机 logcat：`MiShare:WifiP2pConnection`、`wpa_supplicant`。
- Windows WLAN-AutoConfig：`WFD_GROUP_OWNER_PROFILE`、8001/8003/8006/8008。
- 小米官方 FAQ：Xiaomi Share 使用蓝牙发现 + Wi-Fi Direct 传输。
- 小米澎湃 OS 开发者平台：FileShare Kit 文档 `pId=2381`。

> 本报告是技术与流程分析，不构成法律意见；实施前需由法务确认目标司法辖区的反向工程/互操作/驱动签名/再分发规则。
