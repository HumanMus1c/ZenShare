# ZenShare Windows 排障记录

本文按时间顺序记录 ZenShare Windows 客户端真机排障的**现象、根因、验证证据与修复**，供后续回归与二次开发参考。所有结论均来自 HUMANMUSIC 真机（当前 `192.168.10.3`，2026-12-12 前为 `192.168.10.2`；Intel AX200）日志与 adb / WinRT 实测，而非推测。

日志约定：HUMANMUSIC 上 ZenShare 日志位于 `C:\Users\SilverT1ger\.local\state\zenshare\zenshare.log`；本地分析副本保存在 `dist/remote-logs-*/`。

## 1. 设备唯一性：每次扫描都重复记忆同一台设备

### 现象

HUMANMUSIC 上已记忆列表里同一台手机重复几十遍，扫描一次新增一条。

### 根因

设备身份判定直接使用每次扫描的瞬时键：BLE RPA（随机地址每次变）、小米 `0x038F` 的 `xiaomi_device_id`（重启互传就变）、同一设备的多个广播名（`Xiaomi 15 Pr` / `Xiaomi 15 Pro P…`）。这些都不是稳定的逻辑身份，且缺少跨协议（BLE / 小米 / OShare / LAN）归并。

### 修复（commit `aed4a5e`）

- `zenshare-transport/src/tls.rs` 新增 `load_or_create_persistent_server_config`，LocalSend v2 自签名证书与私钥持久化到配置目录（`lan-identity.json`），避免重启换指纹。
- 新增 `zenshare-core/src/device_identity.rs`：`BrandFamily`（OPPO / OnePlus / realme 子品牌）、`normalize_device_name`（去 `(PC)` / 省略号后缀）、`names_compatible`（截断名匹配，但拒绝 `Mi 10` ↔ `Mi 10S` 误合并）。
- `device_memory.rs` 为 `RememberedDevice` 增加兼容索引字段，`load_or_default_at` 加载时幂等 `compact_duplicates`，保留置顶、别名、累加上报次数。
- `orchestrator.rs` 分离**逻辑设备键**（`lan:<fp>` / `oshare:<id>` / `dev:<uuid>`）与**瞬时传输路由键**（`LivePeer.key`），按指纹 → 稳定 ID → 名称分层归并。

### 验证

`cargo test --workspace` 128 passed；首次启动会自动压缩历史重复条目。

## 2. 手机→PC 接收显示「发送失败 / 127」但文件完整

### 现象

小米手机向 PC 传文件，文件完整落盘（179,457 B），手机 UI 却报「发送出现错误」，`onFinish(taskId,0,size)` 后 50–100ms 出现 `cancelWithException(...,127)`。

### 根因（两次纠错）

1. 最初怀疑是 status 帧格式。用 OPPO PACM00（`com.coloros.oshare`）作对照抓到真 MTA 成功帧：`action:0:status?{"taskId":"50468","type":1}`。我们原来发的是 `id:99` + 多余字段，手机只回 ack 不进入 `onCompleted`。且 status 原来在解压 ZIP **之后**才发，晚于手机 `onFinish` 约 110ms，而手机只认约 100ms 窗口。
2. 后续发现小米↔小米走 Lyra 私有通道而非 MTA，无法用第二台小米抓帧。

### 修复

`zenshare-mta/src/receiver.rs::send_ok()` 改为 `WsMessage { id: 0, name: "status", payload: {"taskId", "type": 1} }`；`http_receiver.rs` 把发送 status 移到下载完成、**解压之前**。保留 HTTP keep-alive 与收尾帧排水。

### 验证

`onFinish` → status → `TASK_SUCCESS`，手机显示「发送成功」，文件字节一致。

## 3. PC→手机 v2 无感发送失败（Windows WinRT 平台限制）

### 现象

小米 MiShare v2（`DIRECT-<pcid>` 真 P2P + HTTPS）始终失败：手机 `wpa_supplicant: Failed to find the group with network name DIRECT-3b0c - stop join attempt`。

### 根因

手机接收端固定走 `WifiP2pManager.connect()`（P2P group join），要求存在一个 SSID 恰为 `DIRECT-<pc_id>` 的**真 P2P group**：

- WinRT `LegacyCustom` 只创建 Autonomous GO + Legacy SoftAP，有可控 SSID/PSK 但不是 P2P group（手机扫到的 SSID 只有 `[ESS][WPS]`，无 P2P IE）；
- `P2pMacAutoGo` 创建真 P2P GO，但 SSID 由 Windows 生成（`DIRECT-WIHUMANMUSICmsGI` 等），无法固定；手工注入 WFA P2P IE `50:6F:9A` 会被 WinRT 直接 Aborted。

### 结论

v2 PC→手机在 WinRT 上不可用，**不要**再尝试固定 GO SSID 或手工 P2P IE。v2 仅保留给接收侧；PC→手机改用下文的标准 MTA 并发 P2P。

## 4. PC→小米不切主网：已实现且为默认（不是“没实现”）

### 事实

标准 MTA `mta-b2`：GATT `0x9955` 下发**空 SSID/PSK + GO 的 P2P MAC**，手机以 `p2p0`（2.4 GHz）与主 Wi-Fi `wlan0`（5 GHz）STA+P2P 并发，主网全程不切。真机多次成功：

- 12-08 `21:52:20` Mi 10S，42 B，548 ms `REINVOKE`；
- 12-09 `00:05:52` Mi 10S，44 B，540 ms `REINVOKE`，`wlan0` 保持 `CMCC-6ECJ-5G` / 5180 MHz。

`SendPath::Auto` 已将其设为小米默认：冷态先发约 10s 合成 `DIRECT-WU-*` 预热把 PC 的 P2P MAC 扫进手机 `mPeers` → 轮询 GATT `DeviceInfo.state == 0` → 下发空凭证 `P2pInfo` 走 `REINVOKE`；40s 内连发走热缓存；15s 未建链才回退 `0x038F` V1 SoftAP。

### 关键前提（容易误判）

成功依赖**三个条件同时满足**：手机侧 `mPeers` 缓存热、手机侧已有持久组 `DIRECT-WIHUMANMUSICmsGI`、主网 5 GHz 并发。

**ZenShare 的“记忆设备”≠ Wi-Fi Direct 持久组**。已记忆的设备若 `devices.toml` 里没有 `p2p_mac`，说明从未与 PC 成功建立过 P2P 配对，首次发送会走 PIN 协商而非静默 `REINVOKE`。

排查命令（远端adb）：
```sh
adb shell dumpsys wifip2p   # 查 mGroups / numPersistentGroup
adb shell dumpsys wifi      # 查 wlan0 是否始终 isPrimary
```

## 5. 已记忆的 Xiaomi 15 Pro 仍切热点：ProvidePin 未处理

### 现象

`devices.toml` 已有 `Xiaomi 15 Pr`（`transfer_count=4`），但发送仍回退 V1 热点。

### 根因

- `devices.toml` 中 Mi 10S / OPPO R15 都有 `p2p_mac`，**唯独 Xiaomi 15 Pr 没有** → 从未成功建立 P2P 持久组。
- adb 实测 Mi 10S 有 `mGroups network: DIRECT-WIHUMANMUSICmsGI`、`numPersistentGroup=1`，这是它能静默 REINVOKE 的物理基础。
- 15 Pro 的三次连接请求均为 `is_paired=false`，Windows CustomPairing 收到 `DevicePairingKinds(4)` = ProvidePin + 空 PIN，而 `handle_custom_pairing_requested` 只处理 `ConfirmOnly | DisplayPin` → `Unhandled` → `DevicePairingResultStatus(17)` → `FromIdAsync failed` → 0 TCP → WSS 超时 → 回退 V1。

### 修复（commit `bf73352`）

新增纯函数 `pairing_answer(kind, pin_is_empty)`：`ConfirmOnly` / `DisplayPin` / `ConfirmPinMatch` → `Accept()`；`ProvidePin` 空 PIN → `Accept()`，有 PIN → `AcceptWithPin()`。空 PIN 场景即“对端未真正展示 PIN”，直接确认才能完成首次配对并落盘持久组。

## 6. 修复引入的回归：WFD 发布器 Aborted（PBC-only 的陷阱）

### 现象

部署 `bf73352` 后发送 173.4 MB 立即失败：`Wi-Fi Direct 启动被中止`。日志（12-10 13:12 UTC）：

```
13:12:04.548 [PREWARM] strategy=mta-p2p-mac-concurrent wfd_mode=P2pMacAutoGo
13:12:04.755 Wi-Fi Direct publisher status changed Status(3) error=WiFiDirectError(0)
13:12:04.810 publisher aborted; conflict={active_wfd_adapters:[], active_ssid:None, cast_srv:false, mobile_hotspot:false}
13:12:43 正式发送再次 Aborted → Transfer failed
```

### 根因

`bf73352` 同时把 `adv.SupportedConfigurationMethods()` 从三种收窄成只有 `PushButton`，想借此引导走 PBC。**WinRT 不接受单一 PushButton，会直接把发布器置为 Aborted**（冲突诊断为空，说明不是热点/投屏占用）。对比旧版本同样流程能 `Started`，唯一差异就是这一项。

### 修复（commit `211997f`）

- 恢复 `SUPPORTED_CONFIG_METHODS = [PushButton, DisplayPin, ProvidePin]`，广播与配对参数都用完整三种；
- 保留 `pairing_answer` 的空 PIN 修复（第 5 节）——修 PIN 问题应在 handler 层做，**不要动广播配置**；
- 测试 `all_wps_config_methods_are_advertised` 作为回归守卫。

### 经验

历史会话中出现过的“调试开关”（如 `ZENSHARE_WFD_CONFIG_METHODS=pbc`）从未成为默认，不要凭它出现过就提升为默认行为。WinRT WFD 的 config methods 必须三种齐全。

## 7. 修复后仍失败：两个叠加的真实根因（P2P Device MAC 选错 + 回退启动 Aborted）

### 现象

部署 `211997f` 后发送 122–173 MB 仍失败。日志（12-10 14:31~14:32 UTC）：

```
14:31:45 P2pMacAutoGo 发布器 Status(1) Started（本次启动本身正常）
14:31:46 P2pInfo carrying empty SSID/PSK + GO P2P MAC go_p2p_mac=b2:a4:60:33:6d:dd
14:32:05 写入空凭证 P2pInfo，ssid="" mac="b2:a4:60:33:6d:dd"
14:32:05~20 心跳 10s tcp_accepted=0 arp_subnet=[]，手机始终未发起连接
14:32:20 WSS 超时 → 回退 V1
14:32:21 V1 LegacyCustom 启动 → Status(3) Aborted → Transfer failed
```

### 根因 A（主路径）：P2P Device MAC 选错

对比 12:20 那次（虽也回退，但走到配对阶段）与本次：

| 时间 | 下发给手机的 `mac` | 结果 |
|---|---|---|
| 12:20 | `b0:a4:60:33:6d:dd`（正确 P2P Device MAC） | 手机收到并发起连接请求 |
| 13:12 / 14:32 | `b2:a4:60:33:6d:dd`（错误，GO 侧 MAC） | 手机找不到对端，0 连接 |

`select_best_wfd_candidate` 挑 `p2p_device_mac` 时用 `max_by_key(|c| !c.desc.contains("#2"))`。本次系统里有 4 张 WFD 虚拟网卡：

```
#4  if=22  b0:a4:...dd   ← 正确的 P2P Device MAC
#6  if=16  b2:a4:...dc   ← GO BSSID（best，拿到 192.168.137.1）
#7  if=71  b2:a4:...dd   ← 残留网卡
```

`#4` 和 `#7` 的 key 都是 `true`（都不含 "#2"），`max_by_key` 取最后一个 → 选中 `#7` 的 `b2:a4:...dd`。手机侧持久组 `DIRECT-WIHUMANMUSICmsGI` 与 `mPeers` 认的是 `b0:a4:...dd`，因此不发连接请求。

### 根因 B（回退路径）：V1 启动 Aborted 且重试条件不满足

P2P 模式 `Drop` 后（`14:32:20.843` GO stopped），仅 1.1s 后 V1 就启动发布器（`14:32:21.994`），WinRT 内部 GO 状态尚未释放 → `Status(3) Aborted`。原重试逻辑 `should_retry_publisher_start(had_stale_adapter, err)` 要求启动前虚拟网卡仍是 Up；而此时 `if=16` 已是 Down（`had_stale_adapter=false`），重试被跳过，连 V1 兜底也失败。

### 修复（commit `见下方索引`）

- `windows_wfd.rs`：新增 `wfd_adapter_number(desc)` 解析网卡序号；`p2p_device_mac` 改为 `min_by_key(wfd_adapter_number)`，确定性地选最低编号的 WFD 虚拟网卡（`#4`）。回归测试 `p2p_device_mac_prefers_lowest_numbered_adapter_over_leftover_high_number` 固化 4 网卡场景。
- `mta_windows.rs`：把 `should_retry_publisher_start` 换成 `publisher_retry(err)`，所有 `TransferError::WifiDirect` 失败都在 4s grace 后重试一次，不再依赖 `had_stale_adapter`。回归测试 `publisher_retries_wifi_direct_errors_regardless_of_stale_adapter`。
- 保留第 5、6 节的配对 / config methods 修复。

### 教训

- 网卡 MAC 选取不能用"排除 #2"这类脆弱启发式；编号竞争时 `max_by_key` 会取最后一个，残留网卡会胜出。
- WinRT 的 P2P→SoftAP 切换需要 grace period；重试条件不能只看网卡 Up 状态，内部 GO 状态可能仍在释放。
- 排查传输失败要区分**主路径**与**回退路径**：本次两个路径各有独立根因，只修一个不够。

## 8. 发送成功但仍切热点：配对协商走到 PIN 模式（Failed 19）

### 现象

部署 `1bef4a0` 后发送 122 MB **成功**，但手机主网仍切到 `ap_mishare_e8eb`。日志（12-10 14:48 UTC）：

```
14:48:02 send strategy=P2pMacAutoGo
14:48:02 P2pInfo ... go_p2p_mac=b0:a4:60:33:6d:dd   ← MAC 修复已生效
14:48:14 CustomPairing PairingRequested kind=DevicePairingKinds(4) pin=Some("")
14:48:14 CustomPairing accepted answer=Accept          ← 空 PIN 兜底已生效
14:48:23 CustomPairing result status=DevicePairingResultStatus(19)   ← Failed
14:48:23 WiFiDirectDevice::FromIdAsync failed
14:50:25 falling back to 0x038F MiShare V1   ← 回退，切热点
```

### 根因

上一节把 `ProvidePin` 保留在 `PairWithProtectionLevelAndSettingsAsync` 的 **kinds** 参数里，导致手机协商成 PIN 模式（`DevicePairingKinds(4)`）。空 PIN 用 `Accept()` 只是“不拒绝”，但 PIN 模式本身要求双方交换 PIN；没有 PIN 时 WPS 协商最终 `Failed(19)`，配对不成立，`FromIdAsync` 失败，手机进不了组。

必须区分两个不同的 API：

| API | 作用 | 收窄后果 |
|---|---|---|
| `adv.SupportedConfigurationMethods()` | 广播声明支持哪些 WPS 方法 | 只声明 PushButton → 发布器 **Aborted**（§6） |
| `PairWithProtectionLevelAndSettingsAsync(kinds, …)` 的 `kinds` | 我方**愿意处理**的配对类型，决定协商结果 | 移除 `ProvidePin` → 转向 PBC（Just Works） |

### 修复

`PAIRING_KINDS` 移除 `ProvidePin`，只保留 `ConfirmOnly | DisplayPin | ConfirmPinMatch`，让 Windows 协商成 PBC（无需输入 PIN）。广播的 `SUPPORTED_CONFIG_METHODS` **保持三种不变**（否则复现 §6 的 Aborted）。`pairing_answer` 保留 `ProvidePin` 兜底，防止系统仍抛出该 kind 时回落 Unhandled。

回归测试 `pairing_kinds_exclude_provide_pin_for_unattended_pairing`。

### 注意

- 手机侧 P2P MAC 会轮换（观察到 `b2:25:0c:32:1f:dc` / `ee:c8:b6:5a:65:b7` / `be:31:24:12:c9:a2`），而 PC 侧持久组 SSID 固定为 `DIRECT-WIHUMANMUSICmsGI`。持久组按 SSID 绑定，因此首次配对成功后，后续不同 MAC 仍可 REINVOKE。
- 该修复仍需真机确认：若手机固件强制 PIN（拒绝 PBC），则 `kinds` 收窄后会以 `ConnectionRejected` / `NotReadyToPair` 结束。届时只有三条路：手机侧手动配对一次、UI 提示用户首次配对，或引入 Linux wpa_supplicant helper。

## 9. 对照实测：同一版本下 Mi 10S 不切网、15 Pro 必切网（持久组决定）

### 实测数据（2026-12-11 00:01，同一台 PC、同一版本）

用 `adb shell dumpsys wifip2p` 直接读取手机侧状态：

| 设备 | Serial | 型号 | 持久组 | numPersistentGroup |
|---|---|---|---|---|
| Mi 10S | `bf5e576` | M2102J2SC | `DIRECT-WIHUMANMUSICmsGI` | **1** |
| Xiaomi 15 Pro | `a8eddb1f` | 2410DPN6CC | `<none>` | **0** |

对应传输行为（同一版本 `b2613eb`，15:17 与 15:23 两次实测）：

| | Mi 10S | Xiaomi 15 Pro |
|---|---|---|
| 配对结果 | `19` Failed **也失败** | `16` RequiredHandlerNotRegistered |
| `FromIdAsync` | **成功**（Connected） | **失败** |
| ARP 邻居 | `192.168.137.76 (3e:b8:...)` | 空 |
| 结果 | 140 MB 成功，不切网 | 回退 V1 热点，切网 |

### 结论

**决定因素是手机侧是否已有 Wi-Fi Direct 持久组，与文件、协议、代码路径无关。**

- 有持久组：Windows 可直接 `FromIdAsync` 打开设备，配对回调失败与否都不影响，手机用持久组凭据静默入组（REINVOKE），主网不动。
- 无持久组：必须现场完成 WPS 配对。配对不成立时 `FromIdAsync` 失败，只能回退 V1 SoftAP。

### 首次配对的两种失败码

| 场景 | WinRT 返回 | 原因 |
|---|---|---|
| `kinds` 不含 `ProvidePin` | `16` RequiredHandlerNotRegistered | 手机请求的 kind 未注册，回调根本不执行 |
| `kinds` 含 `ProvidePin`，空 PIN 用 `Accept()` | `19` Failed | 手机协商为 PIN 模式，但双方没有可交换的 PIN |

因此 `kinds` 必须包含 `ProvidePin`（否则 16），实际决策交给 `pairing_answer`。但**这台手机的 MiShare 强制 PIN 交互**，空 PIN 无法完成首次配对。

### 已采纳方案：如实告知（不做自动配对）

首次配对需要手机侧 PIN 交互，Windows custom pairing 没有输入入口，故不做自动配对，改为在 UI 上**如实说明真实行为**：

- 发送等待阶段（`WaitingPeerConnect`，发送方向）显示提示：若手机弹出配对请求，请点允许或输入 PIN。
- 回退到 V1 热点并显示二维码时，说明：首次发送会改用热点，手机主 Wi-Fi 会短暂切换、传完自动恢复；完成一次配对后走不切主网的直连方式。
- 设置页「电脑 → 手机」描述同步修正，不再宣称"冷态自动预热不切主网"这种无条件说法。

本地化键：`hotspot.hint_pair_prompt`、`hotspot.hint_first_pair`（中英各一份）。

### 其它可选路径（未实施）

1. **手机侧手动配对一次**：在「WLAN 直连」里连接 PC 的 `DIRECT-WIHUMANMUSICmsGI`，按提示输入 PIN，成功后持久组落盘，之后永久生效。
2. **恢复 `ZENSHARE_WFD_PIN` / `PIN_FILE`**：由外部（脚本/UI）读出手机显示的 PIN 再 `AcceptWithPin`，实现半自动首次配对。

注意：`「仅同账号设备」` 是另一个独立坑——小米互传接收范围默认为此，PC 不同账号时手机不会响应。需在互传设置里改为「所有人（10分钟）」。自动化脚本已能通过 uiautomator + `input tap` 完成这一步。

## 10. 为什么 Mi 10S 与 Xiaomi 15 Pro 的接收行为不同（含 MiShare 版本差异）

### 两台手机的基础差异

| 项 | Mi 10S (`bf5e576`) | Xiaomi 15 Pro (`a8eddb1f`) |
|---|---|---|
| 型号 | M2102J2SC | 2410DPN6CC |
| 系统 | OS4.0.27.0.XEOCNXM | OS4.0.4.0.XOBCNXM |
| MiShare | **5.4.2_20260923** (versionCode 50402) | **5.5.1_20261126** (versionCode 50501，12-08 更新) |
| 持久组 | `DIRECT-WIHUMANMUSICmsGI` × 1 | 无 |

### `dumpsys wifip2p` 连接历史对比

Mi 10S（12-10 23:17，与 15 Pro 失败同场景）：

```
23:17:30  FAST      PBC       9935ms  CLIENT   CANCEL   ← 首次实时握手同样失败
23:17:44  REINVOKE  DISPLAY    519ms           NONE     ← 复用持久组，0.5 秒成功
```

Xiaomi 15 Pro：

```
20:19  FAST  PBC  5000ms  CLIENT  GROUP_REMOVED  ← 每次固定 5 秒被移除
20:20  FAST  PBC  4886ms  CLIENT  GROUP_REMOVED
20:20  FRESH DISPLAY 10004ms      CANCEL
21:12  FAST  PBC  4939ms  CLIENT  GROUP_REMOVED
22:31  FAST  PBC  4978ms  CLIENT  GROUP_REMOVED
22:48  FAST  PBC  4972ms  CLIENT  GROUP_REMOVED
22:48  FRESH DISPLAY 9999ms       CANCEL
22:50  REINVOKE    0ms            GROUP_REMOVED  ← 无持久组，REINVOKE 无可复用
```

### 结论

1. **10S 的首次实时握手也失败**（PBC 9935ms `CANCEL`），它靠 `REINVOKE` 复用历史持久组，519ms 完成。
2. **15 Pro 没有持久组**，`REINVOKE` 无对象；每次走 `FAST` 新建组，手机作为 `CLIENT` 连 Windows GO 时固定 5 秒 `GROUP_REMOVED`。
3. 因此差异不是「10S 的协议更好」，而是 **10S 持有一份更早建立的配对档案，绕开了实时握手**。
4. MiShare 版本差异（5.4.2 → 5.5.1）可能影响新建组时的握手行为，但即使 5.4.2 的实时握手也会失败——真正起作用的是持久组。
5. `GROUP_REMOVED` 固定在 ~5000ms，是手机侧对 Windows GO 握手未完成的超时判定；`DISPLAY` 模式固定 ~10000ms 后 `CANCEL`。

### 对产品的含义

- 已配对的手机（如 10S）：不切主网，稳定。
- 未配对的手机（如 15 Pro）：每次都失败并回退 V1 热点，且不会自行产生持久组。
- 唯一根治办法是完成一次成功配对（PIN 交互），或实现方案 A 的半自动 PIN 注入。

## 11. ProvidePin 必须走 AcceptWithPin（12-11 复测）

### 现象

12-11 21:35 复测（版本 `f856c9bd`），15 Pro 仍每次弹配对并回退热点：

```
21:35:37.708 CustomPairing PairingRequested kind=ProvidePin(4) pin=""
21:35:37.709 CustomPairing accepted answer=Accept
21:35:46.819 CustomPairing result status=Failed(19)      ← 阻塞 9.1 秒
21:35:46.874 WiFiDirectDevice::FromIdAsync failed
```

手机侧对应 `FAST PBC 5000ms CLIENT GROUP_REMOVED`——手机 5 秒就放弃，而 Windows 9 秒才返回。

### 分析

`ProvidePin` 的语义是「Windows 需要提供 PIN」，此时 `Accept()`（不带 PIN）是错误应答：WinRT 会一直等 PIN 交换，直到超时返回 `Failed(19)`。9 秒的阻塞正是这个等待。

### 修复（commit `ef2037a`）

`pairing_answer` 对 `ProvidePin` 一律返回 `AcceptWithProvidedPin`，即使 PIN 为空也通过 `AcceptWithPin("")` 提交，让 WinRT 按 Just-Works 处理而不是干等。`pairing_answer` 同时简化掉不再使用的 `pin_is_empty` 参数。

### 实测结果：空 PIN 被 WinRT 拒绝

12-11 21:51 复测（版本含 `AcceptWithPin("")`）：

```
21:51:54.742 CustomPairing PairingRequested kind=ProvidePin(4) pin=""
21:51:54.743 CustomPairing AcceptWithPin failed error=The parameter is incorrect. (0x80070057)
21:51:54.744 CustomPairing result status=RejectedByHandler(17)
```

`AcceptWithPin` 拒绝空字符串（`E_INVALIDARG`）。此前 `Accept()` 会阻塞 9 秒后 `Failed(19)`，现在 1ms 就 `RejectedByHandler(17)`——失败更快，但同样配对不成立。

### 时序上的硬约束

手机侧 `mConnectionEvents` 显示两种 WPS 模式的等待窗口都不够人工/自动输入 PIN：

| 模式 | 手机侧耗时 | 结果 |
|---|---|---|
| `FAST` + `PBC` | ~5000ms | `GROUP_REMOVED` |
| `FRESH` + `DISPLAY` | ~10000ms | `CANCEL` |

即使 `dumpsys`/`uiautomator` 能读到 PIN，dump 一次就要 1–2 秒，5 秒窗口内不可靠。

### 结论与后续方向

Windows 作为 GO 时，这台手机的 WPS 握手在 PBC 与 PIN 两种模式下都失败；10S 只是靠 `REINVOKE` 复用了历史持久组才幸免。因此**唯一根治路径是成功完成一次配对以生成持久组**，可选做法：

1. **配对助手模式**（已采纳，见 §12）：起 GO 并由 ZenShare 自绘控制台 PIN 交互，完成一次性 WPS 配对。注意：遗留草稿曾假设 `PairAsync()` 会弹出系统 PIN 窗口，该假设对经典桌面/控制台程序不成立，已废弃。
2. **PC 作为 CLIENT 连手机的 GO**：需重构发送侧角色，工程量大。
3. 保持现状：每次回退 V1 热点（当前行为）。

## 12. 配对助手：命令行完成一次性 Wi-Fi Direct 配对

### 现象与目标

未配对手机（如 Xiaomi 15 Pro）每次发送都会回退 V1 热点并切主网（§9/§11）；有持久组的 Mi 10S 则静默 `REINVOKE` 不切网。要优化“无需切热点建通道”，必须先补上一次成功配对，让手机侧持久组从 0 变成 1。

### 根因（含一次被纠正的设计假设）

- 初版配对助手把连接请求交给 `DeviceInformationPairing.PairAsync()`，假设 Windows 会弹出系统 PIN 输入框。**该假设错误**：微软文档只描述 `PairAsync` “Attempts to pair the device”，并未提供桌面 PIN UI；经典 Win32/控制台程序不属于 UWP consent UI 的支持范围，需要应用自己提供配对界面。
- 另一个时序坑：手机侧 WPS 窗口很短（`FAST/PBC` 约 5 秒、`FRESH/DISPLAY` 约 10 秒，§11）。`DisplayPin`（Windows 生成 PIN、用户输入到手机）时不能让控制台等待输入，否则会拖死配对回调。

### 修复

- 新增 `zenshare-cli pair [--secs N] [--pin PIN] [--pin-timeout N]`：
  - 以 `P2pMacAutoGo` 起 Autonomous GO，打印本机 Wi-Fi Direct 名称与稳定 P2P 设备 MAC，指导手机在「WLAN 直连」里连接，或直接由 ZenShare 发送触发手机连接。
  - 连接请求进来时注册 `CustomPairing`，按 kind 分流：`ConfirmOnly` 直接 Accept；`DisplayPin` / `ConfirmPinMatch` 只把 PIN 打印到终端并 Accept（`needs_pin=false`，不阻塞）；`ProvidePin` 在事件已带 PIN 时原样回传，否则从**预读的 stdin** 取 4–8 位数字后 `AcceptWithPin`。
  - `--pin` 可提前给出手机屏幕上的 PIN，避免 5–10 秒窗口内来不及输入；`--pin-timeout` 默认 8 秒。
- 配对结果通过 `PairStatus.drain()` 回传 CLI：出现 `Paired` / `AlreadyPaired` 立即提示“持久组已建立”并退出；失败事件保留在日志里供排障。
- 正常发送**不安装** PIN provider，仍走原有无人值守 `pairing_answer`，避免影响 Mi 10S 等已配对设备的静默 REINVOKE。

### 用法

```powershell
zenshare-cli.exe pair --secs 180
# 手机先显示 PIN 时，可提前给出：
zenshare-cli.exe pair --pin 12345678 --secs 180
```

手机侧操作：设置 → WLAN → WLAN 直连 → 找到 `COMPUTERNAME` 对应设备并连接；若手机弹 PIN，在 ZenShare 终端输入；若终端打印 PIN，则在手机上输入。配对成功后可直接发送文件验证不再切热点。

### 验证状态

- 静态门禁：`cargo fmt --all -- --check`、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo build --workspace`。
- 单元测试：引导式配对 PIN 收集/打印分流、空 PIN 拒绝、PIN 格式归一化、`PairStatus` 事件排空。
- **真机待验证**：Xiaomi 15 Pro 配对后 `scripts/verify_p2p_persistent.sh snapshot` 应从 `<none>|0` 变为 `DIRECT-*|1`；随后发送应不再出现 `ap_mishare_*` 回退。若仍失败，需记录 `CustomPairing result status` 与手机 `mConnectionEvents` 的 WPS 模式。

### 12.1 12-12 15:48 复测：普通发送仍未自动生成持久组

日志 `dist/remote-logs-20261212/zenshare.log` 中两次发送（`07:48:51Z` / `07:50:05Z`，对应 `ap_mishare_94d7` 与 `ap_mishare_9e85`）显示：

```
CustomPairing PairingRequested kind=ProvidePin(4) pin=""
CustomPairing AcceptWithPin failed error=0x80070057
CustomPairing result status=17 (RejectedByHandler)
WiFiDirectDevice::FromIdAsync failed
→ mode=LegacyCustom ap_mishare_xxxx
```

两次都走普通发送的无人值守路径，**没有运行 `zenshare-cli pair`**，因此 §12 的控制台 PIN 流程从未被触发。结论：

- 普通发送不会自行生成 Wi-Fi Direct 持久组，也不会因为 ZenShare 已记忆该设备就跳过首次配对。
- 要验证 §12，必须先运行 `zenshare-cli pair --secs 180` 完成一次性配对，再通过 `scripts/verify_p2p_persistent.sh snapshot` 确认手机持久组从 `<none>|0` 变为 `DIRECT-*|1`。
- 在当前 Windows WinRT 约束下，未配对手机的首次发送仍会回退 V1 热点；这不是“记住设备”能绕过的状态。

## 13. 发送时控制台 PIN 提示（不再 1ms 回退热点）

### 现象

§12.1 的两次复测显示：普通发送遇到 `ProvidePin pin=""` 时直接 `AcceptWithPin("")` → `0x80070057` → status 17 → 回退 V1 热点。`zenshare-cli pair` 虽然能引导配对，但用户不会在每次发送前手动运行它，所以实际体验没变。

### 修复

- `zenshare-transport::pairing_console`（历史模块名）：通过 Windows PowerShell 的 `Microsoft.VisualBasic.Interaction.InputBox` 弹出**真正的可视化输入框**，标题为「ZenShare 配对助手」。`ZenShare.exe` 启动时安装 provider（mock 模式除外）。
- 12-12 18:06 实测发现：控制台方案虽然日志里出现 `[PAIR]` 提示，但用户桌面看不到窗口，12 秒后超时；因此改成模态输入框，不再依赖 `AllocConsole` / `CONIN$`。
- 发送过程中若 WinRT 报 `ProvidePin`：
  - 弹出可视化输入框，提示输入手机「配对请求」弹窗里的 8 位 WPS PIN；输完点「确定」，程序会等你；
  - 后台发送暂停等待，最多 **150 秒**（12-12 21:10 实测 20 秒不够：用户还在输入，对话框就超时关掉，随后立刻判失败并开 V1 热点）；输入 4–8 位数字后 `AcceptWithPin(pin)`；
  - `DisplayPin` / `ConfirmPinMatch` 只在日志里打印 PIN，不等待输入。
- 小米路径 WSS 连接超时从 15 秒 → 40 秒 → **165 秒**，必须始终大于 PIN 对话框预算（150 秒），否则 WSS 先到期，会在用户还在输入时中止发送并弹出 V1「加入热点邀请」，两个窗口叠在一起。
- `zenshare-cli pair` 保留，用于不经过文件发送的显式一次性配对。

### 限制

- 如果手机侧根本不显示 PIN（MiShare 某些版本只走 PBC），控制台提示也无 PIN 可输，仍会超时回退；此时需要手机「WLAN 直连」里手动配对一次。
- 输入框由 PowerShell 进程弹出，首次可能延迟约 1 秒；若系统禁用了 Windows PowerShell 或 Visual Basic 程序集，会退回日志提示并超时。

### 13.1 18:29 真机结论：手机侧没有 PIN

日志 `dist/remote-logs-20261212/zenshare-1840.log`：18:29:05 仍选择 `mta-p2p-mac-concurrent`；18:29:17 触发 `[PAIR] ZenShare 配对助手：请输入手机屏幕上显示的 WPS PIN…`；18:29:37 `PIN dialog timed out or was cancelled`；18:30:01 手机接受 V1 请求并切到 `ap_mishare_*`。

用户随后纠正：手机其实弹了**两个**对话框——一个是 Wi‑Fi Direct **配对请求**，一个是**加入热点邀请**，两者都带 PIN/密码，当时不确定 ZenShare 要的是哪一个。因此本次超时并非“手机没有 PIN”，而是 PIN 语义未说明清楚：

- ZenShare 弹窗要的是手机「**配对请求**」对话框里的 WPS PIN（8 位数字），用于建立 Wi‑Fi Direct 持久组；
- 「加入热点邀请」里的是 V1 `ap_mishare_*` 的 Wi‑Fi 密码，填进 ZenShare 不会完成 P2P 配对。

后续改进：弹窗文案需明确写出这个区别，避免用户填错；在此之前先按“配对请求里的 PIN”重试。

### 13.2 自动抓取 PIN：把提交时间压进手机 WPS 窗口

19:20 真机日志显示：用户已输入配对请求的 PIN，`AcceptWithPin` 成功提交，但配对仍在约 2 分钟后 `status=19`。关键时间差是：配对请求 `11:20:29` → PIN 提交 `11:20:41`，**晚了 12 秒**；而该机 WPS/DISPLAY 窗口约 10 秒，手机侧很可能已先取消。

修复：

- `pairing_console` provider 先轮询 `%LOCALAPPDATA%\ZenShare\wfd-pin.txt` 最多 2 秒（原先 5 秒，会白白推迟弹窗），读到 10 秒内写入的 4–8 位 PIN 就立即 `AcceptWithPin`；没有才回退可视化输入框。
- 新脚本 `scripts/capture_xiaomi_pin.sh` 通过 HUMANMUSIC SSH + adb 轮询 15 Pro 的 `uiautomator` 界面，抓到 `text`/`content-desc` 中的 8 位 PIN 后写入上述文件。

用法：先在电脑上启动脚本，再发送文件；脚本打印 `PIN 已注入` 后，配对回调应在 5 秒内拿到 PIN。

### 13.3 19:59 发送：V1 提前启动的真因是 GATT 瞬态失败，不是 PIN

这次日志里根本没有 `CustomPairing`，V1 却在发送后 1.5 秒启动：

- `11:59:38.694` 预热的 WFD 虚拟网卡在 Start 前已经 Up（上一轮 P2P 组未完全释放）
- `11:59:40.714` `CHAR_STATUS` 读取返回 `GattCommunicationStatus(3)`（Unreachable）
- `11:59:43.751` `[SEND] Xiaomi concurrent MTA P2P did not connect; falling back to 0x038F MiShare V1`
- `11:59:45.250` V1 `ap_mishare_5b0b` 启动

所以不是“配对未失败就开热点”，而是 **MTA 在配对开始前就因旧组残留的 BLE/GATT 瞬态错误被判死**，回退逻辑立刻切到 V1。手机随后弹出的“加入热点邀请”是 V1 启动后的结果。

修复：

- 新增 `should_retry_mta_after_transient_ble()`：仅当错误是 `TransferError::Ble`、尚未接受 TCP、且未取消时触发。
- `run_xiaomi_mta_with_transient_retry()`：遇到上述错误先等 4 秒让旧 P2P 组释放，再用**不使用旧预热 bundle** 的方式重试 MTA 一次；重试仍失败才走 V1。
- 回归测试 `transient_ble_failure_retries_before_v1_fallback`。

### 13.4 21:10 发送：PIN 还没输完就切 V1 —— 对话框预算只有 20 秒

用户反馈“还没输入完配对 PIN 就开始 V1 AP 热点”。日志时间线完全对得上：

- `13:09:13.935` `CustomPairing PairingRequested kind=DevicePairingKinds(4)`（= `ProvidePin`），`pin=Some("")` → PIN 只在手机屏幕，必须人工读入
- `13:09:13.935` `[PAIR] ZenShare 配对助手：请输入…`（对话框弹出）
- `13:09:33.984` `[PAIR] PIN dialog timed out or was cancelled` —— **正好 20.0 秒**
- `13:09:33.986` `CustomPairing result status=17` → 配对失败
- `13:09:34.031` `WiFiDirectDevice::FromIdAsync failed`
- `13:09:54.929` V1 `ap_mishare_e898` 启动（手机随后弹「加入热点邀请」）

即：不是“未失败就提前切”，而是**对话框自己的 20 秒预算先到期**，配对被判失败，V1 才启动。用户输入速度跟不上 20 秒，于是每次都中断。

修复：

- `pairing_console` 对话框预算 20s → **150s**（`install_pairing_dialog_provider` 调用处），并在超时日志里写明“这就是触发 V1 回退的原因”。
- `XIAOMI_MTA_FALLBACK_WS_TIMEOUT` 40s → **165s**，必须严格大于对话框预算，保证回退时机由“对话框关闭”驱动，而不是 WSS 先到期。
- 区分三种结果日志：`PIN collected` / `closed without a usable PIN`（取消或非 4–8 位）/ `hit its budget`（超时）。
- 弹窗文案强调“输完点确定，程序会等你，期间不会切热点”。
- 注意：`ProvidePin` 且 `pin=""` 时，`guided_pairing_answer` 必须走人工输入；手机不再提供可回显的 PIN。

### 13.5 23:08 发送：PIN 提交成功，但手机侧从未完成验证

拉长对话框后仍然失败，但失败形态变了，说明问题不在输入时长：

- `23:08:41.070` `CustomPairing PairingRequested kind=DevicePairingKinds(4)`（`ProvidePin`），`pin=Some("")`
- `23:08:56.110` `PIN collected from visual dialog` —— 用户 15 秒内输入完成，`AcceptWithPin` 提交成功
- `23:11:26.330` `WebSocket connect timed out with 0 TCP connections` —— 由 **165 秒总超时**兜底
- `23:11:28` V1 `ap_mishare_*` 启动，`23:11:34` 传输完成

关键差异：这一轮**完全没有 `CustomPairing result`**（上一轮是提交后 120 秒 `status=19`）。也就是说 WinRT 认为 PIN 已交给系统，但手机侧既不回成功也不回失败，配对僵在那里，直到我方超时。

同一轮的两个附带发现：

- 手机上「配对请求」框先出现，随后被一个「加入…」的邀请框盖到最前，用户因此看不到 PIN。这个邀请来自 **Wi‑Fi Direct 组建立邀请**，不是 V1 热点（V1 在 165 秒后才启动）。它盖住 PIN 框会直接导致用户无法读到 PIN。
- `scripts/capture_xiaomi_pin.sh` 抓不到任何东西，根因不是匹配规则，而是 HyperOS(Android 17) 上 `uiautomator dump` 直接失败：`/sdcard/w.xml: No such file or directory`。`am start -a android.settings.WIFI_P2P_SETTINGS` 也不存在，需用 `-a android.settings.DUAL_P2P.WIFI_SETTINGS` 才能打开「WLAN 直连」。

结论：这台 15 Pro 的 MiShare 走的是**手机侧显示 PIN + 手机侧等待确认**的 ceremony，与 WinRT 报的 `ProvidePin`（Windows 负责提供 PIN）方向相反，两端互等，PIN 验证不可能完成。自动配对这条路在该机型上无法走通，改为**手机端手动配对一次**建立持久组（Mi 10S 的 `DIRECT-WIHUMANMUSICmsGI` 即由此而来）。

### 13.6 23:40 改试 DisplayPin：让 Windows 生成 PIN

§13.5 已证明 `ProvidePin`（Windows 向用户索要手机上的 PIN）在这台 15 Pro 上永远走不通。剩下的唯一未验证组合是反向 ceremony：**Windows 生成 PIN 并显示，用户在手机上输入**。

实现要点：

- `pair_p2p_device_with_kinds(kinds, methods)` 把「ceremony」与「WPS 配置方法偏好」参数化；`pair_p2p_device_custom` 与 `pair_p2p_device_display_pin` 都只是它的预设。
- `pair_p2p_device_display_pin` 只传 `DevicePairingKinds(DisplayPin)` 且配置方法只留 `DisplayPin`——若仍把 `ProvidePin` 放进 accepted kinds，WinRT 会再次选 `ProvidePin`，等于白试。
- 未配对连接请求优先走 DisplayPin；只有它在 **5 秒内**直接失败（ceremony 不被支持）才回退旧的 `ProvidePin` 流程。长时间僵持不回退，否则会叠两个弹窗并撞穿发送超时。
- `handle_custom_pairing_requested` 里 `DisplayPin` 且 `pin` 非空时调用 `set_pairing_pin_display` 钩子，由 `pairing_console` 弹出「ZenShare 配对 PIN」窗口显示该数字；随后 `Accept()` 立即返回，让手机可以开始输入。
- 回归测试 `display_pin_ceremony_is_isolated_from_provide_pin`。

**同时确认的硬限制**：手机「WLAN 直连」的 `discoverPeers` 看不到 Windows 的 autonomous GO，所以手动配对在本机不可行；手机 MiShare 能连到 Windows 是因为它用 0x038F BLE 通道拿到 P2P MAC 后直连，不走 discover。

**入口坑（2026-12-13 00:22 更正）**：HyperOS 上有**两个** P2P 设置页，很容易开错——

| Activity | action | 页面标题 | 用途 |
|---|---|---|---|
| `Settings$DualWifiP2pSettingsActivity` | `android.settings.DUAL_P2P.WIFI_SETTINGS` | **SLAVE WLAN 直连** | 小米的**副 WLAN（双路并发）** P2P 页，不是主 WLAN 直连，列表永远搜不到主连接的对端 |
| `Settings$WifiP2pSettingsActivity` | 无公开 action | **WLAN 直连** | 标准 P2P 页，打开即自动「正在搜索...」 |

`android.settings.WIFI_P2P_SETTINGS` 在 HyperOS 上不存在；想开标准页只能显式指定组件，且 `$` 必须转义（本地单引号 + `\$`，否则 Android shell 会把 `$WifiP2pSettingsActivity` 展开成空）：

```bash
ssh HOST 'adb -s SERIAL shell am start -n com.android.settings/.Settings\$WifiP2pSettingsActivity'
```

用**标准页**复测（GO 已 `is_go=true`、SSID `ap_zenshare_pair`、`disc=Intensive`，且 `API_P2P_DISCOVER_PEERS` 由 `com.android.settings` 触发）等待 30 秒以上，「对等设备」仍然为空。因此"手机发现不了 Windows"的结论成立，与是否开错页面无关。

### 13.7 23:49 DisplayPin 被证伪：方向从来没反，问题在会话互相打断

日志给出了干净的双向反证：

```text
23:49:27.075  CustomPairing starting kinds=DevicePairingKinds(2)     # 只 DisplayPin
23:49:27.220  CustomPairing result status=16                          # 145ms
23:49:27.221  DisplayPin rejected immediately; falling back
23:49:27.222  CustomPairing starting kinds=DevicePairingKinds(15)    # 全 4 种
23:49:27.223  CustomPairing result status=19                          # 1ms
```

- `status=16` 是 `RequiredHandlerNotRegistered`：我们只注册了 `DisplayPin` 处理器，而手机请求的是 `ProvidePin`。**这反证了 §13.5 的推测——PIN 方向并没有反，手机确实要 Windows 提供 PIN。**
- 回退的 `ProvidePin` 会话在 **1 毫秒**内返回 `status=19`，因为设备此刻仍处于上一个（DisplayPin）配对会话中。也就是说：DisplayPin 尝试本身把紧随其后的正常会话弄坏了，用户这一轮连 PIN 弹窗都没看到。

由此得到新的判断：过去"提交了 PIN 仍失败"，有一部分是被**重叠的配对会话**打断的——手机在上一次配对未结束时重发连接请求（日志里 23:49:27 与 23:49:38 各一轮），第二个 `PairWithProtectionLevelAndSettingsAsync` 立刻 `Failed(19)`，把用户正在输入的会话掀掉。

修复：

- 删除 DisplayPin 优先分支（`pair_p2p_device_display_pin` 仅保留为 `#[expect(dead_code)]`，供真正协商 DisplayPin 的机型复用）。
- 新增 `PAIRING_IN_PROGRESS` 原子标志：同一时刻只允许一个配对会话，重复的 ConnectionRequested 只记日志并跳过。
- 回归测试 `display_pin_ceremony_is_isolated_from_provide_pin` 保留（仍验证 kinds 隔离语义）。

### 13.8 结论（2026-12-13 00:05）：该机型不走标准 WPS PIN，配对路径已穷尽

最后一轮（互斥生效、无重复会话）仍然失败：

```text
15:58:40.93  PairingRequested kind=DevicePairingKinds(4) pin=""   # ProvidePin
15:58:51.46  PIN collected（用户 10 秒内输入）
15:58:51.46  AcceptWithPin 提交成功
16:00:51.48  CustomPairing result status=19                        # 120 秒后
16:01:26     WSS 超时 → V1 ap_mishare_*
```

把所有已实测的 ceremony 放在一起：

| 尝试 | 结果 | 章节 |
|---|---|---|
| `Accept()`（空 PIN 直接确认） | `status=17` | §5 |
| `AcceptWithPin("")` | `0x80070057` | §12.1 |
| `AcceptWithPin(手机显示的 PIN)` | 120s 后 `status=19`（3 次） | §13.4/13.5/13.8 |
| `DisplayPin`（Windows 生成 PIN） | `status=16` RequiredHandlerNotRegistered | §13.7 |
| 手机「WLAN 直连」手动配对 | 手机 `discoverPeers` 看不到 Windows GO | §13.6 |

判定：**Xiaomi 15 Pro 的 MiShare 不实现 WinRT 可用的 WPS PIN 验证**，四个方向全部走死，不是实现缺陷能修的。Mi 10S 之所以能静默发送，是因为它早已存在持久组（`DIRECT-WIHUMANMUSICmsGI`），Windows 侧只用 `REINVOKE`，根本不触发配对；15 Pro 缺的正是这个"第一次"。

当前已知代价：每次向 15 Pro 发送要空等 165 秒（`XIAOMI_MTA_FALLBACK_WS_TIMEOUT`）才回退 V1 热点。

### 13.9 下一步方向：PC 作为 client 加入手机 GO（未实现）

要真正做到"不切手机主 Wi-Fi"，需要换角色，而不是继续调 PIN：

1. **PC 作为 P2P client、手机作为 GO**：由手机建组并显示常见 PIN（手机作为 registrar 是标准角色），Windows 以 enrollee 身份 `WiFiDirectDevice::FromIdAsync` + `PairWithProtectionLevelAndSettingsAsync` 连过去。当前代码只做 Autonomous GO，方向固定为手机连 PC，这是死结的结构性原因。
2. 需要先解决"如何触发手机建组"：MiShare 目前只在收到 0x038F BLE 请求后才建组，可能要复用它作为触发源，而不是让用户在手机 UI 里操作（手机 UI 发现不了 Windows）。
3. **前置验证（必须先做，避免又一轮盲改）**：在手机侧确认是否存在可编程的"建组并等待 client"入口（`WifiP2pManager.createGroup` 或 MIUI 私有 API）。没有这个入口，角色互换也无法发起。
4. 备选：逆向 MiShare 的私有配对流程（clean-room 分析已有基础，见 `CLEAN_ROOM_MISHARE_ANALYSIS.md`），确认它是否使用非标准 WPS 或纯 BLE 交换密钥。

**在方向 1 或 4 验证通过前，不要继续在 `ProvidePin` / `DisplayPin` 上投入时间。**

### 13.10 突破（2026-12-13 00:32）：手机主动邀请 + P2pMacAutoGo，无需 PIN 即落盘持久组

**持久组已建立**，这是 Xiaomi 15 Pro 的第一次：

```text
23:32:46.896  [WIFI] Handling Wi-Fi Direct P2P connection request device_name=Xiaomi 15 Pro Phantom
23:32:46.898  [WIFI] CustomPairing starting kinds=DevicePairingKinds(15)
23:32:46.959  [WIFI] CustomPairing result status=19        # 配对仍报失败（60ms）
23:32:51.052  [WIFI] Accepted Wi-Fi Direct P2P peer connection   # 但组建立成功！

手机侧：DIRECT-WIHUMANMUSICmsGI | numPersistentGroup=1   主网 CMCC-6ECJ-5G(5200MHz) 未切换
```

两个前提缺一不可，此前每一次失败都至少踩中其中一个：

1. **必须在真正的「WLAN 直连」页操作**——`Settings$WifiP2pSettingsActivity`（标题「WLAN 直连」，打开即自动搜索），**不是** `Settings$DualWifiP2pSettingsActivity`（标题「SLAVE WLAN 直连」，小米的副 WLAN/双路页，永远搜不到主对端）。
2. **组主必须用 `P2pMacAutoGo`**（`ZENSHARE_WFD_MODE=p2p-mac`），不能用 `LegacyCustom`。实测证据：`LegacyCustom` 的 `ap_zenshare_pair` **确实在空口上**（普通 WLAN 扫描可见，`2412MHz`、`-24dBm`、`[ESS][WPS]`），但它的 beacon **不含 P2P IE**，安卓 P2P 扫描直接忽略；`P2pMacAutoGo` 才是真正的 P2P device advertisement，手机列表立刻出现 `HUMANMUSIC / 可用`。

操作顺序（关键）：

1. 电脑：`ZENSHARE_WFD_MODE=p2p-mac zenshare-cli.exe pair --secs 420`
2. 手机：进真正的「WLAN 直连」，等列表出现 `HUMANMUSIC`，点它
3. 手机状态依次变为「可用 → 已邀请 → 已连接」
4. 电脑侧 `CustomPairing` 会报 `status=19`，**这是正常的、不影响结果**——因为 `SetPreferredPairingProcedure(Invitation)` 走的是 Invitation 流程，不依赖 WPS PIN。随后 `Accepted Wi-Fi Direct P2P peer connection` 才是真正的成功标志。
5. 持久组落盘后，`pair` 可以退出；`numPersistentGroup` 保持 1，主网不被切换。

**推论：此前所有 PIN 相关努力（§12–§13.7）都是在错误的前置条件下做无用功。** 真正缺的从不是 PIN，而是「手机侧主动邀请 + 正确的 P2P beacon」，PIN 压根不参与。

#### 配对成功后的首次正常发送（00:38，已完全验证）

```text
16:38:47.297  [MTA] Reusing pre-warmed WFD AP + GATT session
16:38:47.569  [WIFI] Handling Wi-Fi Direct P2P connection request
16:38:47.570  [WIFI] CustomPairing starting kinds=(15)
16:38:47.573  [WIFI] CustomPairing result status=19          # 3ms，已配对时同样会报
16:38:47.644  [WIFI] Accepted Wi-Fi Direct P2P peer connection
16:38:47.916  [WS] MTA TCP connection accepted remote=192.168.137.247
16:38:52.661  [WIFI] WinRT Wi-Fi Direct Autonomous GO stopped
16:38:57.810  [TRANSFER] Transfer completed
```

- 全程**没有 `[PAIR]` 弹窗**，没有 `ap_mishare_*`，传输走 `192.168.137.247` 的 P2P 直连网段；
- 手机主网保持 `CMCC-6ECJ-5G` 不掉线；
- `CustomPairing status=19` 在已配对场景依旧出现，**但完全不阻塞**——它只是"没有新配对要做"，连接由持久组直接建立。日志判读时应把 `Accepted Wi-Fi Direct P2P peer connection` 当作唯一成功信号，忽略 `status=19`。

#### 「从未匹配过」时到底需不需要 PIN

**不需要 PIN。** 首次配对靠的是 Android「WLAN 直连」里对端的那一次主动邀请（Invitation 流程），PIN 在该机型上从未参与，也从未成功过。但必须区分两种首次：

| 场景 | 是否要 PIN | 是否需要手动操作手机 |
|---|---|---|
| 首次、手机在「WLAN 直连」里点 `HUMANMUSIC` | 否 | **是**，点一次 |
| 首次、仅由 MiShare 自动发起（不碰手机） | — | 实测 `status=19` + `FromIdAsync` 失败，**建不起连接** |
| 已落盘持久组后（任意次发送） | 否 | 否，全自动 `REINVOKE` |

结论：**每台新手机、每条新链路只需手动配对一次，且这一次不需要 PIN；之后永久静默。** 不要再用"输 PIN"的思路去排查该类失败。

#### 配对助手默认模式（2026-12-13 00:55）

`zenshare-cli pair` 的默认模式已改为 **`P2pMacAutoGo`**，因为配对是它唯一的用途，而只有该模式能在手机真正的「WLAN 直连」页里被发现。需要"可加入的普通 AP"（例如给只认普通 Wi-Fi 的对端）时，用 `ZENSHARE_WFD_MODE=legacy-custom` 显式取回旧行为。

同时清空了 `C:\Users\SilverT1ger\.config\zenshare\devices.toml` 中已记忆的 3 台设备（Mi 10S / Xiaomi 15 Pro / OPPO R15），以验证"全新状态"下的发现 → 配对 → 记忆 → 发送全流程。备份位置：

- 远端：`C:\Users\SilverT1ger\.config\zenshare\devices.toml.bak-20261213`（3 个 `[[devices]]` 段完整）
- 本地：`dist/remote-state/devices.toml.bak-20261213-0052`

注意：清空只删电脑侧记忆，**手机侧的持久组不受影响**，因此重新连接时应能直接 `REINVOKE`，无需再次配对。

#### 清空后三台设备从零验证（2026-12-13 01:02–01:11，全部通过）

| 设备 | 策略 | `CustomPairing` | 结果 | 耗时 |
|---|---|---|---|---|
| Xiaomi 15 Pro | `mta-p2p-mac-concurrent` | `status=19` | `Transfer completed` id=1 | 37s |
| Mi 10S | `mta-p2p-mac-concurrent` | `status=19` | `Transfer completed` id=2 | 31s |
| OPPO R15 | `mta-p2p-mac-concurrent` | `status=0` | `Transfer completed` id=3 | 75s |

- **PIN 弹窗 0 次，V1 热点回退 0 次**（全文无 `[PAIR]`、无 `ap_mishare`）。
- `devices.toml` 自动重建，三台各记 `transfer_count=1`，`p2p_mac` 与清空前完全一致（`3e:b8:0b:53:ea:57` / `5e:f6:8f:ec:12:f2` / `36:10:d3:de:fa:10`）——说明电脑忘了设备后，能靠 BLE/发现通道重新取回 P2P MAC，**不需要重新配对**。
- 手机侧 `numPersistentGroup=1`（15 Pro、OPPO 实测；Mi 10S 未接 USB 未取，此前已为 1）。
- 三台的 `CustomPairing` 状态分别是 `19`、`19`、`0`（NotReady），**三种都成功**。再次证明：该状态值没有任何判据价值，唯一成功信号是 `Accepted Wi-Fi Direct P2P peer connection` + `Transfer completed`。

### 13.11 手机端显示「未识别的设备」：Windows BLE API 限制，当前无解

**现象**：手机「小米互传 / 发现设备」里，这台电脑显示为「未识别的设备」而不是电脑名。传输功能不受影响（§13.10 三台设备全部成功）。

**根因（已实测，非推测）**

名称由 `0xFFFF` 的 27 字节 service data 承载（`build_scan_response_data`：sender_id + UTF-8 名字 + 5GHz 标志）。WinRT 只允许通过 `GattServiceProvider.SetServiceData` 发这种数据，而：

1. 单个广播包上限 31 字节；
2. `SetServiceData` 总是以 **128 位 UUID 头（18 字节）** 发出，不是 16 位；
3. 我们同时起了 4 个 provider：`9955`(GATT) + `3331`(MTA 发现，18) + `01FF`(品牌，24) + `FFFF`(名字，42)。

合计约 87 字节，远超 31。日志实测（2026-12-13 02:18）：

```text
provider="00003331" -> Started(2)                     # 只有它能完整上线
provider="0x01FF"   -> Aborted(3) / StartedWithoutAllData(4)
provider="0xFFFF"   -> Aborted(3) / StartedWithoutAllData(4)
```

`StartedWithoutAllAdvertisementData` 意味着**广播启动了但数据被系统丢弃**，手机因此拿不到名字。

**已排除的修法**

| 尝试 | 结果 |
|---|---|
| 把名称块 27 → 24 字节（若按 16 位 UUID 头计算刚好塞满 31） | **无效**，`0xFFFF` 仍报 `Status(4)`——因为头部实际是 18 字节，压数据无意义 |
| 改用 raw `BluetoothLEAdvertisementPublisher` 发 0x16 service data | **系统禁止**：官方文档明确把 `Service Data - 16-bit UUID (0x16)`、`0x20`、`0x21` 列为系统保留类型；该类也没有 scan response 相关属性 |
| 拆分到 scan response | `GattServiceProvider` 不支持自定义 scan response 内容 |

**结论**：在现有 Windows BLE API 下无法让手机读到电脑名。代码已回滚到协议原样的 27 字节（提交 `revert(mta): keep the 27-byte name block, shrinking it does not help`），避免留下偏离协议却无收益的版本。解析端已兼容 24/27 两种长度（flags 固定取最后字节），对端若是别的实现也不会断。

**后续若要继续，只有两条非标准路径**：

1. 逆向手机侧取名字的途径——确认它是否也会读 GATT characteristic（`00009955` 服务），若有，可在服务里增加一个可读的设备名字段；
2. 抓一台「能正常显示名字」的设备（另一台 Windows PC 或安卓端）的 BLE 广播，看它的 `0xFFFF` 数据到底多长、用 16 位还是 128 位 UUID 头，据此再评估。

### 13.12 诊断实验：手工构造 0xFFFF service data 绕过 18 字节 UUID 头（待真机验证）

**背景与两次失败**：
1. 首个尝试（GAP Local Name）：保留 GATT/`00003331` 广播，另起 raw publisher 只发 LocalName → 失败。日志实证：`00003331 GATT status=3 (Aborted)` + `LocalName 广播 0x80070057 (parameter incorrect)`。根因：**Windows 单 BLE 广播集，GattServiceProvider 广播与 raw publisher 不能共存**；手机看到的「未识别」是缓存，测试无效。
2. 脚本层：`诊断-GAP设备名测试.bat`（中文名 + LF + UTF-8）双击闪退；改为 `diag-gap-name-v2.bat`（CRLF + 纯 ASCII）后正常。

**新方案（当前实现）**：查 Windows API 发现 `BluetoothLEAdvertisementDataSection::Create(datatype, data)` 允许手工指定任意 AD type（含 `0x16` Service Data）。这直击 §13.11 死结——`GattServiceProvider.SetServiceData` 强制 18 字节 128-bit UUID 头导致 `0xFFFF` 名字块超限被丢弃；而 `DataSections` 手工构造可用 **2 字节 16-bit UUID 头**，25 字节名字 payload + Flags(3) + type(1) + UUID(2) = 31 字节，恰好塞满。

**实现（诊断开关 `ZENSHARE_BLE_LOCAL_NAME=1`，默认关闭）**：
- `start_ble_receiver` 检测到开关后**提前返回**：只启动一个 raw publisher（`windows_ble.rs::start_raw_mta_adv`），**不启任何 GATT/00003331 provider**（单广播集限制）。此模式仅供看名字，文件传输不可用。
- raw publisher 同时携带：① `0x16` DataSection（UUID16 `0xFFFF` + 25B 名字块：`reserved[8] + sender_id[2] + UTF-8 name + flags`，复用 §13.11 wire 格式）；② 标准 GAP LocalName（`0x09`）双保险。
- 纯函数 `build_raw_mta_name_value` + 2 个单测（31 字节预算、UTF-8 边界截断）；`parse_local_name_adv_flag` 单测。默认关闭时行为与 §13.11 完全一致。

**如何验证**（HUMANMUSIC，`192.168.10.3`）：
1. 退出托盘 ZenShare；运行 `diag-gap-name-v2.bat`（`ZENSHARE_BLE_LOCAL_NAME=1` + `ZENSHARE_LOG=trace`，前台 `zenshare-cli -vv receive`，日志固定写到 `data\zenshare.log`）。
2. 手机打开「小米互传 / 发现设备」，观察这台电脑显示：真名 `HUMANMUSIC` / 仍「未识别的设备」/ 不出现。
3. 拉日志确认 `[BLE-ADV] Started raw MTA advertisement (0xFFFF DataSection + GAP LocalName)` 出现且无 `aborted`。

**第三次实测（raw-MTA 方案）结果**：`publisher.Start()` 返回 `0x80070057 (E_INVALIDARG)`——`SetLocalName` / `Create(0x16)` / `Append` 都成功，唯独启动时系统拒绝整个 advertisement。证实**微软在广播层把手工 `0x16` section 当保留类型拦截**，此路不通（与 §13.11 换 API 重测仍失败一致）。

**最终方案（`ZENSHARE_BLE_LOCAL_NAME=localonly`，当前待验证）**：去掉所有 DataSection，只发一个标准 GAP LocalName 的单 publisher（系统允许），不启 GATT。这是唯一能干净回答"手机互传是否读 GAP Local Name"的实验——前两次分别被 GATT 冲突 / `0x16` 拦截拖垮，从未真正测到纯 LocalName。
- `start_raw_mta_adv` 内 `local_only_mode_enabled()` 为真时跳过 DataSection 构造；`parse_local_only_mode` 纯函数 + 单测。全量测试 70 passed、clippy 通过。

**判读（最终）**：
- 显示真名 `HUMANMUSIC` → 手机读 GAP Local Name，可做正式低成本修复（直接把电脑名设为 LocalName）。
- 仍「未识别」→ 手机互传只认 MTA `0xFFFF` service data，不读标准 GAP Local Name；结合前两次失败，§13.11「Windows 侧无解」结论**三重坐实**，结案。
- 不出现 → 纯 LocalName 广播未被手机当作可互传设备（无 MTA 发现数据），同样支持结案。

**第四次实测与最终结案（2026-12-13 09:09Z）**：进程冲突排除后（确认无 ZenShare.exe 占用 BLE 广播集），纯 LocalName 仍在 `Start()` 返回 `0x80070057`，且手机完全看不到设备（诊断模式未起任何 MTA 发现广播，raw publisher 又失败）。

**最终结论（三重实测坐实）**：
- `GattServiceProvider` 广播可成功（生产接收路径真机验证过），但强制 18 字节 128-bit UUID 头 → `0xFFFF` 名字块超 31 字节被系统丢弃 → 手机显示「未识别的设备」。
- 绕开手段全部被 Windows 堵死：① GattServiceProvider 与 raw publisher 不能共存（单广播集，status=3 + 0x80070057）；② raw publisher 手工 `0x16` section 被保留类型拦截（0x80070057）；③ 连最纯的标准 LocalName 单 publisher 也无法 `Start()`（0x80070057）。
- 结合 `CLEAN_ROOM_MISHARE_ANALYSIS.md` §7 与 §5.4：HyperConnect 靠 mDNS + 同账号体系在**自己的 App 内**显示电脑名，既不走系统互传的 BLE 广播，也需装 App + 登录账号——与 ZenShare 「免装 App、兼容系统原生互传」的硬约束冲突，不可复刻。
- **「未识别的设备」是 Windows BLE API 的固有限制，传输功能不受影响（§13.10 三台设备全部成功），作为已知限制接受，不再投入。**

**代码处置**：所有诊断实验代码（`ZENSHARE_BLE_LOCAL_NAME` 开关、raw publisher、DataSection 构造、相关单测）已回滚删除，恢复 §13.11 之前的干净生产版本；`cargo check` 通过。本文档保留完整实验记录供后续参考。

### 13.13 收敛 165 秒 PIN 死等与桌面端免切网配对引导

**遗留根因**：
1. §13.10 已证实小米/HyperOS 持久组建立依靠手机在「WLAN 直连」主动邀请连接（Invitation 流程），不需要 WPS PIN；但主程序仍残留 `pairing_console.rs` 的 `150s` PowerShell `InputBox` 注册以及 `165s` 的 `XIAOMI_MTA_FALLBACK_WS_TIMEOUT`，导致未配对设备首次发送时会弹无用输入框并空等近三分钟才回退 V1 热点。
2. `PairStatus` 此前只记录 `CustomPairing` 结果文本；在 Invitation 流程中 `CustomPairing` 可能返回 `Failed(19)`，真正代表持久组已就绪的信号是 `WiFiDirectDevice::FromIdAsync` 成功（`Accepted Wi-Fi Direct P2P peer connection`），导致配对引导无法自动判定成功。

**修复与改进**：
- 删除 `crates/zenshare-transport/src/pairing_console.rs` 及 `ZenShare.exe` 启动时的 `install_pairing_dialog_provider(150s)` 调用；`mta_windows.rs` 的 `XIAOMI_MTA_FALLBACK_WS_TIMEOUT` 收敛回 `18s`（单测守卫上限 `<= 20s`），已配对设备数秒内 REINVOKE，未配对设备约 18 秒即切入 V1 热点。
- `windows_wfd.rs` 将 `PairStatus` 升级为结构化 `PairEvent`（`PeerConnected` / `Paired` / `Note`），在 `open_and_record_wfd_device` 成功时立即写入 `PeerConnected`；新增共享辅助 `start_pairing_group_owner`（先调用 `cancel_xiaomi_prewarm(None)` 避免与发送预热抢 WFD 广播，再按 `P2pMacAutoGo` 启动并在 `Aborted` 瞬态下重试一次），供 `zenshare-cli pair` 与桌面端共用。
- `zenshare-desktop` 新增 `views/pairing_guide.rs`：设备页与设置页均可一键开启「免切网配对」引导卡片（120 秒窗口、`PairingStopGuard` 在关窗/发起发送时自动停播、`--mock` 下支持「模拟手机已连接」演示）；同步更新 `zh-CN.toml` / `en.toml` 中的热点提示文案。

### 13.14 收敛 P1 传输收尾微缺陷与 P2-A Google Nearby Share / Quick Share LAN 协议

**实测现象与需求**：
1. 2026-12-14 `HUMANMUSIC`（`192.168.10.3` ↔ `Mi 10S`）成功完成免切网 P2P 发送 `181,858,264 B`（`12.62s`、`status=19`、`7ms` 完成），但日志显示：`[HTTP-SENDER] task finished` 在关闭连接后延迟了 `5.35s`，且 Raw BLE Scanner 每条 `0x038F` 广播都以 `DEBUG` 输出刷屏。
2. 扩展跨品牌免装 App 兼容范围：将原预留的 `HuaweiShareStubAdapter` 槽位替换为 **Google Nearby Share / Quick Share**（Wi-Fi LAN 阶段），兼容 Pixel / 海外原生 Android 及 Windows/Android Quick Share。

**修复与实现（P1 + P2-A）**：
- **P1 收尾修复**：
  - `crates/zenshare-transport/src/http_sender.rs`：为每条 TLS/HTTP 工作协程注入 `watch::Sender<bool>` 关闭信号，在 `shutdown()` 与 `Drop` 时主动中断长驻 keep-alive 连接，消除 `5.35s` 收尾等待并新增单测 `dropping_sender_server_closes_event_channel_promptly`。
  - `crates/zenshare-transport/src/xiaomi_mishare_send.rs`：`0x038F` raw 扫描调试日志从 `debug!` 降级为 `trace!`。
- **P2-A Google Nearby Share / Quick Share（Wi-Fi LAN）**：
  - `zenshare-mta/src/nearby_share.rs`：纯 Sans-IO 协议层实现（`prost` 手写 wire struct，零 `protoc`）：mDNS 服务名与 TXT `n=` EndpointInfo 编解码、NIST P-256 坐标有符号二补码编解码、UKEY2 (P-256 + SHA-512) 密钥交换与 4 位配对验证码生成、HKDF-SHA256 + AES-256-CBC + HMAC-SHA256 `SecureMessage` 加解密及 `OfflineFrame` / `sharing.nearby.Frame` 分包封装；新增 `ProtocolKind::NearbyShare` 与 `OemBrand::Google`。
  - `zenshare-transport/src/nearby_share.rs`：基于 `mdns-sd` 实现 `_FC9F5ED42C8A._tcp.local.` mDNS 广播与发现（忽略本机 fullname 与本机 IPv4），并实现异步 TCP 收发状态机（`ConnectionRequest` / UKEY2 / `PairedKeyEncryption` / `PairedKeyResult` / `Introduction` / `KeepAlive` 保活与 512 KiB 流式分片传输，替换 `HuaweiShareStubAdapter` 注册为默认适配器）。
  - `zenshare-core` & `zenshare-desktop`：透传 `IncomingTransferPrompt.pin_code`、`ActiveTransfer.pin_code` 与 `BrandFamily::Google`，在接收弹窗、发送等待卡片与托盘气泡展示 4 位验证码，设备卡片展示 `Nearby` 徽标。

**验证**：
- `zenshare-mta` UKEY2 协商、4 位 PIN 与加解密单测通过；`zenshare-transport` 环回多文件（含 >512 KiB 大块与 0 字节空文件）及拒收单测验证双方 PIN 一致且无文件越界残留；全 workspace `fmt` / `test` / `clippy -D warnings` / `build` 通过。

### 13.15 修复 Nearby Share 同网段设备闪烁消失、多网卡自环过滤与 P2-B BLE `0xFE2C` 唤醒

**真机实测现象（`HUMANMUSIC` `192.168.10.3` ↔ `DESKTOP-38QH2UA` & Android 手机）**：
1. 发现列表出现局域网内已开启 Quick Share 的 PC（`DESKTOP-38QH2UA`，`nearby:46423839`），但十几秒后自动消失、偶发闪现后彻底不再出现。
2. 始终未发现同局域网内开启 Quick Share 的 Android 手机；`zenshare-cli scan --raw --secs 4` 可见本机环境中有 `0xFEF3`（Nearby BLE）广播，但未见手机主动广播 `_FC9F5ED42C8A._tcp.local.` mDNS。
3. 偶发将本机多网卡/虚拟交换机（`vEthernet 172.20.176.1`、Wi-Fi Direct 虚拟网卡）或同机另一地址误判为外部节点。

**根因**：
1. **缺少 mDNS 心跳重发**：`orchestrator.rs` 每 `15s`（`PEER_STALE_TIMEOUT`）清理未续命设备；而 `mdns-sd` 仅在首次解析或 TTL 刷新时触发一次 `ServiceResolved`，`NearbyShareAdapter` 未周期性刷新 `seen_at` 并重新推送 `LivePeer`，导致 `15s` 后被误判离线清除。
2. **多网卡自检不完整**：此前仅通过 `list_lan_ipv4s()` 过滤单个非自身 IPv4；当多宿主主机携带多个接口 IP（含 `172.20.x.x` / `169.254.x.x`）广告 mDNS 时，只要广告集合中有一个非 `list_lan_ipv4s()` 返回的 IP 就会穿透。改为全量枚举 `if_addrs::get_if_addrs()`，只要同一条 mDNS 服务包含任意回环或本机 IPv4，整条记录视为本机自发。
3. **Android Quick Share 需 BLE `0xFE2C` Fast Initiation 唤醒**：Android 默认仅在检测到附近发射 BLE `0xFE2C`（Fast Initiation）或处于接收界面短暂周期才开启 `_FC9F5ED42C8A._tcp.local.` mDNS 广播。

**修复与 P2-B 实现**：
- `crates/zenshare-mta/src/nearby_share.rs`：新增 `NEARBY_FAST_INIT_UUID16 (0xFE2C)`、`NEARBY_BLE_ADV_UUID16 (0xFEF3)` 与 `NEARBY_FAST_INIT_NOTIFY_V1` 常量。
- `crates/zenshare-transport/src/windows_ble_peripheral.rs`：新增 `start_nearby_fast_init_advertiser()`（通过 WinRT `GattServiceProvider` 发射 `0xFE2C` Wake Beacon，作用域随 discovery 生命周期自动停止）。
- `crates/zenshare-transport/src/nearby_share.rs` & `lib.rs`：
  - 新增 `if-addrs` 全网卡 IPv4 校验 helper `select_remote_ipv4` 及对应单测；增加发现/跳过/探活 `debug!/info!` 详细日志；
  - 在 `run_mdns_discovery_loop` 中缓存已验证 `active_peers`，每 `5s` 向 `orchestrator` 发送续命心跳，每 `45s` 轻量 TCP 复验可用性，同时启动 best-effort BLE `0xFE2C` 唤醒广播；
  - 将共享 `BleRadioBus` 注入 `NearbyShareAdapter`，在接收端监听到周边 `0xFE2C` / `0xFEF3` 广播时节流（15s）触发 `daemon.register(...)` 重发 mDNS 公告。

## 修复清单索引

| Commit | 主题 | 对应章节 |
|---|---|---|
| `aed4a5e` | 持久化逻辑设备身份与跨协议去重 | §1 |
| `bf73352` | 首次 P2P 配对接受空 PIN | §5 |
| `211997f` | 恢复完整 WPS config methods（回归修复） | §6 |
| `1bef4a0` | 修正 P2P Device MAC 选取 + 回退启动重试 | §7 |
| （本次） | 配对 kinds 移除 ProvidePin，转向 PBC | §8 |
| `ef2037a` | ProvidePin 改为 AcceptWithPin（空 PIN 仍失败） | §11 |
| （本次） | `zenshare-cli pair` 自绘 PIN 配对助手 | §12 |
| （本次） | 发送时控制台 PIN 提示 + 30s 回退窗口 | §13 |
| （本次） | 瞬态 BLE 失败先重试 MTA，避免提前切 V1 | §13.3 |
| （本次） | PIN 对话框 20s→150s，WSS 40s→165s，不再打断输入 | §13.4 |
| （本次） | 判定 ProvidePin 方向与 15 Pro 相反，改走手动配对 | §13.5 |
| （本次） | 手动配对不可行（手机发现不了 Windows），改试 DisplayPin | §13.6 |
| （本次） | DisplayPin 被拒(16)，改为串行化配对会话 | §13.7 |
| （本次） | 判定该机型不走标准 WPS PIN，配对路径穷尽 | §13.8 |
| （本次） | **突破**：手机主动邀请 + P2pMacAutoGo，持久组落盘 | §13.10 |
| （本次） | 「未识别设备」确认为 Windows BLE API 限制，已回滚 | §13.11 |
| `935798d` | HyperConnect 白盒分析与 GAP LocalName 实验结案 | §13.12 |
| （本次） | 移除 165s PIN 死等（收敛至 18s）+ 桌面端免切网配对引导 | §13.13 |
| `7827903` / 本次 | P1 HTTP 连接 Drop 停机与 `0x038F` 降噪 + P2-A Google Nearby Share / Quick Share LAN | §13.14 |
| 本次 | Nearby Share mDNS 心跳续命、全网卡自环过滤与 P2-B BLE `0xFE2C` Fast Initiation | §13.15 |
| （12-08 系列） | MTA 接收 status 帧 / 127 | §2 |
| （12-05 系列） | v2 平台限制结论 | §3 |
