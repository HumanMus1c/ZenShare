#!/usr/bin/env bash
# ---------------------------------------------------------------
# ZenShare Wi-Fi Direct 持久组 A/B 对照验证
#
# 目的：验证「手机侧是否存在 Wi-Fi Direct 持久组」决定
#       PC→手机 发送时是否会切热点。
#       Mi 10S 有持久组 -> 静默 REINVOKE，不切网；
#       Xiaomi 15 Pro 无持久组 -> 必须首次配对，失败即切热点。
#
# 用法：
#   ./verify_p2p_persistent.sh wait [secs]   等待 USB 新设备接入（默认 120s）
#   ./verify_p2p_persistent.sh snapshot      打印对照表
#   ./verify_p2p_persistent.sh save <tag>    保存快照到 dist/p2p-checks/<tag>.txt
#   ./verify_p2p_persistent.sh watch [secs]  监控主网 SSID 变化（默认 90s）
#   ./verify_p2p_persistent.sh all           等待 -> 快照 -> 监控
#
# 依赖：本机能 ssh 到 HUMANMUSIC(192.168.10.2)，远端 adb 在 PATH 中。
# ---------------------------------------------------------------
set -uo pipefail

HOST="Hum00n@192.168.10.2"
KEY="$HOME/.ssh/autoclaim_remote_ed25519"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -i "$KEY")
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/dist/p2p-checks"

# 远端 adb（cmd shell）
radb() {
  ssh "${SSH_OPTS[@]}" "$HOST" "adb $*" 2>/dev/null
}

device_serials() {
  radb devices | tr -d '\r' | awk 'NR>1 && $2=="device"{print $1}'
}

# 所有可见条目（含 unauthorized / offline），用于诊断“插上了但没授权”
device_states() {
  radb devices | tr -d '\r' | awk 'NR>1 && NF>1{print $1"="$2}'
}

model_of() {
  radb -s "$1" shell getprop ro.product.model 2>/dev/null | tr -d '\r' | tr -d ' ' | head -1
}

android_of() {
  radb -s "$1" shell getprop ro.build.version.release 2>/dev/null | tr -d '\r' | tr -d ' ' | head -1
}

# 持久组：mGroups network / numPersistentGroup
persistent_of() {
  local raw
  raw=$(radb -s "$1" shell dumpsys wifip2p 2>/dev/null | tr -d '\r')
  local groups num
  groups=$(printf '%s\n' "$raw" | grep -E 'mGroups network:' | sed 's/.*mGroups network: *//' | paste -sd ',' -)
  num=$(printf '%s\n' "$raw" | grep -oE 'numPersistentGroup=[0-9]+' | head -1 | cut -d= -f2)
  if [ -z "$groups" ]; then
    printf '<none>|%s' "${num:-0}"
  else
    printf '%s|%s' "$groups" "${num:-?}"
  fi
}

# 当前主网：优先 cmd wifi status 的 WifiInfo 行
wifi_of() {
  local raw
  raw=$(radb -s "$1" shell cmd wifi status 2>/dev/null | tr -d '\r')
  if ! printf '%s' "$raw" | grep -qi 'WifiInfo:'; then
    raw=$(radb -s "$1" shell dumpsys wifi 2>/dev/null | tr -d '\r' | grep -i 'mWifiInfo' | head -1)
  fi
  local line
  line=$(printf '%s\n' "$raw" | grep -i 'WifiInfo:' | head -1)
  if [ -z "$line" ]; then
    printf '<unknown>'
    return
  fi
  local ssid freq
  ssid=$(printf '%s' "$line" | grep -oE 'SSID: ?"?[^",]*"?' | head -1 | sed -E 's/SSID: ?"?//; s/"$//')
  freq=$(printf '%s' "$line" | grep -oE 'Frequency: ?[0-9]+' | head -1 | grep -oE '[0-9]+')
  if [ -n "${freq:-}" ]; then
    printf '%s (%sMHz)' "${ssid:-?}" "$freq"
  else
    printf '%s' "${ssid:-?}"
  fi
}

print_row() {
  printf '%-12s %-16s %-7s %-30s %-24s %s\n' "$1" "$2" "$3" "$4" "$5" "$6"
}

snapshot() {
  local serials
  serials=$(device_serials)
  if [ -z "$serials" ]; then
    echo "[!] 没有已授权的 adb 设备（请确认 USB 调试已开启并点过「允许」）"
    return 1
  fi

  echo "=== ZenShare Wi-Fi Direct 持久组对照 ==="
  echo "时间: $(date '+%Y-%m-%d %H:%M:%S')"
  print_row "Serial" "Model" "Android" "持久组(SSID|数量)" "主网 Wi-Fi" "判定"
  echo "-----------------------------------------------------------------------------------------------"
  local s model android pg num groups verdict
  for s in $serials; do
    model=$(model_of "$s")
    android=$(android_of "$s")
    pg=$(persistent_of "$s")
    groups=${pg%|*}
    num=${pg#*|}
    if [ "$groups" = "<none>" ] || [ "${num:-0}" = "0" ]; then
      verdict="无持久组 → 需首次配对（可能切网）"
    else
      verdict="有持久组 → 可静默 REINVOKE（不切网）"
    fi
    print_row "$s" "${model:-?}" "${android:-?}" "${groups}|${num}" "$(wifi_of "$s")" "$verdict"
  done
  echo "-----------------------------------------------------------------------------------------------"
  echo "提示：判断依据是手机侧 mGroups network / numPersistentGroup。"
  echo "      Mi 10S 预期有 DIRECT-WIHUMANMUSICmsGI；15 Pro 首次应为 <none>。"
}

save_snapshot() {
  local tag="${1:-snapshot}"
  mkdir -p "$OUT_DIR"
  local f="$OUT_DIR/${tag}.txt"
  snapshot | tee "$f"
  echo "[saved] $f"
}

wait_for_device() {
  local limit="${1:-120}" start elapsed base new states pending_notice
  start=$(date +%s)
  base=$(device_serials | sort)
  pending_notice=0
  echo "[...] 等待新设备接入（当前已授权: $(echo $base | tr '\n' ' ')，最长 ${limit}s）"
  echo "      请把小米 15 Pro 插上 USB；手机若弹「允许 USB 调试」，务必点允许。"
  while :; do
    states=$(device_states | tr '\n' ' ')
    new=$(device_serials | sort)
    # 插上了但未授权：明确提示，而不是静默等超时
    if printf '%s' "$states" | grep -q 'unauthorized'; then
      if [ "$pending_notice" -eq 0 ]; then
        echo "[!] 检测到未授权设备: $states"
        echo "    请在手机屏幕上点「允许」/「始终允许」，然后脚本会自动继续。"
        pending_notice=1
      fi
    elif [ "$new" != "$base" ]; then
      echo "[+] 检测到新设备: $(echo $new | tr '\n' ' ')"
      sleep 2
      snapshot
      return 0
    fi
    elapsed=$(( $(date +%s) - start ))
    if [ "$elapsed" -ge "$limit" ]; then
      echo "[!] 超时，未检测到新设备。当前 adb 可见: ${states:-<空>}"
      echo "    排查：USB 线是否为数据线、手机开发者选项/USB 调试是否开启、"
      echo "          授权弹窗是否点了允许；必要时执行 adb kill-server 后重插。"
      return 1
    fi
    sleep 3
  done
}

# 实时监控持久组数量：0 -> 1 时打印 PAIRED，并抓当时的配对结果
monitor_persistent() {
  local limit="${1:-180}" serials s last num elapsed start
  serials=$(device_serials)
  if [ -z "$serials" ]; then echo "[!] 无设备"; return 1; fi
  start=$(date +%s)
  declare -A last
  for s in $serials; do
    last[$s]=$(persistent_of "$s")
    printf '[base] %-12s 持久组=%s\n' "$s" "${last[$s]}"
  done
  echo "=== 监控持久组变化（${limit}s）==="
  echo "现在去 ZenShare 里对 15 Pro 发一次文件；若手机弹出配对/PIN，请配合完成。"
  while :; do
    elapsed=$(( $(date +%s) - start ))
    [ "$elapsed" -ge "$limit" ] && break
    for s in $serials; do
      num=$(persistent_of "$s")
      if [ "$num" != "${last[$s]}" ]; then
        printf '[CHANGED %3ss] %-12s %s  ->  %s\n' "$elapsed" "$s" "${last[$s]}" "$num"
        case "$num" in
          *"|0"|"<none>|0") ;;
          *) echo "[+] 持久组已建立！此后再发送应走静默 REINVOKE（不切主网）。" ;;
        esac
        last[$s]="$num"
      fi
    done
    sleep 3
  done
  echo "=== 监控结束 ==="
  snapshot
}

watch_main_wifi() {
  local limit="${1:-90}" start elapsed serials s start_ssid cur changed
  serials=$(device_serials)
  if [ -z "$serials" ]; then echo "[!] 无设备"; return 1; fi
  start=$(date +%s)
  echo "=== 监控主网切换（${limit}s）==="
  echo "现在请发起一次 PC→手机 传输。"
  declare -A before
  for s in $serials; do
    before[$s]=$(wifi_of "$s")
    printf '[base] %-12s %s\n' "$s" "${before[$s]}"
  done
  while :; do
    elapsed=$(( $(date +%s) - start ))
    [ "$elapsed" -ge "$limit" ] && break
    for s in $serials; do
      cur=$(wifi_of "$s")
      if [ "$cur" != "${before[$s]}" ]; then
        printf '[CHANGED %3ss] %-12s %s  ->  %s\n' "$elapsed" "$s" "${before[$s]}" "$cur"
        before[$s]="$cur"
      fi
    done
    sleep 2
  done
  echo "=== 监控结束：上方出现 CHANGED 行即表示主网被切换 ==="
}

case "${1:-snapshot}" in
  wait)    wait_for_device "${2:-120}" ;;
  snapshot) snapshot ;;
  save)    save_snapshot "${2:-snapshot}" ;;
  watch)   watch_main_wifi "${2:-90}" ;;
  monitor) monitor_persistent "${2:-180}" ;;
  all)     wait_for_device "${2:-120}" && save_snapshot "after-plug" && watch_main_wifi "${3:-90}" ;;
  *)       echo "用法: $0 {wait [secs]|snapshot|save <tag>|watch [secs]|monitor [secs]|all}"; exit 2 ;;
esac
