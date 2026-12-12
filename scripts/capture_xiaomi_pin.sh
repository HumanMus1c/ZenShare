#!/usr/bin/env bash
# ---------------------------------------------------------------
# Auto-capture the WPS PIN shown on Xiaomi 15 Pro during ZenShare pairing.
#
# Polls the phone UI over adb (via HUMANMUSIC SSH), extracts an 8-digit PIN
# from the paired-request dialog, and writes it to ZenShare's PIN injection
# file so the pairing callback gets it within the phone's ~10s WPS window.
#
# Usage:
#   ./scripts/capture_xiaomi_pin.sh [secs]   # default 90s
# ---------------------------------------------------------------
set -uo pipefail

HOST="Hum00n@192.168.10.3"
KEY="$HOME/.ssh/autoclaim_remote_ed25519"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -i "$KEY")
REMOTE_DIR='C:\Users\SilverT1ger\.local\state\zenshare'
REMOTE_PIN="$REMOTE_DIR\\wfd-pin.txt"
MODEL="2410DPN6CC"
LIMIT="${1:-90}"

radb() {
  ssh "${SSH_OPTS[@]}" "$HOST" "adb $*" 2>/dev/null
}

find_serial() {
  local serials serial model
  serials=$(radb devices | tr -d '\r' | awk 'NR>1 && $2=="device"{print $1}')
  for serial in $serials; do
    model=$(radb -s "$serial" shell getprop ro.product.model 2>/dev/null | tr -d '\r ' | head -1)
    if [ "$model" = "$MODEL" ]; then
      printf '%s\n' "$serial"
      return 0
    fi
  done
  return 1
}

write_pin() {
  local pin="$1"
  ssh "${SSH_OPTS[@]}" "$HOST" \
    "if not exist \"$REMOTE_DIR\" mkdir \"$REMOTE_DIR\" & echo $pin > \"$REMOTE_PIN\"" \
    >/dev/null 2>&1
}

serial=$(find_serial)
if [ -z "$serial" ]; then
  echo "[!] 未找到 $MODEL（请 USB 连接 15 Pro 并点允许 USB 调试）" >&2
  exit 1
fi
echo "[+] 使用设备: $serial"

# Clear any stale injection file before starting.
ssh "${SSH_OPTS[@]}" "$HOST" \
  "if exist \"$REMOTE_PIN\" del /q \"$REMOTE_PIN\"" >/dev/null 2>&1

start=$(date +%s)
last=''
last_hint=''
while :; do
  elapsed=$(( $(date +%s) - start ))
  if [ "$elapsed" -ge "$LIMIT" ]; then
    echo "[!] ${LIMIT}s 内未抓到 PIN" >&2
    exit 1
  fi

  radb -s "$serial" shell uiautomator dump /sdcard/window.xml >/dev/null 2>&1
  xml=$(radb -s "$serial" shell cat /sdcard/window.xml 2>/dev/null | tr -d '\r')

  # Prefer an 8-digit token, fall back to 4-7 digits (WPS PINs may be shortened).
  pin=$(printf '%s\n' "$xml" \
    | grep -oE '(text|content-desc)="[0-9]{8}"' \
    | head -1 \
    | grep -oE '[0-9]{8}' || true)
  if [ -z "$pin" ]; then
    pin=$(printf '%s\n' "$xml" \
      | grep -oE '(text|content-desc)="[0-9]{4,7}"' \
      | head -1 \
      | grep -oE '[0-9]{4,7}' || true)
  fi

  if [ -n "$pin" ] && [ "$pin" != "$last" ]; then
    last="$pin"
    write_pin "$pin"
    printf '[+] PIN 已注入 ZenShare（%s，%ss）\n' "****${pin: -4}" "$elapsed"
    sleep 1
  elif [ -z "$pin" ]; then
    # No digits yet: dump what the dialog actually says so the direction is known.
    # "请输入 PIN" means the phone is WAITING for a PC-generated PIN (DisplayPin),
    # in which case no amount of typing on the PC can ever complete this pairing.
    hint=$(printf '%s\n' "$xml" | grep -oE '(text|content-desc)="[^"]{0,40}(PIN|pin|配对|验证码)[^"]{0,40}"' | head -3 || true)
    if [ -n "$hint" ] && [ "$hint" != "$last_hint" ]; then
      last_hint="$hint"
      printf '[i] 手机界面提示（无数字）: %s\n' "$(printf '%s' "$hint" | tr '\n' '|')"
    fi
  fi
  sleep 0.2
done
