#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$REPO_ROOT/output/macos"
AGP_HOME="${ANTIGRAVITY_PROXY_HOME:-$HOME/.antigravity-proxy}"

CONFIG_PATH="${ANTIGRAVITY_PROXY_CONFIG:-}"
if [[ -z "$CONFIG_PATH" ]]; then
  for c in \
    "$AGP_HOME/config.json" \
    "$HOME/.config/antigravity-proxy/config.json" \
    "$HOME/Library/Application Support/antigravity-proxy/config.json" \
    "$OUT_DIR/config.json"; do
    if [[ -f "$c" ]]; then
      CONFIG_PATH="$c"
      break
    fi
  done
fi

MACHO_INJECT=""
for cand in "$AGP_HOME/macho-inject" "$OUT_DIR/macho-inject"; do
  if [[ -x "$cand" ]]; then
    MACHO_INJECT="$cand"
    break
  fi
done

echo "=== Antigravity-Proxy macOS Doctor ==="
echo "[1/5] 检查运行目录与编译产物 ($AGP_HOME)..."
for f in libantigravity_proxy.dylib agy-acp-proxy macho-inject; do
  if [[ -f "$AGP_HOME/$f" ]]; then
    echo "  [OK] $AGP_HOME/$f ($(file -b "$AGP_HOME/$f" | tr '\n' ' '))"
  elif [[ -f "$OUT_DIR/$f" ]]; then
    echo "  [BUILT] $OUT_DIR/$f (尚未部署到 $AGP_HOME)"
  else
    echo "  [MISS] $f (运行 scripts/macos/build.sh 编译)"
  fi
done

echo "[2/5] 检查配置文件..."
if [[ -n "$CONFIG_PATH" && -f "$CONFIG_PATH" ]]; then
  echo "  [OK] 使用配置: $CONFIG_PATH"
else
  echo "  [WARN] 未找到 config.json (预期位置: $AGP_HOME/config.json)"
fi

echo "[3/5] 探测上游代理连通性与协议..."
if [[ -n "$CONFIG_PATH" && -f "$CONFIG_PATH" ]]; then
  python3 - "$CONFIG_PATH" <<'PY'
import json, socket, sys
cfg_path = sys.argv[1]
try:
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
except Exception as e:
    print(f"  [ERR] JSON 解析失败: {e}")
    sys.exit(0)

proxy = cfg.get("proxy", {})
host = proxy.get("host", "127.0.0.1")
port = int(proxy.get("port", 7890))
ptype = str(proxy.get("type", "socks5")).lower()
print(f"  配置代理: {ptype}://{host}:{port}")
if port <= 0:
    print("  [INFO] proxy.port=0 (已禁用代理，全部直连)")
    sys.exit(0)

try:
    with socket.create_connection((host, port), timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(b"\x05\x01\x00")
        try:
            resp = s.recv(16)
        except socket.timeout:
            resp = b""
        if len(resp) >= 2 and resp[0] == 5:
            detected = "socks5"
        elif resp.startswith(b"HTTP/"):
            detected = "http"
        else:
            detected = "tcp-open(unknown/http-waiting)"
        print(f"  [OK] TCP 端口可达, 协议特征={detected}")
        if ptype == "socks5" and detected == "http":
            print("  [WARN] 配置为 socks5 但端口返回 HTTP 响应，请检查 proxy.type")
except Exception as e:
    print(f"  [WARN] 无法连接 {host}:{port} ({e}) - 请确认代理软件已启动")
PY
fi

echo "[4/5] 检查已安装 Antigravity 原地补丁与签名状态..."
FOUND_APP=0
for app in \
  "/Applications/Antigravity IDE.app" \
  "$HOME/Applications/Antigravity IDE.app" \
  "/Applications/Antigravity.app" \
  "$HOME/Applications/Antigravity.app"; do
  if [[ -d "$app" ]]; then
    FOUND_APP=1
    exec_name="$(plutil -extract CFBundleExecutable raw "$app/Contents/Info.plist" 2>/dev/null || echo Antigravity)"
    carrier="$app/Contents/MacOS/$exec_name"
    efw="$app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
    if [[ -e "$efw" ]]; then
      carrier="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$efw")"
    fi
    injected="未知(缺少 macho-inject)"
    if [[ -n "$MACHO_INJECT" && -f "$carrier" ]]; then
      if "$MACHO_INJECT" --check "$carrier" >/dev/null 2>&1; then
        injected="已注入(LC_LOAD_WEAK_DYLIB)"
      else
        injected="未打补丁"
      fi
    fi
    has_dyld="否"
    if codesign -d --entitlements - "$app" 2>/dev/null | grep -q "allow-dyld-environment-variables"; then
      has_dyld="是"
    fi
    echo "  $app -> $injected, allow-dyld=$has_dyld, carrier=$(basename "$carrier")"
  fi
done
if [[ "$FOUND_APP" -eq 0 ]]; then
  echo "  [WARN] 未检测到已安装的 Antigravity.app / Antigravity IDE.app"
fi

if [[ -f "$HOME/.gemini/bin/agy" ]]; then
  agy_dyld="否"
  if codesign -d --entitlements - "$HOME/.gemini/bin/agy" 2>/dev/null | grep -q "allow-dyld-environment-variables"; then
    agy_dyld="是"
  fi
  echo "  $HOME/.gemini/bin/agy -> allow-dyld=$agy_dyld"
fi

echo "[5/5] 检查最近日志..."
LOG_DIR="${ANTIGRAVITY_PROXY_LOG_DIR:-$AGP_HOME/logs}"
if [[ ! -d "$LOG_DIR" && -d "$HOME/Library/Logs/antigravity-proxy" ]]; then
  LOG_DIR="$HOME/Library/Logs/antigravity-proxy"
fi
if [[ -d "$LOG_DIR" ]]; then
  latest_log="$(ls -t "$LOG_DIR"/proxy-*.log 2>/dev/null | head -n 1 || true)"
  if [[ -n "$latest_log" ]]; then
    echo "  最新日志: $latest_log"
    tail -n 10 "$latest_log" | sed 's/^/    /'
  else
    echo "  暂无 proxy-*.log ($LOG_DIR)"
  fi
else
  echo "  日志目录尚未创建 ($LOG_DIR)"
fi
