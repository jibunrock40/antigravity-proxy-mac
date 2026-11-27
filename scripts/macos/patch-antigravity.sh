#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$REPO_ROOT/output/macos"
AGP_HOME="${ANTIGRAVITY_PROXY_HOME:-$HOME/.antigravity-proxy}"

TARGET_APPS=()
CLI_TARGET=""
PROXY_HOST=""
PROXY_PORT=""
PROXY_TYPE=""
DRY_RUN=0
UNINSTALL=0
FORCE=0

usage() {
  cat <<EOF
用法: $0 [选项]
  说明: 原地为已安装的 Antigravity / Antigravity IDE / CLI 注入代理，不额外创建独立 .app。
        运行时文件（libantigravity_proxy.dylib、config.json、logs、备份）统一存放在:
        $AGP_HOME

选项:
  --app <path.app>       指定目标 .app 路径（可多次传入；省略时自动检测已安装的 Antigravity）
  --cli <binary>         单独为 CLI 二进制 (如 ~/.gemini/bin/agy 或 agy_acp_server) 追加 dyld 权限并重签
  --proxy-host <host>    更新 $AGP_HOME/config.json 中的 proxy.host
  --proxy-port <port>    更新 $AGP_HOME/config.json 中的 proxy.port
  --proxy-type <type>    更新 $AGP_HOME/config.json 中的 proxy.type (socks5/http)
  --force                跳过目标进程正在运行的检查
  --dry-run              仅检查将要修改的载体、Mach-O 头剩余空间与签名状态，不写盘
  --uninstall            还原或移除原地注入的 LC_LOAD_WEAK_DYLIB（保留 config.json）
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --app) TARGET_APPS+=("$2"); shift 2 ;;
    --cli) CLI_TARGET="$2"; shift 2 ;;
    --proxy-host) PROXY_HOST="$2"; shift 2 ;;
    --proxy-port) PROXY_PORT="$2"; shift 2 ;;
    --proxy-type) PROXY_TYPE="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

USER_CONFIG_PATH="$AGP_HOME/config.json"
LEGACY_CONFIG_PATH="$HOME/.config/antigravity-proxy/config.json"
DYLIB_DEST="$AGP_HOME/libantigravity_proxy.dylib"
ACP_DEST="$AGP_HOME/agy-acp-proxy"
INJECT_DEST="$AGP_HOME/macho-inject"

realpath_py() {
  python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

resolve_macho_inject() {
  if [[ -x "$OUT_DIR/macho-inject" ]]; then
    echo "$OUT_DIR/macho-inject"
    return
  fi
  if [[ -x "$INJECT_DEST" ]]; then
    echo "$INJECT_DEST"
    return
  fi
  echo ""
}

ensure_artifacts() {
  if [[ ! -f "$OUT_DIR/libantigravity_proxy.dylib" || ! -x "$OUT_DIR/macho-inject" ]]; then
    if [[ -f "$DYLIB_DEST" && -x "$INJECT_DEST" ]]; then
      return
    fi
    echo "[patch] 未检测到编译产物，正在自动调用 build.sh..."
    "$SCRIPT_DIR/build.sh"
  fi
}

deploy_home_runtime() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] 运行目录: $AGP_HOME"
    echo "[dry-run] 配置文件: $USER_CONFIG_PATH"
    return
  fi
  mkdir -p "$AGP_HOME" "$AGP_HOME/logs" "$AGP_HOME/backups"

  # 若用户此前在 ~/.config/antigravity-proxy/config.json 留有配置且 ~/.antigravity-proxy/config.json 尚不存在，则迁移一份
  if [[ ! -f "$USER_CONFIG_PATH" ]]; then
    if [[ -f "$LEGACY_CONFIG_PATH" ]]; then
      cp "$LEGACY_CONFIG_PATH" "$USER_CONFIG_PATH"
      echo "[patch] 已从旧位置迁移配置到: $USER_CONFIG_PATH"
    elif [[ -f "$SCRIPT_DIR/config.macos.example.json" ]]; then
      cp "$SCRIPT_DIR/config.macos.example.json" "$USER_CONFIG_PATH"
      echo "[patch] 已生成默认配置: $USER_CONFIG_PATH"
    elif [[ -f "$OUT_DIR/config.macos.example.json" ]]; then
      cp "$OUT_DIR/config.macos.example.json" "$USER_CONFIG_PATH"
      echo "[patch] 已生成默认配置: $USER_CONFIG_PATH"
    fi
  fi

  if [[ -n "$PROXY_HOST" || -n "$PROXY_PORT" || -n "$PROXY_TYPE" ]]; then
    python3 - "$USER_CONFIG_PATH" "$PROXY_HOST" "$PROXY_PORT" "$PROXY_TYPE" <<'PY'
import json, sys
path, host, port, ptype = sys.argv[1:5]
with open(path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
cfg.setdefault("proxy", {})
if host:
    cfg["proxy"]["host"] = host
if port:
    cfg["proxy"]["port"] = int(port)
if ptype:
    cfg["proxy"]["type"] = ptype
with open(path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
    echo "[patch] 已更新代理配置: $USER_CONFIG_PATH"
  fi

  if [[ -f "$OUT_DIR/libantigravity_proxy.dylib" ]]; then
    cp "$OUT_DIR/libantigravity_proxy.dylib" "$DYLIB_DEST"
  fi
  if [[ -f "$OUT_DIR/agy-acp-proxy" ]]; then
    cp "$OUT_DIR/agy-acp-proxy" "$ACP_DEST"
    chmod +x "$ACP_DEST"
  fi
  if [[ -f "$OUT_DIR/macho-inject" ]]; then
    cp "$OUT_DIR/macho-inject" "$INJECT_DEST"
    chmod +x "$INJECT_DEST"
  fi
  cp "$SCRIPT_DIR/patch-antigravity.sh" "$AGP_HOME/patch-antigravity.sh" 2>/dev/null || true
  cp "$SCRIPT_DIR/doctor.sh" "$AGP_HOME/doctor.sh" 2>/dev/null || true
  chmod +x "$AGP_HOME/patch-antigravity.sh" "$AGP_HOME/doctor.sh" 2>/dev/null || true
  codesign --force --sign - "$DYLIB_DEST" >/dev/null
}

resign_with_dyld_entitlements() {
  local target_bin="$1"
  local tmp_ent
  tmp_ent="$(mktemp /tmp/agp_ent_XXXXXX.plist)"
  python3 - "$target_bin" "$tmp_ent" <<'PY'
import plistlib, subprocess, sys
target, out_path = sys.argv[1], sys.argv[2]
data = {}
p = subprocess.run(["codesign", "-d", "--entitlements", "-", "--xml", target],
                   capture_output=True)
if p.returncode == 0 and p.stdout.strip():
    try:
        loaded = plistlib.loads(p.stdout)
        if isinstance(loaded, dict):
            data = loaded
    except Exception:
        pass
data["com.apple.security.cs.allow-dyld-environment-variables"] = True
data["com.apple.security.cs.disable-library-validation"] = True
with open(out_path, "wb") as f:
    plistlib.dump(data, f)
PY
  codesign --force --sign - --options runtime --entitlements "$tmp_ent" "$target_bin" >/dev/null
  rm -f "$tmp_ent"
}

check_app_not_running() {
  local app="$1"
  if [[ "$FORCE" -eq 1 || "$DRY_RUN" -eq 1 ]]; then
    return 0
  fi
  local running_pids
  running_pids="$(python3 - "$app" <<'PY'
import os, subprocess, sys
app_real = os.path.realpath(sys.argv[1])
prefix = app_real.rstrip("/") + "/Contents/"
my_pid = os.getpid()
my_ppid = os.getppid()
out = []
p = subprocess.run(["ps", "-ax", "-o", "pid=,command="], capture_output=True, text=True)
for line in p.stdout.splitlines():
    line = line.strip()
    if not line:
        continue
    parts = line.split(None, 1)
    if len(parts) < 2:
        continue
    try:
        pid = int(parts[0])
    except ValueError:
        continue
    if pid in (my_pid, my_ppid):
        continue
    cmd = parts[1]
    exe = cmd.split()[0]
    if cmd.startswith(prefix) or exe.startswith(prefix):
        out.append(str(pid))
print(" ".join(out))
PY
)"
  if [[ -n "$running_pids" ]]; then
    echo "错误: 检测到目标应用正在运行 ($app, PID: $running_pids)。" >&2
    echo "请先完全退出 Antigravity (Cmd+Q) 后再执行原地补丁，或使用 --force 强制继续。" >&2
    exit 1
  fi
}

discover_default_apps() {
  local candidates=(
    "/Applications/Antigravity IDE.app"
    "$HOME/Applications/Antigravity IDE.app"
    "/Applications/Antigravity.app"
    "$HOME/Applications/Antigravity.app"
  )
  local found=()
  for c in "${candidates[@]}"; do
    if [[ -d "$c" ]]; then
      found+=("$c")
    fi
  done
  printf '%s\n' "${found[@]}"
}

resolve_carrier_for_app() {
  local app="$1"
  local exec_name
  exec_name="$(plutil -extract CFBundleExecutable raw "$app/Contents/Info.plist")"
  local main_bin="$app/Contents/MacOS/$exec_name"
  local efw="$app/Contents/Frameworks/Electron Framework.framework/Electron Framework"
  if [[ -e "$efw" ]]; then
    local efw_real
    efw_real="$(realpath_py "$efw")"
    if [[ -f "$efw_real" ]] && file "$efw_real" | grep -q "Mach-O"; then
      echo "electron|$efw_real|$main_bin"
      return
    fi
  fi
  echo "main|$main_bin|$main_bin"
}

backup_dir_for_app() {
  local app="$1"
  local bid ver safe
  bid="$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist" 2>/dev/null || basename "$app")"
  ver="$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist" 2>/dev/null || echo unknown)"
  safe="$(printf '%s-%s' "$bid" "$ver" | tr -c 'A-Za-z0-9._-' '_')"
  echo "$AGP_HOME/backups/$safe"
}

resign_app_tree() {
  local app="$1"
  local main_bin="$2"
  local carrier_kind="$3"
  local carrier_path="$4"

  xattr -cr "$app" 2>/dev/null || true

  if [[ "$carrier_kind" == "electron" ]]; then
    local efw_dir="$app/Contents/Frameworks/Electron Framework.framework"
    local efw_ver="$efw_dir/Versions/A"
    if [[ -d "$efw_ver/Helpers" ]]; then
      while IFS= read -r -d '' hf; do
        if file "$hf" | grep -q "Mach-O"; then
          resign_with_dyld_entitlements "$hf"
        fi
      done < <(find "$efw_ver/Helpers" -maxdepth 2 -type f -print0)
    fi
    codesign --force --sign - "$carrier_path" >/dev/null
    codesign --force --sign - "$efw_dir" >/dev/null
  fi

  # 重签 Contents/Resources/bin/* (language_server, agy-desktop-*)
  if [[ -d "$app/Contents/Resources/bin" ]]; then
    while IFS= read -r -d '' f; do
      if file "$f" | grep -q "Mach-O"; then
        resign_with_dyld_entitlements "$f"
      fi
    done < <(find "$app/Contents/Resources/bin" -maxdepth 2 -type f -print0)
  fi

  # 重签 Contents/Frameworks/*.app (Antigravity Helper 等)
  if [[ -d "$app/Contents/Frameworks" ]]; then
    while IFS= read -r -d '' helper_app; do
      local helper_exec
      helper_exec="$(plutil -extract CFBundleExecutable raw "$helper_app/Contents/Info.plist" 2>/dev/null || true)"
      if [[ -n "$helper_exec" && -f "$helper_app/Contents/MacOS/$helper_exec" ]]; then
        resign_with_dyld_entitlements "$helper_app/Contents/MacOS/$helper_exec"
      fi
      resign_with_dyld_entitlements "$helper_app"
    done < <(find "$app/Contents/Frameworks" -maxdepth 1 -name "*.app" -type d -print0)
  fi

  # 重签主程序与顶层 .app
  resign_with_dyld_entitlements "$main_bin"
  resign_with_dyld_entitlements "$app"
}

if [[ -n "$CLI_TARGET" ]]; then
  if [[ ! -f "$CLI_TARGET" ]]; then
    echo "错误: CLI 文件不存在: $CLI_TARGET" >&2
    exit 1
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] 将对 CLI 二进制追加 dyld 权限并 ad-hoc 重签: $CLI_TARGET"
    codesign -dvvv --entitlements - "$CLI_TARGET" 2>&1 | head -n 20 || true
    exit 0
  fi
  ensure_artifacts
  deploy_home_runtime
  resign_with_dyld_entitlements "$CLI_TARGET"
  codesign --verify --strict "$CLI_TARGET"
  echo "[patch] CLI 重签并校验完成: $CLI_TARGET"
  echo "[patch] 可使用: $ACP_DEST \"$CLI_TARGET\" [参数...]"
  exit 0
fi

if [[ ${#TARGET_APPS[@]} -eq 0 ]]; then
  while IFS= read -r line; do
    [[ -n "$line" ]] && TARGET_APPS+=("$line")
  done < <(discover_default_apps)
fi

if [[ ${#TARGET_APPS[@]} -eq 0 ]]; then
  echo "错误: 未自动检测到 Antigravity.app 或 Antigravity IDE.app，请使用 --app <path.app> 指定路径。" >&2
  exit 1
fi

for app in "${TARGET_APPS[@]}"; do
  if [[ ! -d "$app" ]]; then
    echo "错误: 目标应用不存在: $app" >&2
    exit 1
  fi
done

if [[ "$UNINSTALL" -eq 1 ]]; then
  ensure_artifacts || true
  MACHO_INJECT="$(resolve_macho_inject)"
  for app in "${TARGET_APPS[@]}"; do
    check_app_not_running "$app"
    IFS='|' read -r carrier_kind carrier_path main_bin <<<"$(resolve_carrier_for_app "$app")"
    bdir="$(backup_dir_for_app "$app")"
    bfile="$bdir/$(basename "$carrier_path")"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] 将卸载原地注入: $app"
      echo "  载体: $carrier_path ($carrier_kind)"
      echo "  备份: $bfile ($([[ -f "$bfile" ]] && echo '存在' || echo '无，将通过 macho-inject --remove 清理'))"
      continue
    fi
    if [[ -f "$bfile" ]]; then
      cp -f "$bfile" "$carrier_path"
      chmod +x "$carrier_path"
      echo "[uninstall] 已从备份恢复载体: $carrier_path"
    fi
    if [[ -n "$MACHO_INJECT" && -f "$carrier_path" ]]; then
      "$MACHO_INJECT" --remove "$carrier_path" >/dev/null || true
    fi
    # 也清理历史 .real 引导模式残留（若有）
    if [[ -f "$main_bin.real" ]]; then
      mv -f "$main_bin.real" "$main_bin"
      rm -f "$(dirname "$main_bin")/libantigravity_proxy.dylib"
    fi
    if [[ "$carrier_kind" == "electron" ]]; then
      codesign --force --sign - "$carrier_path" >/dev/null
      codesign --force --sign - "$app/Contents/Frameworks/Electron Framework.framework" >/dev/null
    fi
    codesign --force --sign - --deep "$app" >/dev/null
    codesign --verify --deep --strict "$app"
    echo "[uninstall] 已移除原地补丁并校验签名通过: $app (用户配置 $USER_CONFIG_PATH 已保留)"
  done
  exit 0
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  MACHO_INJECT="$(resolve_macho_inject)"
  deploy_home_runtime
  for app in "${TARGET_APPS[@]}"; do
    IFS='|' read -r carrier_kind carrier_path main_bin <<<"$(resolve_carrier_for_app "$app")"
    echo "[dry-run] 目标应用: $app"
    echo "[dry-run] 注入方式: 原地 Mach-O LC_LOAD_WEAK_DYLIB (无独立 .app)"
    echo "[dry-run] 注入载体 ($carrier_kind): $carrier_path"
    echo "[dry-run] 注入 dylib: $DYLIB_DEST"
    if [[ -n "$MACHO_INJECT" ]]; then
      "$MACHO_INJECT" --check "$carrier_path" || true
    else
      echo "[dry-run] macho-inject 尚未编译，将在实际执行时编译检查"
    fi
    codesign -dvvv --entitlements - "$app" 2>&1 | head -n 20 || true
  done
  exit 0
fi

ensure_artifacts
deploy_home_runtime
MACHO_INJECT="$(resolve_macho_inject)"
if [[ -z "$MACHO_INJECT" ]]; then
  echo "错误: 未找到 macho-inject" >&2
  exit 1
fi

for app in "${TARGET_APPS[@]}"; do
  check_app_not_running "$app"
  IFS='|' read -r carrier_kind carrier_path main_bin <<<"$(resolve_carrier_for_app "$app")"
  bdir="$(backup_dir_for_app "$app")"
  bfile="$bdir/$(basename "$carrier_path")"
  mkdir -p "$bdir"

  # 清理可能残留的旧 .real 引导文件，回到原版单二进制状态
  if [[ -f "$main_bin.real" ]]; then
    mv -f "$main_bin.real" "$main_bin"
    rm -f "$(dirname "$main_bin")/libantigravity_proxy.dylib"
  fi

  if ! "$MACHO_INJECT" --check "$carrier_path" >/dev/null 2>&1; then
    if [[ ! -f "$bfile" ]]; then
      cp -p "$carrier_path" "$bfile"
      echo "[patch] 已备份原始载体: $bfile"
    fi
  fi

  echo "[patch] 原地注入 LC_LOAD_WEAK_DYLIB -> $carrier_path"
  "$MACHO_INJECT" --inject "$carrier_path" "$DYLIB_DEST"

  echo "[patch] 正在重签应用与子进程 (保留原有权限并放行 dyld)..."
  resign_app_tree "$app" "$main_bin" "$carrier_kind" "$carrier_path"

  echo "[patch] 正在校验签名完整性 (codesign --verify --deep --strict)..."
  codesign --verify --deep --strict "$app"
  echo "[patch] 原地补丁完成: $app"
done

# Antigravity IDE 2.6+ 会调用 ~/.gemini/bin/agy --hub
if [[ -f "$HOME/.gemini/bin/agy" ]] && file "$HOME/.gemini/bin/agy" | grep -q "Mach-O"; then
  resign_with_dyld_entitlements "$HOME/.gemini/bin/agy"
  echo "[patch] 已放行 IDE 后端 CLI: $HOME/.gemini/bin/agy"
fi

echo ""
echo "[patch] 全部完成（按原版工作方式，直接启动原应用即可）："
echo "  运行目录: $AGP_HOME"
echo "  配置文件: $USER_CONFIG_PATH"
echo "  日志目录: $AGP_HOME/logs/"
