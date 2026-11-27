#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$REPO_ROOT/output/macos"
TEST_DIR="$REPO_ROOT/build-macos-tests"

RUN_TESTS=0
NATIVE_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --test) RUN_TESTS=1 ;;
    --native) NATIVE_ONLY=1 ;;
    -h|--help)
      echo "用法: $0 [--test] [--native]"
      echo "  --test    编译并运行全部 macOS 单元测试、端到端测试与插件 JS 单测"
      echo "  --native  仅编译当前 CPU 架构 (默认尝试 arm64 + x86_64 Universal)"
      exit 0
      ;;
    *)
      echo "未知参数: $arg" >&2
      exit 2
      ;;
  esac
done

CXX="${CXX:-/usr/bin/clang++}"
if ! command -v "$CXX" >/dev/null 2>&1; then
  CXX="clang++"
fi

HOST_ARCH="$(uname -m)"
ARCH_FLAGS=("-arch" "$HOST_ARCH")
if [[ "$NATIVE_ONLY" -eq 0 ]]; then
  TMP_PROBE="/tmp/agp_arch_probe_$$.o"
  if echo 'int main(){return 0;}' | "$CXX" -x c++ -c - -arch arm64 -arch x86_64 -o "$TMP_PROBE" >/dev/null 2>&1; then
    ARCH_FLAGS=("-arch" "arm64" "-arch" "x86_64")
  fi
  rm -f "$TMP_PROBE"
fi

mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR/antigravity-bootstrap"

COMMON_FLAGS=(
  "-std=c++17"
  "-O2"
  "-Wall"
  "-Wextra"
  "${ARCH_FLAGS[@]}"
  "-I$REPO_ROOT/include"
  "-I$REPO_ROOT/src"
)

echo "[build.sh] 使用编译器: $CXX (${ARCH_FLAGS[*]})"

echo "[build.sh] 编译 libantigravity_proxy.dylib ..."
"$CXX" "${COMMON_FLAGS[@]}" -fPIC -dynamiclib \
  "$REPO_ROOT/src/macos/MainMac.cpp" \
  "$REPO_ROOT/src/macos/HooksMac.cpp" \
  -lresolv \
  -install_name "@rpath/libantigravity_proxy.dylib" \
  -o "$OUT_DIR/libantigravity_proxy.dylib"

echo "[build.sh] 编译 agy-acp-proxy ..."
"$CXX" "${COMMON_FLAGS[@]}" \
  "$REPO_ROOT/src/launcher/AcpProxyLauncherMac.cpp" \
  -o "$OUT_DIR/agy-acp-proxy"

echo "[build.sh] 编译 macho-inject ..."
"$CXX" "${COMMON_FLAGS[@]}" \
  "$REPO_ROOT/src/launcher/MachOInject.cpp" \
  -o "$OUT_DIR/macho-inject"

cp "$REPO_ROOT/scripts/macos/config.macos.example.json" "$OUT_DIR/config.macos.example.json"
if [[ ! -f "$OUT_DIR/config.json" ]]; then
  cp "$REPO_ROOT/scripts/macos/config.macos.example.json" "$OUT_DIR/config.json"
fi

chmod +x "$OUT_DIR/agy-acp-proxy" "$OUT_DIR/macho-inject"
echo "[build.sh] 构建产物已输出到: $OUT_DIR"

if [[ "$RUN_TESTS" -eq 1 ]]; then
  mkdir -p "$TEST_DIR"
  echo "[build.sh] 编译并运行 C++ 单元测试..."

  UNIT_TESTS=(
    "antigravity_tests:tests/test_ipv6_parser.cpp"
    "process_name_tests:tests/test_process_name.cpp"
    "udp_policy_tests:tests/test_udp_policy.cpp"
    "udp_associate_backoff_tests:tests/test_udp_associate_backoff.cpp"
    "socket_family_tests:tests/test_socket_family.cpp"
    "local_target_policy_tests:tests/test_local_target_policy.cpp"
    "proxy_auth_tests:tests/test_proxy_auth.cpp"
  )

  for entry in "${UNIT_TESTS[@]}"; do
    name="${entry%%:*}"
    src="${entry#*:}"
    "$CXX" -std=c++17 -O2 -Wall -Wextra -arch "$HOST_ARCH" \
      -I"$REPO_ROOT/include" -I"$REPO_ROOT/src" \
      "$REPO_ROOT/$src" -o "$TEST_DIR/$name"
    "$TEST_DIR/$name"
    echo "  [PASS] $name"
  done

  echo "[build.sh] 编译 macOS E2E 探测客户端..."
  "$CXX" -std=c++17 -O2 -Wall -Wextra -arch "$HOST_ARCH" \
    -I"$REPO_ROOT/src" \
    "$REPO_ROOT/tests/macos_probe_client.cpp" \
    -lresolv \
    -o "$TEST_DIR/macos_probe_client"

  echo "[build.sh] 运行端到端测试 (tests/test_macos_e2e.py)..."
  python3 "$REPO_ROOT/tests/test_macos_e2e.py" \
    --dylib "$OUT_DIR/libantigravity_proxy.dylib" \
    --acp "$OUT_DIR/agy-acp-proxy" \
    --macho-inject "$OUT_DIR/macho-inject" \
    --probe "$TEST_DIR/macos_probe_client" \
    --patcher "$REPO_ROOT/scripts/macos/patch-antigravity.sh"

  echo "[build.sh] 运行 IDE 插件 Node 单元测试..."
  if command -v node >/dev/null 2>&1; then
    node --test "$REPO_ROOT"/resources/ide-extension/test/*.test.js
  elif [[ -x "/Applications/Antigravity.app/Contents/MacOS/Antigravity" ]]; then
    ELECTRON_RUN_AS_NODE=1 "/Applications/Antigravity.app/Contents/MacOS/Antigravity" \
      --test "$REPO_ROOT"/resources/ide-extension/test/*.test.js
  else
    echo "  [SKIP] 未找到 node 或 Antigravity Electron 运行时，跳过 JS 单测"
  fi
fi
