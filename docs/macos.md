# Antigravity-Proxy macOS 使用与开发指南

macOS 版严格沿用原版 Windows 的**原地工作方式**，不会额外克隆生成独立 `.app`，直接启动原版 Antigravity / Antigravity IDE / `agy` 即可走代理，无需开启 TUN 模式或管理员权限。

---

## 工作原理

1. **网络与 DNS 拦截 (`libantigravity_proxy.dylib`)**：
   - 使用 Darwin `dyld` 原生 `__DATA,__interpose` 拦截 `socket`、`connect`、`connectx`、`getaddrinfo`、`freeaddrinfo`、`gethostbyname`、`res_9_nsearch`、`res_9_search`、`sendto`、`sendmsg`、`recvfrom`、`recvmsg`、`send`、`recv`、`close`、`posix_spawn`、`posix_spawnp`、`execve`。
   - 对 **Electron 主进程 / Helper** 与 **Go 后端 `language_server`**（macOS 下动态链接 `libSystem.B.dylib` 与 `libresolv.9.dylib`）均有效。
2. **原地弱依赖注入 (`macho-inject` + `patch-antigravity.sh`)**：
   - 将 `~/.antigravity-proxy/libantigravity_proxy.dylib` 以 `LC_LOAD_WEAK_DYLIB` 原地写入 Electron 应用的 `Electron Framework`（或非 Electron Mach-O 主程序），不重命名主程序为 `.real`，保持原版 `process.execPath` 与 Dock/快捷方式体验。
   - 使用弱引用加载 (`LC_LOAD_WEAK_DYLIB`)：即使临时移除 `~/.antigravity-proxy/libantigravity_proxy.dylib`，原应用也能正常直连启动，不会崩溃。
   - 自动保留原有权限并追加 `com.apple.security.cs.allow-dyld-environment-variables` 与 `com.apple.security.cs.disable-library-validation` 后做 ad-hoc 重签，通过 `posix_spawn`/`execve` 钩子自动向 `language_server`、`agy`、`node` 等子进程传播代理注入。
   - **配置与日志外置**：`config.json` 与 `logs/` 放在 `~/.antigravity-proxy/`（`.app/Contents/` 之外），修改配置或写入日志不会破坏 `.app` 的签名完整性 (`CodeResources`)。

---

## 快速开始

### 1. 编译产物

仅依赖系统自带 Xcode Command Line Tools (`clang++`, `codesign`, `plutil`, `python3`)：

```bash
./scripts/macos/build.sh
```

产物位于 `output/macos/`：
- `libantigravity_proxy.dylib`
- `macho-inject`
- `agy-acp-proxy`
- `config.macos.example.json`

### 2. 原地部署补丁

部署或卸载前请先完全退出 Antigravity（`Cmd+Q`）：

```bash
# 自动检测 /Applications/Antigravity*.app 并原地注入，同时写入 127.0.0.1:7890 配置
./scripts/macos/patch-antigravity.sh --proxy-host 127.0.0.1 --proxy-port 7890 --proxy-type socks5

# 之后按原版方式直接启动即可
open /Applications/Antigravity.app
```

指定目标 `.app` 或先只读预览（不修改磁盘）：

```bash
./scripts/macos/patch-antigravity.sh --dry-run --app "/Applications/Antigravity IDE.app"
./scripts/macos/patch-antigravity.sh --app "/Applications/Antigravity.app"
```

卸载 / 还原原地注入（保留 `~/.antigravity-proxy/config.json`）：

```bash
./scripts/macos/patch-antigravity.sh --uninstall
```

> **提示**：Antigravity 自动更新覆盖 `.app` 后，关闭应用并重新运行 `./scripts/macos/patch-antigravity.sh` 即可一键恢复注入，既有 `~/.antigravity-proxy/config.json` 会原样保留。

---

## 运行目录与文件布局 (`~/.antigravity-proxy/`)

| 路径 | 用途 |
|:--|:--|
| `~/.antigravity-proxy/libantigravity_proxy.dylib` | 代理拦截动态库 |
| `~/.antigravity-proxy/config.json` | 主配置文件（不被更新/重装覆盖） |
| `~/.antigravity-proxy/logs/proxy-YYYYMMDD.log` | 运行时日志 |
| `~/.antigravity-proxy/agy-acp-proxy` | 外部编辑器 ACP 启动包装器 |
| `~/.antigravity-proxy/macho-inject` | Mach-O 原地注入工具 |
| `~/.antigravity-proxy/backups/` | 注入前的原始载体二进制备份 |

环境变量覆盖优先级（向后兼容）：
- 配置：`ANTIGRAVITY_PROXY_CONFIG` > `<dylib 目录>/config.json` > `~/.antigravity-proxy/config.json` > `~/.config/antigravity-proxy/config.json`
- 日志：`ANTIGRAVITY_PROXY_LOG_DIR` > `~/.antigravity-proxy/logs` > `~/Library/Logs/antigravity-proxy`

---

## 外部编辑器 ACP 代理 (`agy-acp-proxy`)

在 Zed / JetBrains / VS Code 等编辑器中调用独立 `agy` 或 `agy_acp_server` 时：

1. 若目标二进制启用了 Hardened Runtime，先执行放行重签：
   ```bash
   ./scripts/macos/patch-antigravity.sh --cli ~/.gemini/bin/agy
   ```
2. 将编辑器 Agent 命令配置为 `~/.antigravity-proxy/agy-acp-proxy`，参数填写原命令及参数，例如：
   ```json
   {
     "command": "/Users/<你>/.antigravity-proxy/agy-acp-proxy",
     "args": ["/Users/<你>/.gemini/bin/agy", "acp"]
   }
   ```

---

## 诊断与测试

```bash
# 运行配置、原地注入状态、签名与上游代理连通性检查
./scripts/macos/doctor.sh

# 编译并运行全部 C++ 单测、macOS E2E 测试及 IDE 插件 JS 单测
./scripts/macos/build.sh --test
```
