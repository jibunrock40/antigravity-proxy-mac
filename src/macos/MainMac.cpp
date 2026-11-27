#include "../core/Platform.hpp"
#include "../core/Config.hpp"
#include "../core/Logger.hpp"
#include "../hooks/ProcessName.hpp"
#include "HooksMac.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

std::atomic<bool> g_ownsHooks{false};

bool IsTruthyEnv(const char* name) {
    const char* val = std::getenv(name);
    if (!val || !*val) return false;
    return std::strcmp(val, "1") == 0 ||
           std::strcmp(val, "true") == 0 ||
           std::strcmp(val, "TRUE") == 0;
}

bool IsOpenUrlProtocolLaunch() {
    int* argcPtr = _NSGetArgc();
    char*** argvPtr = _NSGetArgv();
    if (!argcPtr || !argvPtr || !*argvPtr) return false;
    const int argc = *argcPtr;
    char** argv = *argvPtr;
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (!arg) continue;
        if (std::strcmp(arg, "--open-url") == 0 ||
            std::strncmp(arg, "--open-url=", 11) == 0) {
            return true;
        }
    }
    return false;
}

bool HasCommandLineFlag(const char* needle) {
    int* argcPtr = _NSGetArgc();
    char*** argvPtr = _NSGetArgv();
    if (!argcPtr || !argvPtr || !*argvPtr || !needle) return false;
    const int argc = *argcPtr;
    char** argv = *argvPtr;
    for (int i = 1; i < argc; ++i) {
        if (argv[i] && std::strstr(argv[i], needle) != nullptr) {
            return true;
        }
    }
    return false;
}

bool ShouldEnableNetworkHooksForProcess(const Core::Config& config, const std::string& processName) {
    if (config.IsChildInjectionExcluded(processName)) {
        return false;
    }
    if (IsTruthyEnv("ANTIGRAVITY_PROXY_FORCE_INJECT")) {
        return true;
    }
    if (IsTruthyEnv("ANTIGRAVITY_PROXY_BYPASS_NETWORK_SERVICE") &&
        Hooks::IsAntigravityHostProcessName(processName) &&
        HasCommandLineFlag("--utility-sub-type=network.mojom.NetworkService")) {
        return false;
    }
    if (config.ShouldInject(processName)) {
        return true;
    }
    return Hooks::IsAntigravityHostProcessName(processName) ||
           Hooks::IsLanguageServerProcessName(processName) ||
           Hooks::IsAgyAcpServerProcessName(processName) ||
           Hooks::IsAcpServerChainChildName(processName);
}

__attribute__((constructor))
void AntigravityProxyMacInit() {
    if (IsTruthyEnv("ANTIGRAVITY_PROXY_DISABLE")) {
        return;
    }
    bool expected = false;
    if (!g_ownsHooks.compare_exchange_strong(expected, true)) {
        return;
    }

    Platform::ScopedHookBypass bypass;
    const std::string processName = Platform::GetCurrentProcessBaseName();
    Core::Logger::Info("Antigravity-Proxy macOS dylib 已加载, process=" + processName);
    Core::Logger::Info(IsOpenUrlProtocolLaunch() ? "启动类型：协议启动" : "启动类型：普通启动");

    auto& config = Core::Config::Instance();
    if (!config.Load("config.json")) {
        Core::Logger::Error("配置加载失败：已进入 BYPASS 模式（不启用 Hooks）。请检查 config.json 与日志告警信息。");
        g_ownsHooks.store(false);
        return;
    }

    if (config.IsChildInjectionExcluded(processName)) {
        Core::Logger::Info("当前进程 " + processName + " 在排除列表中，跳过 Hook 安装");
        g_ownsHooks.store(false);
        return;
    }

    const bool enableNetworkHooks = ShouldEnableNetworkHooksForProcess(config, processName);
    Core::Logger::Info(enableNetworkHooks
        ? "当前进程 " + processName + " 使用全量模式：启用网络与子进程 Hook"
        : "当前进程 " + processName + " 使用旁路模式：仅启用子进程传播 Hook");
    HooksMac::Install(enableNetworkHooks);
}

__attribute__((destructor))
void AntigravityProxyMacFini() {
    if (!g_ownsHooks.exchange(false)) {
        return;
    }
    Platform::ScopedHookBypass bypass;
    HooksMac::Uninstall();
    Core::Logger::TryInfoAtProcessDetach("进程退出，macOS dylib 已完成 Hooks 清理");
}

}  // namespace
