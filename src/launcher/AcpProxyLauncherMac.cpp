// agy-acp-proxy (macOS) —— 让 ACP Agent 走 Antigravity-Proxy 的启动包装器
//
// 用法：agy-acp-proxy <目标程序> [参数...]
// 约束：绝不向 stdout 写任何内容（stdout 属于 ACP JSON-RPC 协议通道），提示只写 stderr 与日志文件。

#include "../core/Platform.hpp"
#include "../core/Logger.hpp"

#include <arpa/inet.h>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

namespace {

constexpr int kExitUsage = 2;
constexpr int kExitDylibMissing = 3;
constexpr int kExitCreateFailed = 4;

volatile sig_atomic_t g_childPid = -1;

void ForwardSignal(int sig) {
    const pid_t pid = static_cast<pid_t>(g_childPid);
    if (pid > 0) {
        ::kill(pid, sig);
    }
}

void WriteStderrLine(const std::string& msg) {
    const std::string line = "[agy-acp-proxy] " + msg + "\n";
    ssize_t unused = ::write(STDERR_FILENO, line.data(), line.size());
    (void)unused;
}

void ReportError(const std::string& msg) {
    WriteStderrLine(msg);
    Core::Logger::Error("[ACP 包装器] " + msg);
}

bool IsRegularFile(const std::string& path) {
    struct stat st{};
    return !path.empty() && ::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

std::string FindDylib(const std::string& selfDir) {
    std::vector<std::string> candidates;
    if (const char* envDylib = std::getenv("ANTIGRAVITY_PROXY_DYLIB")) {
        if (*envDylib) candidates.emplace_back(envDylib);
    }
    if (!selfDir.empty()) {
        candidates.push_back(selfDir + "/libantigravity_proxy.dylib");
        const std::string parent = Platform::DirNameOf(selfDir);
        if (!parent.empty()) {
            candidates.push_back(parent + "/lib/libantigravity_proxy.dylib");
            candidates.push_back(parent + "/libantigravity_proxy.dylib");
        }
    }
    if (const char* home = std::getenv("HOME")) {
        candidates.push_back(std::string(home) + "/.antigravity-proxy/libantigravity_proxy.dylib");
        candidates.push_back(std::string(home) + "/.antigravity-proxy/bin/libantigravity_proxy.dylib");
    }
    for (const auto& c : candidates) {
        if (IsRegularFile(c)) return c;
    }
    return "";
}

std::string FindConfig(const std::string& selfDir) {
    if (const char* envCfg = std::getenv("ANTIGRAVITY_PROXY_CONFIG")) {
        if (*envCfg && IsRegularFile(envCfg)) return envCfg;
    }
    std::vector<std::string> candidates;
    if (!selfDir.empty()) {
        candidates.push_back(selfDir + "/config.json");
        const std::string parent = Platform::DirNameOf(selfDir);
        if (!parent.empty()) candidates.push_back(parent + "/config.json");
    }
    if (const char* home = std::getenv("HOME")) {
        candidates.push_back(std::string(home) + "/.antigravity-proxy/config.json");
        candidates.push_back(std::string(home) + "/.config/antigravity-proxy/config.json");
        candidates.push_back(std::string(home) + "/Library/Application Support/antigravity-proxy/config.json");
    }
    for (const auto& c : candidates) {
        if (IsRegularFile(c)) return c;
    }
    return "";
}

std::string ResolveCommandInPath(const std::string& cmd) {
    if (cmd.empty()) return "";
    if (cmd.find('/') != std::string::npos) {
        return IsRegularFile(cmd) ? cmd : "";
    }
    const char* pathEnv = std::getenv("PATH");
    if (!pathEnv) return "";
    std::string paths(pathEnv);
    size_t start = 0;
    while (start <= paths.size()) {
        const size_t colon = paths.find(':', start);
        const std::string dir = (colon == std::string::npos) ? paths.substr(start) : paths.substr(start, colon - start);
        const std::string candidate = (dir.empty() ? "." : dir) + "/" + cmd;
        if (IsRegularFile(candidate) && ::access(candidate.c_str(), X_OK) == 0) {
            return candidate;
        }
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return "";
}

// 轻量检测目标 Mach-O 是否开启 Hardened Runtime 且未含 allow-dyld-environment-variables。
// 仅告警提示，不阻塞运行（非 Mach-O 脚本如 #!/usr/bin/env python3 跳过检查）。
void WarnIfTargetStripsDyld(const std::string& targetPath) {
    std::ifstream f(targetPath, std::ios::binary);
    if (!f.is_open()) return;
    std::string head(65536, '\0');
    f.read(&head[0], static_cast<std::streamsize>(head.size()));
    const size_t n = static_cast<size_t>(f.gcount());
    if (n < 16) return;
    head.resize(n);

    uint32_t magic = 0;
    std::memcpy(&magic, head.data(), sizeof(magic));
    const bool isMachO = (magic == 0xFEEDFACF || magic == 0xFEEDFACE ||
                          magic == 0xBEBAFECA || magic == 0xCAFEBABE);
    if (!isMachO) return;

    // 读整个文件尾部或全文（通常签名 blob 在文件末尾）检查 allow-dyld-environment-variables
    f.clear();
    f.seekg(0, std::ios::end);
    const std::streamoff totalSize = f.tellg();
    if (totalSize <= 0 || totalSize > 256 * 1024 * 1024) return;
    const std::streamoff tailBytes = totalSize < (512 * 1024) ? totalSize : (512 * 1024);
    f.seekg(totalSize - tailBytes, std::ios::beg);
    std::string tail(static_cast<size_t>(tailBytes), '\0');
    f.read(&tail[0], tailBytes);

    if (tail.find("com.apple.security.cs.allow-dyld-environment-variables") != std::string::npos) {
        return;
    }

    // 检查 Embedded CodeDirectory flags (CSMAGIC_CODEDIRECTORY = 0xFADE0C02, big-endian)
    const uint8_t cdMagic[4] = {0xFA, 0xDE, 0x0C, 0x02};
    for (size_t i = 0; i + 16 <= tail.size(); ++i) {
        if (std::memcmp(tail.data() + i, cdMagic, 4) == 0) {
            uint32_t flagsBe = 0;
            std::memcpy(&flagsBe, tail.data() + i + 12, 4);
            const uint32_t flags = ntohl(flagsBe);
            if ((flags & 0x10000u) != 0) {
                const std::string msg = "警告: 目标启用了 Hardened Runtime 且未包含 allow-dyld-environment-variables，"
                                        "macOS dyld 可能会剥离注入库。请先执行: patch-antigravity.sh --cli \"" +
                                        targetPath + "\"";
                WriteStderrLine(msg);
                Core::Logger::Warn("[ACP 包装器] " + msg);
            }
            break;
        }
    }
}

std::string PrependDyldInsert(const std::string& dylibPath) {
    const char* cur = std::getenv("DYLD_INSERT_LIBRARIES");
    if (!cur || !*cur) return dylibPath;
    const std::string existing(cur);
    if (existing.find(dylibPath) != std::string::npos) {
        return existing;
    }
    return dylibPath + ":" + existing;
}

void PrintUsage() {
    WriteStderrLine("用法: agy-acp-proxy <目标程序> [参数...]");
    WriteStderrLine("示例: agy-acp-proxy /path/to/agy acp");
    WriteStderrLine("说明: 需要同目录或 ~/.antigravity-proxy/ 下存在 libantigravity_proxy.dylib 与 config.json。");
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        PrintUsage();
        return kExitUsage;
    }

    const std::string selfExe = Platform::GetCurrentExecutablePath();
    const std::string selfDir = Platform::DirNameOf(selfExe);
    const std::string dylibPath = FindDylib(selfDir);
    if (dylibPath.empty()) {
        ReportError("未找到 libantigravity_proxy.dylib (检索目录: " + selfDir + ")");
        return kExitDylibMissing;
    }

    const std::string configPath = FindConfig(selfDir);
    if (!configPath.empty()) {
        ::setenv("ANTIGRAVITY_PROXY_CONFIG", configPath.c_str(), 0);
    }

    const std::string dyldList = PrependDyldInsert(dylibPath);
    ::setenv("DYLD_INSERT_LIBRARIES", dyldList.c_str(), 1);
    ::setenv("ANTIGRAVITY_PROXY_FORCE_INJECT", "1", 1);

    const std::string resolvedTarget = ResolveCommandInPath(argv[1]);
    if (!resolvedTarget.empty()) {
        WarnIfTargetStripsDyld(resolvedTarget);
    }

    std::signal(SIGINT, ForwardSignal);
    std::signal(SIGTERM, ForwardSignal);
    std::signal(SIGHUP, ForwardSignal);

    pid_t pid = -1;
    const int rc = ::posix_spawnp(&pid, argv[1], nullptr, nullptr, &argv[1], environ);
    if (rc != 0) {
        ReportError("启动目标程序失败: " + std::string(argv[1]) + ", errno=" + std::to_string(rc) +
                    " (" + std::strerror(rc) + ")");
        return kExitCreateFailed;
    }

    g_childPid = pid;
    Core::Logger::Info("[ACP 包装器] 已注入并启动目标: " + std::string(argv[1]) +
                       ", pid=" + std::to_string(pid) + ", dylib=" + dylibPath);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return 1;
        }
    }
    g_childPid = -1;

    if (WIFEXITED(status)) {
        const int code = WEXITSTATUS(status);
        Core::Logger::Info("[ACP 包装器] 目标进程已退出: " + std::string(argv[1]) + ", exit=" + std::to_string(code));
        return code;
    }
    if (WIFSIGNALED(status)) {
        const int sig = WTERMSIG(status);
        Core::Logger::Warn("[ACP 包装器] 目标进程被信号终止: " + std::string(argv[1]) + ", signal=" + std::to_string(sig));
        return 128 + sig;
    }
    return 1;
}
