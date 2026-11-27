#include "../core/Platform.hpp"
#include "HooksMac.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../core/Config.hpp"
#include "../core/Logger.hpp"
#include "../core/UdpPolicy.hpp"
#include "../hooks/ProcessName.hpp"
#include "../network/FakeIP.hpp"
#include "../network/HttpConnect.hpp"
#include "../network/LocalTargetPolicy.hpp"
#include "../network/SocketFamily.hpp"
#include "../network/SocketIo.hpp"
#include "../network/SocketWrapper.hpp"
#include "../network/Socks5.hpp"
#include "../network/Socks5Udp.hpp"
#include "../network/TrafficMonitor.hpp"
#include "../network/UdpAssociateBackoff.hpp"

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { \
        const void* replacement; \
        const void* replacee; \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        reinterpret_cast<const void*>(static_cast<decltype(&(_replacee))>(&(_replacement))), \
        reinterpret_cast<const void*>(&(_replacee)) \
    };

namespace {

using Hooks::ToLowerAsciiCopy;
using Hooks::IsAcpServerChainChildName;
using Hooks::IsAgyAcpServerProcessName;
using Hooks::IsLanguageServerProcessName;

std::atomic<bool> g_hooksActive{false};
std::atomic<bool> g_networkHooksEnabled{false};
std::once_flag g_runtimeConfigLogOnce;

// 无锁位图标记已跟踪 socket fd，使非 socket close()/send()/recv() 热路径几乎零开销
constexpr size_t kFdBitmapSize = 65536;
std::array<std::atomic<uint8_t>, kFdBitmapSize> g_fdTracked{};

void MarkFdTracked(int fd, bool tracked) {
    if (fd >= 0 && static_cast<size_t>(fd) < kFdBitmapSize) {
        g_fdTracked[static_cast<size_t>(fd)].store(tracked ? 1 : 0, std::memory_order_release);
    }
}

bool IsFdPotentiallyTracked(int fd) {
    if (fd < 0) return false;
    if (static_cast<size_t>(fd) < kFdBitmapSize) {
        return g_fdTracked[static_cast<size_t>(fd)].load(std::memory_order_acquire) != 0;
    }
    return true;
}

struct SocketTargetInfo {
    std::string host;
    uint16_t port = 0;
    uint64_t establishedTick = 0;
};

struct UdpProxyContext {
    int udpSock = INVALID_SOCKET;
    int controlSock = INVALID_SOCKET;
    sockaddr_storage relayAddr{};
    socklen_t relayAddrLen = 0;
    bool relayConnected = false;
    std::string defaultTargetHost;
    uint16_t defaultTargetPort = 0;
    bool hasDefaultTarget = false;
    uint64_t createdTick = 0;
};

std::unordered_map<int, SocketTargetInfo>& SocketTargetsMap() {
    static auto* m = new std::unordered_map<int, SocketTargetInfo>();
    return *m;
}
std::mutex& SocketTargetsMtx() {
    static auto* m = new std::mutex();
    return *m;
}

std::unordered_map<int, bool>& LocalBypassMap() {
    static auto* m = new std::unordered_map<int, bool>();
    return *m;
}
std::shared_mutex& LocalBypassMtx() {
    static auto* m = new std::shared_mutex();
    return *m;
}

std::unordered_map<int, UdpProxyContext>& UdpProxyMap() {
    static auto* m = new std::unordered_map<int, UdpProxyContext>();
    return *m;
}
std::mutex& UdpProxyMtx() {
    static auto* m = new std::mutex();
    return *m;
}

std::unordered_map<std::string, bool>& LoggedSkipProcessesMap() {
    static auto* m = new std::unordered_map<std::string, bool>();
    return *m;
}
std::mutex& LoggedSkipMtx() {
    static auto* m = new std::mutex();
    return *m;
}
constexpr size_t kMaxLoggedSkipProcesses = 256;

Network::UdpAssociateBackoff& UdpBackoff() {
    static auto* b = new Network::UdpAssociateBackoff();
    return *b;
}

#define g_socketTargets SocketTargetsMap()
#define g_socketTargetsMtx SocketTargetsMtx()
#define g_localBypassSockets LocalBypassMap()
#define g_localBypassMtx LocalBypassMtx()
#define g_udpProxy UdpProxyMap()
#define g_udpProxyMtx UdpProxyMtx()
#define g_loggedSkipProcesses LoggedSkipProcessesMap()
#define g_loggedSkipMtx LoggedSkipMtx()
#define g_udpAssociateBackoff UdpBackoff()

void SetLocalBypassSocket(int s, bool enabled) {
    if (s < 0) return;
    if (enabled) MarkFdTracked(s, true);
    std::unique_lock<std::shared_mutex> lock(g_localBypassMtx);
    if (enabled) {
        g_localBypassSockets[s] = true;
    } else {
        g_localBypassSockets.erase(s);
    }
}

bool IsLocalBypassSocket(int s) {
    if (!IsFdPotentiallyTracked(s)) return false;
    std::shared_lock<std::shared_mutex> lock(g_localBypassMtx);
    return g_localBypassSockets.find(s) != g_localBypassSockets.end();
}

void RememberSocketTarget(int s, const std::string& host, uint16_t port) {
    if (s < 0 || host.empty() || port == 0) return;
    MarkFdTracked(s, true);
    std::lock_guard<std::mutex> lock(g_socketTargetsMtx);
    g_socketTargets[s] = SocketTargetInfo{host, port, Platform::GetTickMs()};
}

void ForgetSocketTarget(int s) {
    if (!IsFdPotentiallyTracked(s)) return;
    std::lock_guard<std::mutex> lock(g_socketTargetsMtx);
    g_socketTargets.erase(s);
}

void CleanupUdpProxyContext(int s) {
    if (!IsFdPotentiallyTracked(s)) return;
    int control = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lock(g_udpProxyMtx);
        auto it = g_udpProxy.find(s);
        if (it != g_udpProxy.end()) {
            control = it->second.controlSock;
            g_udpProxy.erase(it);
        }
    }
    if (control != INVALID_SOCKET) {
        Platform::ScopedHookBypass bypass;
        ::close(control);
    }
}

void CleanupTrackedSocket(int s) {
    if (!IsFdPotentiallyTracked(s)) return;
    CleanupUdpProxyContext(s);
    ForgetSocketTarget(s);
    SetLocalBypassSocket(s, false);
    MarkFdTracked(s, false);
}

bool IsPendingConnectError(int err) {
    return err == EAGAIN || err == EWOULDBLOCK || err == EINPROGRESS || err == EALREADY;
}

void UpdateLocalBypassSocketAfterConnect(int s, bool succeeded, int err) {
    SetLocalBypassSocket(s, succeeded || IsPendingConnectError(err));
}

std::string_view TrimView(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

uint16_t ParseServiceNameToPortA(const char* serviceName, const char* proto) {
    if (!serviceName) return 0;
    std::string_view s = TrimView(std::string_view(serviceName));
    if (s.empty()) return 0;

    uint32_t port = 0;
    auto rc = std::from_chars(s.data(), s.data() + s.size(), port, 10);
    if (rc.ec == std::errc() && rc.ptr == s.data() + s.size()) {
        return (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : 0;
    }

    const std::string name(s);
    const char* protocol = (proto && *proto) ? proto : "tcp";
    servent* se = ::getservbyname(name.c_str(), protocol);
    if (!se) return 0;
    const int p = ntohs(static_cast<uint16_t>(se->s_port));
    return (p > 0 && p <= 65535) ? static_cast<uint16_t>(p) : 0;
}

bool TryGetSocketType(int s, int* outType) {
    if (!outType || s < 0) return false;
    *outType = 0;
    int soType = 0;
    socklen_t optLen = sizeof(soType);
    if (::getsockopt(s, SOL_SOCKET, SO_TYPE, &soType, &optLen) != 0) {
        return false;
    }
    *outType = soType;
    return true;
}

bool IsIpLiteralHost(const std::string& host) {
    in_addr addr4{};
    if (::inet_pton(AF_INET, host.c_str(), &addr4) == 1) return true;
    in6_addr addr6{};
    if (::inet_pton(AF_INET6, host.c_str(), &addr6) == 1) return true;
    return false;
}

std::string SockaddrToString(const sockaddr* addr) {
    if (!addr) return "";
    if (addr->sa_family == AF_INET) {
        const auto* addr4 = reinterpret_cast<const sockaddr_in*>(addr);
        char buf[INET_ADDRSTRLEN] = {};
        if (!::inet_ntop(AF_INET, &addr4->sin_addr, buf, sizeof(buf))) return "";
        return std::string(buf) + ":" + std::to_string(ntohs(addr4->sin_port));
    }
    if (addr->sa_family == AF_INET6) {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(addr);
        char buf[INET6_ADDRSTRLEN] = {};
        if (!::inet_ntop(AF_INET6, &addr6->sin6_addr, buf, sizeof(buf))) return "";
        return std::string(buf) + ":" + std::to_string(ntohs(addr6->sin6_port));
    }
    return "";
}

bool SockaddrToIp(const sockaddr* addr, std::string* outIp, bool* outIsV6) {
    if (!addr || !outIp) return false;
    if (outIsV6) *outIsV6 = false;
    if (addr->sa_family == AF_INET) {
        const auto* addr4 = reinterpret_cast<const sockaddr_in*>(addr);
        char buf[INET_ADDRSTRLEN] = {};
        if (!::inet_ntop(AF_INET, &addr4->sin_addr, buf, sizeof(buf))) return false;
        *outIp = std::string(buf);
        return true;
    }
    if (addr->sa_family == AF_INET6) {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(addr);
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
            in_addr addr4{};
            const uint8_t* raw = Platform::In6AddrBytes(addr6->sin6_addr);
            std::memcpy(&addr4, raw + 12, sizeof(addr4));
            char buf4[INET_ADDRSTRLEN] = {};
            if (!::inet_ntop(AF_INET, &addr4, buf4, sizeof(buf4))) return false;
            *outIp = std::string(buf4);
            if (outIsV6) *outIsV6 = false;
            return true;
        }
        char buf[INET6_ADDRSTRLEN] = {};
        if (!::inet_ntop(AF_INET6, &addr6->sin6_addr, buf, sizeof(buf))) return false;
        *outIp = std::string(buf);
        if (outIsV6) *outIsV6 = true;
        return true;
    }
    return false;
}

bool TryGetSockaddrPort(const sockaddr* addr, uint16_t* outPort) {
    if (!outPort) return false;
    *outPort = 0;
    if (!addr) return false;
    if (addr->sa_family == AF_INET) {
        *outPort = ntohs(reinterpret_cast<const sockaddr_in*>(addr)->sin_port);
        return true;
    }
    if (addr->sa_family == AF_INET6) {
        *outPort = ntohs(reinterpret_cast<const sockaddr_in6*>(addr)->sin6_port);
        return true;
    }
    return false;
}

bool IsSockaddrLoopback(const sockaddr* addr) {
    if (!addr) return false;
    const int addrLen = addr->sa_family == AF_INET
        ? static_cast<int>(sizeof(sockaddr_in))
        : (addr->sa_family == AF_INET6 ? static_cast<int>(sizeof(sockaddr_in6))
                                       : static_cast<int>(sizeof(sockaddr)));
    return Network::IsLoopbackSockaddr(addr, addrLen);
}

bool ResolveOriginalTarget(const sockaddr* name, std::string* host, uint16_t* port) {
    if (!name) return false;
    if (name->sa_family == AF_INET) {
        const auto* addr = reinterpret_cast<const sockaddr_in*>(name);
        if (port) *port = ntohs(addr->sin_port);
        if (host) {
            if (Network::FakeIP::Instance().IsFakeIP(addr->sin_addr.s_addr)) {
                const std::string domain = Network::FakeIP::Instance().GetDomain(addr->sin_addr.s_addr);
                *host = domain.empty() ? Network::FakeIP::IpToString(addr->sin_addr.s_addr) : domain;
            } else {
                *host = Network::FakeIP::IpToString(addr->sin_addr.s_addr);
            }
        }
        return true;
    }
    if (name->sa_family == AF_INET6) {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (port) *port = ntohs(addr6->sin6_port);
        if (host) {
            if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
                in_addr addr4{};
                const uint8_t* raw = Platform::In6AddrBytes(addr6->sin6_addr);
                std::memcpy(&addr4, raw + 12, sizeof(addr4));
                if (Network::FakeIP::Instance().IsFakeIP(addr4.s_addr)) {
                    const std::string domain = Network::FakeIP::Instance().GetDomain(addr4.s_addr);
                    *host = domain.empty() ? Network::FakeIP::IpToString(addr4.s_addr) : domain;
                } else {
                    *host = Network::FakeIP::IpToString(addr4.s_addr);
                }
            } else {
                char buf[INET6_ADDRSTRLEN] = {};
                if (::inet_ntop(AF_INET6, &addr6->sin6_addr, buf, sizeof(buf))) {
                    *host = std::string(buf);
                } else {
                    *host = "";
                }
            }
        }
        return true;
    }
    return false;
}

bool ShouldLogUdpBlock() {
    static std::atomic<int> s_count{0};
    const int n = s_count.fetch_add(1, std::memory_order_relaxed);
    if (n < 20) return true;
    if (n == 20) {
        Core::Logger::Warn("UDP 阻断日志过多，后续将仅在 [调试] 级别输出");
    }
    return Core::Logger::IsEnabled(Core::LogLevel::Debug);
}

bool ShouldLogUdpProxyFail() {
    static std::atomic<int> s_count{0};
    const int n = s_count.fetch_add(1, std::memory_order_relaxed);
    if (n < 20) return true;
    if (n == 20) {
        Core::Logger::Warn("UDP 代理失败日志过多，后续将仅在 [调试] 级别输出");
    }
    return Core::Logger::IsEnabled(Core::LogLevel::Debug);
}

bool ShouldLogRouteDecisionInfo() {
    static std::atomic<int> s_count{0};
    const int n = s_count.fetch_add(1, std::memory_order_relaxed);
    if (n < 200) return true;
    if (n == 200) {
        Core::Logger::Info("路由决策日志过多，后续将仅在 [调试] 级别输出");
    }
    return Core::Logger::IsEnabled(Core::LogLevel::Debug);
}

Core::UdpAction GetEffectiveUdpAction(const Core::Config& config) {
    return Core::ResolveUdpAction(config.rules.udp_mode, config.proxy.type, config.rules.udp_fallback);
}

std::string GetUdpPolicyLabel(const Core::Config& config) {
    return "udp_mode=" + config.rules.udp_mode + ", effective=" + Core::UdpActionName(GetEffectiveUdpAction(config));
}

bool IsUdpBlockExempt(const Core::Config& config, const sockaddr* dst, bool hasPort, uint16_t dstPort) {
    if (!dst) return false;
    if (IsSockaddrLoopback(dst) || (hasPort && dstPort == 53)) return true;
    std::string ip;
    bool isV6 = false;
    if (!SockaddrToIp(dst, &ip, &isV6)) return false;
    std::string action;
    return config.rules.MatchRouting("", ip, isV6, dstPort, "udp", &action, nullptr) && action == "direct";
}

bool IsProxySelfTarget(const std::string& host, uint16_t port, const Core::ProxyConfig& proxy) {
    return port == proxy.port && (host == proxy.host || host == "127.0.0.1" || host == "::1");
}

void LogRuntimeConfigSummaryOnce() {
    std::call_once(g_runtimeConfigLogOnce, []() {
        const auto& config = Core::Config::Instance();
        Core::Logger::Info("[macOS] 运行时配置: proxy=" + config.proxy.host + ":" + std::to_string(config.proxy.port) +
                           ", type=" + config.proxy.type +
                           ", fake_ip=" + (config.fakeIp.enabled ? "true" : "false") +
                           ", ipv6_mode=" + config.rules.ipv6_mode +
                           ", " + GetUdpPolicyLabel(config));
    });
}

bool AppendProxyEndpoint(const sockaddr* addr, socklen_t addrLen, int desiredFamily,
                         std::vector<sockaddr_storage>* out, std::vector<socklen_t>* outLens) {
    if (!addr || !out || !outLens) return false;
    if (addr->sa_family != AF_INET && addr->sa_family != AF_INET6) return false;

    sockaddr_storage ss{};
    socklen_t len = 0;
    if (addr->sa_family == AF_INET) {
        if (addrLen < sizeof(sockaddr_in)) return false;
        if (desiredFamily == AF_INET6) {
            const auto* a4 = reinterpret_cast<const sockaddr_in*>(addr);
            sockaddr_in6 mapped{};
            Platform::SetSockaddrIn6Len(&mapped);
            mapped.sin6_family = AF_INET6;
            mapped.sin6_port = a4->sin_port;
            uint8_t* raw = Platform::In6AddrBytes(mapped.sin6_addr);
            raw[10] = 0xff;
            raw[11] = 0xff;
            std::memcpy(raw + 12, &a4->sin_addr, sizeof(a4->sin_addr));
            std::memcpy(&ss, &mapped, sizeof(mapped));
            len = sizeof(mapped);
        } else {
            sockaddr_in a4 = *reinterpret_cast<const sockaddr_in*>(addr);
            Platform::SetSockaddrInLen(&a4);
            std::memcpy(&ss, &a4, sizeof(a4));
            len = sizeof(a4);
        }
    } else {
        if (addrLen < sizeof(sockaddr_in6)) return false;
        if (desiredFamily == AF_INET) return false;
        sockaddr_in6 a6 = *reinterpret_cast<const sockaddr_in6*>(addr);
        Platform::SetSockaddrIn6Len(&a6);
        std::memcpy(&ss, &a6, sizeof(a6));
        len = sizeof(a6);
    }

    for (size_t i = 0; i < out->size(); ++i) {
        if ((*outLens)[i] == len && std::memcmp(&(*out)[i], &ss, len) == 0) {
            return true;
        }
    }
    out->push_back(ss);
    outLens->push_back(len);
    return true;
}

bool ResolveProxyEndpoints(const Core::ProxyConfig& proxy, int desiredFamily,
                           std::vector<sockaddr_storage>* out, std::vector<socklen_t>* outLens) {
    if (!out || !outLens) return false;
    out->clear();
    outLens->clear();
    if (proxy.host.empty() || proxy.port <= 0 || proxy.port > 65535) {
        Core::Logger::Error("代理地址无效: host=" + proxy.host + ", port=" + std::to_string(proxy.port));
        return false;
    }

    in_addr addr4{};
    if (::inet_pton(AF_INET, proxy.host.c_str(), &addr4) == 1) {
        sockaddr_in a4{};
        Platform::SetSockaddrInLen(&a4);
        a4.sin_family = AF_INET;
        a4.sin_port = htons(static_cast<uint16_t>(proxy.port));
        a4.sin_addr = addr4;
        AppendProxyEndpoint(reinterpret_cast<const sockaddr*>(&a4), sizeof(a4), desiredFamily, out, outLens);
        return !out->empty();
    }

    in6_addr addr6{};
    if (::inet_pton(AF_INET6, proxy.host.c_str(), &addr6) == 1) {
        if (desiredFamily == AF_INET) {
            Core::Logger::Error("代理地址族不兼容: IPv4 socket 无法连接 IPv6 代理 " + proxy.host);
            return false;
        }
        sockaddr_in6 a6{};
        Platform::SetSockaddrIn6Len(&a6);
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(static_cast<uint16_t>(proxy.port));
        a6.sin6_addr = addr6;
        AppendProxyEndpoint(reinterpret_cast<const sockaddr*>(&a6), sizeof(a6), desiredFamily, out, outLens);
        return !out->empty();
    }

    Platform::ScopedHookBypass bypass;
    addrinfo hints{};
    hints.ai_family = desiredFamily == AF_INET ? AF_INET : AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const int rc = ::getaddrinfo(proxy.host.c_str(), nullptr, &hints, &res);
    if (rc != 0 || !res) {
        Core::Logger::Error("代理地址解析失败: " + proxy.host + ", gai=" + std::to_string(rc));
        return false;
    }
    for (addrinfo* it = res; it; it = it->ai_next) {
        if (!it->ai_addr) continue;
        if (it->ai_addr->sa_family == AF_INET) {
            sockaddr_in a4 = *reinterpret_cast<const sockaddr_in*>(it->ai_addr);
            Platform::SetSockaddrInLen(&a4);
            a4.sin_port = htons(static_cast<uint16_t>(proxy.port));
            AppendProxyEndpoint(reinterpret_cast<const sockaddr*>(&a4), sizeof(a4), desiredFamily, out, outLens);
        } else if (it->ai_addr->sa_family == AF_INET6) {
            sockaddr_in6 a6 = *reinterpret_cast<const sockaddr_in6*>(it->ai_addr);
            Platform::SetSockaddrIn6Len(&a6);
            a6.sin6_port = htons(static_cast<uint16_t>(proxy.port));
            AppendProxyEndpoint(reinterpret_cast<const sockaddr*>(&a6), sizeof(a6), desiredFamily, out, outLens);
        }
    }
    ::freeaddrinfo(res);
    return !out->empty();
}

bool BuildProxyAddr(const Core::ProxyConfig& proxy, sockaddr_in* proxyAddr) {
    if (!proxyAddr) return false;
    std::vector<sockaddr_storage> endpoints;
    std::vector<socklen_t> lens;
    if (!ResolveProxyEndpoints(proxy, AF_INET, &endpoints, &lens)) return false;
    std::memcpy(proxyAddr, &endpoints[0], sizeof(sockaddr_in));
    Platform::SetSockaddrInLen(proxyAddr);
    proxyAddr->sin_port = htons(static_cast<uint16_t>(proxy.port));
    return true;
}

bool BuildProxyAddrV6(const Core::ProxyConfig& proxy, sockaddr_in6* proxyAddr) {
    if (!proxyAddr) return false;
    std::vector<sockaddr_storage> endpoints;
    std::vector<socklen_t> lens;
    if (!ResolveProxyEndpoints(proxy, AF_INET6, &endpoints, &lens)) return false;
    std::memcpy(proxyAddr, &endpoints[0], sizeof(sockaddr_in6));
    Platform::SetSockaddrIn6Len(proxyAddr);
    proxyAddr->sin6_port = htons(static_cast<uint16_t>(proxy.port));
    return true;
}

bool PrepareIpv4MappedProxyDestination(int sock, const sockaddr_in6& dest) {
    if (!Network::IsIpv4MappedAddress(dest)) return true;
    int err = 0;
    const auto res = Network::EnsureIpv6DualStack(sock, AF_INET6, &err);
    if (res != Network::DualStackResult::Failed) return true;
    errno = err != 0 ? err : EAFNOSUPPORT;
    Core::Logger::Error("IPv6 socket 无法启用 dual-stack 连接 v4-mapped 代理端点, sock=" +
                        std::to_string(sock) + ", errno=" + std::to_string(errno));
    return false;
}

bool ResolveNameToAddrWithFamily(const std::string& node, const std::string& service, int family,
                                 sockaddr_storage* out, socklen_t* outLen) {
    if (!out || !outLen) return false;
    Platform::ScopedHookBypass bypass;
    addrinfo hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const char* svc = service.empty() ? nullptr : service.c_str();
    const int rc = ::getaddrinfo(node.c_str(), svc, &hints, &res);
    if (rc != 0 || !res) {
        if (res) ::freeaddrinfo(res);
        return false;
    }
    if (res->ai_addrlen == 0 || res->ai_addrlen > sizeof(sockaddr_storage)) {
        ::freeaddrinfo(res);
        return false;
    }
    std::memset(out, 0, sizeof(sockaddr_storage));
    std::memcpy(out, res->ai_addr, res->ai_addrlen);
    *outLen = res->ai_addrlen;
    ::freeaddrinfo(res);
    return true;
}

bool TryResolveDirectTargetFromFakeIp(const sockaddr* name, const std::string& host, uint16_t port,
                                      sockaddr_storage* out, socklen_t* outLen, bool* outWasFakeIp) {
    if (outWasFakeIp) *outWasFakeIp = false;
    if (!name || !out || !outLen || host.empty() || port == 0) return false;
    if (!Core::Config::Instance().fakeIp.enabled) return false;

    bool isFake = false;
    const int family = name->sa_family;
    if (family == AF_INET) {
        isFake = Network::FakeIP::Instance().IsFakeIP(reinterpret_cast<const sockaddr_in*>(name)->sin_addr.s_addr);
    } else if (family == AF_INET6) {
        const auto* a6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr)) {
            in_addr v4{};
            std::memcpy(&v4, Platform::In6AddrBytes(a6->sin6_addr) + 12, sizeof(v4));
            isFake = Network::FakeIP::Instance().IsFakeIP(v4.s_addr);
        }
    }
    if (!isFake) return false;
    if (outWasFakeIp) *outWasFakeIp = true;
    if (IsIpLiteralHost(host)) return false;

    const std::string service = std::to_string(port);
    if (family == AF_INET) {
        return ResolveNameToAddrWithFamily(host, service, AF_INET, out, outLen);
    }
    if (family == AF_INET6) {
        if (ResolveNameToAddrWithFamily(host, service, AF_INET6, out, outLen)) return true;
        sockaddr_storage v4{};
        socklen_t v4Len = 0;
        if (!ResolveNameToAddrWithFamily(host, service, AF_INET, &v4, &v4Len)) return false;
        if (v4.ss_family != AF_INET) return false;
        const auto* a4 = reinterpret_cast<const sockaddr_in*>(&v4);
        sockaddr_in6 mapped{};
        Platform::SetSockaddrIn6Len(&mapped);
        mapped.sin6_family = AF_INET6;
        mapped.sin6_port = htons(port);
        uint8_t* raw = Platform::In6AddrBytes(mapped.sin6_addr);
        raw[10] = 0xff;
        raw[11] = 0xff;
        std::memcpy(raw + 12, &a4->sin_addr, sizeof(a4->sin_addr));
        std::memset(out, 0, sizeof(sockaddr_storage));
        std::memcpy(out, &mapped, sizeof(mapped));
        *outLen = sizeof(mapped);
        return true;
    }
    return false;
}

bool ShouldAllocFakeIp(const Core::Config& config) {
    return config.fakeIp.enabled && config.proxy.port != 0;
}

const sockaddr* ResolveDirectTarget(const sockaddr* name, socklen_t namelen, const std::string& host, uint16_t port,
                                    const char* reason, sockaddr_storage* storage, socklen_t* outLen) {
    *outLen = namelen;
    socklen_t realLen = 0;
    bool wasFake = false;
    if (TryResolveDirectTargetFromFakeIp(name, host, port, storage, &realLen, &wasFake)) {
        if (ShouldLogRouteDecisionInfo()) {
            const std::string dst = SockaddrToString(reinterpret_cast<const sockaddr*>(storage));
            Core::Logger::Info(std::string(reason) + ": FakeIP 已重解析直连" +
                               (dst.empty() ? "" : (", addr=" + dst)) +
                               ", target=" + host + ":" + std::to_string(port));
        }
        *outLen = realLen;
        return reinterpret_cast<const sockaddr*>(storage);
    }
    if (wasFake) {
        Core::Logger::Warn(std::string(reason) + ": FakeIP 重解析失败，回退原始直连, target=" +
                           host + ":" + std::to_string(port));
    }
    return name;
}

bool DoProxyHandshake(int s, const std::string& host, uint16_t port) {
    Platform::ScopedHookBypass bypass;
    sockaddr_storage peerAddr{};
    socklen_t peerLen = sizeof(peerAddr);
    if (::getpeername(s, reinterpret_cast<sockaddr*>(&peerAddr), &peerLen) != 0) {
        const int err = errno;
        Core::Logger::Error("代理握手: socket 未连接, sock=" + std::to_string(s) +
                            ", 目标=" + host + ":" + std::to_string(port) +
                            ", errno=" + std::to_string(err));
        errno = ENOTCONN;
        return false;
    }

    const auto& config = Core::Config::Instance();
    int handshakeBudgetMs = config.timeout.connect_ms + config.timeout.send_ms + config.timeout.recv_ms;
    if (handshakeBudgetMs <= 0) handshakeBudgetMs = 5000;

    if (config.proxy.type == "socks5") {
        if (!Network::Socks5Client::Handshake(s, host, port, handshakeBudgetMs)) {
            Core::Logger::Error("SOCKS5 握手失败, sock=" + std::to_string(s) +
                                ", 目标=" + host + ":" + std::to_string(port));
            errno = ECONNREFUSED;
            return false;
        }
    } else if (config.proxy.type == "http") {
        if (!Network::HttpConnectClient::Handshake(s, host, port, handshakeBudgetMs)) {
            Core::Logger::Error("HTTP CONNECT 握手失败, sock=" + std::to_string(s) +
                                ", 目标=" + host + ":" + std::to_string(port));
            errno = ECONNREFUSED;
            return false;
        }
    } else {
        Core::Logger::Error("未知代理类型: " + config.proxy.type);
        errno = ECONNREFUSED;
        return false;
    }

    RememberSocketTarget(s, host, port);
    Core::Logger::Info("代理隧道就绪: sock=" + std::to_string(s) +
                       ", type=" + config.proxy.type +
                       ", 代理=" + config.proxy.host + ":" + std::to_string(config.proxy.port) +
                       ", 目标=" + host + ":" + std::to_string(port));
    return true;
}

int ConnectTcpToProxyServer(const Core::ProxyConfig& proxy) {
    Platform::ScopedHookBypass bypass;
    std::vector<sockaddr_storage> endpoints;
    std::vector<socklen_t> lens;
    if (!ResolveProxyEndpoints(proxy, AF_UNSPEC, &endpoints, &lens)) {
        return INVALID_SOCKET;
    }

    const auto& config = Core::Config::Instance();
    int lastErr = 0;
    for (size_t i = 0; i < endpoints.size(); ++i) {
        const int family = endpoints[i].ss_family;
        const int tcpSock = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
        if (tcpSock < 0) {
            lastErr = errno;
            continue;
        }
        Platform::DisableSigPipe(tcpSock);
        const int oldFlags = ::fcntl(tcpSock, F_GETFL, 0);
        if (oldFlags >= 0) {
            ::fcntl(tcpSock, F_SETFL, oldFlags | O_NONBLOCK);
        }

        int rc = ::connect(tcpSock, reinterpret_cast<const sockaddr*>(&endpoints[i]), lens[i]);
        if (rc != 0) {
            int err = errno;
            if (err == EINPROGRESS || err == EWOULDBLOCK || err == EAGAIN) {
                if (!Network::SocketIo::WaitConnect(tcpSock, config.timeout.connect_ms)) {
                    lastErr = errno;
                    ::close(tcpSock);
                    continue;
                }
            } else {
                lastErr = err;
                ::close(tcpSock);
                continue;
            }
        }
        if (oldFlags >= 0) {
            ::fcntl(tcpSock, F_SETFL, oldFlags);
        }
        return tcpSock;
    }
    if (lastErr != 0) errno = lastErr;
    return INVALID_SOCKET;
}

bool BuildUdpRelayAddrForSocketFamily(int socketFamily, const sockaddr_storage& relay, socklen_t relayLen,
                                      sockaddr_storage* out, socklen_t* outLen) {
    if (!out || !outLen || relayLen == 0) return false;
    std::memset(out, 0, sizeof(sockaddr_storage));
    *outLen = 0;
    if (socketFamily == AF_INET && relay.ss_family == AF_INET && relayLen >= sizeof(sockaddr_in)) {
        sockaddr_in a4 = *reinterpret_cast<const sockaddr_in*>(&relay);
        Platform::SetSockaddrInLen(&a4);
        std::memcpy(out, &a4, sizeof(a4));
        *outLen = sizeof(a4);
        return true;
    }
    if (socketFamily == AF_INET6) {
        if (relay.ss_family == AF_INET6 && relayLen >= sizeof(sockaddr_in6)) {
            sockaddr_in6 a6 = *reinterpret_cast<const sockaddr_in6*>(&relay);
            Platform::SetSockaddrIn6Len(&a6);
            std::memcpy(out, &a6, sizeof(a6));
            *outLen = sizeof(a6);
            return true;
        }
        if (relay.ss_family == AF_INET && relayLen >= sizeof(sockaddr_in)) {
            const auto* a4 = reinterpret_cast<const sockaddr_in*>(&relay);
            sockaddr_in6 mapped{};
            Platform::SetSockaddrIn6Len(&mapped);
            mapped.sin6_family = AF_INET6;
            mapped.sin6_port = a4->sin_port;
            uint8_t* raw = Platform::In6AddrBytes(mapped.sin6_addr);
            raw[10] = 0xff;
            raw[11] = 0xff;
            std::memcpy(raw + 12, &a4->sin_addr, sizeof(a4->sin_addr));
            std::memcpy(out, &mapped, sizeof(mapped));
            *outLen = sizeof(mapped);
            return true;
        }
    }
    return false;
}

void NoteUdpAssociateUnavailable(const char* reason) {
    if (!g_udpAssociateBackoff.RecordFailure(Platform::GetTickMs())) return;
    const auto& config = Core::Config::Instance();
    Core::Logger::Warn(std::string("SOCKS5 UDP 不可用（") + reason + "）：60 秒内不再尝试，UDP 按 udp_fallback=" +
                       config.rules.udp_fallback + " 处理");
}

bool EnsureUdpProxyReadyMac(int udpSock, int socketFamily, const std::string& defaultTargetHost, uint16_t defaultTargetPort) {
    Platform::ScopedHookBypass bypass;
    const auto& config = Core::Config::Instance();
    if (udpSock < 0 || config.proxy.port == 0) {
        errno = EINVAL;
        return false;
    }
    if (config.proxy.type != "socks5") {
        if (ShouldLogUdpProxyFail()) {
            Core::Logger::Warn("UDP 代理仅支持 SOCKS5，当前 proxy.type=" + config.proxy.type);
        }
        errno = EACCES;
        return false;
    }

    bool needCreate = false;
    {
        std::lock_guard<std::mutex> lock(g_udpProxyMtx);
        auto it = g_udpProxy.find(udpSock);
        if (it == g_udpProxy.end()) {
            needCreate = true;
        } else if (!defaultTargetHost.empty() && defaultTargetPort != 0) {
            it->second.defaultTargetHost = defaultTargetHost;
            it->second.defaultTargetPort = defaultTargetPort;
            it->second.hasDefaultTarget = true;
        }
    }

    if (needCreate) {
        const uint64_t nowTick = Platform::GetTickMs();
        if (g_udpAssociateBackoff.ShouldSkip(nowTick)) {
            errno = ECONNREFUSED;
            return false;
        }

        const int tcp = ConnectTcpToProxyServer(config.proxy);
        if (tcp < 0) {
            NoteUdpAssociateUnavailable("无法连接代理服务器");
            errno = ECONNREFUSED;
            return false;
        }

        Network::Socks5Udp::UdpAssociateResult assoc{};
        if (!Network::Socks5Udp::UdpAssociate(tcp, nullptr, 0, &assoc)) {
            ::close(tcp);
            NoteUdpAssociateUnavailable("代理拒绝或不支持 UDP ASSOCIATE");
            errno = ECONNREFUSED;
            return false;
        }
        g_udpAssociateBackoff.RecordSuccess();

        UdpProxyContext created{};
        created.udpSock = udpSock;
        created.controlSock = tcp;
        created.relayAddr = assoc.relayAddr;
        created.relayAddrLen = static_cast<socklen_t>(assoc.relayAddrLen);
        created.createdTick = nowTick;
        if (!defaultTargetHost.empty() && defaultTargetPort != 0) {
            created.defaultTargetHost = defaultTargetHost;
            created.defaultTargetPort = defaultTargetPort;
            created.hasDefaultTarget = true;
        }

        int orphanControl = INVALID_SOCKET;
        {
            std::lock_guard<std::mutex> lock(g_udpProxyMtx);
            auto it = g_udpProxy.find(udpSock);
            if (it == g_udpProxy.end()) {
                MarkFdTracked(udpSock, true);
                g_udpProxy[udpSock] = std::move(created);
            } else {
                orphanControl = created.controlSock;
                if (!defaultTargetHost.empty() && defaultTargetPort != 0) {
                    it->second.defaultTargetHost = defaultTargetHost;
                    it->second.defaultTargetPort = defaultTargetPort;
                    it->second.hasDefaultTarget = true;
                }
            }
        }
        if (orphanControl != INVALID_SOCKET) {
            ::close(orphanControl);
        }
    }

    sockaddr_storage relayForSock{};
    socklen_t relayForSockLen = 0;
    {
        std::lock_guard<std::mutex> lock(g_udpProxyMtx);
        auto it = g_udpProxy.find(udpSock);
        if (it == g_udpProxy.end()) {
            errno = ECONNREFUSED;
            return false;
        }
        if (it->second.relayConnected) return true;
        if (!BuildUdpRelayAddrForSocketFamily(socketFamily, it->second.relayAddr, it->second.relayAddrLen,
                                              &relayForSock, &relayForSockLen)) {
            errno = EAFNOSUPPORT;
            return false;
        }
    }

    if (relayForSock.ss_family == AF_INET6 &&
        !PrepareIpv4MappedProxyDestination(udpSock, *reinterpret_cast<const sockaddr_in6*>(&relayForSock))) {
        return false;
    }

    const int rc = ::connect(udpSock, reinterpret_cast<const sockaddr*>(&relayForSock), relayForSockLen);
    if (rc != 0 && errno != EISCONN) {
        return false;
    }

    std::lock_guard<std::mutex> lock(g_udpProxyMtx);
    auto it = g_udpProxy.find(udpSock);
    if (it != g_udpProxy.end()) it->second.relayConnected = true;
    return true;
}

bool TryGetUdpProxyDefaultTarget(int s, std::string* outHost, uint16_t* outPort) {
    if (!IsFdPotentiallyTracked(s)) return false;
    std::lock_guard<std::mutex> lock(g_udpProxyMtx);
    auto it = g_udpProxy.find(s);
    if (it == g_udpProxy.end() || !it->second.hasDefaultTarget) return false;
    if (outHost) *outHost = it->second.defaultTargetHost;
    if (outPort) *outPort = it->second.defaultTargetPort;
    return true;
}

bool IsUdpSocketProxied(int s) {
    if (!IsFdPotentiallyTracked(s)) return false;
    std::lock_guard<std::mutex> lock(g_udpProxyMtx);
    return g_udpProxy.find(s) != g_udpProxy.end();
}

void UpdateUdpProxyDefaultTarget(int s, const std::string& host, uint16_t port) {
    if (s < 0 || host.empty() || port == 0) return;
    std::lock_guard<std::mutex> lock(g_udpProxyMtx);
    auto it = g_udpProxy.find(s);
    if (it == g_udpProxy.end()) return;
    it->second.defaultTargetHost = host;
    it->second.defaultTargetPort = port;
    it->second.hasDefaultTarget = true;
}

bool ShouldProxyUdpByRule(const sockaddr* dst, const std::string& host, uint16_t port) {
    const auto& config = Core::Config::Instance();
    if (IsSockaddrLoopback(dst) || port == 53) return false;
    std::string ip;
    bool isV6 = false;
    SockaddrToIp(dst, &ip, &isV6);
    std::string action;
    config.rules.MatchRouting(host, ip, isV6, port, "udp", &action, nullptr);
    return action != "direct";
}

int PerformProxyUdpConnect(int s, const sockaddr* name, socklen_t namelen) {
    std::string host;
    uint16_t port = 0;
    if (!ResolveOriginalTarget(name, &host, &port) || host.empty() || port == 0) {
        return ::connect(s, name, namelen);
    }
    if (!ShouldProxyUdpByRule(name, host, port)) {
        return ::connect(s, name, namelen);
    }
    if (!EnsureUdpProxyReadyMac(s, name->sa_family, host, port)) {
        if (Core::Config::Instance().rules.udp_fallback == "direct") {
            CleanupUdpProxyContext(s);
            return ::connect(s, name, namelen);
        }
        return -1;
    }
    UpdateUdpProxyDefaultTarget(s, host, port);
    RememberSocketTarget(s, host, port);
    return 0;
}

int PerformProxyConnectMac(int s, const struct sockaddr* name, socklen_t namelen) {
    const auto& config = Core::Config::Instance();
    LogRuntimeConfigSummaryOnce();

    if (!name) {
        errno = EFAULT;
        return -1;
    }
    if (namelen < offsetof(sockaddr, sa_family) + sizeof(name->sa_family)) {
        errno = EINVAL;
        return -1;
    }
    if (name->sa_family == AF_UNIX) {
        return ::connect(s, name, namelen);
    }
    if (name->sa_family == AF_INET && namelen < sizeof(sockaddr_in)) {
        errno = EINVAL;
        return -1;
    }
    if (name->sa_family == AF_INET6 && namelen < sizeof(sockaddr_in6)) {
        errno = EINVAL;
        return -1;
    }

    if (Network::IsLoopbackSockaddr(name, static_cast<int>(namelen))) {
        CleanupUdpProxyContext(s);
        ForgetSocketTarget(s);
        const int rc = ::connect(s, name, namelen);
        const int err = rc < 0 ? errno : 0;
        UpdateLocalBypassSocketAfterConnect(s, rc == 0, err);
        if (rc < 0) errno = err;
        return rc;
    }
    SetLocalBypassSocket(s, false);

    if (config.proxy.port != 0) {
        int soType = 0;
        if (TryGetSocketType(s, &soType) && soType != SOCK_STREAM) {
            if (soType == SOCK_DGRAM) {
                const Core::UdpAction udpAction = GetEffectiveUdpAction(config);
                if (udpAction == Core::UdpAction::Block) {
                    uint16_t dstPort = 0;
                    const bool hasPort = TryGetSockaddrPort(name, &dstPort);
                    if (!IsUdpBlockExempt(config, name, hasPort, dstPort)) {
                        if (ShouldLogUdpBlock()) {
                            Core::Logger::Warn("connect: 已阻止 UDP 连接(" + GetUdpPolicyLabel(config) + "), sock=" +
                                               std::to_string(s) + ", dst=" + SockaddrToString(name));
                        }
                        errno = EACCES;
                        return -1;
                    }
                    return ::connect(s, name, namelen);
                }
                if (udpAction == Core::UdpAction::Proxy) {
                    return PerformProxyUdpConnect(s, name, namelen);
                }
            }
            return ::connect(s, name, namelen);
        }
    }

    if (name->sa_family == AF_INET6) {
        const auto* addr6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (!IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr) && config.proxy.port != 0) {
            if (config.rules.ipv6_mode == "direct") {
                return ::connect(s, name, namelen);
            }
            if (config.rules.ipv6_mode != "proxy") {
                errno = EAFNOSUPPORT;
                return -1;
            }
        }
    } else if (name->sa_family != AF_INET) {
        if (config.proxy.port != 0) {
            errno = EAFNOSUPPORT;
            return -1;
        }
        return ::connect(s, name, namelen);
    }

    std::string originalHost;
    uint16_t originalPort = 0;
    if (!ResolveOriginalTarget(name, &originalHost, &originalPort)) {
        return ::connect(s, name, namelen);
    }

    if (Network::IsLoopbackHost(originalHost) || IsProxySelfTarget(originalHost, originalPort, config.proxy)) {
        return ::connect(s, name, namelen);
    }

    std::string addrIp;
    bool addrIsV6 = false;
    SockaddrToIp(name, &addrIp, &addrIsV6);
    std::string routeAction;
    std::string routeRule;
    const bool routeMatched = config.rules.MatchRouting(originalHost, addrIp, addrIsV6, originalPort, "tcp",
                                                        &routeAction, &routeRule);
    if (!routeAction.empty() && routeAction == "direct") {
        sockaddr_storage directAddr{};
        socklen_t directLen = 0;
        const sockaddr* direct = ResolveDirectTarget(name, namelen, originalHost, originalPort, "[Route] direct",
                                                     &directAddr, &directLen);
        return ::connect(s, direct, directLen);
    }
    (void)routeMatched;

    if (originalPort == 53 && (config.rules.dns_mode == "direct" || config.rules.dns_mode.empty())) {
        sockaddr_storage directAddr{};
        socklen_t directLen = 0;
        const sockaddr* direct = ResolveDirectTarget(name, namelen, originalHost, originalPort, "DNS 直连",
                                                     &directAddr, &directLen);
        return ::connect(s, direct, directLen);
    }

    if (!config.rules.IsPortAllowed(originalPort)) {
        sockaddr_storage directAddr{};
        socklen_t directLen = 0;
        const sockaddr* direct = ResolveDirectTarget(name, namelen, originalHost, originalPort, "端口白名单外直连",
                                                     &directAddr, &directLen);
        return ::connect(s, direct, directLen);
    }

    if (config.proxy.port == 0) {
        return ::connect(s, name, namelen);
    }

    if (ShouldLogRouteDecisionInfo()) {
        Core::Logger::Info("正重定向 " + originalHost + ":" + std::to_string(originalPort) +
                           " 到代理, sock=" + std::to_string(s));
    }

    Network::ScopedHandshakeTimeouts handshakeTimeouts(s, config.timeout.recv_ms, config.timeout.send_ms);

    int rc = 0;
    if (name->sa_family == AF_INET6) {
        sockaddr_in6 proxyAddr6{};
        if (!BuildProxyAddrV6(config.proxy, &proxyAddr6)) {
            errno = EINVAL;
            return -1;
        }
        if (!PrepareIpv4MappedProxyDestination(s, proxyAddr6)) {
            return -1;
        }
        rc = ::connect(s, reinterpret_cast<const sockaddr*>(&proxyAddr6), sizeof(proxyAddr6));
    } else {
        sockaddr_in proxyAddr{};
        if (!BuildProxyAddr(config.proxy, &proxyAddr)) {
            errno = EINVAL;
            return -1;
        }
        rc = ::connect(s, reinterpret_cast<const sockaddr*>(&proxyAddr), sizeof(proxyAddr));
    }

    if (rc != 0) {
        const int err = errno;
        if (err == EINPROGRESS || err == EWOULDBLOCK || err == EAGAIN) {
            if (!Network::SocketIo::WaitConnect(s, config.timeout.connect_ms)) {
                const int waitErr = errno;
                Core::Logger::Error("连接代理服务器超时或失败, sock=" + std::to_string(s) +
                                    ", errno=" + std::to_string(waitErr));
                errno = waitErr != 0 ? waitErr : ETIMEDOUT;
                return -1;
            }
        } else {
            Core::Logger::Error("连接代理服务器失败, sock=" + std::to_string(s) +
                                ", errno=" + std::to_string(err));
            errno = err;
            return -1;
        }
    }

    if (!DoProxyHandshake(s, originalHost, originalPort)) {
        return -1;
    }
    return 0;
}

// ============= DNS Wire Packet Synthesis (for libresolv res_9_nsearch) =============
int BuildDnsFakeResponse(const char* dname, int type, uint32_t fakeIpNetOrder, u_char* answer, int anslen) {
    if (!dname || !answer || anslen < 12) return -1;

    std::vector<uint8_t> qname;
    std::string host(dname);
    while (!host.empty() && host.back() == '.') host.pop_back();
    if (host.empty() || host.size() > 253) return -1;

    size_t start = 0;
    while (start <= host.size()) {
        size_t dot = host.find('.', start);
        std::string_view label = (dot == std::string::npos)
            ? std::string_view(host).substr(start)
            : std::string_view(host).substr(start, dot - start);
        if (label.empty() || label.size() > 63) return -1;
        qname.push_back(static_cast<uint8_t>(label.size()));
        for (char c : label) qname.push_back(static_cast<uint8_t>(c));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    qname.push_back(0x00);

    const bool isARecord = (type == 1 /* T_A / ns_t_a */);
    const size_t questionLen = qname.size() + 4;
    const size_t rrLen = isARecord ? 16 : 0; // 2(ptr) + 2(type) + 2(class) + 4(ttl) + 2(rdlen) + 4(rdata)
    const size_t totalLen = 12 + questionLen + rrLen;
    if (totalLen > static_cast<size_t>(anslen)) return -1;

    std::memset(answer, 0, totalLen);
    // Header: ID=0x1234, Flags=0x8180 (QR=1, RD=1, RA=1, NOERROR)
    answer[0] = 0x12;
    answer[1] = 0x34;
    answer[2] = 0x81;
    answer[3] = 0x80;
    answer[5] = 0x01; // QDCOUNT = 1
    answer[7] = isARecord ? 0x01 : 0x00; // ANCOUNT

    size_t pos = 12;
    std::memcpy(answer + pos, qname.data(), qname.size());
    pos += qname.size();
    answer[pos++] = static_cast<uint8_t>((type >> 8) & 0xFF);
    answer[pos++] = static_cast<uint8_t>(type & 0xFF);
    answer[pos++] = 0x00;
    answer[pos++] = 0x01; // QCLASS = IN

    if (isARecord) {
        answer[pos++] = 0xC0;
        answer[pos++] = 0x0C; // Name pointer to offset 12
        answer[pos++] = 0x00;
        answer[pos++] = 0x01; // TYPE = A
        answer[pos++] = 0x00;
        answer[pos++] = 0x01; // CLASS = IN
        answer[pos++] = 0x00;
        answer[pos++] = 0x00;
        answer[pos++] = 0x00;
        answer[pos++] = 0x3C; // TTL = 60s
        answer[pos++] = 0x00;
        answer[pos++] = 0x04; // RDLENGTH = 4
        std::memcpy(answer + pos, &fakeIpNetOrder, 4);
        pos += 4;
    }

    return static_cast<int>(pos);
}

bool TryAllocFakeIpForDomain(const std::string& node, uint16_t port, uint32_t* outFakeIpNetOrder) {
    if (!outFakeIpNetOrder || node.empty()) return false;
    const auto& config = Core::Config::Instance();
    if (!ShouldAllocFakeIp(config)) return false;
    if (Network::IsLoopbackHost(node) || IsIpLiteralHost(node)) return false;

    std::string routeAction;
    std::string routeRule;
    const bool routeMatched = config.rules.MatchRouting(node, "", false, port, "tcp", &routeAction, &routeRule);
    (void)routeMatched;
    if (!routeAction.empty() && routeAction == "direct") {
        return false;
    }

    const uint32_t fakeIp = Network::FakeIP::Instance().Alloc(node);
    if (fakeIp == 0) return false;
    *outFakeIpNetOrder = fakeIp;
    return true;
}

// ============= Child Process Environment Propagation =============
bool ShouldAutoInjectLanguageServerNodeChild(const Core::Config& config, const std::string& childName) {
    if (!config.childInjection) return false;
    if (ToLowerAsciiCopy(config.childInjectionMode) == "inherit") return false;
    const std::string lowerChild = ToLowerAsciiCopy(childName);
    if (lowerChild != "node" && lowerChild != "node.exe") return false;
    return IsLanguageServerProcessName(Platform::GetCurrentProcessBaseName());
}

bool ShouldAutoInjectAcpServerChild(const Core::Config& config, const std::string& childName) {
    if (!config.childInjection) return false;
    if (ToLowerAsciiCopy(config.childInjectionMode) == "inherit") return false;
    if (!IsAcpServerChainChildName(childName)) return false;
    return IsAgyAcpServerProcessName(Platform::GetCurrentProcessBaseName());
}

bool ShouldAutoInjectMacAntigravityChild(const Core::Config& config, const std::string& childName) {
    if (!config.childInjection) return false;
    const std::string lowerSelf = ToLowerAsciiCopy(Platform::GetCurrentProcessBaseName());
    if (!Hooks::IsAntigravityHostProcessName(lowerSelf)) return false;
    return Hooks::IsAntigravityHostProcessName(childName) ||
           IsLanguageServerProcessName(childName) ||
           ToLowerAsciiCopy(childName).find("agy-desktop-") == 0;
}

bool ShouldInjectChildMac(const std::string& targetPath) {
    const auto& config = Core::Config::Instance();
    if (!config.childInjection) return false;
    const std::string baseName = Platform::BaseNameOf(targetPath);
    if (config.IsChildInjectionExcluded(baseName)) return false;

    const bool compatNode = ShouldAutoInjectLanguageServerNodeChild(config, baseName);
    const bool compatAcp = ShouldAutoInjectAcpServerChild(config, baseName);
    const bool compatMac = ShouldAutoInjectMacAntigravityChild(config, baseName);
    return ToLowerAsciiCopy(config.childInjectionMode) == "inherit" ||
           config.ShouldInject(baseName) ||
           compatNode || compatAcp || compatMac;
}

std::string RemoveDylibFromList(const std::string& list, const std::string& dylibPath) {
    std::string out;
    size_t start = 0;
    while (start <= list.size()) {
        const size_t colon = list.find(':', start);
        const std::string item = (colon == std::string::npos) ? list.substr(start) : list.substr(start, colon - start);
        if (!item.empty() && item != dylibPath && Platform::BaseNameOf(item) != "libantigravity_proxy.dylib") {
            if (!out.empty()) out.push_back(':');
            out += item;
        }
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return out;
}

struct BuiltEnv {
    std::vector<std::string> storage;
    std::vector<char*> ptrs;
};

BuiltEnv BuildChildEnv(char* const envp[], bool injectChild) {
    BuiltEnv res;
    char* const* src = envp ? envp : (*_NSGetEnviron());
    const std::string selfDylib = Platform::GetCurrentModulePath();
    const std::string resolvedCfg = Core::Config::Instance().resolvedConfigPath;

    bool hasDyld = false;
    bool hasCfg = false;
    if (src) {
        for (size_t i = 0; src[i] != nullptr; ++i) {
            const std::string entry(src[i]);
            if (entry.compare(0, 22, "DYLD_INSERT_LIBRARIES=") == 0) {
                hasDyld = true;
                const std::string val = entry.substr(22);
                if (injectChild && !selfDylib.empty()) {
                    if (val.empty()) {
                        res.storage.push_back("DYLD_INSERT_LIBRARIES=" + selfDylib);
                    } else if (val.find(selfDylib) == std::string::npos) {
                        res.storage.push_back("DYLD_INSERT_LIBRARIES=" + selfDylib + ":" + val);
                    } else {
                        res.storage.push_back(entry);
                    }
                } else {
                    const std::string stripped = RemoveDylibFromList(val, selfDylib);
                    if (!stripped.empty()) {
                        res.storage.push_back("DYLD_INSERT_LIBRARIES=" + stripped);
                    }
                }
                continue;
            }
            if (entry.compare(0, 25, "ANTIGRAVITY_PROXY_CONFIG=") == 0) {
                hasCfg = true;
                if (injectChild) res.storage.push_back(entry);
                continue;
            }
            if (!injectChild && entry.compare(0, 31, "ANTIGRAVITY_PROXY_FORCE_INJECT=") == 0) {
                continue;
            }
            res.storage.push_back(entry);
        }
    }

    if (injectChild) {
        if (!hasDyld && !selfDylib.empty()) {
            res.storage.push_back("DYLD_INSERT_LIBRARIES=" + selfDylib);
        }
        if (!hasCfg && !resolvedCfg.empty()) {
            res.storage.push_back("ANTIGRAVITY_PROXY_CONFIG=" + resolvedCfg);
        }
    }

    res.ptrs.reserve(res.storage.size() + 1);
    for (auto& s : res.storage) {
        res.ptrs.push_back(&s[0]);
    }
    res.ptrs.push_back(nullptr);
    return res;
}

void LogChildSpawnDecision(const char* api, const std::string& targetPath, bool inject) {
    const std::string base = Platform::BaseNameOf(targetPath);
    if (inject) {
        Core::Logger::Info(std::string("拦截子进程启动 (") + api + ")，传播注入: target=" + base);
        return;
    }
    bool shouldLog = false;
    {
        std::lock_guard<std::mutex> lock(g_loggedSkipMtx);
        if (g_loggedSkipProcesses.size() >= kMaxLoggedSkipProcesses) g_loggedSkipProcesses.clear();
        if (g_loggedSkipProcesses.find(base) == g_loggedSkipProcesses.end()) {
            g_loggedSkipProcesses[base] = true;
            shouldLog = true;
        }
    }
    if (shouldLog) {
        Core::Logger::Info(std::string("[跳过] 子进程不注入 (") + api + "): target=" + base);
    }
}

// ============= Interposed Functions =============

int InterposedSocket(int domain, int type, int protocol) {
    const int s = ::socket(domain, type, protocol);
    if (s >= 0 &&
        g_hooksActive.load(std::memory_order_acquire) &&
        g_networkHooksEnabled.load(std::memory_order_acquire) &&
        !Platform::IsHookBypassed()) {
        if (domain == AF_INET6 && Core::Config::Instance().proxy.port != 0 &&
            Core::Config::Instance().rules.ipv6_mode == "proxy") {
            int err = 0;
            Network::EnsureIpv6DualStack(s, domain, &err);
        }
    }
    return s;
}

int InterposedConnect(int s, const struct sockaddr* name, socklen_t namelen) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed()) {
        return ::connect(s, name, namelen);
    }
    return PerformProxyConnectMac(s, name, namelen);
}

int InterposedConnectX(int s, const sa_endpoints_t* endpoints, sae_associd_t associd,
                       unsigned int flags, const struct iovec* iov, unsigned int iovcnt,
                       size_t* len, sae_connid_t* connid) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || !endpoints || !endpoints->sae_dstaddr) {
        return ::connectx(s, endpoints, associd, flags, iov, iovcnt, len, connid);
    }

    if (endpoints->sae_dstaddr->sa_family == AF_UNIX ||
        Network::IsLoopbackSockaddr(endpoints->sae_dstaddr, static_cast<int>(endpoints->sae_dstaddrlen))) {
        const int rc = ::connectx(s, endpoints, associd, flags, iov, iovcnt, len, connid);
        const int err = rc < 0 ? errno : 0;
        UpdateLocalBypassSocketAfterConnect(s, rc == 0, err);
        if (rc < 0) errno = err;
        return rc;
    }

    if (endpoints->sae_srcaddr && endpoints->sae_srcaddrlen > 0) {
        if (::bind(s, endpoints->sae_srcaddr, endpoints->sae_srcaddrlen) != 0) {
            return -1;
        }
    }

    if (PerformProxyConnectMac(s, endpoints->sae_dstaddr, endpoints->sae_dstaddrlen) != 0) {
        return -1;
    }

    size_t writtenTotal = 0;
    if (iov && iovcnt > 0) {
        Platform::ScopedHookBypass bypass;
        Platform::DisableSigPipe(s);
        for (unsigned int i = 0; i < iovcnt; ++i) {
            if (!iov[i].iov_base || iov[i].iov_len == 0) continue;
            if (!Network::SocketIo::SendAll(s, static_cast<const char*>(iov[i].iov_base),
                                            static_cast<int>(iov[i].iov_len),
                                            Core::Config::Instance().timeout.send_ms)) {
                return -1;
            }
            writtenTotal += iov[i].iov_len;
        }
    }
    if (len) *len = writtenTotal;
    if (connid) *connid = 1;
    return 0;
}

int InterposedGetAddrInfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || !node) {
        return ::getaddrinfo(node, service, hints, res);
    }
    if (hints && (hints->ai_flags & AI_NUMERICHOST)) {
        return ::getaddrinfo(node, service, hints, res);
    }

    const uint16_t port = ParseServiceNameToPortA(service, "tcp");
    uint32_t fakeIp = 0;
    if (TryAllocFakeIpForDomain(node, port, &fakeIp)) {
        const std::string fakeIpStr = Network::FakeIP::IpToString(fakeIp);
        const int family = hints ? hints->ai_family : AF_UNSPEC;
        std::string fakeNode = fakeIpStr;
        if (family == AF_INET6) {
            fakeNode = "::ffff:" + fakeIpStr;
        } else if (family != AF_UNSPEC && family != AF_INET) {
            return ::getaddrinfo(node, service, hints, res);
        }

        addrinfo numericHints{};
        if (hints) {
            numericHints = *hints;
        } else {
            numericHints.ai_family = AF_UNSPEC;
        }
        numericHints.ai_flags |= AI_NUMERICHOST;

        Platform::ScopedHookBypass bypass;
        const int rc = ::getaddrinfo(fakeNode.c_str(), service, &numericHints, res);
        if (rc == 0) return 0;
    }

    return ::getaddrinfo(node, service, hints, res);
}

void InterposedFreeAddrInfo(struct addrinfo* ai) {
    ::freeaddrinfo(ai);
}

struct hostent* InterposedGetHostByName(const char* name) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || !name) {
        return ::gethostbyname(name);
    }
    uint32_t fakeIp = 0;
    if (TryAllocFakeIpForDomain(name, 0, &fakeIp)) {
        const std::string fakeIpStr = Network::FakeIP::IpToString(fakeIp);
        Platform::ScopedHookBypass bypass;
        return ::gethostbyname(fakeIpStr.c_str());
    }
    return ::gethostbyname(name);
}

int InterposedRes9NSearch(res_state statp, const char* dname, int cls, int type, u_char* answer, int anslen) {
    if (g_hooksActive.load(std::memory_order_acquire) &&
        g_networkHooksEnabled.load(std::memory_order_acquire) &&
        !Platform::IsHookBypassed() &&
        dname && cls == 1 /* C_IN */ && (type == 1 /* T_A */ || type == 28 /* T_AAAA */)) {
        uint32_t fakeIp = 0;
        if (TryAllocFakeIpForDomain(dname, 0, &fakeIp)) {
            const int pktLen = BuildDnsFakeResponse(dname, type, fakeIp, answer, anslen);
            if (pktLen > 0) {
                return pktLen;
            }
        }
    }
    return ::res_9_nsearch(statp, dname, cls, type, answer, anslen);
}

int InterposedRes9Search(const char* dname, int cls, int type, u_char* answer, int anslen) {
    if (g_hooksActive.load(std::memory_order_acquire) &&
        g_networkHooksEnabled.load(std::memory_order_acquire) &&
        !Platform::IsHookBypassed() &&
        dname && cls == 1 && (type == 1 || type == 28)) {
        uint32_t fakeIp = 0;
        if (TryAllocFakeIpForDomain(dname, 0, &fakeIp)) {
            const int pktLen = BuildDnsFakeResponse(dname, type, fakeIp, answer, anslen);
            if (pktLen > 0) {
                return pktLen;
            }
        }
    }
    return ::res_9_search(dname, cls, type, answer, anslen);
}

ssize_t InterposedSend(int s, const void* buf, size_t len, int flags) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || IsLocalBypassSocket(s)) {
        return ::send(s, buf, len, flags);
    }

    const auto& config = Core::Config::Instance();
    if (config.proxy.port != 0 && GetEffectiveUdpAction(config) == Core::UdpAction::Proxy && IsUdpSocketProxied(s)) {
        std::string host;
        uint16_t port = 0;
        if (TryGetUdpProxyDefaultTarget(s, &host, &port) && !host.empty() && port != 0) {
            std::vector<uint8_t> packet;
            if (!Network::Socks5Udp::Wrap(host, port, static_cast<const uint8_t*>(buf), len, &packet)) {
                errno = ECONNREFUSED;
                return -1;
            }
            const ssize_t sent = ::send(s, packet.data(), packet.size(), flags);
            return sent < 0 ? -1 : static_cast<ssize_t>(len);
        }
    }

    const ssize_t rc = ::send(s, buf, len, flags);
    if (rc > 0 && config.trafficLogging) {
        Network::TrafficMonitor::Instance().LogSend(s, static_cast<const char*>(buf), static_cast<int>(rc));
    }
    return rc;
}

ssize_t InterposedRecv(int s, void* buf, size_t len, int flags) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || IsLocalBypassSocket(s)) {
        return ::recv(s, buf, len, flags);
    }

    const auto& config = Core::Config::Instance();
    if (config.proxy.port != 0 && GetEffectiveUdpAction(config) == Core::UdpAction::Proxy && IsUdpSocketProxied(s)) {
        if ((flags & MSG_PEEK) != 0) {
            return ::recv(s, buf, len, flags);
        }
        std::vector<uint8_t> tmp(len + Network::Socks5Udp::kMaxUdpHeaderBytes);
        const ssize_t n = ::recv(s, tmp.data(), tmp.size(), flags);
        if (n <= 0) return n;
        Network::Socks5Udp::UnwrapResult unwrap{};
        if (!Network::Socks5Udp::Unwrap(tmp.data(), static_cast<size_t>(n), &unwrap)) {
            errno = EAGAIN;
            return -1;
        }
        const size_t copyLen = std::min(unwrap.payloadLen, len);
        if (copyLen > 0 && buf) std::memcpy(buf, unwrap.payload, copyLen);
        return static_cast<ssize_t>(copyLen);
    }

    const ssize_t rc = ::recv(s, buf, len, flags);
    if (rc > 0 && config.trafficLogging) {
        Network::TrafficMonitor::Instance().LogRecv(s, static_cast<const char*>(buf), static_cast<int>(rc));
    }
    return rc;
}

ssize_t InterposedSendTo(int s, const void* buf, size_t len, int flags, const struct sockaddr* to, socklen_t tolen) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed()) {
        return ::sendto(s, buf, len, flags, to, tolen);
    }

    if (to) {
        const bool isLocal = (to->sa_family == AF_UNIX) || Network::IsLoopbackSockaddr(to, static_cast<int>(tolen));
        SetLocalBypassSocket(s, isLocal);
        if (isLocal) {
            CleanupUdpProxyContext(s);
            ForgetSocketTarget(s);
            return ::sendto(s, buf, len, flags, to, tolen);
        }
    } else if (IsLocalBypassSocket(s)) {
        return ::sendto(s, buf, len, flags, to, tolen);
    }

    const auto& config = Core::Config::Instance();
    int soType = 0;
    if (config.proxy.port != 0 && TryGetSocketType(s, &soType) && soType == SOCK_DGRAM) {
        sockaddr_storage peer{};
        socklen_t peerLen = sizeof(peer);
        const sockaddr* dst = to;
        if (!dst && ::getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen) == 0) {
            dst = reinterpret_cast<const sockaddr*>(&peer);
        }

        const Core::UdpAction udpAction = GetEffectiveUdpAction(config);
        if (udpAction == Core::UdpAction::Block) {
            uint16_t dstPort = 0;
            const bool hasPort = TryGetSockaddrPort(dst, &dstPort);
            if (!IsUdpBlockExempt(config, dst, hasPort, dstPort)) {
                if (ShouldLogUdpBlock()) {
                    Core::Logger::Warn("sendto: 已阻止 UDP 发送(" + GetUdpPolicyLabel(config) + "), sock=" +
                                       std::to_string(s) + ", dst=" + (dst ? SockaddrToString(dst) : "(未知)"));
                }
                errno = EACCES;
                return -1;
            }
            return ::sendto(s, buf, len, flags, to, tolen);
        }

        if (udpAction == Core::UdpAction::Proxy) {
            std::string host;
            uint16_t port = 0;
            int family = AF_INET;
            if (dst) {
                family = dst->sa_family;
                if (!ResolveOriginalTarget(dst, &host, &port) || host.empty() || port == 0) {
                    errno = EINVAL;
                    return -1;
                }
                if (!ShouldProxyUdpByRule(dst, host, port)) {
                    return ::sendto(s, buf, len, flags, to, tolen);
                }
            } else if (!TryGetUdpProxyDefaultTarget(s, &host, &port)) {
                errno = EDESTADDRREQ;
                return -1;
            }

            if (!EnsureUdpProxyReadyMac(s, family, host, port)) {
                if (config.rules.udp_fallback == "direct" && dst) {
                    CleanupUdpProxyContext(s);
                    return ::sendto(s, buf, len, flags, to, tolen);
                }
                return -1;
            }
            UpdateUdpProxyDefaultTarget(s, host, port);
            RememberSocketTarget(s, host, port);

            std::vector<uint8_t> packet;
            if (!Network::Socks5Udp::Wrap(host, port, static_cast<const uint8_t*>(buf), len, &packet)) {
                errno = ECONNREFUSED;
                return -1;
            }
            const ssize_t sent = ::send(s, packet.data(), packet.size(), flags);
            return sent < 0 ? -1 : static_cast<ssize_t>(len);
        }
    }

    return ::sendto(s, buf, len, flags, to, tolen);
}

ssize_t InterposedSendMsg(int s, const struct msghdr* msg, int flags) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || !msg) {
        return ::sendmsg(s, msg, flags);
    }

    const sockaddr* to = static_cast<const sockaddr*>(msg->msg_name);
    const socklen_t tolen = msg->msg_namelen;
    if (to) {
        const bool isLocal = (to->sa_family == AF_UNIX) || Network::IsLoopbackSockaddr(to, static_cast<int>(tolen));
        SetLocalBypassSocket(s, isLocal);
        if (isLocal) {
            return ::sendmsg(s, msg, flags);
        }
    } else if (IsLocalBypassSocket(s)) {
        return ::sendmsg(s, msg, flags);
    }

    const auto& config = Core::Config::Instance();
    int soType = 0;
    if (config.proxy.port != 0 && TryGetSocketType(s, &soType) && soType == SOCK_DGRAM) {
        sockaddr_storage peer{};
        socklen_t peerLen = sizeof(peer);
        const sockaddr* dst = to;
        if (!dst && ::getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen) == 0) {
            dst = reinterpret_cast<const sockaddr*>(&peer);
        }

        const Core::UdpAction udpAction = GetEffectiveUdpAction(config);
        if (udpAction == Core::UdpAction::Block) {
            uint16_t dstPort = 0;
            const bool hasPort = TryGetSockaddrPort(dst, &dstPort);
            if (!IsUdpBlockExempt(config, dst, hasPort, dstPort)) {
                if (ShouldLogUdpBlock()) {
                    Core::Logger::Warn("sendmsg: 已阻止 UDP 发送(" + GetUdpPolicyLabel(config) + "), sock=" +
                                       std::to_string(s) + ", dst=" + (dst ? SockaddrToString(dst) : "(未知)"));
                }
                errno = EACCES;
                return -1;
            }
            return ::sendmsg(s, msg, flags);
        }

        if (udpAction == Core::UdpAction::Proxy) {
            std::string host;
            uint16_t port = 0;
            int family = AF_INET;
            if (dst) {
                family = dst->sa_family;
                if (!ResolveOriginalTarget(dst, &host, &port) || host.empty() || port == 0) {
                    errno = EINVAL;
                    return -1;
                }
                if (!ShouldProxyUdpByRule(dst, host, port)) {
                    return ::sendmsg(s, msg, flags);
                }
            } else if (!TryGetUdpProxyDefaultTarget(s, &host, &port)) {
                errno = EDESTADDRREQ;
                return -1;
            }

            if (!EnsureUdpProxyReadyMac(s, family, host, port)) {
                if (config.rules.udp_fallback == "direct" && dst) {
                    CleanupUdpProxyContext(s);
                    return ::sendmsg(s, msg, flags);
                }
                return -1;
            }
            UpdateUdpProxyDefaultTarget(s, host, port);

            std::vector<uint8_t> payload;
            for (int i = 0; i < msg->msg_iovlen; ++i) {
                const auto* base = static_cast<const uint8_t*>(msg->msg_iov[i].iov_base);
                if (base && msg->msg_iov[i].iov_len > 0) {
                    payload.insert(payload.end(), base, base + msg->msg_iov[i].iov_len);
                }
            }
            std::vector<uint8_t> packet;
            if (!Network::Socks5Udp::Wrap(host, port, payload.data(), payload.size(), &packet)) {
                errno = ECONNREFUSED;
                return -1;
            }
            const ssize_t sent = ::send(s, packet.data(), packet.size(), flags);
            return sent < 0 ? -1 : static_cast<ssize_t>(payload.size());
        }
    }

    return ::sendmsg(s, msg, flags);
}

ssize_t InterposedRecvFrom(int s, void* buf, size_t len, int flags, struct sockaddr* from, socklen_t* fromlen) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || IsLocalBypassSocket(s)) {
        return ::recvfrom(s, buf, len, flags, from, fromlen);
    }

    const auto& config = Core::Config::Instance();
    if (config.proxy.port != 0 && GetEffectiveUdpAction(config) == Core::UdpAction::Proxy && IsUdpSocketProxied(s)) {
        if ((flags & MSG_PEEK) != 0) {
            return ::recvfrom(s, buf, len, flags, from, fromlen);
        }
        std::vector<uint8_t> tmp(len + Network::Socks5Udp::kMaxUdpHeaderBytes);
        sockaddr_storage dummyFrom{};
        socklen_t dummyLen = sizeof(dummyFrom);
        const ssize_t n = ::recvfrom(s, tmp.data(), tmp.size(), flags,
                                     reinterpret_cast<sockaddr*>(&dummyFrom), &dummyLen);
        if (n <= 0) return n;

        Network::Socks5Udp::UnwrapResult unwrap{};
        if (!Network::Socks5Udp::Unwrap(tmp.data(), static_cast<size_t>(n), &unwrap)) {
            errno = EAGAIN;
            return -1;
        }
        const size_t copyLen = std::min(unwrap.payloadLen, len);
        if (copyLen > 0 && buf) std::memcpy(buf, unwrap.payload, copyLen);
        if (from && fromlen && unwrap.srcLen > 0) {
            const socklen_t copyAddrLen = std::min(*fromlen, static_cast<socklen_t>(unwrap.srcLen));
            std::memcpy(from, &unwrap.src, copyAddrLen);
            *fromlen = static_cast<socklen_t>(unwrap.srcLen);
        }
        return static_cast<ssize_t>(copyLen);
    }

    return ::recvfrom(s, buf, len, flags, from, fromlen);
}

ssize_t InterposedRecvMsg(int s, struct msghdr* msg, int flags) {
    if (!g_hooksActive.load(std::memory_order_acquire) ||
        !g_networkHooksEnabled.load(std::memory_order_acquire) ||
        Platform::IsHookBypassed() || IsLocalBypassSocket(s) || !msg) {
        return ::recvmsg(s, msg, flags);
    }

    const auto& config = Core::Config::Instance();
    if (config.proxy.port != 0 && GetEffectiveUdpAction(config) == Core::UdpAction::Proxy && IsUdpSocketProxied(s)) {
        if ((flags & MSG_PEEK) != 0) {
            return ::recvmsg(s, msg, flags);
        }
        size_t totalCap = 0;
        for (int i = 0; i < msg->msg_iovlen; ++i) totalCap += msg->msg_iov[i].iov_len;
        std::vector<uint8_t> tmp(totalCap + Network::Socks5Udp::kMaxUdpHeaderBytes);
        sockaddr_storage dummyFrom{};
        socklen_t dummyLen = sizeof(dummyFrom);
        const ssize_t n = ::recvfrom(s, tmp.data(), tmp.size(), flags,
                                     reinterpret_cast<sockaddr*>(&dummyFrom), &dummyLen);
        if (n <= 0) return n;

        Network::Socks5Udp::UnwrapResult unwrap{};
        if (!Network::Socks5Udp::Unwrap(tmp.data(), static_cast<size_t>(n), &unwrap)) {
            errno = EAGAIN;
            return -1;
        }
        size_t copied = 0;
        for (int i = 0; i < msg->msg_iovlen && copied < unwrap.payloadLen; ++i) {
            auto* dst = static_cast<uint8_t*>(msg->msg_iov[i].iov_base);
            const size_t cap = msg->msg_iov[i].iov_len;
            if (!dst || cap == 0) continue;
            const size_t take = std::min(cap, unwrap.payloadLen - copied);
            std::memcpy(dst, unwrap.payload + copied, take);
            copied += take;
        }
        if (msg->msg_name && msg->msg_namelen > 0 && unwrap.srcLen > 0) {
            const socklen_t copyAddrLen = std::min(msg->msg_namelen, static_cast<socklen_t>(unwrap.srcLen));
            std::memcpy(msg->msg_name, &unwrap.src, copyAddrLen);
            msg->msg_namelen = static_cast<socklen_t>(unwrap.srcLen);
        }
        msg->msg_flags = 0;
        return static_cast<ssize_t>(copied);
    }

    return ::recvmsg(s, msg, flags);
}

int InterposedShutdown(int s, int how) {
    return ::shutdown(s, how);
}

int InterposedClose(int fd) {
    const int rc = ::close(fd);
    if (rc == 0 &&
        g_hooksActive.load(std::memory_order_acquire) &&
        !Platform::IsHookBypassed() &&
        IsFdPotentiallyTracked(fd)) {
        CleanupTrackedSocket(fd);
    }
    return rc;
}

int InterposedPosixSpawn(pid_t* pid, const char* path, const posix_spawn_file_actions_t* file_actions,
                         const posix_spawnattr_t* attrp, char* const argv[], char* const envp[]) {
    if (!g_hooksActive.load(std::memory_order_acquire) || Platform::IsHookBypassed() || !path) {
        return ::posix_spawn(pid, path, file_actions, attrp, argv, envp);
    }
    const bool inject = ShouldInjectChildMac(path);
    LogChildSpawnDecision("posix_spawn", path, inject);
    BuiltEnv childEnv = BuildChildEnv(envp, inject);
    return ::posix_spawn(pid, path, file_actions, attrp, argv, childEnv.ptrs.data());
}

int InterposedPosixSpawnP(pid_t* pid, const char* file, const posix_spawn_file_actions_t* file_actions,
                          const posix_spawnattr_t* attrp, char* const argv[], char* const envp[]) {
    if (!g_hooksActive.load(std::memory_order_acquire) || Platform::IsHookBypassed() || !file) {
        return ::posix_spawnp(pid, file, file_actions, attrp, argv, envp);
    }
    const bool inject = ShouldInjectChildMac(file);
    LogChildSpawnDecision("posix_spawnp", file, inject);
    BuiltEnv childEnv = BuildChildEnv(envp, inject);
    return ::posix_spawnp(pid, file, file_actions, attrp, argv, childEnv.ptrs.data());
}

int InterposedExecve(const char* path, char* const argv[], char* const envp[]) {
    if (!g_hooksActive.load(std::memory_order_acquire) || Platform::IsHookBypassed() || !path) {
        return ::execve(path, argv, envp);
    }
    const bool inject = ShouldInjectChildMac(path);
    LogChildSpawnDecision("execve", path, inject);
    BuiltEnv childEnv = BuildChildEnv(envp, inject);
    return ::execve(path, argv, childEnv.ptrs.data());
}

DYLD_INTERPOSE(InterposedSocket, socket)
DYLD_INTERPOSE(InterposedConnect, connect)
DYLD_INTERPOSE(InterposedConnectX, connectx)
DYLD_INTERPOSE(InterposedGetAddrInfo, getaddrinfo)
DYLD_INTERPOSE(InterposedFreeAddrInfo, freeaddrinfo)
DYLD_INTERPOSE(InterposedGetHostByName, gethostbyname)
DYLD_INTERPOSE(InterposedRes9NSearch, res_9_nsearch)
DYLD_INTERPOSE(InterposedRes9Search, res_9_search)
DYLD_INTERPOSE(InterposedSend, send)
DYLD_INTERPOSE(InterposedRecv, recv)
DYLD_INTERPOSE(InterposedSendTo, sendto)
DYLD_INTERPOSE(InterposedSendMsg, sendmsg)
DYLD_INTERPOSE(InterposedRecvFrom, recvfrom)
DYLD_INTERPOSE(InterposedRecvMsg, recvmsg)
DYLD_INTERPOSE(InterposedShutdown, shutdown)
DYLD_INTERPOSE(InterposedClose, close)
DYLD_INTERPOSE(InterposedPosixSpawn, posix_spawn)
DYLD_INTERPOSE(InterposedPosixSpawnP, posix_spawnp)
DYLD_INTERPOSE(InterposedExecve, execve)

}  // namespace

namespace HooksMac {

void Install(bool enableNetworkHooks) {
    g_networkHooksEnabled.store(enableNetworkHooks, std::memory_order_release);
    g_hooksActive.store(true, std::memory_order_release);
    Core::Logger::Info(enableNetworkHooks
        ? "[macOS] DYLD_INTERPOSE Hooks 已激活 (网络 + 子进程传播)"
        : "[macOS] DYLD_INTERPOSE Hooks 已激活 (仅子进程传播)");
}

void Uninstall() {
    g_hooksActive.store(false, std::memory_order_release);
    g_networkHooksEnabled.store(false, std::memory_order_release);

    std::unordered_map<int, UdpProxyContext> tmpUdp;
    {
        std::lock_guard<std::mutex> lock(g_udpProxyMtx);
        tmpUdp.swap(g_udpProxy);
    }
    for (auto& kv : tmpUdp) {
        if (kv.second.controlSock != INVALID_SOCKET) {
            ::close(kv.second.controlSock);
        }
    }
    {
        std::lock_guard<std::mutex> lock(g_socketTargetsMtx);
        g_socketTargets.clear();
    }
    {
        std::unique_lock<std::shared_mutex> lock(g_localBypassMtx);
        g_localBypassSockets.clear();
    }
}

bool IsProxyReachable() {
    const int s = ConnectTcpToProxyServer(Core::Config::Instance().proxy);
    if (s == INVALID_SOCKET) return false;
    Platform::ScopedHookBypass bypass;
    ::close(s);
    return true;
}

}  // namespace HooksMac
