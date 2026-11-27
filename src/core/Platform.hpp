#pragma once

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cstdint>
#include <string>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <string>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>
#ifdef __APPLE__
#include <crt_externs.h>
#include <mach-o/dyld.h>
#include <resolv.h>
#endif

using SOCKET = int;
constexpr SOCKET INVALID_SOCKET = -1;
constexpr int SOCKET_ERROR = -1;

inline int closesocket(SOCKET s) {
    return ::close(s);
}

inline int WSAGetLastError() {
    return errno;
}

inline void WSASetLastError(int err) {
    errno = err;
}

#ifndef WSAEINVAL
#define WSAEINVAL EINVAL
#endif
#ifndef WSAEFAULT
#define WSAEFAULT EFAULT
#endif
#ifndef WSAETIMEDOUT
#define WSAETIMEDOUT ETIMEDOUT
#endif
#ifndef WSAECONNRESET
#define WSAECONNRESET ECONNRESET
#endif
#ifndef WSAECONNREFUSED
#define WSAECONNREFUSED ECONNREFUSED
#endif
#ifndef WSAEWOULDBLOCK
#define WSAEWOULDBLOCK EWOULDBLOCK
#endif
#ifndef WSAEINPROGRESS
#define WSAEINPROGRESS EINPROGRESS
#endif
#ifndef WSAEALREADY
#define WSAEALREADY EALREADY
#endif
#ifndef WSAEISCONN
#define WSAEISCONN EISCONN
#endif
#ifndef WSAENOTCONN
#define WSAENOTCONN ENOTCONN
#endif
#ifndef WSAEAFNOSUPPORT
#define WSAEAFNOSUPPORT EAFNOSUPPORT
#endif
#ifndef WSAEACCES
#define WSAEACCES EACCES
#endif
#ifndef WSAEMSGSIZE
#define WSAEMSGSIZE EMSGSIZE
#endif
#ifndef WSAEADDRNOTAVAIL
#define WSAEADDRNOTAVAIL EADDRNOTAVAIL
#endif
#ifndef WSAEDESTADDRREQ
#define WSAEDESTADDRREQ EDESTADDRREQ
#endif
#endif

namespace Platform {

#ifdef _WIN32
inline int& HookBypassDepth() {
    static thread_local int depth = 0;
    return depth;
}

inline bool IsHookBypassed() {
    return HookBypassDepth() > 0;
}

struct ScopedHookBypass {
    ScopedHookBypass() { ++HookBypassDepth(); }
    ~ScopedHookBypass() { --HookBypassDepth(); }
    ScopedHookBypass(const ScopedHookBypass&) = delete;
    ScopedHookBypass& operator=(const ScopedHookBypass&) = delete;
};
#else
namespace detail {
inline pthread_key_t& BypassKey() {
    static pthread_key_t key = 0;
    return key;
}
inline pthread_once_t& BypassKeyOnce() {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    return once;
}
inline void InitBypassKey() {
    ::pthread_key_create(&BypassKey(), nullptr);
}
inline intptr_t GetBypassDepth() {
    ::pthread_once(&BypassKeyOnce(), InitBypassKey);
    return reinterpret_cast<intptr_t>(::pthread_getspecific(BypassKey()));
}
inline void SetBypassDepth(intptr_t depth) {
    ::pthread_once(&BypassKeyOnce(), InitBypassKey);
    ::pthread_setspecific(BypassKey(), reinterpret_cast<void*>(depth));
}
}  // namespace detail

inline bool IsHookBypassed() {
    return detail::GetBypassDepth() > 0;
}

struct ScopedHookBypass {
    ScopedHookBypass() { detail::SetBypassDepth(detail::GetBypassDepth() + 1); }
    ~ScopedHookBypass() {
        const intptr_t d = detail::GetBypassDepth();
        detail::SetBypassDepth(d > 0 ? d - 1 : 0);
    }
    ScopedHookBypass(const ScopedHookBypass&) = delete;
    ScopedHookBypass& operator=(const ScopedHookBypass&) = delete;
};
#endif

inline uint64_t GetTickMs() {
#ifdef _WIN32
    return static_cast<uint64_t>(GetTickCount64());
#else
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
#endif
}

inline uint8_t* In6AddrBytes(in6_addr& addr) {
#ifdef _WIN32
    return addr.u.Byte;
#else
    return addr.s6_addr;
#endif
}

inline const uint8_t* In6AddrBytes(const in6_addr& addr) {
#ifdef _WIN32
    return addr.u.Byte;
#else
    return addr.s6_addr;
#endif
}

inline void SetSockaddrInLen(sockaddr_in* addr) {
#ifdef __APPLE__
    if (addr) {
        addr->sin_len = static_cast<uint8_t>(sizeof(sockaddr_in));
    }
#else
    (void)addr;
#endif
}

inline void SetSockaddrIn6Len(sockaddr_in6* addr) {
#ifdef __APPLE__
    if (addr) {
        addr->sin6_len = static_cast<uint8_t>(sizeof(sockaddr_in6));
    }
#else
    (void)addr;
#endif
}

inline void DisableSigPipe(SOCKET s) {
#ifdef __APPLE__
    if (s != INVALID_SOCKET) {
        int on = 1;
        ::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
    }
#else
    (void)s;
#endif
}

inline std::string DirNameOf(const std::string& path) {
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) return "";
    if (pos == 0 && path[0] == '/') return "/";
    return path.substr(0, pos);
}

inline std::string BaseNameOf(const std::string& path) {
    const size_t pos = path.find_last_of("\\/");
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

inline std::string GetCurrentModulePath() {
#ifdef _WIN32
    char modulePath[MAX_PATH] = {0};
    HMODULE hModule = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(&GetCurrentModulePath),
            &hModule)) {
        return "";
    }
    const DWORD len = GetModuleFileNameA(hModule, modulePath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return "";
    return std::string(modulePath, len);
#else
    Dl_info info{};
    if (dladdr(reinterpret_cast<const void*>(&GetCurrentModulePath), &info) == 0 || !info.dli_fname) {
        return "";
    }
    char resolved[4096] = {0};
    if (::realpath(info.dli_fname, resolved) != nullptr) {
        return std::string(resolved);
    }
    return std::string(info.dli_fname);
#endif
}

inline std::string GetCurrentModuleDir() {
    return DirNameOf(GetCurrentModulePath());
}

inline std::string GetCurrentExecutablePath() {
#ifdef _WIN32
    char path[MAX_PATH] = {0};
    const DWORD len = GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return "";
    return std::string(path, len);
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (size == 0) return "";
    std::string raw(size, '\0');
    if (_NSGetExecutablePath(&raw[0], &size) != 0) return "";
    if (!raw.empty() && raw.back() == '\0') raw.pop_back();
    char resolved[4096] = {0};
    if (::realpath(raw.c_str(), resolved) != nullptr) {
        return std::string(resolved);
    }
    return raw;
#else
    char buf[4096] = {0};
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    return n > 0 ? std::string(buf, static_cast<size_t>(n)) : "";
#endif
}

inline std::string GetCurrentProcessBaseName() {
    const std::string exe = GetCurrentExecutablePath();
    if (!exe.empty()) {
        return BaseNameOf(exe);
    }
#ifdef __APPLE__
    const char* prog = getprogname();
    return prog ? std::string(prog) : "Unknown";
#else
    return "Unknown";
#endif
}

}  // namespace Platform
