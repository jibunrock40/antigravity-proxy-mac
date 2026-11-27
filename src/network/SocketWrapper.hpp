#pragma once
#include "../core/Platform.hpp"
#include <string>
#include <memory>
#include "../core/Logger.hpp"

namespace Network {
    class SocketWrapper {
        SOCKET m_sock;
    public:
        SocketWrapper(SOCKET sock) : m_sock(sock) {}
        ~SocketWrapper() {
            // Do not close socket here as we don't own it in hooks
        }

        void SetTimeouts(int recv_ms, int send_ms) {
            if (m_sock == INVALID_SOCKET) return;
#ifdef _WIN32
            setsockopt(m_sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&recv_ms, sizeof(recv_ms));
            setsockopt(m_sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&send_ms, sizeof(send_ms));
#else
            auto msToTimeval = [](int ms) {
                timeval tv{};
                if (ms > 0) {
                    tv.tv_sec = ms / 1000;
                    tv.tv_usec = static_cast<suseconds_t>((ms % 1000) * 1000);
                }
                return tv;
            };
            const timeval rcv = msToTimeval(recv_ms);
            const timeval snd = msToTimeval(send_ms);
            setsockopt(m_sock, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));
            setsockopt(m_sock, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd));
            Platform::DisableSigPipe(m_sock);
#endif
        }

        static bool RedirectToProxy(sockaddr_in* addr, const std::string& proxyHost, int proxyPort) {
            if (!addr) return false;
            Platform::SetSockaddrInLen(addr);
            addr->sin_family = AF_INET;
            // 优先直接解析 IPv4 字符串，失败时尝试 DNS 解析
            if (inet_pton(AF_INET, proxyHost.c_str(), &addr->sin_addr) != 1) {
                addrinfo hints{};
                hints.ai_family = AF_INET;
                hints.ai_socktype = SOCK_STREAM;
                hints.ai_protocol = IPPROTO_TCP;
                addrinfo* res = nullptr;
                int rc = getaddrinfo(proxyHost.c_str(), nullptr, &hints, &res);
                if (rc != 0 || !res) return false;
                auto* resolved = (sockaddr_in*)res->ai_addr;
                addr->sin_addr = resolved->sin_addr;
                freeaddrinfo(res);
            }
            addr->sin_port = htons(static_cast<uint16_t>(proxyPort));
            return true;
        }
    };

#ifndef _WIN32
    class ScopedHandshakeTimeouts {
        SOCKET m_sock = INVALID_SOCKET;
        timeval m_oldRcv{};
        timeval m_oldSnd{};
        bool m_hasOldRcv = false;
        bool m_hasOldSnd = false;
    public:
        ScopedHandshakeTimeouts(SOCKET sock, int recvMs, int sendMs) : m_sock(sock) {
            if (m_sock == INVALID_SOCKET) return;
            socklen_t len = sizeof(m_oldRcv);
            m_hasOldRcv = (::getsockopt(m_sock, SOL_SOCKET, SO_RCVTIMEO, &m_oldRcv, &len) == 0);
            len = sizeof(m_oldSnd);
            m_hasOldSnd = (::getsockopt(m_sock, SOL_SOCKET, SO_SNDTIMEO, &m_oldSnd, &len) == 0);
            SocketWrapper(m_sock).SetTimeouts(recvMs, sendMs);
        }
        ~ScopedHandshakeTimeouts() {
            if (m_sock == INVALID_SOCKET) return;
            const int savedErr = errno;
            if (m_hasOldRcv) {
                ::setsockopt(m_sock, SOL_SOCKET, SO_RCVTIMEO, &m_oldRcv, sizeof(m_oldRcv));
            }
            if (m_hasOldSnd) {
                ::setsockopt(m_sock, SOL_SOCKET, SO_SNDTIMEO, &m_oldSnd, sizeof(m_oldSnd));
            }
            errno = savedErr;
        }
        ScopedHandshakeTimeouts(const ScopedHandshakeTimeouts&) = delete;
        ScopedHandshakeTimeouts& operator=(const ScopedHandshakeTimeouts&) = delete;
    };
#endif
}
