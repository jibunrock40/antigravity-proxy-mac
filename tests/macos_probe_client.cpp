#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <resolv.h>
#include <spawn.h>
#include <string>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

int WaitWritable(int fd, int timeoutMs) {
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    return ::poll(&pfd, 1, timeoutMs);
}

int WaitReadable(int fd, int timeoutMs) {
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    return ::poll(&pfd, 1, timeoutMs);
}

std::string ReadLine(int fd) {
    std::string out;
    char ch = '\0';
    for (;;) {
        if (WaitReadable(fd, 5000) <= 0) break;
        ssize_t n = ::recv(fd, &ch, 1, 0);
        if (n <= 0) break;
        out.push_back(ch);
        if (ch == '\n') break;
    }
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    return out;
}

int CmdTcpGetAddrInfo(const char* host, const char* port, bool nonblock) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const int gai = ::getaddrinfo(host, port, &hints, &res);
    if (gai != 0 || !res) {
        std::cerr << "getaddrinfo failed: " << gai << "\n";
        return 2;
    }

    const int s = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s < 0) {
        ::freeaddrinfo(res);
        std::cerr << "socket failed: " << errno << "\n";
        return 3;
    }

    if (nonblock) {
        const int fl = ::fcntl(s, F_GETFL, 0);
        ::fcntl(s, F_SETFL, fl | O_NONBLOCK);
    }

    int rc = ::connect(s, res->ai_addr, res->ai_addrlen);
    if (rc < 0 && (errno == EINPROGRESS || errno == EWOULDBLOCK)) {
        if (WaitWritable(s, 5000) <= 0) {
            std::cerr << "poll connect timeout\n";
            ::close(s);
            ::freeaddrinfo(res);
            return 4;
        }
        int soErr = 0;
        socklen_t len = sizeof(soErr);
        ::getsockopt(s, SOL_SOCKET, SO_ERROR, &soErr, &len);
        if (soErr != 0) {
            std::cerr << "connect SO_ERROR=" << soErr << "\n";
            ::close(s);
            ::freeaddrinfo(res);
            return 5;
        }
    } else if (rc != 0) {
        std::cerr << "connect failed errno=" << errno << "\n";
        ::close(s);
        ::freeaddrinfo(res);
        return 6;
    }

    if (nonblock) {
        const int fl = ::fcntl(s, F_GETFL, 0);
        if ((fl & O_NONBLOCK) == 0) {
            std::cerr << "O_NONBLOCK flag was lost after connect\n";
            ::close(s);
            ::freeaddrinfo(res);
            return 7;
        }
    }

    const char req[] = "PING\n";
    if (::send(s, req, sizeof(req) - 1, 0) < 0) {
        std::cerr << "send failed errno=" << errno << "\n";
        ::close(s);
        ::freeaddrinfo(res);
        return 8;
    }

    const std::string reply = ReadLine(s);
    ::close(s);
    ::freeaddrinfo(res);
    if (reply.empty()) {
        std::cerr << "empty reply\n";
        return 9;
    }
    std::cout << "OK:" << reply << "\n";
    return 0;
}

int CmdTcpConnectX(const char* host, const char* port) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host, port, &hints, &res) != 0 || !res) return 2;

    const int s = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s < 0) {
        ::freeaddrinfo(res);
        return 3;
    }

    sa_endpoints_t ep{};
    ep.sae_dstaddr = res->ai_addr;
    ep.sae_dstaddrlen = res->ai_addrlen;

    const char msg[] = "PINGX\n";
    iovec iov{};
    iov.iov_base = const_cast<char*>(msg);
    iov.iov_len = sizeof(msg) - 1;
    size_t sentLen = 0;
    sae_connid_t connid = 0;
    if (::connectx(s, &ep, SAE_ASSOCID_ANY, 0, &iov, 1, &sentLen, &connid) != 0) {
        std::cerr << "connectx failed errno=" << errno << "\n";
        ::close(s);
        ::freeaddrinfo(res);
        return 4;
    }

    const std::string reply = ReadLine(s);
    ::close(s);
    ::freeaddrinfo(res);
    if (reply.empty()) return 5;
    std::cout << "OK:" << reply << "\n";
    return 0;
}

int CmdDnsResNSearch(const char* host, const char* portStr) {
    struct __res_state state{};
    if (res_ninit(&state) != 0) {
        std::cerr << "res_ninit failed\n";
        return 2;
    }

    u_char ansA[512]{};
    const int nA = res_nsearch(&state, host, 1 /* C_IN */, 1 /* T_A */, ansA, sizeof(ansA));
    if (nA < 16) {
        res_nclose(&state);
        std::cerr << "res_nsearch A failed: " << nA << "\n";
        return 3;
    }

    // Check AAAA returns NOERROR with ANCOUNT=0
    u_char ansAAAA[512]{};
    const int nAAAA = res_nsearch(&state, host, 1, 28 /* T_AAAA */, ansAAAA, sizeof(ansAAAA));
    if (nAAAA < 12 || ansAAAA[7] != 0) {
        res_nclose(&state);
        std::cerr << "res_nsearch AAAA unexpected: " << nAAAA << "\n";
        return 4;
    }
    res_nclose(&state);

    in_addr ip4{};
    std::memcpy(&ip4.s_addr, ansA + (nA - 4), 4);
    char ipBuf[INET_ADDRSTRLEN]{};
    ::inet_ntop(AF_INET, &ip4, ipBuf, sizeof(ipBuf));

    const int s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) return 5;
    sockaddr_in dst{};
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<uint16_t>(std::atoi(portStr)));
    dst.sin_addr = ip4;
    if (::connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) != 0) {
        std::cerr << "connect fakeip failed errno=" << errno << "\n";
        ::close(s);
        return 6;
    }

    const char req[] = "PINGR\n";
    ::send(s, req, sizeof(req) - 1, 0);
    const std::string reply = ReadLine(s);
    ::close(s);
    if (reply.empty()) return 7;
    std::cout << "OK:" << ipBuf << ":" << reply << "\n";
    return 0;
}

int CmdUdpSend(const char* ip, const char* portStr, const std::string& mode) {
    const int s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return 2;

    sockaddr_in dst{};
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<uint16_t>(std::atoi(portStr)));
    ::inet_pton(AF_INET, ip, &dst.sin_addr);

    const char payload[] = "UDP";
    ssize_t rc = -1;
    if (mode == "sendto") {
        rc = ::sendto(s, payload, sizeof(payload) - 1, 0, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    } else {
        iovec iov{const_cast<char*>(payload), sizeof(payload) - 1};
        msghdr msg{};
        msg.msg_name = &dst;
        msg.msg_namelen = sizeof(dst);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        rc = ::sendmsg(s, &msg, 0);
    }
    const int err = errno;
    ::close(s);
    if (rc < 0) {
        std::cout << "ERRNO:" << err << "\n";
    } else {
        std::cout << "SENT:" << rc << "\n";
    }
    return 0;
}

int RunChildCleanEnv(const char* bin, char* const argv[]) {
    char* cleanEnv[] = {
        const_cast<char*>("PATH=/usr/bin:/bin"),
        nullptr
    };
    pid_t pid = -1;
    if (::posix_spawn(&pid, bin, nullptr, nullptr, argv, cleanEnv) != 0) {
        return 10;
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 11;
}

int CmdSpawnChain(const char* targetChild, const char* excludedChild, const char* host, const char* port) {
    char* targetArgv[] = {
        const_cast<char*>(targetChild),
        const_cast<char*>("tcp-getaddrinfo"),
        const_cast<char*>(host),
        const_cast<char*>(port),
        const_cast<char*>("0"),
        nullptr
    };
    const int rc1 = RunChildCleanEnv(targetChild, targetArgv);
    if (rc1 != 0) return 20 + rc1;

    char* excludedArgv[] = {
        const_cast<char*>(excludedChild),
        const_cast<char*>("print-env"),
        nullptr
    };
    const int rc2 = RunChildCleanEnv(excludedChild, excludedArgv);
    return rc2 == 0 ? 0 : 40 + rc2;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) return 1;
    const std::string cmd = argv[1];
    if (cmd == "print-env") {
        const char* val = std::getenv("DYLD_INSERT_LIBRARIES");
        std::cout << "DYLD=" << (val ? val : "") << "\n";
        return 0;
    }
    if (cmd == "tcp-getaddrinfo" && argc >= 5) {
        return CmdTcpGetAddrInfo(argv[2], argv[3], std::string(argv[4]) == "1");
    }
    if (cmd == "tcp-connectx" && argc >= 4) {
        return CmdTcpConnectX(argv[2], argv[3]);
    }
    if (cmd == "dns-res-nsearch" && argc >= 4) {
        return CmdDnsResNSearch(argv[2], argv[3]);
    }
    if (cmd == "udp-send" && argc >= 5) {
        return CmdUdpSend(argv[2], argv[3], argv[4]);
    }
    if (cmd == "spawn-chain" && argc >= 6) {
        return CmdSpawnChain(argv[2], argv[3], argv[4], argv[5]);
    }
    return 1;
}
