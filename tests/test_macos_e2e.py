#!/usr/bin/env python3
import argparse
import base64
import errno
import json
import os
import plistlib
import select
import shutil
import socket
import subprocess
import tempfile
import threading


def relay_pair(a: socket.socket, b: socket.socket):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 5.0)
            if not r:
                break
            for s in r:
                data = s.recv(4096)
                if not data:
                    return
                dst = b if s is a else a
                dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


class MockTargetServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.hits = 0
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.hits += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(3.0)
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                buf += chunk
            line = buf.decode("utf-8", errors="replace").strip()
            conn.sendall(f"ECHO:{line}\n".encode("utf-8"))
        finally:
            conn.close()

    def close(self):
        self.running = False
        self.sock.close()


class MockSocks5Proxy:
    def __init__(self, target_port: int, username: str = "", password: str = ""):
        self.target_port = target_port
        self.username = username
        self.password = password
        self.requests = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = conn.recv(n - len(out))
            if not chunk:
                raise EOFError("unexpected EOF")
            out.extend(chunk)
        return bytes(out)

    def _serve(self):
        while self.running:
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(3.0)
            ver, nmethods = self._recv_exact(conn, 2)
            methods = self._recv_exact(conn, nmethods)
            require_auth = bool(self.username or self.password)
            if require_auth:
                assert ver == 5 and 2 in methods
                conn.sendall(b"\x05\x02")
                subver = self._recv_exact(conn, 1)[0]
                ulen = self._recv_exact(conn, 1)[0]
                uname = self._recv_exact(conn, ulen).decode()
                plen = self._recv_exact(conn, 1)[0]
                passwd = self._recv_exact(conn, plen).decode()
                if subver != 1 or uname != self.username or passwd != self.password:
                    conn.sendall(b"\x01\x01")
                    conn.close()
                    return
                conn.sendall(b"\x01\x00")
            else:
                assert ver == 5 and 0 in methods
                conn.sendall(b"\x05\x00")

            ver, cmd, _, atyp = self._recv_exact(conn, 4)
            assert ver == 5 and cmd == 1
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(conn, 4))
            elif atyp == 3:
                dlen = self._recv_exact(conn, 1)[0]
                host = self._recv_exact(conn, dlen).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(conn, 16))
            else:
                conn.close()
                return
            port = int.from_bytes(self._recv_exact(conn, 2), "big")
            self.requests.append((atyp, host, port))

            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=3.0)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            relay_pair(conn, upstream)
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.running = False
        self.sock.close()


class MockHttpProxy:
    def __init__(self, target_port: int, username: str, password: str):
        self.target_port = target_port
        self.expected_auth = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.requests = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(3.0)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                data += chunk
            text = data.decode("utf-8", errors="replace")
            lines = text.split("\r\n")
            req_line = lines[0]
            headers = {}
            for l in lines[1:]:
                if ":" in l:
                    k, v = l.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            auth = headers.get("proxy-authorization", "")
            if auth != f"Basic {self.expected_auth}":
                conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                conn.close()
                return
            self.requests.append(req_line)
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=3.0)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            relay_pair(conn, upstream)
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.running = False
        self.sock.close()


def write_cfg(path: str, proxy_port: int, proxy_type: str = "socks5", username: str = "", password: str = "", target_port: int = 443):
    cfg = {
        "proxy": {
            "host": "127.0.0.1",
            "port": proxy_port,
            "type": proxy_type,
            "username": username,
            "password": password,
        },
        "fake_ip": {"enabled": True, "cidr": "198.18.0.0/15"},
        "timeout": {"connect": 3000, "send": 3000, "recv": 3000},
        "child_injection": True,
        "child_injection_mode": "filtered",
        "child_injection_exclude": ["git"],
        "target_processes": ["probe_ok", "language_server", "DummyAntigravity"],
        "proxy_rules": {
            "allowed_ports": [80, 443, target_port],
            "dns_mode": "direct",
            "ipv6_mode": "proxy",
            "udp_mode": "block",
            "udp_fallback": "block",
            "routing": {
                "enabled": True,
                "priority_mode": "order",
                "default_action": "proxy",
                "use_default_private": True,
                "rules": [
                    {
                        "name": "direct-local-test",
                        "action": "direct",
                        "domains": ["localhost", "127.0.0.1"],
                    }
                ],
            },
        },
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def run_probe(exe: str, args, env=None) -> subprocess.CompletedProcess:
    return subprocess.run([exe, *args], capture_output=True, text=True, env=env, timeout=15)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dylib", required=True)
    parser.add_argument("--acp", required=True)
    parser.add_argument("--macho-inject", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--patcher", required=True)
    args = parser.parse_args()

    target = MockTargetServer()
    socks_noauth = MockSocks5Proxy(target.port)
    socks_auth = MockSocks5Proxy(target.port, "alice", "s3cr3t")
    http_auth = MockHttpProxy(target.port, "bob", "pass123")

    with tempfile.TemporaryDirectory(prefix="agp_e2e_") as tmp:
        ent_plist = os.path.join(tmp, "ent.plist")
        with open(ent_plist, "wb") as f:
            plistlib.dump({
                "com.apple.security.cs.allow-dyld-environment-variables": True,
                "com.apple.security.cs.disable-library-validation": True,
            }, f)

        log_dir = os.path.join(tmp, "logs")
        os.makedirs(log_dir, exist_ok=True)

        # 1. Verify Hardened Runtime strips DYLD_INSERT_LIBRARIES without entitlement
        probe_hr = os.path.join(tmp, "probe_hr")
        shutil.copy2(args.probe, probe_hr)
        subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", probe_hr], check=True)
        env_hr = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "DYLD_INSERT_LIBRARIES": args.dylib,
            "ANTIGRAVITY_PROXY_LOG_DIR": log_dir,
        }
        r_hr = run_probe(probe_hr, ["print-env"], env=env_hr)
        assert r_hr.returncode == 0 and r_hr.stdout.strip() == "DYLD=", f"Expected stripped DYLD, got: {r_hr.stdout!r}"
        print("  [PASS] 1. Hardened Runtime stripped DYLD_INSERT_LIBRARIES as expected")

        # 2. Re-sign with dyld entitlements & verify dylib injects
        probe_ok = os.path.join(tmp, "probe_ok")
        shutil.copy2(args.probe, probe_ok)
        subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime",
                        "--entitlements", ent_plist, probe_ok], check=True)

        cfg_socks = os.path.join(tmp, "cfg_socks.json")
        write_cfg(cfg_socks, socks_noauth.port, "socks5", target_port=target.port)
        env_ok = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "DYLD_INSERT_LIBRARIES": args.dylib,
            "ANTIGRAVITY_PROXY_CONFIG": cfg_socks,
            "ANTIGRAVITY_PROXY_LOG_DIR": log_dir,
        }

        # 3. SOCKS5 blocking & non-blocking connect + FakeIP getaddrinfo + freeaddrinfo
        r1 = run_probe(probe_ok, ["tcp-getaddrinfo", "api.mock.antigravity.test", str(target.port), "0"], env=env_ok)
        assert r1.returncode == 0 and r1.stdout.strip() == "OK:ECHO:PING", f"SOCKS5 blocking failed: {r1.stdout} {r1.stderr}"
        r2 = run_probe(probe_ok, ["tcp-getaddrinfo", "api.mock.antigravity.test", str(target.port), "1"], env=env_ok)
        assert r2.returncode == 0 and r2.stdout.strip() == "OK:ECHO:PING", f"SOCKS5 nonblock failed: {r2.stdout} {r2.stderr}"
        assert any(req == (3, "api.mock.antigravity.test", target.port) for req in socks_noauth.requests), socks_noauth.requests
        print("  [PASS] 2-3. SOCKS5 (blocking & O_NONBLOCK) + FakeIP getaddrinfo/freeaddrinfo")

        # 4. connectx() through SOCKS5
        r3 = run_probe(probe_ok, ["tcp-connectx", "connectx.mock.antigravity.test", str(target.port)], env=env_ok)
        assert r3.returncode == 0 and r3.stdout.strip() == "OK:ECHO:PINGX", f"connectx failed: {r3.stdout} {r3.stderr}"
        assert any(req == (3, "connectx.mock.antigravity.test", target.port) for req in socks_noauth.requests)
        print("  [PASS] 4. Darwin connectx() through SOCKS5")

        # 5. libresolv res_9_nsearch (Go DNS path) -> FakeIP -> SOCKS5 domain recovery
        r4 = run_probe(probe_ok, ["dns-res-nsearch", "go.mock.antigravity.test", str(target.port)], env=env_ok)
        assert r4.returncode == 0 and r4.stdout.startswith("OK:198.18.") and "ECHO:PINGR" in r4.stdout, f"res_nsearch failed: {r4.stdout} {r4.stderr}"
        assert any(req == (3, "go.mock.antigravity.test", target.port) for req in socks_noauth.requests)
        print("  [PASS] 5. libresolv res_9_nsearch FakeIP synthesis + Go DNS proxy")

        # 6. SOCKS5 RFC 1929 auth
        cfg_sauth = os.path.join(tmp, "cfg_sauth.json")
        write_cfg(cfg_sauth, socks_auth.port, "socks5", "alice", "s3cr3t", target_port=target.port)
        env_sauth = dict(env_ok, ANTIGRAVITY_PROXY_CONFIG=cfg_sauth)
        r5 = run_probe(probe_ok, ["tcp-getaddrinfo", "auth.mock.antigravity.test", str(target.port), "0"], env=env_sauth)
        assert r5.returncode == 0 and r5.stdout.strip() == "OK:ECHO:PING", f"SOCKS5 auth failed: {r5.stdout} {r5.stderr}"
        assert any(req == (3, "auth.mock.antigravity.test", target.port) for req in socks_auth.requests)
        print("  [PASS] 6. SOCKS5 username/password authentication")

        # 7. HTTP CONNECT with Basic Auth
        cfg_http = os.path.join(tmp, "cfg_http.json")
        write_cfg(cfg_http, http_auth.port, "http", "bob", "pass123", target_port=target.port)
        env_http = dict(env_ok, ANTIGRAVITY_PROXY_CONFIG=cfg_http)
        r6 = run_probe(probe_ok, ["tcp-getaddrinfo", "http.mock.antigravity.test", str(target.port), "1"], env=env_http)
        assert r6.returncode == 0 and r6.stdout.strip() == "OK:ECHO:PING", f"HTTP CONNECT failed: {r6.stdout} {r6.stderr}"
        assert any(f"CONNECT http.mock.antigravity.test:{target.port}" in r for r in http_auth.requests)
        print("  [PASS] 7. HTTP CONNECT with Basic Auth")

        # 8. Loopback bypass (must hit target directly without hitting socks_noauth)
        socks_hits_before = len(socks_noauth.requests)
        target_hits_before = target.hits
        r7 = run_probe(probe_ok, ["tcp-getaddrinfo", "127.0.0.1", str(target.port), "0"], env=env_ok)
        assert r7.returncode == 0 and r7.stdout.strip() == "OK:ECHO:PING"
        assert len(socks_noauth.requests) == socks_hits_before
        assert target.hits == target_hits_before + 1
        print("  [PASS] 8. Loopback transparent bypass")

        # 9. UDP 443 block (sendto & sendmsg -> EACCES) + LAN/loopback exempt
        r_udp1 = run_probe(probe_ok, ["udp-send", "8.8.8.8", "443", "sendto"], env=env_ok)
        assert r_udp1.stdout.strip() == f"ERRNO:{errno.EACCES}", f"sendto UDP block failed: {r_udp1.stdout}"
        r_udp2 = run_probe(probe_ok, ["udp-send", "8.8.8.8", "443", "sendmsg"], env=env_ok)
        assert r_udp2.stdout.strip() == f"ERRNO:{errno.EACCES}", f"sendmsg UDP block failed: {r_udp2.stdout}"
        r_udp3 = run_probe(probe_ok, ["udp-send", "127.0.0.1", "49999", "sendto"], env=env_ok)
        assert r_udp3.stdout.strip().startswith("SENT:"), f"UDP loopback exempt failed: {r_udp3.stdout}"
        r_udp4 = run_probe(probe_ok, ["udp-send", "192.168.1.50", "3478", "sendto"], env=env_ok)
        assert r_udp4.stdout.strip().startswith("SENT:"), f"UDP LAN exempt failed: {r_udp4.stdout}"
        print("  [PASS] 9. UDP/QUIC block (sendto/sendmsg) + loopback/LAN exemption")

        # 10. posix_spawn selective child injection (custom clean envp)
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir, exist_ok=True)
        ls_child = os.path.join(bin_dir, "language_server")
        git_child = os.path.join(bin_dir, "git")
        shutil.copy2(probe_ok, ls_child)
        shutil.copy2(probe_ok, git_child)
        r_spawn = run_probe(
            probe_ok,
            ["spawn-chain", ls_child, git_child, "child.mock.antigravity.test", str(target.port)],
            env=env_ok,
        )
        assert r_spawn.returncode == 0, f"spawn-chain failed rc={r_spawn.returncode}: {r_spawn.stdout} {r_spawn.stderr}"
        lines = [l.strip() for l in r_spawn.stdout.splitlines() if l.strip()]
        assert lines == ["OK:ECHO:PING", "DYLD="], f"Unexpected spawn-chain output: {lines}"
        assert any(req == (3, "child.mock.antigravity.test", target.port) for req in socks_noauth.requests)
        print("  [PASS] 10. posix_spawn selective child propagation")

        # 11. agy-acp-proxy clean stdout passthrough
        acp_dir = os.path.join(tmp, "acp_dir")
        os.makedirs(acp_dir, exist_ok=True)
        acp_bin = os.path.join(acp_dir, "agy-acp-proxy")
        shutil.copy2(args.acp, acp_bin)
        shutil.copy2(args.dylib, os.path.join(acp_dir, "libantigravity_proxy.dylib"))
        shutil.copy2(cfg_socks, os.path.join(acp_dir, "config.json"))
        r_acp = subprocess.run(
            [acp_bin, probe_ok, "tcp-getaddrinfo", "acp.mock.antigravity.test", str(target.port), "0"],
            capture_output=True, text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "ANTIGRAVITY_PROXY_LOG_DIR": log_dir},
            timeout=15,
        )
        assert r_acp.returncode == 0 and r_acp.stdout == "OK:ECHO:PING\n", f"ACP failed: {r_acp.stdout!r} {r_acp.stderr!r}"
        assert any(req == (3, "acp.mock.antigravity.test", target.port) for req in socks_noauth.requests)
        print("  [PASS] 11. agy-acp-proxy clean stdout & SOCKS5 routing")

        # 12. In-place Mach-O LC_LOAD_WEAK_DYLIB patching on synthetic Electron .app (no separate .app / no .real!)
        app_dir = os.path.join(tmp, "DummyAntigravity.app")
        macos_dir = os.path.join(app_dir, "Contents", "MacOS")
        res_bin_dir = os.path.join(app_dir, "Contents", "Resources", "bin")
        efw_dir = os.path.join(app_dir, "Contents", "Frameworks", "Electron Framework.framework")
        efw_ver_a = os.path.join(efw_dir, "Versions", "A")
        efw_res_a = os.path.join(efw_ver_a, "Resources")
        os.makedirs(macos_dir, exist_ok=True)
        os.makedirs(res_bin_dir, exist_ok=True)
        os.makedirs(efw_res_a, exist_ok=True)
        with open(os.path.join(efw_res_a, "Info.plist"), "wb") as f:
            plistlib.dump({
                "CFBundleIdentifier": "com.github.Electron.framework",
                "CFBundleExecutable": "Electron Framework",
                "CFBundleName": "Electron Framework",
                "CFBundleShortVersionString": "1.0.0",
                "CFBundlePackageType": "FMWK",
            }, f)
        with open(os.path.join(app_dir, "Contents", "Info.plist"), "wb") as f:
            plistlib.dump({
                "CFBundleIdentifier": "com.test.dummy.antigravity",
                "CFBundleExecutable": "DummyAntigravity",
                "CFBundleName": "DummyAntigravity",
                "CFBundleShortVersionString": "1.0.0",
                "CFBundlePackageType": "APPL",
            }, f)

        fw_c = os.path.join(tmp, "efw_stub.c")
        with open(fw_c, "w", encoding="utf-8") as f:
            f.write("int efw_init(void) { return 1; }\n")
        efw_bin = os.path.join(efw_ver_a, "Electron Framework")
        subprocess.run([
            "/usr/bin/clang", "-dynamiclib", fw_c,
            "-Wl,-headerpad_max_install_names",
            "-install_name", "@rpath/Electron Framework.framework/Electron Framework",
            "-o", efw_bin,
        ], check=True)
        os.symlink("A", os.path.join(efw_dir, "Versions", "Current"))
        os.symlink("Versions/Current/Electron Framework", os.path.join(efw_dir, "Electron Framework"))
        os.symlink("Versions/Current/Resources", os.path.join(efw_dir, "Resources"))

        dummy_cpp = os.path.join(tmp, "dummy_main.cpp")
        with open(dummy_cpp, "w", encoding="utf-8") as f:
            f.write(r'''
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <netdb.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
extern "C" int efw_init(void);
int main(int argc, char* argv[]) {
    efw_init();
    if (argc < 4) return 2;
    const char* host = argv[1];
    const char* port = argv[2];
    const char* childBin = argv[3];
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 || !res) {
        std::printf("MAIN_GAI_ERR:%d\n", rc);
        return 0;
    }
    char ipbuf[INET_ADDRSTRLEN]{};
    inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(res->ai_addr)->sin_addr, ipbuf, sizeof(ipbuf));
    int s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s < 0 || connect(s, res->ai_addr, res->ai_addrlen) != 0) {
        if (s >= 0) close(s);
        freeaddrinfo(res);
        std::printf("MAIN_CONN_ERR\n");
        return 3;
    }
    freeaddrinfo(res);
    send(s, "MAINPING\n", 9, 0);
    char buf[128]{};
    ssize_t n = recv(s, buf, sizeof(buf) - 1, 0);
    close(s);
    if (n <= 0) return 4;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    std::printf("MAIN:%s:%s\n", ipbuf, buf);
    std::fflush(stdout);

    pid_t pid = -1;
    char* childArgv[] = {
        const_cast<char*>(childBin),
        const_cast<char*>("tcp-getaddrinfo"),
        const_cast<char*>("ls.mock.antigravity.test"),
        const_cast<char*>(port),
        const_cast<char*>("0"),
        nullptr,
    };
    if (posix_spawn(&pid, childBin, nullptr, nullptr, childArgv, environ) != 0) return 5;
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 6;
}
''')
        dummy_exe = os.path.join(macos_dir, "DummyAntigravity")
        ls_in_app = os.path.join(res_bin_dir, "language_server")
        subprocess.run([
            "/usr/bin/clang++", "-std=c++17", dummy_cpp, efw_bin,
            "-Wl,-rpath,@executable_path/../Frameworks",
            "-o", dummy_exe,
        ], check=True)
        shutil.copy2(args.probe, ls_in_app)
        subprocess.run(["codesign", "--force", "--sign", "-", efw_bin], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", efw_dir], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", ls_in_app], check=True)
        subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime", app_dir], check=True)

        fake_home = os.path.join(tmp, "fake_home")
        os.makedirs(os.path.join(fake_home, ".antigravity-proxy"), exist_ok=True)
        shutil.copy2(cfg_socks, os.path.join(fake_home, ".antigravity-proxy", "config.json"))
        patch_env = dict(os.environ, HOME=fake_home)
        r_patch = subprocess.run(
            [args.patcher, "--app", app_dir],
            capture_output=True, text=True, env=patch_env, timeout=30
        )
        assert r_patch.returncode == 0, f"patcher failed:\n{r_patch.stdout}\n{r_patch.stderr}"
        assert not os.path.exists(dummy_exe + ".real"), "Should NOT rename main binary to .real!"
        assert os.path.isfile(os.path.join(fake_home, ".antigravity-proxy", "libantigravity_proxy.dylib"))
        assert os.path.isfile(os.path.join(fake_home, ".antigravity-proxy", "config.json"))
        r_chk = subprocess.run([args.macho_inject, "--check", efw_bin], capture_output=True, text=True)
        assert r_chk.returncode == 0 and "LC_LOAD_WEAK_DYLIB" in r_chk.stdout, r_chk.stdout
        subprocess.run(["codesign", "--verify", "--deep", "--strict", app_dir], check=True)

        r_app = subprocess.run(
            [dummy_exe, "bundle.mock.antigravity.test", str(target.port), ls_in_app],
            capture_output=True, text=True,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": fake_home, "ANTIGRAVITY_PROXY_LOG_DIR": log_dir},
            timeout=15,
        )
        assert r_app.returncode == 0, f"Patched app failed rc={r_app.returncode}: {r_app.stdout} {r_app.stderr}"
        app_lines = [l.strip() for l in r_app.stdout.splitlines() if l.strip()]
        assert len(app_lines) == 2 and app_lines[0].startswith("MAIN:198.18.") and "ECHO:MAINPING" in app_lines[0], app_lines
        assert app_lines[1] == "OK:ECHO:PING", app_lines
        assert any(req == (3, "bundle.mock.antigravity.test", target.port) for req in socks_noauth.requests)
        assert any(req == (3, "ls.mock.antigravity.test", target.port) for req in socks_noauth.requests)

        r_uninst = subprocess.run(
            [args.patcher, "--uninstall", "--app", app_dir],
            capture_output=True, text=True, env=patch_env, timeout=30
        )
        assert r_uninst.returncode == 0, f"uninstall failed:\n{r_uninst.stdout}\n{r_uninst.stderr}"
        r_chk2 = subprocess.run([args.macho_inject, "--check", efw_bin], capture_output=True, text=True)
        assert r_chk2.returncode == 1, f"Expected LC_LOAD_WEAK_DYLIB removed: {r_chk2.stdout}"
        assert os.path.isfile(os.path.join(fake_home, ".antigravity-proxy", "config.json")), "config.json must be preserved"
        subprocess.run(["codesign", "--verify", "--deep", "--strict", app_dir], check=True)
        print("  [PASS] 12. In-place Mach-O LC_LOAD_WEAK_DYLIB patch + codesign + child spawn + uninstall E2E")

    target.close()
    socks_noauth.close()
    socks_auth.close()
    http_auth.close()
    print("[E2E] All 12 macOS E2E scenarios PASSED!")


if __name__ == "__main__":
    main()
