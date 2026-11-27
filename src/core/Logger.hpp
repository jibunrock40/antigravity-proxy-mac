#pragma once
#include "Platform.hpp"
#include <fstream>
#include <atomic>
#include <mutex>
#include <string>
#include <algorithm>
#include <cctype>
#include <iostream>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace Core {
    // 日志等级（用于控制输出粒度：默认 Info；需要更细粒度排障时可切到 Debug）
    enum class LogLevel : int {
        Debug = 0,
        Info  = 1,
        Warn  = 2,
        Error = 3,
    };

    class Logger {
    private:
        // ========== 日志等级控制 ==========
        // 设计意图：默认 Info（更克制），现场需要时可切到 Debug；同时提供可配置降级能力以降低性能开销。
        static std::atomic<int>& LevelStorage() {
            static std::atomic<int> s_level{static_cast<int>(LogLevel::Info)};
            return s_level;
        }

        static bool TryParseLevelFromString(const std::string& input, LogLevel* out) {
            if (!out) return false;

            // 去掉首尾空白，并统一转小写（配置中常用 debug/info/warn/error）
            std::string s = input;
            auto notSpace = [](unsigned char c) { return !std::isspace(c); };
            s.erase(s.begin(), std::find_if(s.begin(), s.end(), notSpace));
            s.erase(std::find_if(s.rbegin(), s.rend(), notSpace).base(), s.end());
            std::transform(s.begin(), s.end(), s.begin(),
                           [](unsigned char c) { return (char)std::tolower(c); });

            if (s == "debug" || s == "d" || s == "trace" || s == "verbose" || s == "调试") {
                *out = LogLevel::Debug;
                return true;
            }
            if (s == "info" || s == "i" || s == "信息") {
                *out = LogLevel::Info;
                return true;
            }
            if (s == "warn" || s == "warning" || s == "w" || s == "警告") {
                *out = LogLevel::Warn;
                return true;
            }
            if (s == "error" || s == "err" || s == "e" || s == "错误") {
                *out = LogLevel::Error;
                return true;
            }
            return false;
        }

#ifdef _WIN32
        // ========== 跨进程互斥（用于多进程注入场景下的日志一致性） ==========
        // 设计意图：序列化“检查大小→必要时截断→写入”这一段，避免多进程互相截断或写入交错。
        static HANDLE GetCrossProcessLogMutex() {
            static HANDLE s_mutex = NULL;
            static std::once_flag s_once;
            std::call_once(s_once, []() {
                // 使用 Local\ 命名空间：对普通桌面进程权限更稳
                s_mutex = CreateMutexA(NULL, FALSE, "Local\\AntigravityProxy_LogFileMutex");
            });
            return s_mutex;
        }

        // 获取 DLL 所在目录（用于定位日志目录）
        static std::string GetDllDirectory() {
            return Platform::GetCurrentModuleDir();
        }

        // 确保目录存在，不存在则创建
        static bool EnsureLogDirectory(const std::string& dirPath) {
            DWORD attr = GetFileAttributesA(dirPath.c_str());
            if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
                return true; // 目录已存在
            }
            // 尝试创建目录
            return CreateDirectoryA(dirPath.c_str(), NULL) != 0;
        }

        // 获取系统临时目录路径
        static std::string GetSystemTempDirectory() {
            char tempPath[MAX_PATH] = {0};
            DWORD len = GetTempPathA(MAX_PATH, tempPath);
            if (len == 0 || len >= MAX_PATH) {
                return "";
            }
            // 去掉末尾的反斜杠（GetTempPathA 返回的路径末尾带 \）
            if (len > 0 && (tempPath[len - 1] == '\\' || tempPath[len - 1] == '/')) {
                tempPath[len - 1] = '\0';
            }
            return std::string(tempPath);
        }

        // 获取日志目录路径，首次调用时初始化
        // 优先级：DLL目录/logs/ → 系统TEMP目录/antigravity-proxy-logs/
        static std::string GetLogDirectory() {
            static std::string s_logDir;
            static bool s_initialized = false;
            if (!s_initialized) {
                s_initialized = true;
                // 优先尝试 DLL 目录下的 logs 子目录
                std::string dllDir = GetDllDirectory();
                if (!dllDir.empty()) {
                    std::string dllLogs = dllDir + "\\logs";
                    if (EnsureLogDirectory(dllLogs)) {
                        s_logDir = dllLogs;
                        return s_logDir;
                    }
                }
                // 回退到系统 TEMP 目录
                std::string tempDir = GetSystemTempDirectory();
                if (!tempDir.empty()) {
                    std::string tempLogs = tempDir + "\\antigravity-proxy-logs";
                    if (EnsureLogDirectory(tempLogs)) {
                        s_logDir = tempLogs;
                    }
                }
                // 如果都失败，s_logDir 保持为空，日志将写入当前目录（最后手段）
            }
            return s_logDir;
        }
#else
        static bool EnsureDirectoryRecursive(const std::string& dirPath) {
            if (dirPath.empty()) return false;
            struct stat st{};
            if (::stat(dirPath.c_str(), &st) == 0) {
                return S_ISDIR(st.st_mode);
            }
            const std::string parent = Platform::DirNameOf(dirPath);
            if (!parent.empty() && parent != dirPath) {
                if (!EnsureDirectoryRecursive(parent)) return false;
            }
            if (::mkdir(dirPath.c_str(), 0755) == 0) return true;
            if (errno == EEXIST) {
                return ::stat(dirPath.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
            }
            return false;
        }

        static bool IsDirWritable(const std::string& dirPath) {
            return !dirPath.empty() && ::access(dirPath.c_str(), W_OK | X_OK) == 0;
        }

        static bool TryUseLogDir(const std::string& candidate, std::string* out) {
            if (candidate.empty()) return false;
            if (!EnsureDirectoryRecursive(candidate)) return false;
            if (!IsDirWritable(candidate)) return false;
            *out = candidate;
            return true;
        }

        static std::string GetLogDirectory() {
            static std::string s_logDir;
            static std::once_flag s_once;
            std::call_once(s_once, []() {
                if (const char* envDir = std::getenv("ANTIGRAVITY_PROXY_LOG_DIR")) {
                    if (TryUseLogDir(envDir, &s_logDir)) return;
                }
                const std::string modDir = Platform::GetCurrentModuleDir();
                if (!modDir.empty() && modDir.find(".app/Contents/") == std::string::npos) {
                    if (TryUseLogDir(modDir + "/logs", &s_logDir)) return;
                }
                if (const char* home = std::getenv("HOME")) {
                    if (TryUseLogDir(std::string(home) + "/.antigravity-proxy/logs", &s_logDir)) return;
                    if (TryUseLogDir(std::string(home) + "/Library/Logs/antigravity-proxy", &s_logDir)) return;
                }
                TryUseLogDir("/tmp/antigravity-proxy-logs", &s_logDir);
            });
            return s_logDir;
        }

        static int GetCrossProcessLogLockFd() {
            static int s_fd = -1;
            static std::once_flag s_once;
            std::call_once(s_once, []() {
                const std::string dir = GetLogDirectory();
                const std::string lockPath = dir.empty() ? ".proxy-log.lock" : (dir + "/.proxy-log.lock");
                s_fd = ::open(lockPath.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
            });
            return s_fd;
        }
#endif

        // ========== 原有辅助函数 ==========

        static std::string GetTimestamp() {
            auto now = std::time(nullptr);
            struct tm tm{};
#ifdef _WIN32
            localtime_s(&tm, &now);
#else
            localtime_r(&now, &tm);
#endif
            std::ostringstream oss;
            oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
            return oss.str();
        }

        static std::string GetPidTidPrefix() {
            // 在多进程/多线程混写同一个日志文件时，PID/TID 有助于定位来源
#ifdef _WIN32
            DWORD pid = GetCurrentProcessId();
            DWORD tid = GetCurrentThreadId();
            return "[PID:" + std::to_string(pid) + "][TID:" + std::to_string(tid) + "]";
#else
            const long pid = static_cast<long>(::getpid());
            uint64_t tid = 0;
#ifdef __APPLE__
            ::pthread_threadid_np(nullptr, &tid);
#else
            tid = static_cast<uint64_t>(::pthread_self());
#endif
            return "[PID:" + std::to_string(pid) + "][TID:" + std::to_string(static_cast<unsigned long long>(tid)) + "]";
#endif
        }

        // 获取今日日志文件完整路径（如：C:\xxx\logs\proxy-20260111.log）
        static std::string GetTodayLogName() {
            auto now = std::time(nullptr);
            struct tm tm{};
#ifdef _WIN32
            localtime_s(&tm, &now);
#else
            localtime_r(&now, &tm);
#endif
            std::ostringstream oss;
            // 优先使用日志目录
            std::string logDir = GetLogDirectory();
            if (!logDir.empty()) {
#ifdef _WIN32
                oss << logDir << "\\";
#else
                oss << logDir << "/";
#endif
            }
            oss << "proxy-" << std::put_time(&tm, "%Y%m%d") << ".log";
            return oss.str();
        }

        static uint64_t GetFileSizeBytes(const std::string& path) {
#ifdef _WIN32
            WIN32_FILE_ATTRIBUTE_DATA data{};
            if (!GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &data)) {
                return 0;
            }
            return (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
#else
            struct stat st{};
            if (::stat(path.c_str(), &st) != 0 || st.st_size < 0) {
                return 0;
            }
            return static_cast<uint64_t>(st.st_size);
#endif
        }

        // 清理旧日志文件，只保留当天的日志
        static void CleanupOldLogs(const std::string& todayLog) {
            std::string logDir = GetLogDirectory();
#ifdef _WIN32
            std::string searchPattern = logDir.empty()
                ? "proxy-*.log"
                : (logDir + "\\proxy-*.log");

            WIN32_FIND_DATAA findData{};
            HANDLE hFind = FindFirstFileA(searchPattern.c_str(), &findData);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                        continue;
                    }
                    std::string fullPath = logDir.empty()
                        ? std::string(findData.cFileName)
                        : (logDir + "\\" + findData.cFileName);

                    if (todayLog != fullPath) {
                        DeleteFileA(fullPath.c_str());
                    }
                } while (FindNextFileA(hFind, &findData));
                FindClose(hFind);
            }
            std::string oldLog = logDir.empty() ? "proxy.log" : (logDir + "\\proxy.log");
            std::string oldLog1 = logDir.empty() ? "proxy.log.1" : (logDir + "\\proxy.log.1");
            if (todayLog != oldLog) {
                DeleteFileA(oldLog.c_str());
            }
            DeleteFileA(oldLog1.c_str());
#else
            const std::string scanDir = logDir.empty() ? "." : logDir;
            DIR* dir = ::opendir(scanDir.c_str());
            if (dir) {
                struct dirent* ent = nullptr;
                while ((ent = ::readdir(dir)) != nullptr) {
                    const std::string name = ent->d_name;
                    if (name.size() > 10 &&
                        name.compare(0, 6, "proxy-") == 0 &&
                        name.compare(name.size() - 4, 4, ".log") == 0) {
                        const std::string fullPath = logDir.empty() ? name : (logDir + "/" + name);
                        if (fullPath != todayLog) {
                            ::unlink(fullPath.c_str());
                        }
                    }
                }
                ::closedir(dir);
            }
            const std::string oldLog = logDir.empty() ? "proxy.log" : (logDir + "/proxy.log");
            const std::string oldLog1 = logDir.empty() ? "proxy.log.1" : (logDir + "/proxy.log.1");
            if (todayLog != oldLog) ::unlink(oldLog.c_str());
            ::unlink(oldLog1.c_str());
#endif
        }

        static void WriteToFile(const std::string& message) {
            // 按日期写日志并清理旧文件，避免历史日志堆积
            static std::string s_todayLog;
            // 需求：单文件 10MB 达到即覆盖写入（不轮转、不备份）
            static const uint64_t kMaxLogBytes = 10ull * 1024 * 1024; // 10MB

#ifdef _WIN32
            HANDLE hMutex = GetCrossProcessLogMutex();
            DWORD waitRc = WAIT_FAILED;
            if (hMutex) {
                waitRc = WaitForSingleObject(hMutex, INFINITE);
            }
            const bool locked = (hMutex != NULL) && (waitRc == WAIT_OBJECT_0 || waitRc == WAIT_ABANDONED);

            static std::mutex s_fallbackMtx;
            std::unique_lock<std::mutex> fallbackLock;
            if (!locked) {
                fallbackLock = std::unique_lock<std::mutex>(s_fallbackMtx);
            }
#else
            // 同进程内先加 mutex，再加跨进程 flock（同一进程多 fd 共享进程级 flock 状态）
            static std::mutex s_procMtx;
            std::lock_guard<std::mutex> procLock(s_procMtx);
            const int lockFd = GetCrossProcessLogLockFd();
            bool flockAcquired = false;
            if (lockFd >= 0) {
                while (::flock(lockFd, LOCK_EX) != 0) {
                    if (errno != EINTR) break;
                }
                flockAcquired = true;
            }
#endif

            std::string todayLog = GetTodayLogName();
            if (s_todayLog != todayLog) {
                s_todayLog = todayLog;
                CleanupOldLogs(s_todayLog);
            }

            const uint64_t currentSize = GetFileSizeBytes(s_todayLog);
            const uint64_t appendBytes = static_cast<uint64_t>(message.size() + 1); // + '\n'
            const bool needTruncate = (currentSize > 0 && (currentSize + appendBytes) > kMaxLogBytes);

            std::ofstream logFile;
            if (needTruncate) {
                logFile.open(s_todayLog, std::ios::out | std::ios::trunc);
            } else {
                logFile.open(s_todayLog, std::ios::out | std::ios::app);
            }
            if (logFile.is_open()) {
                logFile << message << "\n";
            }

#ifdef _WIN32
            if (locked) {
                ReleaseMutex(hMutex);
            }
#else
            if (flockAcquired) {
                ::flock(lockFd, LOCK_UN);
            }
#endif
        }

        static void TryWriteAtProcessDetach(const std::string& message) {
#ifdef _WIN32
            HANDLE hMutex = GetCrossProcessLogMutex();
            const DWORD waitRc = hMutex ? WaitForSingleObject(hMutex, 0) : WAIT_FAILED;
            const bool locked = hMutex != NULL &&
                (waitRc == WAIT_OBJECT_0 || waitRc == WAIT_ABANDONED);
            if (!locked) {
                OutputDebugStringA((message + "\n").c_str());
                return;
            }

            const std::string line = message + "\r\n";
            const std::string path = GetTodayLogName();
            HANDLE file = CreateFileA(
                path.c_str(),
                FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                NULL
            );
            bool written = false;
            if (file != INVALID_HANDLE_VALUE) {
                const DWORD bytesToWrite = static_cast<DWORD>(line.size());
                DWORD bytesWritten = 0;
                written = WriteFile(
                    file,
                    line.data(),
                    bytesToWrite,
                    &bytesWritten,
                    NULL
                ) != FALSE && bytesWritten == bytesToWrite;
                CloseHandle(file);
            }
            ReleaseMutex(hMutex);

            if (!written) {
                OutputDebugStringA((message + "\n").c_str());
            }
#else
            const int lockFd = GetCrossProcessLogLockFd();
            bool locked = false;
            if (lockFd >= 0) {
                locked = (::flock(lockFd, LOCK_EX | LOCK_NB) == 0);
            }
            if (!locked) return;
            const std::string path = GetTodayLogName();
            const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
            if (fd >= 0) {
                const std::string line = message + "\n";
                ssize_t unused = ::write(fd, line.data(), line.size());
                (void)unused;
                ::close(fd);
            }
            ::flock(lockFd, LOCK_UN);
#endif
        }

    public:
        // 暴露日志目录给加载提示使用，便于用户一键打开排障目录。
        static std::string GetLogDirectoryPath() {
            return GetLogDirectory();
        }

        // 判断某个等级的日志是否会输出（用于调用方做“懒构造字符串”，减少性能开销）
        static bool IsEnabled(LogLevel level) {
            const int threshold = LevelStorage().load(std::memory_order_relaxed);
            return static_cast<int>(level) >= threshold;
        }

        static LogLevel GetLevel() {
            return static_cast<LogLevel>(LevelStorage().load(std::memory_order_relaxed));
        }

        static void SetLevel(LogLevel level) {
            LevelStorage().store(static_cast<int>(level), std::memory_order_relaxed);
        }

        // 从字符串设置日志等级；返回是否识别成功（不识别则不修改当前等级）
        static bool SetLevelFromString(const std::string& levelStr) {
            LogLevel parsed;
            if (!TryParseLevelFromString(levelStr, &parsed)) {
                return false;
            }
            SetLevel(parsed);
            return true;
        }

        static void Log(const std::string& message) {
            // 将无等级的 Log 视为 Info 级别，确保可被 log_level 控制
            if (!IsEnabled(LogLevel::Info)) return;
            WriteToFile("[" + GetTimestamp() + "] " + GetPidTidPrefix() + " " + message);
        }

        static void Error(const std::string& message) {
            if (!IsEnabled(LogLevel::Error)) return;
            WriteToFile("[" + GetTimestamp() + "] " + GetPidTidPrefix() + " [错误] " + message);
        }

        static void Info(const std::string& message) {
            if (!IsEnabled(LogLevel::Info)) return;
            WriteToFile("[" + GetTimestamp() + "] " + GetPidTidPrefix() + " [信息] " + message);
        }

        // 仅供 DLL_PROCESS_DETACH 的进程终止分支使用：尽力落盘，但绝不等待日志锁。
        static void TryInfoAtProcessDetach(const std::string& message) {
            if (!IsEnabled(LogLevel::Info)) return;
            TryWriteAtProcessDetach("[" + GetTimestamp() + "] " + GetPidTidPrefix() + " [信息] " + message);
        }

        static void Warn(const std::string& message) {
            if (!IsEnabled(LogLevel::Warn)) return;
            WriteToFile("[" + GetTimestamp() + "] " + GetPidTidPrefix() + " [警告] " + message);
        }

        static void Debug(const std::string& message) {
            if (!IsEnabled(LogLevel::Debug)) return;
            WriteToFile("[" + GetTimestamp() + "] " + GetPidTidPrefix() + " [调试] " + message);
        }
    };
}
