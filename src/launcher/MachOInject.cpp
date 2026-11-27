// macho-inject —— macOS 原地 Mach-O LC_LOAD_WEAK_DYLIB / LC_LOAD_DYLIB 注入与校验工具
//
// 用法:
//   macho-inject --check <binary> [match_substr]
//   macho-inject --inject <binary> <dylib_install_path> [--strong]
//   macho-inject --remove <binary> [match_substr]

#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr const char* kDefaultMatchSubstr = "libantigravity_proxy.dylib";

struct SliceRange {
    uint32_t cputype = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
};

struct SliceInspectResult {
    bool ok = false;
    uint32_t cputype = 0;
    uint32_t ncmds = 0;
    uint32_t sizeofcmds = 0;
    uint64_t minDataOffset = 0;
    uint64_t freeHeaderBytes = 0;
    std::vector<std::string> matchedDylibs;
    std::string error;
};

uint32_t ReadU32BE(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return ntohl(v);
}

uint64_t ReadU64BE(const uint8_t* p) {
    const uint64_t hi = ReadU32BE(p);
    const uint64_t lo = ReadU32BE(p + 4);
    return (hi << 32) | lo;
}

uint32_t SwapU32If(uint32_t v, bool swap) {
    return swap ? OSSwapInt32(v) : v;
}

std::string CpuTypeName(uint32_t cputype) {
    switch (cputype) {
        case CPU_TYPE_ARM64: return "arm64";
        case CPU_TYPE_ARM64_32: return "arm64_32";
        case CPU_TYPE_X86_64: return "x86_64";
        case CPU_TYPE_I386: return "i386";
        default: {
            std::ostringstream oss;
            oss << "0x" << std::hex << cputype;
            return oss.str();
        }
    }
}

std::string BaseNameOf(const std::string& p) {
    const size_t pos = p.find_last_of('/');
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

bool ReadFileBytes(const std::string& path, std::vector<uint8_t>* out, mode_t* outMode, std::string* err) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        *err = "无法读取文件属性: " + path + " (" + std::strerror(errno) + ")";
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        *err = "目标不是普通文件: " + path;
        return false;
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        *err = "打开文件失败: " + path;
        return false;
    }
    out->resize(static_cast<size_t>(st.st_size));
    if (st.st_size > 0) {
        ifs.read(reinterpret_cast<char*>(out->data()), static_cast<std::streamsize>(st.st_size));
        if (!ifs) {
            *err = "读取文件失败: " + path;
            return false;
        }
    }
    if (outMode) *outMode = st.st_mode;
    return true;
}

bool WriteFileAtomic(const std::string& path, const std::vector<uint8_t>& data, mode_t mode, std::string* err) {
    const std::string tmp = path + ".agp-tmp-" + std::to_string(static_cast<long>(::getpid()));
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            *err = "创建临时文件失败: " + tmp + " (" + std::strerror(errno) + ")";
            return false;
        }
        if (!data.empty()) {
            ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
            if (!ofs) {
                ofs.close();
                ::unlink(tmp.c_str());
                *err = "写入临时文件失败: " + tmp;
                return false;
            }
        }
        ofs.flush();
    }
    if (::chmod(tmp.c_str(), mode & 07777) != 0) {
        const int e = errno;
        ::unlink(tmp.c_str());
        *err = "设置权限失败: " + tmp + " (" + std::strerror(e) + ")";
        return false;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        const int e = errno;
        ::unlink(tmp.c_str());
        *err = "原子替换失败: " + path + " (" + std::strerror(e) + ")";
        return false;
    }
    return true;
}

bool CollectSlices(const std::vector<uint8_t>& buf, std::vector<SliceRange>* slices, std::string* err) {
    if (buf.size() < sizeof(uint32_t)) {
        *err = "文件过小，不是有效 Mach-O";
        return false;
    }
    uint32_t rawMagic = 0;
    std::memcpy(&rawMagic, buf.data(), sizeof(rawMagic));
    const uint32_t beMagic = ReadU32BE(buf.data());

    if (beMagic == FAT_MAGIC || beMagic == FAT_CIGAM || rawMagic == FAT_MAGIC || rawMagic == FAT_CIGAM) {
        const bool swap = (rawMagic != FAT_MAGIC && rawMagic != FAT_CIGAM) || (beMagic == FAT_MAGIC);
        if (buf.size() < sizeof(fat_header)) {
            *err = "Fat Mach-O 头不完整";
            return false;
        }
        fat_header fh{};
        std::memcpy(&fh, buf.data(), sizeof(fh));
        const uint32_t nfat = beMagic == FAT_MAGIC ? ReadU32BE(buf.data() + 4) : SwapU32If(fh.nfat_arch, swap);
        if (nfat == 0 || nfat > 32) {
            *err = "无效的 nfat_arch 数量";
            return false;
        }
        const size_t archsSize = static_cast<size_t>(nfat) * sizeof(fat_arch);
        if (buf.size() < sizeof(fat_header) + archsSize) {
            *err = "Fat Mach-O arch 表越界";
            return false;
        }
        for (uint32_t i = 0; i < nfat; ++i) {
            const uint8_t* p = buf.data() + sizeof(fat_header) + static_cast<size_t>(i) * sizeof(fat_arch);
            const uint32_t cputype = ReadU32BE(p);
            const uint32_t offset = ReadU32BE(p + 8);
            const uint32_t size = ReadU32BE(p + 12);
            if (static_cast<uint64_t>(offset) + size > buf.size()) {
                *err = "Fat Mach-O slice 越界";
                return false;
            }
            slices->push_back(SliceRange{cputype, offset, size});
        }
        return true;
    }

    if (beMagic == FAT_MAGIC_64) {
        if (buf.size() < sizeof(fat_header)) {
            *err = "Fat64 Mach-O 头不完整";
            return false;
        }
        const uint32_t nfat = ReadU32BE(buf.data() + 4);
        if (nfat == 0 || nfat > 32) {
            *err = "无效的 nfat_arch (64) 数量";
            return false;
        }
        if (buf.size() < sizeof(fat_header) + static_cast<size_t>(nfat) * sizeof(fat_arch_64)) {
            *err = "Fat64 Mach-O arch 表越界";
            return false;
        }
        for (uint32_t i = 0; i < nfat; ++i) {
            const uint8_t* p = buf.data() + sizeof(fat_header) + static_cast<size_t>(i) * sizeof(fat_arch_64);
            const uint32_t cputype = ReadU32BE(p);
            const uint64_t offset = ReadU64BE(p + 8);
            const uint64_t size = ReadU64BE(p + 16);
            if (offset + size > buf.size()) {
                *err = "Fat64 Mach-O slice 越界";
                return false;
            }
            slices->push_back(SliceRange{cputype, offset, size});
        }
        return true;
    }

    if (rawMagic == MH_MAGIC_64) {
        if (buf.size() < sizeof(mach_header_64)) {
            *err = "Mach-O 64 头不完整";
            return false;
        }
        mach_header_64 mh{};
        std::memcpy(&mh, buf.data(), sizeof(mh));
        slices->push_back(SliceRange{static_cast<uint32_t>(mh.cputype), 0, buf.size()});
        return true;
    }

    *err = "不支持的 Mach-O 格式 (需要 64 位 MH_MAGIC_64 或 Universal/Fat Mach-O)";
    return false;
}

uint64_t ComputeMinDataOffset64(const uint8_t* slice, uint64_t sliceSize, uint32_t ncmds, uint32_t sizeofcmds) {
    uint64_t minOff = sliceSize;
    size_t pos = sizeof(mach_header_64);
    const size_t cmdsEnd = sizeof(mach_header_64) + sizeofcmds;

    for (uint32_t i = 0; i < ncmds; ++i) {
        if (pos + sizeof(load_command) > cmdsEnd) break;
        load_command lc{};
        std::memcpy(&lc, slice + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(load_command) || pos + lc.cmdsize > cmdsEnd) break;

        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(segment_command_64)) {
            segment_command_64 seg{};
            std::memcpy(&seg, slice + pos, sizeof(seg));
            const size_t expectedSize = sizeof(segment_command_64) + static_cast<size_t>(seg.nsects) * sizeof(section_64);
            if (lc.cmdsize >= expectedSize) {
                for (uint32_t s = 0; s < seg.nsects; ++s) {
                    section_64 sec{};
                    std::memcpy(&sec, slice + pos + sizeof(segment_command_64) + static_cast<size_t>(s) * sizeof(section_64), sizeof(sec));
                    const uint32_t secType = sec.flags & SECTION_TYPE;
                    const bool isZerofill = (secType == S_ZEROFILL || secType == S_GB_ZEROFILL || secType == S_THREAD_LOCAL_ZEROFILL);
                    if (!isZerofill && sec.size > 0 && sec.offset > 0 && sec.offset < minOff) {
                        minOff = sec.offset;
                    }
                }
            }
        } else if ((lc.cmd == LC_DYLD_CHAINED_FIXUPS || lc.cmd == LC_DYLD_EXPORTS_TRIE ||
                    lc.cmd == LC_FUNCTION_STARTS || lc.cmd == LC_DATA_IN_CODE) &&
                   lc.cmdsize >= sizeof(linkedit_data_command)) {
            linkedit_data_command ldc{};
            std::memcpy(&ldc, slice + pos, sizeof(ldc));
            if (ldc.dataoff > 0 && ldc.dataoff < minOff) {
                minOff = ldc.dataoff;
            }
        } else if (lc.cmd == LC_SYMTAB && lc.cmdsize >= sizeof(symtab_command)) {
            symtab_command sym{};
            std::memcpy(&sym, slice + pos, sizeof(sym));
            if (sym.symoff > 0 && sym.symoff < minOff) {
                minOff = sym.symoff;
            }
        }
        pos += lc.cmdsize;
    }
    return minOff;
}

std::string ExtractDylibPath(const uint8_t* cmdPtr, uint32_t cmdSize) {
    if (cmdSize < sizeof(dylib_command)) return "";
    dylib_command dc{};
    std::memcpy(&dc, cmdPtr, sizeof(dc));
    const uint32_t nameOff = dc.dylib.name.offset;
    if (nameOff >= cmdSize) return "";
    const char* str = reinterpret_cast<const char*>(cmdPtr + nameOff);
    const size_t maxLen = cmdSize - nameOff;
    size_t len = 0;
    while (len < maxLen && str[len] != '\0') ++len;
    return std::string(str, len);
}

SliceInspectResult InspectSlice64(const uint8_t* slice, uint64_t sliceSize, const std::string& matchSubstr) {
    SliceInspectResult res;
    if (sliceSize < sizeof(mach_header_64)) {
        res.error = "slice 长度小于 mach_header_64";
        return res;
    }
    mach_header_64 mh{};
    std::memcpy(&mh, slice, sizeof(mh));
    if (mh.magic != MH_MAGIC_64) {
        res.error = "仅支持 64 位小端 Mach-O (MH_MAGIC_64)";
        return res;
    }
    const uint64_t cmdsEnd = static_cast<uint64_t>(sizeof(mach_header_64)) + mh.sizeofcmds;
    if (cmdsEnd > sliceSize) {
        res.error = "sizeofcmds 超出 slice 边界";
        return res;
    }

    res.cputype = static_cast<uint32_t>(mh.cputype);
    res.ncmds = mh.ncmds;
    res.sizeofcmds = mh.sizeofcmds;
    res.minDataOffset = ComputeMinDataOffset64(slice, sliceSize, mh.ncmds, mh.sizeofcmds);
    res.freeHeaderBytes = (res.minDataOffset > cmdsEnd) ? (res.minDataOffset - cmdsEnd) : 0;

    size_t pos = sizeof(mach_header_64);
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        if (pos + sizeof(load_command) > cmdsEnd) {
            res.error = "load command 截断";
            return res;
        }
        load_command lc{};
        std::memcpy(&lc, slice + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(load_command) || pos + lc.cmdsize > cmdsEnd) {
            res.error = "无效 load command cmdsize";
            return res;
        }
        if (lc.cmd == LC_LOAD_DYLIB || lc.cmd == LC_LOAD_WEAK_DYLIB) {
            const std::string p = ExtractDylibPath(slice + pos, lc.cmdsize);
            if (!p.empty() && p.find(matchSubstr) != std::string::npos) {
                const std::string tag = (lc.cmd == LC_LOAD_WEAK_DYLIB) ? "LC_LOAD_WEAK_DYLIB" : "LC_LOAD_DYLIB";
                res.matchedDylibs.push_back(tag + ":" + p);
            }
        }
        pos += lc.cmdsize;
    }

    res.ok = true;
    return res;
}

bool RemoveMatchingLoadCommandsInSlice64(uint8_t* slice, uint64_t sliceSize, const std::string& matchSubstr,
                                         uint32_t* outRemovedCount, std::string* err) {
    *outRemovedCount = 0;
    if (sliceSize < sizeof(mach_header_64)) {
        *err = "slice 长度不足";
        return false;
    }
    mach_header_64 mh{};
    std::memcpy(&mh, slice, sizeof(mh));
    if (mh.magic != MH_MAGIC_64) {
        *err = "非 64 位 Mach-O slice";
        return false;
    }
    const uint32_t oldSizeOfCmds = mh.sizeofcmds;
    const size_t cmdsStart = sizeof(mach_header_64);
    const size_t cmdsEnd = cmdsStart + oldSizeOfCmds;
    if (cmdsEnd > sliceSize) {
        *err = "sizeofcmds 越界";
        return false;
    }

    std::vector<uint8_t> rebuilt;
    rebuilt.reserve(oldSizeOfCmds);
    uint32_t newNcmds = 0;

    size_t pos = cmdsStart;
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        if (pos + sizeof(load_command) > cmdsEnd) {
            *err = "load command 截断";
            return false;
        }
        load_command lc{};
        std::memcpy(&lc, slice + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(load_command) || pos + lc.cmdsize > cmdsEnd) {
            *err = "无效 load command cmdsize";
            return false;
        }
        bool match = false;
        if (lc.cmd == LC_LOAD_DYLIB || lc.cmd == LC_LOAD_WEAK_DYLIB) {
            const std::string p = ExtractDylibPath(slice + pos, lc.cmdsize);
            if (!p.empty() && p.find(matchSubstr) != std::string::npos) {
                match = true;
            }
        }
        if (match) {
            (*outRemovedCount)++;
        } else {
            rebuilt.insert(rebuilt.end(), slice + pos, slice + pos + lc.cmdsize);
            newNcmds++;
        }
        pos += lc.cmdsize;
    }

    if (*outRemovedCount == 0) {
        return true;
    }

    std::memset(slice + cmdsStart, 0, oldSizeOfCmds);
    if (!rebuilt.empty()) {
        std::memcpy(slice + cmdsStart, rebuilt.data(), rebuilt.size());
    }
    mh.ncmds = newNcmds;
    mh.sizeofcmds = static_cast<uint32_t>(rebuilt.size());
    std::memcpy(slice, &mh, sizeof(mh));
    return true;
}

bool InjectDylibInSlice64(uint8_t* slice, uint64_t sliceSize, const std::string& dylibPath,
                          uint32_t loadCmdType, bool* outAlreadyPresent, std::string* err) {
    *outAlreadyPresent = false;
    if (sliceSize < sizeof(mach_header_64)) {
        *err = "slice 长度不足";
        return false;
    }
    mach_header_64 mh{};
    std::memcpy(&mh, slice, sizeof(mh));
    if (mh.magic != MH_MAGIC_64) {
        *err = "非 64 位 Mach-O slice";
        return false;
    }

    const std::string dylibBase = BaseNameOf(dylibPath);
    const size_t cmdsStart = sizeof(mach_header_64);
    const size_t cmdsEnd = cmdsStart + mh.sizeofcmds;
    if (cmdsEnd > sliceSize) {
        *err = "sizeofcmds 越界";
        return false;
    }

    // 检查是否已精确存在目标 load command；若存在不同路径/强度的同库旧注入则先清理再重新插入
    bool needRebuild = false;
    size_t pos = cmdsStart;
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        if (pos + sizeof(load_command) > cmdsEnd) {
            *err = "load command 截断";
            return false;
        }
        load_command lc{};
        std::memcpy(&lc, slice + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(load_command) || pos + lc.cmdsize > cmdsEnd) {
            *err = "无效 load command cmdsize";
            return false;
        }
        if (lc.cmd == LC_LOAD_DYLIB || lc.cmd == LC_LOAD_WEAK_DYLIB) {
            const std::string p = ExtractDylibPath(slice + pos, lc.cmdsize);
            if (p == dylibPath && lc.cmd == loadCmdType) {
                *outAlreadyPresent = true;
                return true;
            }
            if (!p.empty() && (p.find(kDefaultMatchSubstr) != std::string::npos || BaseNameOf(p) == dylibBase)) {
                needRebuild = true;
            }
        }
        pos += lc.cmdsize;
    }

    if (needRebuild) {
        uint32_t removed = 0;
        if (!RemoveMatchingLoadCommandsInSlice64(slice, sliceSize, dylibBase, &removed, err)) {
            return false;
        }
        std::memcpy(&mh, slice, sizeof(mh));
    }

    const uint64_t minDataOffset = ComputeMinDataOffset64(slice, sliceSize, mh.ncmds, mh.sizeofcmds);
    const uint32_t rawNameLen = static_cast<uint32_t>(dylibPath.size() + 1);
    const uint32_t unpadded = static_cast<uint32_t>(sizeof(dylib_command)) + rawNameLen;
    const uint32_t cmdSize = (unpadded + 7u) & ~7u;
    const uint64_t newCmdsEnd = static_cast<uint64_t>(sizeof(mach_header_64)) + mh.sizeofcmds + cmdSize;
    if (newCmdsEnd > minDataOffset || newCmdsEnd > sliceSize) {
        std::ostringstream oss;
        oss << "insufficient Mach-O header padding: need " << cmdSize
            << " bytes, available "
            << (minDataOffset > (sizeof(mach_header_64) + mh.sizeofcmds)
                    ? (minDataOffset - (sizeof(mach_header_64) + mh.sizeofcmds))
                    : 0)
            << " bytes";
        *err = oss.str();
        return false;
    }

    std::vector<uint8_t> newCmd(cmdSize, 0);
    dylib_command dc{};
    dc.cmd = loadCmdType;
    dc.cmdsize = cmdSize;
    dc.dylib.name.offset = sizeof(dylib_command);
    dc.dylib.timestamp = 2;
    dc.dylib.current_version = 0x00010000;
    dc.dylib.compatibility_version = 0x00010000;
    std::memcpy(newCmd.data(), &dc, sizeof(dc));
    std::memcpy(newCmd.data() + sizeof(dylib_command), dylibPath.data(), rawNameLen);

    // 若已存在 LC_CODE_SIGNATURE，则插入到它之前以保持签名段在命令末尾的传统布局
    const size_t curCmdsEnd = cmdsStart + mh.sizeofcmds;
    size_t insertPos = curCmdsEnd;
    pos = cmdsStart;
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        load_command lc{};
        std::memcpy(&lc, slice + pos, sizeof(lc));
        if (lc.cmd == LC_CODE_SIGNATURE) {
            insertPos = pos;
            break;
        }
        pos += lc.cmdsize;
    }

    if (insertPos < curCmdsEnd) {
        std::memmove(slice + insertPos + cmdSize, slice + insertPos, curCmdsEnd - insertPos);
    }
    std::memcpy(slice + insertPos, newCmd.data(), cmdSize);

    mh.ncmds += 1;
    mh.sizeofcmds += cmdSize;
    std::memcpy(slice, &mh, sizeof(mh));
    return true;
}

void PrintUsage() {
    std::cerr << "用法:\n"
              << "  macho-inject --check <binary> [match_substr]\n"
              << "  macho-inject --inject <binary> <dylib_install_path> [--strong]\n"
              << "  macho-inject --remove <binary> [match_substr]\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 3) {
        PrintUsage();
        return 2;
    }

    const std::string mode = argv[1];
    const std::string targetPath = argv[2];

    std::vector<uint8_t> buf;
    mode_t fileMode = 0755;
    std::string err;
    if (!ReadFileBytes(targetPath, &buf, &fileMode, &err)) {
        std::cerr << "[macho-inject] " << err << "\n";
        return 2;
    }

    std::vector<SliceRange> slices;
    if (!CollectSlices(buf, &slices, &err)) {
        std::cerr << "[macho-inject] " << err << "\n";
        return 2;
    }

    if (mode == "--check") {
        const std::string matchSubstr = (argc >= 4 && argv[3][0] != '\0') ? argv[3] : kDefaultMatchSubstr;
        bool allInjected = !slices.empty();
        for (size_t i = 0; i < slices.size(); ++i) {
            const SliceRange& s = slices[i];
            const SliceInspectResult r = InspectSlice64(buf.data() + s.offset, s.size, matchSubstr);
            if (!r.ok) {
                std::cerr << "[macho-inject] slice[" << i << "] (" << CpuTypeName(s.cputype)
                          << ") 检查失败: " << r.error << "\n";
                return 2;
            }
            if (r.matchedDylibs.empty()) {
                allInjected = false;
            }
            std::cout << "slice=" << CpuTypeName(r.cputype)
                      << " free_header_bytes=" << r.freeHeaderBytes
                      << " injected=" << (r.matchedDylibs.empty() ? "no" : "yes");
            for (const auto& m : r.matchedDylibs) {
                std::cout << " match=" << m;
            }
            std::cout << "\n";
        }
        return allInjected ? 0 : 1;
    }

    if (mode == "--inject") {
        if (argc < 4 || argv[3][0] == '\0') {
            PrintUsage();
            return 2;
        }
        const std::string dylibPath = argv[3];
        uint32_t loadCmdType = LC_LOAD_WEAK_DYLIB;
        if (argc >= 5 && std::string(argv[4]) == "--strong") {
            loadCmdType = LC_LOAD_DYLIB;
        } else if (argc >= 5) {
            std::cerr << "[macho-inject] 未知选项: " << argv[4] << "\n";
            return 2;
        }

        bool anyChanged = false;
        for (size_t i = 0; i < slices.size(); ++i) {
            const SliceRange& s = slices[i];
            bool alreadyPresent = false;
            if (!InjectDylibInSlice64(buf.data() + s.offset, s.size, dylibPath, loadCmdType, &alreadyPresent, &err)) {
                std::cerr << "[macho-inject] slice[" << i << "] (" << CpuTypeName(s.cputype)
                          << ") 注入失败: " << err << "\n";
                return err.find("insufficient Mach-O header padding") != std::string::npos ? 3 : 2;
            }
            if (!alreadyPresent) {
                anyChanged = true;
            }
        }

        if (anyChanged) {
            if (!WriteFileAtomic(targetPath, buf, fileMode, &err)) {
                std::cerr << "[macho-inject] " << err << "\n";
                return 2;
            }
        }
        std::cout << "[macho-inject] " << (anyChanged ? "injected" : "already_injected")
                  << " (" << (loadCmdType == LC_LOAD_WEAK_DYLIB ? "LC_LOAD_WEAK_DYLIB" : "LC_LOAD_DYLIB")
                  << "): " << dylibPath << " -> " << targetPath << "\n";
        return 0;
    }

    if (mode == "--remove") {
        const std::string matchSubstr = (argc >= 4 && argv[3][0] != '\0') ? argv[3] : kDefaultMatchSubstr;
        uint32_t totalRemoved = 0;
        for (size_t i = 0; i < slices.size(); ++i) {
            const SliceRange& s = slices[i];
            uint32_t removed = 0;
            if (!RemoveMatchingLoadCommandsInSlice64(buf.data() + s.offset, s.size, matchSubstr, &removed, &err)) {
                std::cerr << "[macho-inject] slice[" << i << "] (" << CpuTypeName(s.cputype)
                          << ") 移除失败: " << err << "\n";
                return 2;
            }
            totalRemoved += removed;
        }
        if (totalRemoved > 0) {
            if (!WriteFileAtomic(targetPath, buf, fileMode, &err)) {
                std::cerr << "[macho-inject] " << err << "\n";
                return 2;
            }
        }
        std::cout << "[macho-inject] removed=" << totalRemoved << " from " << targetPath << "\n";
        return 0;
    }

    PrintUsage();
    return 2;
}
