#include "report/file_writer.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <limits>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace dnslab::report {
namespace {

#if defined(_WIN32)
using FileHandle = HANDLE;
const FileHandle invalid_handle = INVALID_HANDLE_VALUE;
#else
using FileHandle = int;
constexpr FileHandle invalid_handle = -1;
#endif

/// 在所有失败路径关闭句柄并清理本次独占创建的临时文件。
struct TemporaryFile {
    std::filesystem::path path;
    FileHandle handle{invalid_handle};
    bool owns_path{};

    /// 创建尚未持有任何资源的临时文件所有者。
    TemporaryFile() = default;
    /// 临时文件只能由一个对象清理。
    TemporaryFile(const TemporaryFile&) = delete;
    /// 禁止复制覆盖资源所有权。
    TemporaryFile& operator=(const TemporaryFile&) = delete;

    /// 先释放句柄，再尽力删除临时目录项。
    ~TemporaryFile() {
#if defined(_WIN32)
        if (handle != invalid_handle) { CloseHandle(handle); }
#else
        if (handle != invalid_handle) { ::close(handle); }
#endif
        if (owns_path) {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    }
};

/// 立即保存当前系统错误，避免清理资源改变原始原因。
WriteError last_error(WriteOperation operation) {
#if defined(_WIN32)
    return {operation, {static_cast<int>(GetLastError()), std::system_category()}};
#else
    return {operation, {errno, std::generic_category()}};
#endif
}

/// 完整写入并提交文件缓冲，部分写入和中断继续使用同一文件。
std::expected<void, WriteError> write_content(FileHandle handle, std::string_view content) {
    std::size_t offset = 0;
    while (offset < content.size()) {
#if defined(_WIN32)
        const auto length = static_cast<DWORD>(std::min<std::size_t>(
            content.size() - offset, std::numeric_limits<DWORD>::max()));
        DWORD written = 0;
        if (!WriteFile(handle, content.data() + offset, length, &written, nullptr)) {
            return std::unexpected(last_error(WriteOperation::Write));
        }
#else
        const auto length = std::min<std::size_t>(content.size() - offset,
            static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));
        const auto written = ::write(handle, content.data() + offset, length);
        if (written < 0) {
            if (errno == EINTR) { continue; }
            return std::unexpected(last_error(WriteOperation::Write));
        }
#endif
        if (written == 0) {
            return std::unexpected(WriteError{WriteOperation::Write,
                std::make_error_code(std::errc::io_error)});
        }
        offset += static_cast<std::size_t>(written);
    }
#if defined(_WIN32)
    if (!FlushFileBuffers(handle)) {
        return std::unexpected(last_error(WriteOperation::Write));
    }
#else
    while (::fsync(handle) != 0) {
        if (errno != EINTR) { return std::unexpected(last_error(WriteOperation::Write)); }
    }
#endif
    return {};
}

/// 原子发布完整文件，默认保证目标在发布时仍未存在。
std::expected<void, WriteError> publish(TemporaryFile& temporary,
                                      const std::filesystem::path& target, bool overwrite) {
    const auto& source = temporary.path;
#if defined(_WIN32)
    if (!MoveFileExW(source.c_str(), target.c_str(), overwrite ? MOVEFILE_REPLACE_EXISTING : 0)) {
        return std::unexpected(last_error(WriteOperation::Publish));
    }
    temporary.owns_path = false;
#else
    if (overwrite) {
        if (::rename(source.c_str(), target.c_str()) != 0) {
            return std::unexpected(last_error(WriteOperation::Publish));
        }
        temporary.owns_path = false;
    } else {
        // renameat2 不新增 glibc 版本依赖；旧内核或文件系统使用原子硬链接创建。
        constexpr unsigned rename_no_replace = 1;
        if (::syscall(SYS_renameat2, AT_FDCWD, source.c_str(), AT_FDCWD, target.c_str(), rename_no_replace) == 0) {
            temporary.owns_path = false;
            return {};
        }
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) {
            return std::unexpected(last_error(WriteOperation::Publish));
        }
        if (::link(source.c_str(), target.c_str()) != 0) {
            return std::unexpected(last_error(WriteOperation::Publish));
        }
        // 目标已完整发布，源目录项交由资源所有者清理。
    }
#endif
    return {};
}

} // 匿名命名空间

/// 独占创建临时文件，检查写入和关闭后才将其发布到用户目标。
std::expected<void, WriteError>
write_file(std::string_view utf8_path, std::string_view content, bool overwrite) {
    if (utf8_path.empty() || utf8_path.find('\0') != std::string_view::npos) {
        return std::unexpected(WriteError{WriteOperation::Path,
            std::make_error_code(std::errc::invalid_argument)});
    }
    std::filesystem::path target;
    try {
        target = std::filesystem::path{std::u8string(utf8_path.begin(), utf8_path.end())};
    } catch (const std::filesystem::filesystem_error& error) {
        return std::unexpected(WriteError{WriteOperation::Path, error.code()});
    }
    static std::atomic<std::uint64_t> sequence{};
#if defined(_WIN32)
    const auto process_id = GetCurrentProcessId();
#else
    const auto process_id = ::getpid();
#endif
    TemporaryFile temporary;
    for (int attempt = 0; attempt < 32; ++attempt) {
        const auto candidate = target.parent_path() / std::format(
            ".dnslab-{}-{}.tmp", process_id, sequence.fetch_add(1, std::memory_order_relaxed));
        temporary.path = candidate;
#if defined(_WIN32)
        temporary.handle = CreateFileW(candidate.c_str(), GENERIC_WRITE, 0, nullptr,
                                        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        const auto error = last_error(WriteOperation::Create);
        const bool collision = error.system_error.value() == ERROR_FILE_EXISTS ||
                               error.system_error.value() == ERROR_ALREADY_EXISTS;
#else
        temporary.handle = ::open(candidate.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        const auto error = last_error(WriteOperation::Create);
        const bool collision = error.system_error.value() == EEXIST;
#endif
        if (temporary.handle != invalid_handle) {
            temporary.owns_path = true;
            break;
        }
        if (!collision || attempt == 31) { return std::unexpected(error); }
    }
    const auto written = write_content(temporary.handle, content);
    if (!written) { return written; }
#if defined(_WIN32)
    const bool closed = CloseHandle(temporary.handle) != 0;
#else
    const bool closed = ::close(temporary.handle) == 0;
#endif
    temporary.handle = invalid_handle;
    if (!closed) { return std::unexpected(last_error(WriteOperation::Close)); }
    return publish(temporary, target, overwrite);
}

} // 命名空间 dnslab::report
