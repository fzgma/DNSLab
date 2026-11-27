#pragma once

#include <expected>
#include <string_view>
#include <system_error>

namespace dnslab::report {

enum class WriteOperation { Path, Create, Write, Close, Publish };

struct WriteError {
    WriteOperation operation;
    std::error_code system_error;
};

/// 在同目录完整写入临时文件后发布，默认原子拒绝覆盖已有路径。
[[nodiscard]] std::expected<void, WriteError>
write_file(std::string_view utf8_path, std::string_view content, bool overwrite);

} // 命名空间 dnslab::report
