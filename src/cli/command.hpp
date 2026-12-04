#pragma once

#include <span>
#include <string>

namespace dnslab::cli {

struct QueryDefaults {
    std::string server;
    std::string type{"A"};
    std::string timeout{"1500"};
};

/// 执行不含程序名的 UTF-8 参数，行内选项覆盖调用方提供的默认值。
int run_command(std::span<const std::string> arguments, const QueryDefaults& defaults = {});

} // 命名空间 dnslab::cli
