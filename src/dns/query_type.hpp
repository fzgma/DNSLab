#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace dnslab::dns {

struct QueryType { std::string_view name; std::uint16_t code; };
inline constexpr std::array supported_query_types{
    QueryType{"A", 1}, QueryType{"AAAA", 28}, QueryType{"MX", 15}, QueryType{"TXT", 16}, QueryType{"PTR", 12}};

/// 将不区分 ASCII 大小写的用户类型转换成已支持的查询编号。
inline std::optional<std::uint16_t> parse_query_type(std::string_view input) {
    for (const auto& type : supported_query_types) {
        if (input.size() != type.name.size()) { continue; }
        bool matches = true;
        for (std::size_t index = 0; index < input.size(); ++index) {
            const auto byte = input[index];
            const auto upper = byte >= 'a' && byte <= 'z' ? static_cast<char>(byte - 'a' + 'A') : byte;
            if (upper != type.name[index]) { matches = false; break; }
        }
        if (matches) { return type.code; }
    }
    return std::nullopt;
}

/// 格式化用户查询与追踪内部依赖的类型名称。
inline std::string_view query_type_name(std::uint16_t code) {
    for (const auto& type : supported_query_types) { if (type.code == code) { return type.name; } }
    if (code == 2) { return "NS"; }
    if (code == 6) { return "SOA"; }
    return "未知";
}

} // 命名空间 dnslab::dns
