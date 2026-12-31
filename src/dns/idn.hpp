#pragma once

#include "dns/errors.hpp"
#include "dns/types.hpp"

#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace dnslab::dns {

/// 将含非 ASCII 字符的 UTF-8 名称转换为 xn-- 形式，无法转换时为空。
// 纯 ASCII 输入原样返回并保留大小写，不经过 IDNA 映射。
[[nodiscard]] std::optional<std::string> to_ascii_name(std::string_view input);

/// 名称含可还原的国际化标签时返回 UTF-8 形式，否则为空。
[[nodiscard]] std::optional<std::string> to_unicode_name(std::string_view ascii);

/// 解析用户输入的查询名称，国际化域名先转换为 ASCII 形式再校验。
[[nodiscard]] std::expected<DnsName, NameInputError>
parse_name(std::string_view input, bool allow_underscore = false);

/// 输出带尾点的名称，国际化域名在括号内附带 Unicode 形式。
[[nodiscard]] std::string format_display_name(const DnsName& name);

} // 命名空间 dnslab::dns
