#pragma once

#include "app/mail_policy.hpp"
#include "app/query_target.hpp"

#include <chrono>
#include <cstddef>
#include <expected>
#include <functional>
#include <string>
#include <vector>

namespace dnslab::app {

// 解析过程由调用方提供，测试可用内存响应替代网络。
// 第二个参数为 true 时要求普通 DNS 目标改用 TCP，以取得未被裁剪的完整响应。
using MailResolver = std::function<std::expected<TargetSuccess, QueryError>(const dns::DnsQuestion&, bool)>;

struct MailRequest {
    dns::DnsName domain;
    // 用户指定的 DKIM 选择器，可含多个标签。
    std::vector<dns::DnsName> selectors;
    bool guess_selectors{true};
    // 部分解析器会裁剪过长的 UDP 响应且不置 TC；允许时用 TCP 复查缺失的 SPF。
    bool tcp_confirmation{};
};

struct MailLookup {
    std::string purpose;
    dns::DnsQuestion question;
    std::expected<TargetSuccess, QueryError> outcome;
};

struct MailSection {
    std::string id;
    // 供展示的证据文本，来自 DNS 的字节已转义为可打印 ASCII。
    std::vector<std::string> records;
    std::vector<MailFinding> findings;
};

struct MailResult {
    std::vector<MailLookup> lookups;
    std::vector<MailSection> sections;
    std::chrono::microseconds elapsed{};
};

// 单次体检的查询次数上限，覆盖 MX 地址、SPF 展开和 DKIM 选择器。
inline constexpr std::size_t mail_lookup_limit = 64;

/// 依次检查 MX、SPF、DMARC、DKIM、MTA-STS 和 TLS-RPT，按顺序逐个查询。
// 域名不存在或首个查询失败时只返回 MX 分区；连续失败达到上限后跳过剩余查询。
[[nodiscard]] MailResult check_mail(const MailRequest& request, const MailResolver& resolve);

} // 命名空间 dnslab::app
