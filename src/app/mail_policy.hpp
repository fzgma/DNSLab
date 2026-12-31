#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dnslab::app {

enum class MailSeverity { Pass, Info, Warning, Error };

struct MailFinding {
    MailSeverity severity;
    // 稳定标识，供报告和脚本使用；message 为面向终端的中文说明。
    std::string code;
    std::string message;
    // 支持该发现的查询在 MailResult::lookups 中的零起始下标。
    std::vector<std::size_t> lookups{};
};

struct SpfAnalysis {
    std::vector<MailFinding> findings;
    // 需要继续展开的 include 目标，保持出现顺序，不含带宏的目标。
    std::vector<std::string> includes;
    // 仅在没有 all 机制时生效，不含带宏的目标。
    std::optional<std::string> redirect;
    // 本条记录中会触发 DNS 查询的项数，all 之后的机制不计入。
    std::size_t lookup_terms{};
    bool syntax_error{};
};

/// 将来自 DNS 的文本转为可安全展示和写入 JSON 的 ASCII，其余字节使用三位十进制转义。
[[nodiscard]] std::string printable_text(std::string_view text);

/// 判断 TXT 内容是否为 SPF 记录，版本标识不区分大小写。
[[nodiscard]] bool is_spf_record(std::string_view text);
/// 逐项检查 SPF 语法和 all、ptr、redirect 的用法，不发起查询。
[[nodiscard]] SpfAnalysis analyze_spf(std::string_view record);

/// 判断 TXT 内容是否以 v=DMARC1 开头。
[[nodiscard]] bool is_dmarc_record(std::string_view text);
/// 检查 DMARC 策略、对齐方式、比例和报告地址。
[[nodiscard]] std::vector<MailFinding> analyze_dmarc(std::string_view record);

/// 判断 TXT 内容是否像 DKIM 公钥记录，用于排除通配 TXT 的干扰。
[[nodiscard]] bool is_dkim_record(std::string_view text);
/// 检查 DKIM 版本、密钥类型、公钥编码和测试标志。
[[nodiscard]] std::vector<MailFinding> analyze_dkim(std::string_view record);

/// 判断 TXT 内容是否以 v=STSv1 开头。
[[nodiscard]] bool is_mta_sts_record(std::string_view text);
/// 检查 MTA-STS 记录的 id；策略文件不在检查范围内。
[[nodiscard]] std::vector<MailFinding> analyze_mta_sts(std::string_view record);

/// 判断 TXT 内容是否以 v=TLSRPTv1 开头。
[[nodiscard]] bool is_tls_rpt_record(std::string_view text);
/// 检查 TLS 报告地址是否存在且使用 mailto 或 https。
[[nodiscard]] std::vector<MailFinding> analyze_tls_rpt(std::string_view record);

} // 命名空间 dnslab::app
