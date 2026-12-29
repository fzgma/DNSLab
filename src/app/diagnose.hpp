#pragma once

#include "app/compare.hpp"
#include "app/encrypted_query.hpp"
#include "app/query_target.hpp"
#include "app/trace.hpp"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <string_view>
#include <variant>

namespace dnslab::app {

using DiagnosticTarget = QueryTarget;
using DiagnosticSuccess = TargetSuccess;
using DiagnosticEntry = TargetEntry;

struct AnswerGroup {
    // 索引均从零开始，指向原顺序结果；截断响应不参与完整答案分组。
    std::vector<std::size_t> result_indices;
};

struct DiagnosticFinding {
    std::string code;
    std::vector<std::size_t> result_indices;
};

struct DiagnosticSummary {
    std::vector<AnswerGroup> groups;
    std::vector<DiagnosticFinding> findings;
    std::size_t valid_responses{};
};

struct DiagnosticTrace {
    TraceResult path;
    std::chrono::system_clock::time_point started_at;
    std::vector<std::size_t> step_indices;
    std::vector<DiagnosticFinding> groups;
};

struct DiagnosticResult {
    std::vector<DiagnosticEntry> entries;
    DiagnosticSummary summary;
    std::chrono::microseconds elapsed{};
    std::optional<DiagnosticTrace> trace{};
};

/// 仅沿成功路径提取 CNAME 与终点答案，逐组对照完整递归响应。
[[nodiscard]] DiagnosticTrace compare_diagnostic_trace(const DiagnosticResult& diagnosis,
    TraceResult path, std::chrono::system_clock::time_point started_at);

/// 校验严格的版本一配置和所有 CA 文件，不进行网络操作。
[[nodiscard]] std::expected<std::vector<DiagnosticTarget>, std::string>
parse_diagnostic_profile(const nlohmann::json& profile);

/// 成功时取得完整响应，失败不作为空答案。
[[nodiscard]] const dns::DnsMessage* diagnostic_response(const DiagnosticEntry& entry);

/// 纯内存归纳全部结果，按 RCODE 与答案多重集合分组，逐对记录差异证据。
[[nodiscard]] DiagnosticSummary analyze_diagnostic_entries(std::span<const DiagnosticEntry> entries);

/// 完整预检后查询混合目标，每目标独立预算，失败不取消后续目标。
[[nodiscard]] std::expected<DiagnosticResult, std::string>
diagnose(const dns::DnsQuestion& question, const nlohmann::json& profile,
         std::chrono::milliseconds budget);

} // 命名空间 dnslab::app
