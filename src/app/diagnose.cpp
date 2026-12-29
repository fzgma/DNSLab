#include "app/diagnose.hpp"

#include "dns/name_codec.hpp"
#include "dns/wire_codec.hpp"

#include <algorithm>
#include <format>
#include <initializer_list>
#include <set>
#include <type_traits>

namespace dnslab::app {
namespace {

/// 拒绝拼写错误或尚不支持的配置字段，避免悄悄采用不同的查询条件。
bool only_keys(const nlohmann::json& object, std::initializer_list<std::string_view> keys) {
    return object.is_object() && std::ranges::all_of(object.items(), [&](const auto& item) {
        return std::ranges::find(keys, item.key()) != keys.end();
    });
}

/// ID 仅使用可安全显示的 ASCII 标识，避免目标名称注入终端控制字符。
bool valid_id(std::string_view id) {
    return !id.empty() && id.size() <= 64 && std::ranges::all_of(id, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
    });
}

/// 分类只描述响应事实，不将空答案推断为经过证实的 NODATA。
std::string_view response_kind(const dns::DnsMessage& message) {
    if (message.header.truncated()) { return "truncated_response"; }
    if (message.header.rcode() == 3) { return "nxdomain"; }
    if (message.header.rcode() != 0) { return "dns_error_response"; }
    if (message.questions.empty()) { return "no_direct_answer"; }
    const auto& question = message.questions.front();
    const bool direct = std::ranges::any_of(message.answers, [&](const auto& record) {
        return record.type == question.type && record.rr_class == question.qclass &&
               dns::names_equal_case_insensitive(record.owner, question.name);
    });
    return direct ? "direct_answer" : "no_direct_answer";
}

} // 匿名命名空间

/// 将完整配置解析为规范目标，并在发起任何查询前验证所有条件。
std::expected<std::vector<DiagnosticTarget>, std::string>
parse_diagnostic_profile(const nlohmann::json& profile) {
    if (!only_keys(profile, {"version", "targets"}) || !profile.contains("version") ||
        !profile["version"].is_number_integer() || profile["version"] != 1 ||
        !profile.contains("targets") || !profile["targets"].is_array() ||
        profile["targets"].size() < 2 || profile["targets"].size() > 32) {
        return std::unexpected("配置须为 version=1 的对象，targets 包含 2–32 个目标。");
    }
    std::vector<DiagnosticTarget> targets;
    std::set<std::string> ids;
    for (const auto& item : profile["targets"]) {
        const auto fail = [&](std::string_view reason) -> std::expected<std::vector<DiagnosticTarget>, std::string> {
            return std::unexpected(std::format("配置中第 {} 个目标：{}", targets.size() + 1, reason));
        };
        if (!only_keys(item, {"id", "transport", "server", "ca_file"}) ||
            !item.contains("id") || !item["id"].is_string() ||
            !item.contains("transport") || !item["transport"].is_string() ||
            !item.contains("server") || !item["server"].is_string()) {
            return fail("须提供字符串 id、transport 和 server，且不能含未知字段。");
        }
        const auto id = item["id"].get<std::string>();
        if (!valid_id(id) || !ids.insert(id).second) {
            return fail("id 须为不重复的 1–64 字节 ASCII 字母、数字、点、下划线或连字符。");
        }
        const auto transport = item["transport"].get<std::string>();
        const auto server = item["server"].get<std::string>();
        DiagnosticTarget target{id, net::Endpoint{}, TransportMode::Auto, {}};
        if (transport == "auto" || transport == "udp" || transport == "tcp") {
            if (item.contains("ca_file")) { return fail("普通 DNS 不能指定 ca_file。"); }
            const auto endpoint = net::parse_endpoint(server);
            if (!endpoint) { return fail("普通 DNS server 须为有效 IP 端点。"); }
            target.endpoint = *endpoint;
            target.mode = transport == "tcp" ? TransportMode::Tcp :
                          transport == "udp" ? TransportMode::Udp : TransportMode::Auto;
        } else if (transport == "doh" || transport == "dot") {
            const auto endpoint = transport == "doh" ? net::parse_doh_endpoint(server) :
                                                       net::parse_dot_endpoint(server);
            if (!endpoint) { return fail("加密 DNS server 无效。"); }
            target.endpoint = *endpoint;
            if (item.contains("ca_file")) {
                if (!item["ca_file"].is_string() || item["ca_file"].get<std::string>().empty()) {
                    return fail("ca_file 须为非空路径。");
                }
                target.tls.ca_file = item["ca_file"].get<std::string>();
            }
            if (!net::validate_tls_options(target.tls)) {
                return fail("ca_file 须为可读、非空且具有证书边界的 PEM 文件。");
            }
        } else {
            return fail("transport 只能为 auto、udp、tcp、doh 或 dot。");
        }
        if (std::ranges::any_of(targets, [&](const auto& previous) {
            return previous.endpoint == target.endpoint && previous.mode == target.mode;
        })) {
            return fail("不接受同一传输方式的重复端点。");
        }
        targets.push_back(std::move(target));
    }
    return targets;
}

/// 获取成功响应，失败返回空指针以防被当作空答案。
const dns::DnsMessage* diagnostic_response(const DiagnosticEntry& entry) {
    if (!entry.outcome) { return nullptr; }
    return std::visit([](const auto& result) { return &result.response; }, *entry.outcome);
}

/// 将有效完整响应分组，并保留分类与逐对差异的原始索引。
DiagnosticSummary analyze_diagnostic_entries(std::span<const DiagnosticEntry> entries) {
    DiagnosticSummary summary;
    for (std::size_t index = 0; index < entries.size(); ++index) {
        const auto* message = diagnostic_response(entries[index]);
        if (!message) {
            summary.findings.push_back({"query_failed", {index}});
            continue;
        }
        ++summary.valid_responses;
        summary.findings.push_back({std::string{response_kind(*message)}, {index}});
        if (message->header.truncated()) { continue; }
        // 仅 RCODE 与答案参与分组，其他记录区和 TTL 作为独立发现保留。
        auto group = std::ranges::find_if(summary.groups, [&](const auto& candidate) {
            const auto* representative = diagnostic_response(entries[candidate.result_indices.front()]);
            const auto differences = compare_responses(*representative, *message);
            return !differences.rcode && !differences.answers;
        });
        if (group == summary.groups.end()) { summary.groups.push_back({{index}}); }
        else { group->result_indices.push_back(index); }
        for (std::size_t previous = 0; previous < index; ++previous) {
            const auto* other = diagnostic_response(entries[previous]);
            if (!other || other->header.truncated()) { continue; }
            const auto differences = compare_responses(*other, *message);
            const auto add = [&](bool present, std::string code) {
                if (present) { summary.findings.push_back({std::move(code), {previous, index}}); }
            };
            add(differences.rcode, "rcode_difference");
            add(differences.answers, "answer_difference");
            add(differences.ttl, "ttl_difference");
            add(differences.flags, "flags_difference");
            add(differences.authority, "authority_difference");
            add(differences.additional, "additional_difference");
        }
    }
    if (std::ranges::count_if(entries, [](const auto& entry) {
            const auto* message = diagnostic_response(entry);
            return message && !message->header.truncated();
        }) < 2) {
        summary.findings.push_back({"insufficient_responses", {}});
    }
    return summary;
}

/// 从终点沿父步骤回溯，排除失败分支、NS 地址子查询及别名响应里附带的终点数据。
DiagnosticTrace compare_diagnostic_trace(const DiagnosticResult& diagnosis, TraceResult path,
                                         std::chrono::system_clock::time_point started_at) {
    DiagnosticTrace evidence{std::move(path), started_at, {}, {}};
    const auto& trace = evidence.path;
    dns::DnsMessage expected;
    if (trace.final_step) {
        expected.header = trace.steps[*trace.final_step].outcome->response.header;
        for (auto index = trace.final_step; index; index = trace.steps[*index].parent) {
            const auto& step = trace.steps[*index];
            if (index != trace.final_step && step.decision != "cname") { continue; }
            evidence.step_indices.push_back(*index);
            const auto type = step.decision == "cname" ? 5 : step.question.type;
            for (const auto& record : step.outcome->response.answers) {
                if (record.type == type && record.rr_class == step.question.qclass &&
                    dns::names_equal_case_insensitive(record.owner, step.question.name)) {
                    expected.answers.push_back(record);
                }
            }
        }
        std::ranges::reverse(evidence.step_indices);
    }
    for (const auto& group : diagnosis.summary.groups) {
        std::string code = "trace_incomplete";
        if (trace.final_step) {
            const auto& response = *diagnostic_response(diagnosis.entries[group.result_indices.front()]);
            const auto diff = compare_responses(response, expected);
            if (diff.rcode) { code = "rcode_difference"; }
            else if (diff.answers) { code = "answer_difference"; }
            else if (trace.status == "nodata") { code = "no_terminal_answer"; }
            else { code = "match"; }
        }
        evidence.groups.push_back({std::move(code), group.result_indices});
    }
    return evidence;
}

/// 全量校验后串行执行混合目标查询，再以纯内存逻辑归纳证据。
std::expected<DiagnosticResult, std::string>
diagnose(const dns::DnsQuestion& question, const nlohmann::json& profile,
         std::chrono::milliseconds budget) {
    if (budget < std::chrono::milliseconds{100} || budget > std::chrono::milliseconds{30000} ||
        !dns::encode_query(question, 0)) {
        return std::unexpected("诊断问题或超时预算无效。");
    }
    auto targets = parse_diagnostic_profile(profile);
    if (!targets) { return std::unexpected(targets.error()); }
    const auto started = std::chrono::steady_clock::now();
    DiagnosticResult result;
    for (auto& target : *targets) {
        auto outcome = query_target(question, target, budget);
        result.entries.push_back({std::move(target), std::move(outcome)});
    }
    result.summary = analyze_diagnostic_entries(result.entries);
    result.elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started);
    return result;
}

} // 命名空间 dnslab::app
