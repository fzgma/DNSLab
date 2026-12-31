#include "dns/query_type.hpp"
#include "cli/trace.hpp"

#include "cli/output.hpp"
#include "dns/idn.hpp"
#include "dns/name_codec.hpp"
#include "report/file_writer.hpp"

#include <charconv>
#include <format>
#include <print>

namespace dnslab::cli {
namespace {

/// 严格读取有界 ASCII 十进制整数，拒绝符号、空白、溢出及尾随字符。
std::expected<std::size_t, std::string> number(std::string_view text, std::size_t maximum) {
    std::size_t value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || value == 0 || value > maximum) {
        return std::unexpected("追踪查询次数、深度或端口不是有效的范围内十进制整数。");
    }
    return value;
}

/// 将路径状态和分支决定转换为中文事实描述。
std::string_view description(std::string_view code) {
    if (code == "answer") { return "取得权威答案"; }
    if (code == "nxdomain") { return "权威否定响应 NXDOMAIN"; }
    if (code == "nodata") { return "权威 NOERROR/SOA，目标类型无答案"; }
    if (code == "referral") { return "收到向下委派"; }
    if (code == "cname" || code == "follow_cname") { return "从根追踪 CNAME 目标"; }
    if (code == "query_failed") { return "查询失败，尝试其他候选"; }
    if (code == "dns_error_response") { return "DNS 错误响应，尝试其他候选"; }
    if (code == "truncated_response") { return "TCP 回退后响应仍截断"; }
    if (code == "lame_response") { return "未提供可用的权威答案或否定证据"; }
    if (code == "invalid_alias") { return "别名目标冲突或与直接答案冲突"; }
    if (code == "invalid_referral") { return "未找到向更具体区域推进的有效委派"; }
    if (code == "ignored_out_of_bailiwick_glue") { return "忽略区域外 glue，独立解析 NS 地址"; }
    if (code == "resolve_nameserver") { return "从根解析 NS 地址"; }
    if (code == "delegation_exhausted") { return "委派候选已耗尽"; }
    if (code == "dependency_cycle") { return "检测到 NS 地址依赖或 CNAME 循环"; }
    if (code == "depth_limit") { return "达到路径/依赖深度上限"; }
    if (code == "query_limit") { return "达到查询次数上限"; }
    if (code == "timeout") { return "全程预算已耗尽"; }
    if (code == "candidate_limit") { return "本跳候选数量达到 32 个上限"; }
    if (code == "no_usable_address") { return "无法取得可用 NS 地址"; }
    if (code == "internal_error") { return "内部错误"; }
    return "候选路径均未取得可用结果";
}

/// 将地址来源标识转换为能直接理解的中文来源。
std::string_view source_description(std::string_view source) {
    if (source == "root_hint") { return "内置根提示"; }
    if (source == "custom_root") { return "指定根端点"; }
    if (source == "glue") { return "委派区域内 glue"; }
    return "独立 NS 地址解析";
}

/// 摘要中直接说明下一委派区域或别名目标。
std::string step_summary(const app::TraceStep& step) {
    if (!step.outcome) { return {}; }
    const auto& message = step.outcome->response;
    if (step.decision == "referral") {
        const dns::DnsName* child = nullptr;
        for (const auto& record : message.authority) {
            if (record.type == 2 && record.rr_class == 1 &&
                std::holds_alternative<dns::NameData>(record.rdata) &&
                app::name_in_zone(step.question.name, record.owner) &&
                app::name_in_zone(record.owner, step.zone) &&
                record.owner.labels.size() > step.zone.labels.size() &&
                (!child || record.owner.labels.size() > child->labels.size())) { child = &record.owner; }
        }
        if (child) { return std::format("委派 {}", dns::format_name(*child)); }
    }
    if (step.decision == "cname") {
        for (const auto& record : message.answers) {
            if (record.type == 5 && record.rr_class == 1 &&
                dns::names_equal_case_insensitive(record.owner, step.question.name)) {
                if (const auto* target = std::get_if<dns::NameData>(&record.rdata)) {
                    return std::format("CNAME → {}", dns::format_name(target->name));
                }
            }
        }
    }
    if (step.decision == "dns_error_response") {
        return std::format("DNS 错误响应 RCODE {}", message.header.rcode());
    }
    return std::string{description(step.decision)};
}

/// 每事务仅展示一行，保留子问题、失败原因和回退，并在末尾展示终点答案。
void print_compact_trace(const app::TraceResult& result, const dns::DnsQuestion& original) {
    auto current = original;
    for (std::size_t index = 0; index < result.steps.size(); ++index) {
        const auto& step = result.steps[index];
        if (step.question.type != current.type || !dns::names_equal_case_insensitive(step.question.name, current.name)) {
            std::println("查询: {} {}", dns::format_name(step.question.name), dns::query_type_name(step.question.type));
            current = step.question;
        }
        std::print("{:>3}  {} @ {}", index + 1, dns::format_name(step.zone), net::format_endpoint(step.server.endpoint));
        if (!step.server.nameserver.labels.empty()) { std::print(" [{}]", dns::format_name(step.server.nameserver)); }
        const auto elapsed = step.outcome ? step.outcome->elapsed : step.outcome.error().elapsed;
        if (step.outcome) {
            std::print("  {}", step.outcome->attempts.size() > 1 ? "UDP→TCP" :
                step.outcome->transport == app::QueryTransport::Tcp ? "TCP" : "UDP");
        }
        std::print("  {:.1f} ms  ", std::chrono::duration<double, std::milli>(elapsed).count());
        if (step.outcome) { std::print("{}", step_summary(step)); }
        else { print_query_error(stdout, step.outcome.error()); }
        std::println("");
    }
    if (result.status == "answer" && result.final_step) {
        const auto& final = result.steps[*result.final_step];
        std::vector<dns::ResourceRecord> answers;
        if (final.outcome) {
            for (const auto& record : final.outcome->response.answers) {
                if (record.type == final.question.type && record.rr_class == final.question.qclass &&
                    dns::names_equal_case_insensitive(record.owner, final.question.name)) { answers.push_back(record); }
            }
        }
        print_answers(stdout, answers);
    }
    std::println("详细过程: --verbose；保存完整报告: -o <文件>");
}

} // 匿名命名空间

/// 统一解析独立追踪和诊断附加追踪的选项。
std::expected<app::TraceOptions, std::string>
parse_trace_options(const TraceInputs& inputs, std::chrono::milliseconds timeout) {
    const auto total = net::parse_timeout_ms(inputs.total_timeout);
    const auto count = number(inputs.max_queries, 512);
    const auto depth = number(inputs.max_depth, 64);
    const auto port = number(inputs.authority_port, 65535);
    if (!total || !count || !depth || !port) {
        return std::unexpected("--total-timeout-ms 为 100–30000，--max-queries 为 1–512，--max-depth 为 1–64，--authority-port 为 1–65535。");
    }
    if (inputs.roots.size() > 26) { return std::unexpected("--root 最多可指定 26 个根端点。"); }
    app::TraceOptions options{{}, timeout, *total, *count, *depth, static_cast<std::uint16_t>(*port)};
    if (!inputs.roots.empty()) {
        std::vector<std::string_view> roots;
        for (const auto& root : inputs.roots) { roots.push_back(root); }
        auto parsed = net::parse_unique_endpoints(roots);
        if (!parsed) {
            return std::unexpected(std::format("第 {} 个 --root IP 端点无效或重复。", parsed.error().input_index + 1));
        }
        options.roots = std::move(*parsed);
    }
    return options;
}

/// 单独追踪和联动诊断使用相同的展示及终点判定。
int print_trace(const app::TraceResult& result, const dns::DnsQuestion& question, bool verbose) {
    std::println("追踪 {} {}：{}（{} 次查询，{:.1f} ms）", dns::format_display_name(question.name),
        dns::query_type_name(question.type), description(result.status), result.steps.size(),
        std::chrono::duration<double, std::milli>(result.elapsed).count());
    if (verbose) {
        for (std::size_t index = 0; index < result.steps.size(); ++index) {
            const auto& step = result.steps[index];
            std::println("\n步骤 {}: 区域 {} → {}，NS {}，地址来源 {}，深度 {}，{}",
                index + 1, dns::format_name(step.zone), net::format_endpoint(step.server.endpoint),
                dns::format_name(step.server.nameserver), source_description(step.server.source), step.depth, description(step.decision));
            if (step.parent) { std::println("  来自步骤 {}", *step.parent + 1); }
            if (step.server.address_step) { std::println("  地址证据: 步骤 {}", *step.server.address_step + 1); }
            if (step.outcome) { print_result(stdout, *step.outcome); }
            else { print_error(stdout, stderr, net::format_endpoint(step.server.endpoint), "auto", step.question, step.outcome.error()); }
        }
        for (const auto& event : result.events) {
            std::print("过程: {} {}", description(event.code), dns::format_name(event.name));
            if (event.step) { std::print(" [步骤 {}]", *event.step + 1); }
            std::println("");
        }
        std::println("本次路径由本机直接查询获得；权威声明由服务器提供，尚未进行 DNSSEC 验证。");
    } else {
        print_compact_trace(result, question);
    }
    const int exit_code = result.status == "internal_error" ? 3 : result.final_step ? 0 : 1;
    if (exit_code != 0 && !verbose) { std::println(stderr, "追踪未完成: {}。", description(result.status)); }
    return exit_code;
}

/// 执行独立追踪并按需保存版本一报告。
int run_trace(report::Context context, const app::TraceOptions& options, bool verbose,
              std::string_view output_path, bool overwrite) {
    context.command = "trace";
    context.started_at = std::chrono::system_clock::now();
    const auto result = app::trace(context.question, options);
    if (!result) { std::println(stderr, "参数错误: {}", result.error()); return 2; }
    const int exit_code = print_trace(*result, context.question, verbose);
    if (!output_path.empty()) {
        try {
            const auto content = report::make_trace_document(context, *result).dump(2) + "\n";
            const auto saved = report::write_file(output_path, content, overwrite);
            if (!saved) {
                std::println(stderr, "报告保存失败（系统错误码 {}）。", saved.error().system_error.value());
                return 3;
            }
            std::println("报告已保存: {}", output_path);
        } catch (const std::exception&) {
            std::println(stderr, "报告生成或保存失败。");
            return 3;
        }
    }
    return exit_code;
}

} // 命名空间 dnslab::cli
