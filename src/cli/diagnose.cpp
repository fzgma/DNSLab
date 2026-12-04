#include "cli/diagnose.hpp"

#include "cli/output.hpp"
#include "report/file_writer.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <print>
#include <set>
#include <stdexcept>

namespace dnslab::cli {
namespace {

/// 采用和已有 query/compare 相同的失败退出码优先级。
int failure_exit_code(const app::QueryError& error) {
    if (error.code == app::QueryErrorCode::IdGeneration) { return 3; }
    if (const auto* detail = std::get_if<net::EncryptedError>(&error.detail)) {
        if (detail->code == net::EncryptedErrorCode::BackendUnavailable) { return 3; }
    }
    return 1;
}

/// 将稳定机器代码映射为事实描述，不推断故障原因或答案正确性。
std::string_view finding_text(std::string_view code) {
    if (code == "direct_answer") { return "包含原问题的直接答案"; }
    if (code == "no_direct_answer") { return "NOERROR，但缺少原问题的直接答案（可能含 CNAME）"; }
    if (code == "nxdomain") { return "返回 NXDOMAIN"; }
    if (code == "dns_error_response") { return "返回其他非零 DNS 响应码"; }
    if (code == "truncated_response") { return "响应被截断，不参与完整答案比较"; }
    if (code == "query_failed") { return "查询失败，未作为空答案参与分组"; }
    if (code == "rcode_difference") { return "DNS 响应码不同"; }
    if (code == "answer_difference") { return "答案内容不同（含 CNAME 记录）"; }
    if (code == "ttl_difference") { return "可匹配记录的 TTL 不同"; }
    if (code == "flags_difference") { return "响应标志不同"; }
    if (code == "authority_difference") { return "权威区记录内容不同"; }
    if (code == "additional_difference") { return "附加区记录内容不同"; }
    return "完整响应不足两个，无法比较";
}

} // 匿名命名空间

/// 严格读取配置，执行诊断，输出分组及完整证据并按需原子保存。
int run_diagnosis(report::Context context, std::string_view profile_path,
                  std::string_view output_path, bool overwrite) {
    nlohmann::json profile;
    try {
        if (profile_path.empty() || profile_path.find('\0') != std::string_view::npos) {
            std::println(stderr, "参数错误: --profile 须为非空且不含 NUL 的配置文件路径。");
            return 2;
        }
        const auto path = std::filesystem::path(std::u8string(profile_path.begin(), profile_path.end()));
        if (!std::filesystem::is_regular_file(path)) {
            std::println(stderr, "参数错误: 配置须为可读普通文件。");
            return 2;
        }
        std::ifstream input(path, std::ios::binary);
        // 多读一字节检测超限，避免文件被并发扩展时无界分配内存。
        std::string text(1024 * 1024 + 1, '\0');
        input.read(text.data(), static_cast<std::streamsize>(text.size()));
        const auto count = input.gcount();
        if (input.bad() || count == 0 || count > 1024 * 1024) {
            std::println(stderr, "参数错误: 配置须为可读、非空且不超过 1 MiB 的 JSON 文件。");
            return 2;
        }
        text.resize(static_cast<std::size_t>(count));
        // 同名键会让条件含糊，不能采用 JSON 库默认的后值覆盖策略。
        std::vector<std::set<std::string>> object_keys;
        bool duplicate = false;
        profile = nlohmann::json::parse(text, [&](int depth, auto event, auto& parsed) {
            if (depth > 16) { throw std::invalid_argument("profile nesting"); }
            if (event == nlohmann::json::parse_event_t::object_start) { object_keys.emplace_back(); }
            if (event == nlohmann::json::parse_event_t::key &&
                !object_keys.back().insert(parsed.template get<std::string>()).second) { duplicate = true; }
            if (event == nlohmann::json::parse_event_t::object_end) { object_keys.pop_back(); }
            return true;
        });
        if (duplicate) {
            std::println(stderr, "参数错误: 配置不能包含重复 JSON 字段。");
            return 2;
        }
    } catch (const std::exception&) {
        std::println(stderr, "参数错误: 无法读取配置，或配置不是有效 JSON。");
        return 2;
    }
    context.started_at = std::chrono::system_clock::now();
    const auto result = app::diagnose(context.question, profile, context.timeout);
    if (!result) {
        std::println(stderr, "参数错误: {}", result.error());
        return 2;
    }
    const auto& diagnosis = *result;
    std::println("解析差异诊断：{} 个目标，{} 个有效响应，{} 个完整答案组。",
        diagnosis.entries.size(), diagnosis.summary.valid_responses, diagnosis.summary.groups.size());
    for (std::size_t index = 0; index < diagnosis.summary.groups.size(); ++index) {
        std::print("答案组 {}:", index + 1);
        for (const auto member : diagnosis.summary.groups[index].result_indices) {
            std::print(" {}", diagnosis.entries[member].target.id);
        }
        std::println("");
    }
    std::println("发现（证据序号对应下方完整结果）：");
    for (const auto& finding : diagnosis.summary.findings) {
        std::print("  {}", finding_text(finding.code));
        for (const auto index : finding.result_indices) {
            std::print(" [{}:{}]", index + 1, diagnosis.entries[index].target.id);
        }
        std::println("");
    }
    std::println("分组不代表答案正确性；差异可能与缓存、CDN 调度或服务器策略有关。");
    int exit_code = 0;
    for (std::size_t index = 0; index < diagnosis.entries.size(); ++index) {
        const auto& entry = diagnosis.entries[index];
        std::println("\n证据 [{}:{}] 请求传输: {}", index + 1, entry.target.id,
            app::target_transport(entry.target));
        if (entry.outcome) {
            std::visit([](const auto& value) { print_result(stdout, value); }, *entry.outcome);
        } else {
            print_error(stdout, stderr, app::target_address(entry.target),
                app::target_transport(entry.target), context.question, entry.outcome.error());
            exit_code = std::max(exit_code, failure_exit_code(entry.outcome.error()));
        }
    }
    if (!output_path.empty()) {
        try {
            const auto content = report::make_diagnostic_document(context, diagnosis).dump(2) + "\n";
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
