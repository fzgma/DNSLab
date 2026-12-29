#pragma once

#include "report/report.hpp"

namespace dnslab::cli {

struct TraceInputs {
    std::vector<std::string> roots;
    std::string total_timeout{"15000"};
    std::string max_queries{"128"};
    std::string max_depth{"32"};
    std::string authority_port{"53"};
    bool verbose{};
};

/// 在发出任何查询前解析追踪预算、限制与根端点。
[[nodiscard]] std::expected<app::TraceOptions, std::string>
parse_trace_options(const TraceInputs& inputs, std::chrono::milliseconds timeout);

/// 展示追踪路径并返回追踪阶段的退出码。
int print_trace(const app::TraceResult& result, const dns::DnsQuestion& question, bool verbose);

/// 执行独立追踪，展示路径并按需原子保存证据报告。
int run_trace(report::Context context, const app::TraceOptions& options, bool verbose,
              std::string_view output_path, bool overwrite);

} // 命名空间 dnslab::cli
