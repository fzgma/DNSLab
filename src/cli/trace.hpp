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

/// 校验追踪限制与根端点，展示路径并按需原子保存证据报告。
int run_trace(report::Context context, const TraceInputs& inputs,
              std::string_view output_path, bool overwrite);

} // 命名空间 dnslab::cli
