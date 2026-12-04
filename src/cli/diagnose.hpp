#pragma once

#include "report/report.hpp"

namespace dnslab::cli {

/// 读取有大小限制的配置，运行诊断并展示证据，保存失败优先返回退出码三。
int run_diagnosis(report::Context context, std::string_view profile_path,
                  std::string_view output_path, bool overwrite);

} // 命名空间 dnslab::cli
