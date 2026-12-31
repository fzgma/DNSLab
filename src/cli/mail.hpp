#pragma once

#include "report/report.hpp"

#include <string_view>

namespace dnslab::cli {

/// 展示各分区的记录和发现，存在错误级发现时返回 1，否则返回 0。
int print_mail(const app::MailRequest& request, const app::MailResult& result, std::string_view server);

/// 用给定目标执行邮件体检，展示结果并按需原子保存证据报告。
int run_mail(report::Context context, const app::QueryTarget& target, const app::MailRequest& request,
             std::string_view output_path, bool overwrite);

} // 命名空间 dnslab::cli
