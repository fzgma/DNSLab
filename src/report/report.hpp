#pragma once

#include "app/compare.hpp"
#include "app/encrypted_query.hpp"
#include "app/diagnose.hpp"
#include "app/mail.hpp"
#include "app/trace.hpp"

#include <nlohmann/json.hpp>

#include <chrono>
#include <string>
#include <string_view>

namespace dnslab::report {

struct Context {
    std::string tool_version;
    std::string command;
    dns::DnsQuestion question;
    std::string transport;
    std::chrono::milliseconds timeout;
    std::string ca_file;
    std::chrono::system_clock::time_point started_at{};
    std::string plain_transport{"auto"};
};

/// 将成功的普通查询及其全部尝试转换为报告条目。
[[nodiscard]] nlohmann::json make_result(const app::QueryResult& result, bool structured_records = false);

/// 将成功的加密查询及其全部尝试转换为报告条目。
[[nodiscard]] nlohmann::json make_result(const app::EncryptedQueryResult& result);
/// 保存统一目标结果，使用实际传输与规范地址。
[[nodiscard]] nlohmann::json make_result(const app::TargetSuccess& result);

/// 将失败及已有尝试转换为条目，保留实际目标和已花费时间。
[[nodiscard]] nlohmann::json make_failure(std::string_view server, const app::QueryError& error,
                                        bool structured_records = false);

/// 按输入顺序保留比较中的每项成功或失败。
[[nodiscard]] nlohmann::json make_results(const app::CompareResult& comparison);
/// 按输入顺序保留混合比较的全部成功和失败。
[[nodiscard]] nlohmann::json make_results(const app::TargetComparison& comparison);

/// 添加版本、查询条件和时间信息，生成完整的第一版报告。
[[nodiscard]] nlohmann::json make_document(const Context& context,
    std::chrono::microseconds duration, nlohmann::json results);

/// 诊断使用独立 Schema，保留目标配置、全部响应及以零起始索引关联的发现。
[[nodiscard]] nlohmann::json make_diagnostic_document(const Context& context,
    const app::DiagnosticResult& diagnosis);

/// 序列化完整追踪路径、分支与地址来源，使用独立版本一追踪报告。
[[nodiscard]] nlohmann::json make_trace_document(const Context& context, const app::TraceResult& trace);

/// 保存邮件体检的全部查询证据、各分区记录和以零起始下标关联查询的发现。
[[nodiscard]] nlohmann::json make_mail_document(const Context& context, const app::MailRequest& request,
    const app::MailResult& mail, std::string_view server);

} // 命名空间 dnslab::report
