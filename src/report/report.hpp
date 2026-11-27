#pragma once

#include "app/compare.hpp"
#include "app/encrypted_query.hpp"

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
};

/// 将成功的普通查询及其全部尝试转换为报告条目。
[[nodiscard]] nlohmann::json make_result(const app::QueryResult& result);

/// 将成功的加密查询及其全部尝试转换为报告条目。
[[nodiscard]] nlohmann::json make_result(const app::EncryptedQueryResult& result);

/// 将失败及已有尝试转换为条目，保留实际目标和已花费时间。
[[nodiscard]] nlohmann::json make_failure(std::string_view server, const app::QueryError& error);

/// 按输入顺序保留比较中的每项成功或失败。
[[nodiscard]] nlohmann::json make_results(const app::CompareResult& comparison);

/// 添加版本、查询条件和时间信息，生成完整的第一版报告。
[[nodiscard]] nlohmann::json make_document(const Context& context,
    std::chrono::microseconds duration, nlohmann::json results);

} // 命名空间 dnslab::report
