#pragma once

#include "app/compare.hpp"
#include "app/encrypted_query.hpp"

#include <cstdio>
#include <span>
#include <string_view>

namespace dnslab::cli {

/// 向指定输出文件展示普通 DNS 查询的响应、记录与尝试过程。
void print_result(std::FILE* output, const app::QueryResult& result);

/// 向指定输出文件展示加密 DNS 查询的响应、记录与尝试过程。
void print_result(std::FILE* output, const app::EncryptedQueryResult& result);
/// 展示统一目标结果，保留实际查询的协议。
void print_result(std::FILE* output, const app::TargetSuccess& result);

/// 仅展示答案记录，供追踪摘要复用记录格式而不重复查询元信息。
void print_answers(std::FILE* output, std::span<const dns::ResourceRecord> records);

/// 输出一项查询错误的简短原因，不附加上下文或换行。
void print_query_error(std::FILE* output, const app::QueryError& error);

/// 展示首个成功响应，省略一致服务器，仅列其他响应的变化项与失败。
void print_comparison(std::FILE* output, std::FILE* errors, const app::CompareResult& result);
/// 对混合目标使用相同的参照与差异显示规则。
void print_comparison(std::FILE* output, std::FILE* errors, const app::TargetComparison& result);

/// 展示失败查询的上下文，并向错误输出文件写入中文原因。
void print_error(std::FILE* output, std::FILE* errors,
                 std::string_view target, std::string_view requested_transport,
                 const dns::DnsQuestion& question, const app::QueryError& error);

} // 命名空间 dnslab::cli
