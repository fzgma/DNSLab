#include "report/report.hpp"

#include "dns/name_codec.hpp"
#include "net/endpoint.hpp"

#include <cerrno>
#include <format>
#include <span>
#include <type_traits>
#include <utility>

namespace dnslab::report {
namespace {

using Json = nlohmann::json;

/// 将 app::QueryTransport 映射为稳定的报告标识。
std::string_view identifier(app::QueryTransport value) {
    switch (value) {
    case app::QueryTransport::Udp: return "udp";
    case app::QueryTransport::Tcp: return "tcp";
    case app::QueryTransport::Doh: return "doh";
    case app::QueryTransport::Dot: return "dot";
    }
    return "unknown";
}

/// 将 app::QueryErrorCode 映射为稳定的报告标识。
std::string_view identifier(app::QueryErrorCode value) {
    switch (value) {
    case app::QueryErrorCode::InvalidMode: return "invalid_mode";
    case app::QueryErrorCode::InvalidTimeout: return "invalid_timeout";
    case app::QueryErrorCode::InvalidEndpoint: return "invalid_endpoint";
    case app::QueryErrorCode::Encode: return "encode";
    case app::QueryErrorCode::IdGeneration: return "id_generation";
    case app::QueryErrorCode::Network: return "network";
    case app::QueryErrorCode::Timeout: return "timeout";
    case app::QueryErrorCode::InvalidResponse: return "invalid_response";
    }
    return "unknown";
}

/// 将 net::NetworkOperation 映射为稳定的报告标识。
std::string_view identifier(net::NetworkOperation value) {
    switch (value) {
    case net::NetworkOperation::Startup: return "startup";
    case net::NetworkOperation::SocketCreate: return "socket_create";
    case net::NetworkOperation::SetNonBlocking: return "set_nonblocking";
    case net::NetworkOperation::Bind: return "bind";
    case net::NetworkOperation::LocalEndpoint: return "local_endpoint";
    case net::NetworkOperation::WaitRead: return "wait_read";
    case net::NetworkOperation::WaitWrite: return "wait_write";
    case net::NetworkOperation::Send: return "send";
    case net::NetworkOperation::Receive: return "receive";
    case net::NetworkOperation::Connect: return "connect";
    }
    return "unknown";
}

/// 将 net::NetworkErrorCode 映射为稳定的报告标识。
std::string_view identifier(net::NetworkErrorCode value) {
    switch (value) {
    case net::NetworkErrorCode::System: return "system";
    case net::NetworkErrorCode::TimedOut: return "timed_out";
    case net::NetworkErrorCode::InvalidArgument: return "invalid_argument";
    case net::NetworkErrorCode::DatagramTruncated: return "datagram_truncated";
    case net::NetworkErrorCode::IncompleteDatagram: return "incomplete_datagram";
    case net::NetworkErrorCode::ConnectionClosed: return "connection_closed";
    case net::NetworkErrorCode::InvalidMessageLength: return "invalid_message_length";
    }
    return "unknown";
}

/// 将 net::EncryptedErrorCode 映射为稳定的报告标识。
std::string_view identifier(net::EncryptedErrorCode value) {
    switch (value) {
    case net::EncryptedErrorCode::InvalidEndpoint: return "invalid_endpoint";
    case net::EncryptedErrorCode::InvalidTlsOptions: return "invalid_tls_options";
    case net::EncryptedErrorCode::InvalidMessageLength: return "invalid_message_length";
    case net::EncryptedErrorCode::BackendUnavailable: return "backend_unavailable";
    case net::EncryptedErrorCode::Backend: return "backend";
    case net::EncryptedErrorCode::CertificateVerification: return "certificate_verification";
    case net::EncryptedErrorCode::TimedOut: return "timed_out";
    case net::EncryptedErrorCode::HttpStatus: return "http_status";
    case net::EncryptedErrorCode::InvalidContentType: return "invalid_content_type";
    case net::EncryptedErrorCode::ConnectionClosed: return "connection_closed";
    }
    return "unknown";
}

/// 将 dns::DnsEncodeErrorCode 映射为稳定的报告标识。
std::string_view identifier(dns::DnsEncodeErrorCode value) {
    switch (value) {
    case dns::DnsEncodeErrorCode::EmptyLabel: return "empty_label";
    case dns::DnsEncodeErrorCode::LabelTooLong: return "label_too_long";
    case dns::DnsEncodeErrorCode::NameTooLong: return "name_too_long";
    case dns::DnsEncodeErrorCode::UnsupportedQueryType: return "unsupported_query_type";
    case dns::DnsEncodeErrorCode::UnsupportedQueryClass: return "unsupported_query_class";
    }
    return "unknown";
}

/// 将 dns::DnsParseErrorCode 映射为稳定的报告标识。
std::string_view identifier(dns::DnsParseErrorCode value) {
    switch (value) {
    case dns::DnsParseErrorCode::FieldOutOfBounds: return "field_out_of_bounds";
    case dns::DnsParseErrorCode::NameOutOfBounds: return "name_out_of_bounds";
    case dns::DnsParseErrorCode::ReservedLabelEncoding: return "reserved_label_encoding";
    case dns::DnsParseErrorCode::CompressionPointerTruncated: return "compression_pointer_truncated";
    case dns::DnsParseErrorCode::CompressionPointerOutOfBounds: return "compression_pointer_out_of_bounds";
    case dns::DnsParseErrorCode::CompressionPointerNotBackward: return "compression_pointer_not_backward";
    case dns::DnsParseErrorCode::CompressionLoop: return "compression_loop";
    case dns::DnsParseErrorCode::ExpandedNameTooLong: return "expanded_name_too_long";
    case dns::DnsParseErrorCode::PacketTooShort: return "packet_too_short";
    case dns::DnsParseErrorCode::PacketTooLarge: return "packet_too_large";
    case dns::DnsParseErrorCode::SectionCountMismatch: return "section_count_mismatch";
    case dns::DnsParseErrorCode::InvalidRdataLength: return "invalid_rdata_length";
    case dns::DnsParseErrorCode::RdataLengthMismatch: return "rdata_length_mismatch";
    case dns::DnsParseErrorCode::TrailingData: return "trailing_data";
    }
    return "unknown";
}

/// 将 app::ResponseMismatch 映射为稳定的报告标识。
std::string_view identifier(app::ResponseMismatch value) {
    switch (value) {
    case app::ResponseMismatch::NotResponse: return "not_response";
    case app::ResponseMismatch::TransactionId: return "transaction_id";
    case app::ResponseMismatch::Opcode: return "opcode";
    case app::ResponseMismatch::QuestionCount: return "question_count";
    case app::ResponseMismatch::QuestionName: return "question_name";
    case app::ResponseMismatch::QuestionType: return "question_type";
    case app::ResponseMismatch::QuestionClass: return "question_class";
    }
    return "unknown";
}

/// 将微秒转换为允许小数的非负毫秒数。
double milliseconds(std::chrono::microseconds value) {
    return std::chrono::duration<double, std::milli>{value}.count();
}

/// 保留名称的标签边界及原始字节转义，避免服务器数据破坏 JSON 编码。
Json question_json(const dns::DnsQuestion& question) {
    return {{"name", dns::format_name(question.name)},
            {"type", question.type}, {"class", question.qclass}};
}

/// 将一个记录区转换为有序记录列表，保留未知类型及原始数据。
Json records_json(std::span<const dns::ResourceRecord> records, bool structured = false) {
    auto result = Json::array();
    for (const auto& record : records) {
        Json item{{"name", dns::format_name(record.owner)}, {"type", record.type},
                  {"class", record.rr_class}, {"ttl", record.ttl}};
        // MX/TXT 及非追踪报告中的 NS/SOA 保留原始字节，维持既有 Schema 契约。
        if (record.type == 15 || record.type == 16 || (!structured && (record.type == 2 || record.type == 6))) {
            std::string hex;
            for (const auto byte : record.wire_rdata) {
                hex += std::format("{:02x}", std::to_integer<unsigned>(byte));
            }
            item["rdata_kind"] = "opaque";
            item["value"] = {{"length", record.wire_rdata.size()}, {"hex", std::move(hex)}};
            result.push_back(std::move(item));
            continue;
        }
        /// 按记录数据类型保留地址、名称或不透明字节。
        std::visit([&](const auto& data) {
            using T = std::decay_t<decltype(data)>;
            if constexpr (std::is_same_v<T, dns::AData>) {
                item["rdata_kind"] = "a";
                item["value"] = std::format("{}.{}.{}.{}",
                    std::to_integer<unsigned>(data.address[0]),
                    std::to_integer<unsigned>(data.address[1]),
                    std::to_integer<unsigned>(data.address[2]),
                    std::to_integer<unsigned>(data.address[3]));
            } else if constexpr (std::is_same_v<T, dns::AaaaData>) {
                item["rdata_kind"] = "aaaa";
                const auto endpoint = net::format_endpoint(net::Endpoint{data.address, 0});
                item["value"] = endpoint.substr(1, endpoint.find(']') - 1);
            } else if constexpr (std::is_same_v<T, dns::NameData>) {
                item["rdata_kind"] = "name";
                item["value"] = dns::format_name(data.name);
            } else if constexpr (std::is_same_v<T, dns::SoaData>) {
                item["rdata_kind"] = "soa";
                item["value"] = {{"primary", dns::format_name(data.primary)}, {"mailbox", dns::format_name(data.mailbox)},
                    {"serial", data.serial}, {"refresh", data.refresh}, {"retry", data.retry},
                    {"expire", data.expire}, {"minimum", data.minimum}};
            } else if constexpr (std::is_same_v<T, dns::OpaqueData>) {
                item["rdata_kind"] = "opaque";
                std::string hex;
                for (const auto byte : data.bytes) {
                    hex += std::format("{:02x}", std::to_integer<unsigned>(byte));
                }
                item["value"] = {{"length", data.bytes.size()}, {"hex", std::move(hex)}};
            }
        }, record.rdata);
        result.push_back(std::move(item));
    }
    return result;
}

/// 序列化完整响应及其四个记录集合，原始标志保留未解释的位。
Json message_json(const dns::DnsMessage& message, bool structured = false) {
    const auto& header = message.header;
    auto questions = Json::array();
    for (const auto& question : message.questions) { questions.push_back(question_json(question)); }
    return {{"transaction_id", header.id}, {"rcode", header.rcode()},
            {"flags", {{"raw", header.flags}, {"qr", header.is_response()},
                {"opcode", header.opcode()}, {"aa", header.authoritative_answer()},
                {"tc", header.truncated()}, {"rd", header.recursion_desired()},
                {"ra", header.recursion_available()}, {"ad", header.authenticated_data()},
                {"cd", header.checking_disabled()}}},
            {"questions", std::move(questions)}, {"answers", records_json(message.answers, structured)},
            {"authority", records_json(message.authority, structured)},
            {"additional", records_json(message.additional, structured)}};
}

/// 保存机器可读的错误代码、阶段及原始数字诊断。
Json failure_json(app::QueryErrorCode code, const app::QueryErrorDetail& detail) {
    Json result{{"code", identifier(code)}, {"detail", nullptr}};
    /// 保留每种错误详情的原始字段，避免依赖中文终端文本。
    std::visit([&](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, net::NetworkError>) {
            result["detail"] = {{"kind", "network"}, {"code", identifier(value.code)},
                {"operation", identifier(value.operation)}, {"system_code", value.system_code}};
        } else if constexpr (std::is_same_v<T, net::EncryptedError>) {
            result["detail"] = {{"kind", "encrypted"}, {"code", identifier(value.code)},
                {"backend_code", value.backend_code}, {"http_status", value.http_status},
                {"offset", value.offset}};
        } else if constexpr (std::is_same_v<T, dns::DnsParseError>) {
            result["detail"] = {{"kind", "dns_parse"}, {"code", identifier(value.code)},
                {"offset", value.offset}};
        } else if constexpr (std::is_same_v<T, dns::DnsEncodeError>) {
            result["detail"] = {{"kind", "dns_encode"}, {"code", identifier(value.code)},
                {"label_index", value.label_index}};
        } else if constexpr (std::is_same_v<T, app::ResponseMismatch>) {
            result["detail"] = {{"kind", "response_mismatch"}, {"code", identifier(value)}};
        }
    }, detail);
    return result;
}

/// 从查询错误区分超时、无效响应、连接拒绝及收发失败。
std::string_view status(const app::QueryError& error) {
    if (error.code == app::QueryErrorCode::Timeout) { return "timeout"; }
    if (error.code == app::QueryErrorCode::InvalidResponse) { return "invalid_response"; }
    if (error.code == app::QueryErrorCode::IdGeneration) { return "internal_error"; }
    if (const auto* detail = std::get_if<net::NetworkError>(&error.detail)) {
        if (detail->code == net::NetworkErrorCode::TimedOut) { return "timeout"; }
#if defined(_WIN32)
        constexpr int connection_refused = 10061; // WSAECONNREFUSED，公共头无需引入 Winsock。
#else
        constexpr int connection_refused = ECONNREFUSED;
#endif
        if (detail->system_code == connection_refused) { return "connection_refused"; }
        switch (detail->operation) {
        case net::NetworkOperation::Send:
        case net::NetworkOperation::WaitWrite: return "send_failed";
        case net::NetworkOperation::Receive:
        case net::NetworkOperation::WaitRead: return "receive_failed";
        default: return "network_error";
        }
    }
    if (const auto* detail = std::get_if<net::EncryptedError>(&error.detail)) {
        switch (detail->code) {
        case net::EncryptedErrorCode::CertificateVerification: return "tls_error";
        case net::EncryptedErrorCode::BackendUnavailable: return "internal_error";
        case net::EncryptedErrorCode::InvalidTlsOptions:
        case net::EncryptedErrorCode::InvalidEndpoint: return "invalid_argument";
        case net::EncryptedErrorCode::TimedOut: return "timeout";
        default: return "network_error";
        }
    }
    return error.code == app::QueryErrorCode::Network ? "network_error" : "invalid_argument";
}

/// 将每次尝试的完整响应或失败按发生顺序写入报告。
Json attempts_json(std::span<const app::QueryAttempt> attempts, bool structured = false) {
    auto result = Json::array();
    for (const auto& attempt : attempts) {
        Json item{{"transport", identifier(attempt.transport)},
                  {"duration_ms", milliseconds(attempt.elapsed)},
                  {"ignored_messages", attempt.ignored_messages},
                  {"response", nullptr}, {"error", nullptr}};
        if (attempt.outcome) {
            item["response"] = message_json(*attempt.outcome, structured);
        } else {
            item["error"] = failure_json(attempt.outcome.error().code, attempt.outcome.error().detail);
        }
        result.push_back(std::move(item));
    }
    return result;
}

/// 统一普通和加密查询的成功条目，保留响应与全部尝试。
template<class Result>
Json success_json(std::string server, const Result& result, bool structured = false) {
    auto item = message_json(result.response, structured);
    item.update(Json{{"server", std::move(server)},
        {"transport_used", identifier(result.transport)}, {"transport_status", "success"},
        {"elapsed_ms", milliseconds(result.elapsed)}, {"duration_ms", milliseconds(result.elapsed)},
        {"ignored_messages", result.ignored_messages}, {"attempts", attempts_json(result.attempts, structured)},
        {"error", nullptr}});
    return item;
}

} // 匿名命名空间

/// 输出普通服务器的规范地址和成功结果。
Json make_result(const app::QueryResult& result, bool structured_records) {
    return success_json(net::format_endpoint(result.server), result, structured_records);
}

/// 输出加密服务器的规范地址和成功结果。
Json make_result(const app::EncryptedQueryResult& result) {
    return success_json(result.server.address, result);
}

/// 缺少有效响应时保持响应码、标志与有效响应耗时为空。
Json make_failure(std::string_view server, const app::QueryError& error, bool structured_records) {
    Json result{{"server", server}, {"transport_used", nullptr},
        {"transport_status", status(error)}, {"elapsed_ms", nullptr},
        {"duration_ms", milliseconds(error.elapsed)}, {"transaction_id", nullptr},
        {"rcode", nullptr}, {"flags", nullptr}, {"questions", Json::array()},
        {"answers", Json::array()}, {"authority", Json::array()}, {"additional", Json::array()},
        {"ignored_messages", error.ignored_messages}, {"attempts", attempts_json(error.attempts, structured_records)},
        {"error", failure_json(error.code, error.detail)}};
    if (!error.attempts.empty()) {
        result["transport_used"] = identifier(error.attempts.back().transport);
    }
    return result;
}

/// 按原顺序转换全部比较条目，失败项保留自己的目标地址。
Json make_results(const app::CompareResult& comparison) {
    auto results = Json::array();
    for (const auto& entry : comparison.entries) {
        results.push_back(entry.outcome ? make_result(*entry.outcome) :
            make_failure(net::format_endpoint(entry.server), entry.outcome.error()));
    }
    return results;
}

/// 原查询保留版本一，含加密目标的比较使用版本二并保存普通传输选项。
Json make_document(const Context& context, std::chrono::microseconds duration, Json results) {
    Json document{{"schema_version", context.command == "compare" && context.transport == "mixed" ? 2 : 1}, {"tool_version", context.tool_version},
        {"command", context.command},
        {"started_at", std::format("{:%FT%TZ}",
            std::chrono::floor<std::chrono::milliseconds>(context.started_at))},
        {"duration_ms", milliseconds(duration)}, {"query", question_json(context.question)},
        {"options", {{"timeout_ms", context.timeout.count()}, {"transport", context.transport},
                     {"ca_file", context.ca_file.empty() ? Json(nullptr) : Json(context.ca_file)}}},
        {"results", std::move(results)}};
    if (context.command == "compare" && context.transport == "mixed") { document["options"]["plain_transport"] = context.plain_transport; }
    return document;
}

/// 扩展查询证据为独立版本的诊断报告，索引保持配置顺序。
Json make_diagnostic_document(const Context& context, const app::DiagnosticResult& diagnosis) {
    auto results = Json::array();
    auto targets = Json::array();
    for (const auto& entry : diagnosis.entries) {
        results.push_back(entry.outcome ? std::visit([](const auto& value) {
            return make_result(value);
        }, *entry.outcome) : make_failure(app::target_address(entry.target), entry.outcome.error()));
        targets.push_back({{"id", entry.target.id}, {"transport", app::target_transport(entry.target)},
            {"server", app::target_address(entry.target)},
            {"ca_file", entry.target.tls.ca_file.empty() ? Json(nullptr) : Json(entry.target.tls.ca_file)}});
    }
    auto document = make_document(context, diagnosis.elapsed, std::move(results));
    document["command"] = "diagnose";
    document["options"]["transport"] = "mixed";
    document["targets"] = std::move(targets);
    auto groups = Json::array();
    for (const auto& group : diagnosis.summary.groups) {
        groups.push_back({{"result_indices", group.result_indices}});
    }
    auto findings = Json::array();
    for (const auto& finding : diagnosis.summary.findings) {
        findings.push_back({{"code", finding.code}, {"result_indices", finding.result_indices}});
    }
    document["diagnosis"] = {{"valid_responses", diagnosis.summary.valid_responses},
        {"groups", std::move(groups)}, {"findings", std::move(findings)}};
    if (diagnosis.trace) {
        const auto& evidence = *diagnosis.trace;
        auto trace_context = context;
        trace_context.started_at = evidence.started_at;
        document["schema_version"] = 2;
        document["trace_report"] = make_trace_document(trace_context, evidence.path);
        auto comparisons = Json::array();
        for (const auto& group : evidence.groups) {
            comparisons.push_back({{"code", group.code}, {"result_indices", group.result_indices}});
        }
        document["trace_comparison"] = {{"step_indices", evidence.step_indices}, {"groups", std::move(comparisons)}};
    }
    return document;
}

/// 使用原查询序列化保留每个网络事务，并用独立步骤模型连接追踪证据。
Json make_trace_document(const Context& context, const app::TraceResult& trace) {
    auto results = Json::array();
    auto steps = Json::array();
    for (const auto& step : trace.steps) {
        results.push_back(step.outcome ? make_result(*step.outcome, true) :
            make_failure(net::format_endpoint(step.server.endpoint), step.outcome.error(), true));
        steps.push_back({{"query", question_json(step.question)}, {"zone", dns::format_name(step.zone)},
            {"nameserver", dns::format_name(step.server.nameserver)}, {"address_source", step.server.source},
            {"address_step", step.server.address_step ? Json(*step.server.address_step) : Json(nullptr)},
            {"parent", step.parent ? Json(*step.parent) : Json(nullptr)}, {"depth", step.depth},
            {"decision", step.decision}});
    }
    auto document = make_document(context, trace.elapsed, std::move(results));
    document["command"] = "trace";
    auto roots = Json::array();
    for (const auto& root : trace.options.roots) { roots.push_back(net::format_endpoint(root)); }
    document["options"] = {{"timeout_ms", trace.options.query_timeout.count()},
        {"total_timeout_ms", trace.options.total_timeout.count()}, {"max_queries", trace.options.max_queries},
        {"max_depth", trace.options.max_depth}, {"authority_port", trace.options.authority_port},
        {"roots", std::move(roots)}, {"recursion_desired", false}, {"transport", "auto"}};
    auto events = Json::array();
    for (const auto& event : trace.events) {
        events.push_back({{"code", event.code}, {"name", dns::format_name(event.name)},
            {"step", event.step ? Json(*event.step) : Json(nullptr)}});
    }
    document["trace"] = {{"status", trace.status}, {"final_name", dns::format_name(trace.final_name)},
        {"final_step", trace.final_step ? Json(*trace.final_step) : Json(nullptr)},
        {"steps", std::move(steps)}, {"events", std::move(events)}};
    return document;
}

/// 统一目标查询保持原普通/加密结果序列化规则。
Json make_result(const app::TargetSuccess& result) {
    return std::visit([](const auto& value) { return make_result(value); }, result);
}

/// 查询证据沿用通用条目，体检结论单独放在 mail 字段并用下标引用证据。
Json make_mail_document(const Context& context, const app::MailRequest& request,
                        const app::MailResult& mail, std::string_view server) {
    const auto severity = [](app::MailSeverity value) -> std::string_view {
        switch (value) {
        case app::MailSeverity::Pass: return "pass";
        case app::MailSeverity::Info: return "info";
        case app::MailSeverity::Warning: return "warning";
        case app::MailSeverity::Error: return "error";
        }
        return "unknown";
    };
    auto results = Json::array();
    auto lookups = Json::array();
    for (const auto& lookup : mail.lookups) {
        results.push_back(lookup.outcome ? make_result(*lookup.outcome)
                                         : make_failure(server, lookup.outcome.error()));
        lookups.push_back({{"purpose", lookup.purpose}, {"query", question_json(lookup.question)}});
    }
    Json summary{{"pass", 0}, {"info", 0}, {"warning", 0}, {"error", 0}};
    auto sections = Json::array();
    for (const auto& section : mail.sections) {
        auto findings = Json::array();
        for (const auto& finding : section.findings) {
            const std::string level{severity(finding.severity)};
            summary[level] = summary[level].get<std::size_t>() + 1;
            findings.push_back({{"severity", level}, {"code", finding.code},
                {"message", finding.message}, {"lookups", finding.lookups}});
        }
        sections.push_back({{"id", section.id}, {"records", section.records}, {"findings", std::move(findings)}});
    }
    auto selectors = Json::array();
    for (const auto& selector : request.selectors) {
        // 选择器不是完整域名，报告中不带尾点。
        auto text = dns::format_name(selector);
        text.pop_back();
        selectors.push_back(std::move(text));
    }
    auto document = make_document(context, mail.elapsed, std::move(results));
    document["command"] = "mail";
    document["options"]["server"] = server;
    document["options"]["selectors"] = std::move(selectors);
    document["options"]["guess_selectors"] = request.guess_selectors;
    document["mail"] = {{"domain", dns::format_name(request.domain)}, {"lookups", std::move(lookups)},
        {"sections", std::move(sections)}, {"summary", std::move(summary)}};
    return document;
}
/// 混合比较完整保存每个目标的规范地址和结果。
Json make_results(const app::TargetComparison& comparison) {
    auto results = Json::array();
    for (const auto& entry : comparison.entries) {
        results.push_back(entry.outcome ? make_result(*entry.outcome) : make_failure(app::target_address(entry.target), entry.outcome.error()));
    }
    return results;
}

} // 命名空间 dnslab::report
