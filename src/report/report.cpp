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
Json records_json(std::span<const dns::ResourceRecord> records) {
    auto result = Json::array();
    for (const auto& record : records) {
        Json item{{"name", dns::format_name(record.owner)}, {"type", record.type},
                  {"class", record.rr_class}, {"ttl", record.ttl}};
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
Json message_json(const dns::DnsMessage& message) {
    const auto& header = message.header;
    auto questions = Json::array();
    for (const auto& question : message.questions) { questions.push_back(question_json(question)); }
    return {{"transaction_id", header.id}, {"rcode", header.rcode()},
            {"flags", {{"raw", header.flags}, {"qr", header.is_response()},
                {"opcode", header.opcode()}, {"aa", header.authoritative_answer()},
                {"tc", header.truncated()}, {"rd", header.recursion_desired()},
                {"ra", header.recursion_available()}, {"ad", header.authenticated_data()},
                {"cd", header.checking_disabled()}}},
            {"questions", std::move(questions)}, {"answers", records_json(message.answers)},
            {"authority", records_json(message.authority)},
            {"additional", records_json(message.additional)}};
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
Json attempts_json(std::span<const app::QueryAttempt> attempts) {
    auto result = Json::array();
    for (const auto& attempt : attempts) {
        Json item{{"transport", identifier(attempt.transport)},
                  {"duration_ms", milliseconds(attempt.elapsed)},
                  {"ignored_messages", attempt.ignored_messages},
                  {"response", nullptr}, {"error", nullptr}};
        if (attempt.outcome) {
            item["response"] = message_json(*attempt.outcome);
        } else {
            item["error"] = failure_json(attempt.outcome.error().code, attempt.outcome.error().detail);
        }
        result.push_back(std::move(item));
    }
    return result;
}

/// 统一普通和加密查询的成功条目，保留响应与全部尝试。
template<class Result>
Json success_json(std::string server, const Result& result) {
    auto item = message_json(result.response);
    item.update(Json{{"server", std::move(server)},
        {"transport_used", identifier(result.transport)}, {"transport_status", "success"},
        {"elapsed_ms", milliseconds(result.elapsed)}, {"duration_ms", milliseconds(result.elapsed)},
        {"ignored_messages", result.ignored_messages}, {"attempts", attempts_json(result.attempts)},
        {"error", nullptr}});
    return item;
}

} // 匿名命名空间

/// 输出普通服务器的规范地址和成功结果。
Json make_result(const app::QueryResult& result) {
    return success_json(net::format_endpoint(result.server), result);
}

/// 输出加密服务器的规范地址和成功结果。
Json make_result(const app::EncryptedQueryResult& result) {
    return success_json(result.server.address, result);
}

/// 缺少有效响应时保持响应码、标志与有效响应耗时为空。
Json make_failure(std::string_view server, const app::QueryError& error) {
    Json result{{"server", server}, {"transport_used", nullptr},
        {"transport_status", status(error)}, {"elapsed_ms", nullptr},
        {"duration_ms", milliseconds(error.elapsed)}, {"transaction_id", nullptr},
        {"rcode", nullptr}, {"flags", nullptr}, {"questions", Json::array()},
        {"answers", Json::array()}, {"authority", Json::array()}, {"additional", Json::array()},
        {"ignored_messages", error.ignored_messages}, {"attempts", attempts_json(error.attempts)},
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

/// 生成结构版本为一的完整报告，UTC 时间与单调时钟耗时分别保存。
Json make_document(const Context& context, std::chrono::microseconds duration, Json results) {
    return {{"schema_version", 1}, {"tool_version", context.tool_version},
        {"command", context.command},
        {"started_at", std::format("{:%FT%TZ}",
            std::chrono::floor<std::chrono::milliseconds>(context.started_at))},
        {"duration_ms", milliseconds(duration)}, {"query", question_json(context.question)},
        {"options", {{"timeout_ms", context.timeout.count()}, {"transport", context.transport},
                     {"ca_file", context.ca_file.empty() ? Json(nullptr) : Json(context.ca_file)}}},
        {"results", std::move(results)}};
}

} // 命名空间 dnslab::report
