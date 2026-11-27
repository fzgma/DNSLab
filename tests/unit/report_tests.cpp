#include "report/file_writer.hpp"
#include "report/report.hpp"

#include "dns/name_codec.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <limits>

namespace {

/// 构造带原始字节名称、最大 TTL 和三个记录区的有效查询结果。
dnslab::app::QueryResult sample_result() {
    using namespace dnslab;
    const dns::DnsQuestion question{*dns::parse_ascii_name("Example.COM"), 1, 1};
    dns::DnsMessage response;
    response.header = {42, 0x85b0};
    response.questions.push_back(question);
    response.answers.push_back({question.name, 1, 1, std::numeric_limits<std::uint32_t>::max(),
        dns::AData{{std::byte{192}, std::byte{0}, std::byte{2}, std::byte{10}}}});
    response.answers.push_back({question.name, 5, 1, 60, dns::NameData{dns::DnsName{{"alias", "com"}}}});
    response.authority.push_back({dns::DnsName{{std::string{"a.\\\"\0\xff", 6}}},
        65000, 65535, 0, dns::OpaqueData{{std::byte{0}, std::byte{255}, std::byte{34}}}});
    std::array<std::byte, 16> address{};
    address.back() = std::byte{1};
    response.additional.push_back({question.name, 28, 1, 60, dns::AaaaData{address}});
    app::QueryResult result{*net::parse_endpoint("127.0.0.1"), question, 42,
        app::QueryTransport::Udp, response, std::chrono::microseconds{12345}};
    result.attempts.push_back({app::QueryTransport::Udp, result.elapsed, response, 2});
    result.ignored_messages = 2;
    return result;
}

} // 匿名命名空间

TEST_CASE("JSON 报告完整保留原始名称、记录区与未知记录", "[report]") {
    using namespace dnslab;
    const auto query = sample_result();
    const auto item = report::make_result(query);
    REQUIRE(item["server"] == "127.0.0.1:53");
    REQUIRE(item["transport_status"] == "success");
    REQUIRE(item["answers"][0]["ttl"] == 4294967295ULL);
    REQUIRE(item["answers"][0]["value"] == "192.0.2.10");
    REQUIRE(item["answers"][1]["value"] == "alias.com.");
    REQUIRE(item["authority"][0]["type"] == 65000);
    REQUIRE(item["authority"][0]["class"] == 65535);
    REQUIRE(item["authority"][0]["value"]["hex"] == "00ff22");
    REQUIRE(item["authority"][0]["value"]["length"] == 3);
    REQUIRE(item["authority"][0]["name"] == dns::format_name(query.response.authority[0].owner));
    REQUIRE(item["additional"][0]["value"] == "::1");
    REQUIRE(item["flags"]["raw"] == 0x85b0);
    REQUIRE(item["flags"]["ad"] == true);
    REQUIRE(item["flags"]["cd"] == true);
    REQUIRE(item["ignored_messages"] == 2);
    REQUIRE(item["attempts"][0]["response"]["transaction_id"] == 42);
    REQUIRE(item["error"].is_null());
    REQUIRE(nlohmann::json::parse(item.dump()) == item);
}

TEST_CASE("JSON 失败报告保留截断响应与后续失败且不伪造最终回答", "[report]") {
    using namespace dnslab;
    auto first = sample_result().response;
    first.header.flags |= 0x0200;
    const net::NetworkError failure{net::NetworkOperation::Receive, 17,
                                    net::NetworkErrorCode::ConnectionClosed};
    app::QueryError error{app::QueryErrorCode::Network, failure, std::chrono::microseconds{9000}};
    error.attempts.push_back({app::QueryTransport::Udp, std::chrono::microseconds{1000}, first, 1});
    error.attempts.push_back({app::QueryTransport::Tcp, std::chrono::microseconds{7000},
        std::unexpected(app::QueryFailure{error.code, failure}), 0});
    const auto item = report::make_failure("127.0.0.1:53", error);
    REQUIRE(item["transport_used"] == "tcp");
    REQUIRE(item["transport_status"] == "receive_failed");
    REQUIRE(item["elapsed_ms"].is_null());
    REQUIRE(item["duration_ms"] == 9.0);
    REQUIRE(item["rcode"].is_null());
    REQUIRE(item["flags"].is_null());
    REQUIRE(item["answers"].empty());
    REQUIRE(item["attempts"][0]["response"]["flags"]["tc"] == true);
    REQUIRE(item["attempts"][1]["response"].is_null());
    REQUIRE(item["attempts"][1]["error"]["detail"]["system_code"] == 17);
}

TEST_CASE("JSON 报告保留各类错误的机器代码与原始诊断", "[report]") {
    using namespace dnslab;
    const auto parsed = report::make_failure("server", app::QueryError{
        app::QueryErrorCode::InvalidResponse,
        dns::DnsParseError{dns::DnsParseErrorCode::CompressionLoop, 17}});
    REQUIRE(parsed["error"]["detail"]["code"] == "compression_loop");
    REQUIRE(parsed["error"]["detail"]["offset"] == 17);
    const auto mismatch = report::make_failure("server", app::QueryError{
        app::QueryErrorCode::InvalidResponse, app::ResponseMismatch::TransactionId});
    REQUIRE(mismatch["error"]["detail"]["kind"] == "response_mismatch");
    REQUIRE(mismatch["error"]["detail"]["code"] == "transaction_id");
    const auto encrypted = report::make_failure("server", app::QueryError{
        app::QueryErrorCode::Network,
        net::EncryptedError{net::EncryptedErrorCode::HttpStatus, 22, 503, 0}});
    REQUIRE(encrypted["error"]["detail"]["backend_code"] == 22);
    REQUIRE(encrypted["error"]["detail"]["http_status"] == 503);
    const auto encoded = report::make_failure("server", app::QueryError{
        app::QueryErrorCode::Encode, dns::DnsEncodeError{dns::DnsEncodeErrorCode::EmptyLabel, 2}});
    REQUIRE(encoded["error"]["detail"]["label_index"] == 2);
    const auto internal = report::make_failure("server", app::QueryError{app::QueryErrorCode::IdGeneration});
    REQUIRE(internal["transport_status"] == "internal_error");
    REQUIRE(internal["transport_used"].is_null());
    REQUIRE(internal["attempts"].empty());
}

TEST_CASE("JSON 报告统一比较结果、UTC 时间及毫秒精度", "[report]") {
    using namespace dnslab;
    const auto query = sample_result();
    app::CompareResult comparison{query.question, app::TransportMode::Auto,
        {{query.server, query}, {*net::parse_endpoint("127.0.0.2"),
            std::unexpected(app::QueryError{app::QueryErrorCode::Timeout})}},
        std::chrono::microseconds{123456}};
    report::Context context{"0.1.0", "compare", query.question, "auto",
        std::chrono::milliseconds{1500}, "",
        std::chrono::system_clock::time_point{std::chrono::milliseconds{1234}}};
    const auto document = report::make_document(context, comparison.elapsed, report::make_results(comparison));
    REQUIRE(document["schema_version"] == 1);
    REQUIRE(document["started_at"] == "1970-01-01T00:00:01.234Z");
    REQUIRE(document["duration_ms"] == 123.456);
    REQUIRE(document["options"]["ca_file"].is_null());
    REQUIRE(document["query"]["name"] == "Example.COM.");
    REQUIRE(document["results"].size() == 2);
    REQUIRE(document["results"][1]["server"] == "127.0.0.2:53");
    REQUIRE(document["results"][1]["transport_status"] == "timeout");
}

TEST_CASE("报告文件接口在创建前拒绝空路径和嵌入 NUL", "[report]") {
    using namespace dnslab;
    const auto empty = report::write_file("", "{}", false);
    REQUIRE_FALSE(empty);
    REQUIRE(empty.error().operation == report::WriteOperation::Path);
    const auto nul = report::write_file(std::string_view{"report\0.json", 12}, "{}", true);
    REQUIRE_FALSE(nul);
    REQUIRE(nul.error().operation == report::WriteOperation::Path);
}
