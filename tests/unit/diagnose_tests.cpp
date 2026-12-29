#include "app/diagnose.hpp"
#include "report/report.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>

namespace {

using namespace dnslab;
using Json = nlohmann::json;

/// 构造不连接网络的配置，覆盖同一 IP 的不同传输方式。
Json profile() {
    return {{"version", 1}, {"targets", Json::array({
        {{"id", "udp"}, {"transport", "udp"}, {"server", "127.0.0.1:10053"}},
        {{"id", "tcp"}, {"transport", "tcp"}, {"server", "127.0.0.1:10053"}},
        {{"id", "doh"}, {"transport", "doh"}, {"server", "dns.example"}},
        {{"id", "dot"}, {"transport", "dot"}, {"server", "dns.example"}}})}};
}

/// 构造内存诊断使用的 A 问题。
dns::DnsQuestion question() { return {dns::DnsName{{"example", "com"}}, 1, 1}; }

/// 构造可通过地址区分的完整响应。
dns::DnsMessage response(unsigned char address = 1) {
    dns::DnsMessage message;
    message.header = {123, 0x8180};
    message.questions = {question()};
    message.answers.push_back({question().name, 1, 1, 60,
        dns::AData{{std::byte{192}, std::byte{0}, std::byte{2}, static_cast<std::byte>(address)}}});
    return message;
}

/// 包装纯内存成功结果，不访问套接字。
app::DiagnosticEntry success(dns::DnsMessage message) {
    const auto target = app::parse_diagnostic_profile(profile())->front();
    return {target, app::DiagnosticSuccess{app::QueryResult{
        std::get<net::Endpoint>(target.endpoint), question(), message.header.id,
        app::QueryTransport::Udp, std::move(message), {}, 0, {}}}};
}

/// 检查摘要是否包含指定稳定发现代码。
bool has(const app::DiagnosticSummary& summary, std::string_view code) {
    return std::ranges::any_of(summary.findings, [&](const auto& finding) { return finding.code == code; });
}

TEST_CASE("诊断配置规范化混合目标并拒绝重复与未知条件", "[diagnose][profile]") {
    const auto parsed = app::parse_diagnostic_profile(profile());
    REQUIRE(parsed);
    REQUIRE(parsed->size() == 4);
    CHECK(app::target_address((*parsed)[2]) == "https://dns.example:443/dns-query");
    CHECK(app::target_transport((*parsed)[3]) == "dot");
    SECTION("版本") {
        auto value = profile(); value["version"] = 2;
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("未知字段") {
        auto value = profile(); value["targets"][3]["timeout"] = 100;
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("控制字符 ID") {
        auto value = profile(); value["targets"][0]["id"] = "bad\nname";
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("重复 ID") {
        auto value = profile(); value["targets"][1]["id"] = "udp";
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("规范化重复端点") {
        auto value = profile(); value["targets"][3]["transport"] = "doh";
        value["targets"][3]["server"] = "https://DNS.EXAMPLE/dns-query";
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("普通目标不接受 CA") {
        auto value = profile(); value["targets"][0]["ca_file"] = "missing.pem";
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("加密目标提前检查 CA") {
        auto value = profile(); value["targets"][3]["ca_file"] = "missing-dnslab-ca.pem";
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
    SECTION("目标数量") {
        auto value = profile(); value["targets"] = Json::array();
        CHECK_FALSE(app::parse_diagnostic_profile(value));
    }
}

TEST_CASE("诊断分组忽略 TTL 大小写及顺序并保留重复记录", "[diagnose][groups]") {
    auto first = response();
    first.answers.push_back({dns::DnsName{{"alias", "example"}}, 5, 1, 60,
        dns::NameData{dns::DnsName{{"target", "example"}}}});
    auto second = first;
    second.answers.front().ttl = 30;
    second.answers.front().owner.labels = {"EXAMPLE", "COM"};
    std::get<dns::NameData>(second.answers.back().rdata).name.labels = {"TARGET", "EXAMPLE"};
    std::ranges::reverse(second.answers);
    auto third = first;
    third.answers.push_back(third.answers.front());
    const std::vector entries{success(first), success(second), success(third)};
    const auto summary = app::analyze_diagnostic_entries(entries);
    REQUIRE(summary.groups.size() == 2);
    CHECK(summary.groups[0].result_indices == std::vector<std::size_t>{0, 1});
    CHECK(summary.groups[1].result_indices == std::vector<std::size_t>{2});
    CHECK(has(summary, "ttl_difference"));
    CHECK(has(summary, "answer_difference"));
}

TEST_CASE("诊断不以首个响应为正确答案且检查每组内的差异", "[diagnose][evidence]") {
    auto second = response(2);
    auto third = second;
    third.answers[0].ttl = 10;
    third.header.flags ^= 0x0020;
    third.authority = third.answers;
    third.additional = third.answers;
    const std::vector entries{success(response()), success(second), success(third)};
    const auto summary = app::analyze_diagnostic_entries(entries);
    REQUIRE(summary.groups.size() == 2);
    CHECK(summary.groups[1].result_indices == std::vector<std::size_t>{1, 2});
    for (const auto code : {"ttl_difference", "flags_difference", "authority_difference", "additional_difference"}) {
        CHECK(std::ranges::any_of(summary.findings, [&](const auto& finding) {
            return finding.code == code && finding.result_indices == std::vector<std::size_t>{1, 2};
        }));
    }
}

TEST_CASE("诊断区分否定错误空答案截断和查询失败", "[diagnose][status]") {
    auto empty = response(); empty.answers.clear();
    auto nx = empty; nx.header.flags |= 3;
    auto servfail = empty; servfail.header.flags |= 2;
    auto tc = empty; tc.header.flags |= 0x0200;
    auto failed = success(response());
    failed.outcome = std::unexpected(app::QueryError{app::QueryErrorCode::Timeout});
    const std::vector entries{success(empty), success(nx), success(servfail), success(tc), failed};
    const auto summary = app::analyze_diagnostic_entries(entries);
    CHECK(summary.valid_responses == 4);
    CHECK(summary.groups.size() == 3);
    for (const auto code : {"no_direct_answer", "nxdomain", "dns_error_response", "truncated_response", "query_failed", "rcode_difference"}) {
        CHECK(has(summary, code));
    }
    const std::vector insufficient{success(tc), failed};
    CHECK(has(app::analyze_diagnostic_entries(insufficient), "insufficient_responses"));
}

TEST_CASE("追踪对照忽略 TTL 和标志，按完整答案组关联终点", "[diagnose][trace]") {
    auto cached = response();
    cached.answers.front().ttl = 1;
    auto tc = response();
    tc.header.flags |= 0x0200;
    auto failed = success(response());
    failed.outcome = std::unexpected(app::QueryError{app::QueryErrorCode::Timeout});
    app::DiagnosticResult diagnosis;
    diagnosis.entries = {success(response()), success(cached), success(response(2)), success(tc), failed};
    diagnosis.summary = app::analyze_diagnostic_entries(diagnosis.entries);
    app::TraceResult trace;
    trace.status = "answer";
    trace.final_step = 0;
    auto authority = response();
    authority.header.flags = 0x8400;
    auto result = std::get<app::QueryResult>(*success(authority).outcome);
    trace.steps.push_back({question(), {}, {}, 0, {}, std::move(result), "answer"});
    const auto comparison = app::compare_diagnostic_trace(diagnosis, std::move(trace), {});
    CHECK(comparison.step_indices == std::vector<std::size_t>{0});
    REQUIRE(comparison.groups.size() == 2);
    CHECK(comparison.groups[0].code == "match");
    CHECK(comparison.groups[0].result_indices == std::vector<std::size_t>{0, 1});
    CHECK(comparison.groups[1].code == "answer_difference");
    CHECK(comparison.groups[1].result_indices == std::vector<std::size_t>{2});
}

TEST_CASE("诊断报告保留规范目标失败以及从零开始的证据索引", "[diagnose][report]") {
    auto failed = success(response());
    failed.target.id = "failed";
    failed.outcome = std::unexpected(app::QueryError{app::QueryErrorCode::Timeout});
    app::DiagnosticResult result{{success(response()), failed}, {}, {}};
    result.summary = app::analyze_diagnostic_entries(result.entries);
    const report::Context context{"test", "diagnose", question(), "mixed",
        std::chrono::milliseconds{100}, "", {}};
    const auto document = report::make_diagnostic_document(context, result);
    CHECK(document["command"] == "diagnose");
    CHECK(document["targets"][1]["id"] == "failed");
    CHECK(document["results"][1]["transport_status"] == "timeout");
    CHECK(document["diagnosis"]["groups"][0]["result_indices"] == Json::array({0}));
    CHECK(document["results"][0]["answers"].size() == 1);
}

} // 匿名命名空间
