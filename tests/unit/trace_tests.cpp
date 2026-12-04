#include "app/trace.hpp"
#include "dns/name_codec.hpp"
#include "report/report.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>

namespace {

using namespace dnslab;
using namespace std::chrono_literals;

/// 构造测试使用的合法名称。
dns::DnsName name(std::string_view text) { return *dns::parse_ascii_name(text); }

/// 构造无需套接字的回环候选。
net::Endpoint endpoint(unsigned char last) {
    return {net::Ipv4Address{std::byte{127}, std::byte{0}, std::byte{0}, static_cast<std::byte>(last)}, 53};
}

/// 为纯内存状态机提供单个起始根。
app::TraceOptions options() { app::TraceOptions value; value.roots = {endpoint(1)}; return value; }

/// 构造名称服务器记录。
dns::ResourceRecord ns(std::string_view zone, std::string_view server) {
    return {name(zone), 2, 1, 60, dns::NameData{name(server)}};
}

/// 构造地址记录。
dns::ResourceRecord address(std::string_view owner, unsigned char last) {
    return {name(owner), 1, 1, 60, dns::AData{std::get<net::Ipv4Address>(endpoint(last).address)}};
}

/// 构造 SOA 否定证据。
dns::ResourceRecord soa(std::string_view zone) {
    return {name(zone), 6, 1, 60, dns::SoaData{name("ns.example.com"), name("hostmaster.example.com"), 1, 2, 3, 4, 5}};
}

/// 根据内存回复封装一项有效查询结果。
std::expected<app::QueryResult, app::QueryError> reply(const dns::DnsQuestion& q,
    const net::Endpoint& server, dns::DnsMessage message) {
    message.header.flags |= 0x8000;
    message.questions = {q};
    return app::QueryResult{server, q, 0, app::QueryTransport::Udp, std::move(message), 1ms, 0, {}};
}

/// 返回一条权威地址答案。
dns::DnsMessage answer(std::string_view owner, unsigned char last) {
    dns::DnsMessage message;
    message.header.flags = 0x0400;
    message.answers = {address(owner, last)};
    return message;
}

/// 构造可选择是否附带 glue 的委派。
dns::DnsMessage delegation(std::string_view zone, std::string_view nameserver, unsigned char last = 0) {
    dns::DnsMessage message;
    message.authority = {ns(zone, nameserver)};
    if (last) { message.additional = {address(nameserver, last)}; }
    return message;
}

TEST_CASE("追踪区域比较使用标签边界并折叠 ASCII 大小写", "[trace][zone]") {
    CHECK(app::name_in_zone(name("www.Example.COM"), name("example.com")));
    CHECK(app::name_in_zone(name("example.com"), name(".")));
    CHECK_FALSE(app::name_in_zone(name("notexample.com"), name("example.com")));
    CHECK_FALSE(app::name_in_zone(name("com"), name("example.com")));
    const auto roots = app::root_hints();
    REQUIRE(roots.size() == 26);
    CHECK(roots[0].family() == net::IpFamily::V4);
    CHECK(roots[1].family() == net::IpFamily::V6);
}

TEST_CASE("追踪逐级使用区域内 glue 并保留地址和父步骤证据", "[trace][delegation]") {
    const auto result = app::trace({name("www.example.com"), 1, 1}, options(),
        [](const auto& q, const auto& server, const auto&) {
            if (server == endpoint(1)) { return reply(q, server, delegation("com", "ns.com", 2)); }
            if (server == endpoint(2)) { return reply(q, server, delegation("example.com", "ns.example.com", 3)); }
            return reply(q, server, answer("www.example.com", 10));
        });
    REQUIRE(result);
    CHECK(result->status == "answer");
    REQUIRE(result->steps.size() == 3);
    CHECK(result->steps[1].server.source == "glue");
    CHECK(result->steps[1].server.address_step == 0);
    CHECK(result->steps[2].parent == 1);
    CHECK(result->steps[2].zone.labels == name("example.com").labels);
    CHECK(result->final_step == 2);
}

TEST_CASE("追踪忽略区域外 glue 并从根解析缺失的 NS 地址", "[trace][address]") {
    const auto result = app::trace({name("www.example.com"), 1, 1}, options(),
        [](const auto& q, const auto& server, const auto&) {
            if (server == endpoint(99)) { FAIL("使用了区域外 glue"); }
            if (q.name.labels == name("ns.external.net").labels) {
                CHECK(server == endpoint(1));
                return reply(q, server, answer("ns.external.net", 3));
            }
            if (server == endpoint(1)) { return reply(q, server, delegation("example.com", "ns.external.net", 99)); }
            return reply(q, server, answer("www.example.com", 10));
        });
    REQUIRE(result);
    CHECK(result->status == "answer");
    REQUIRE(result->steps.size() == 3);
    CHECK(result->steps[1].question.name.labels == name("ns.external.net").labels);
    CHECK(result->steps[2].server.source == "ns_resolution");
    CHECK(result->steps[2].server.address_step == 1);
    CHECK(result->events.front().code == "ignored_out_of_bailiwick_glue");
}

TEST_CASE("追踪同级失败继续其他服务器且拒绝非推进委派", "[trace][fallback]") {
    auto settings = options(); settings.roots.push_back(endpoint(2));
    const auto result = app::trace({name("example.com"), 1, 1}, settings,
        [](const auto& q, const auto& server, const auto&) {
            if (server == endpoint(1)) { return reply(q, server, delegation(".", "ns.example.com", 99)); }
            return reply(q, server, answer("example.com", 10));
        });
    REQUIRE(result);
    CHECK(result->status == "answer");
    REQUIRE(result->steps.size() == 2);
    CHECK(result->steps[0].decision == "invalid_referral");
    CHECK(result->steps[1].server.endpoint == endpoint(2));
}

TEST_CASE("追踪 CNAME 重新从根出发并拒绝冲突答案", "[trace][cname]") {
    const auto result = app::trace({name("alias.example"), 1, 1}, options(),
        [](const auto& q, const auto& server, const auto&) {
            if (q.name.labels == name("target.example").labels) { return reply(q, server, answer("target.example", 10)); }
            dns::DnsMessage message; message.header.flags = 0x0400;
            message.answers = {{q.name, 5, 1, 60, dns::NameData{name("target.example")}}};
            return reply(q, server, std::move(message));
        });
    REQUIRE(result);
    CHECK(result->status == "answer");
    CHECK(result->final_name.labels == name("target.example").labels);
    REQUIRE(result->steps.size() == 2);
    CHECK(result->steps[1].zone.labels.empty());
    CHECK(result->steps[1].parent == 0);
    const auto conflict = app::trace({name("alias.example"), 1, 1}, options(),
        [](const auto& q, const auto& server, const auto&) {
            auto message = answer("alias.example", 10);
            message.answers.push_back({q.name, 5, 1, 60, dns::NameData{name("target.example")}});
            return reply(q, server, std::move(message));
        });
    REQUIRE(conflict);
    CHECK(conflict->status == "no_usable_response");
    CHECK(conflict->steps.front().decision == "invalid_alias");
}

TEST_CASE("追踪失败子路径返回备用根而不反复解析已尝试的 glue", "[trace][fallback]") {
    auto settings = options(); settings.roots.push_back(endpoint(4));
    settings.max_queries = 3;
    const auto result = app::trace({name("example.com"), 1, 1}, settings,
        [](const auto& q, const auto& server, const auto&) -> std::expected<app::QueryResult, app::QueryError> {
            CHECK(q.name.labels == name("example.com").labels);
            if (server == endpoint(1)) { return reply(q, server, delegation("com", "ns.com", 2)); }
            if (server == endpoint(2)) { return std::unexpected(app::QueryError{app::QueryErrorCode::Timeout}); }
            CHECK(server == endpoint(4));
            return reply(q, server, answer("example.com", 10));
        });
    REQUIRE(result);
    CHECK(result->status == "answer");
    CHECK(result->steps.size() == 3);
    CHECK(result->final_step == 2);
}

TEST_CASE("追踪检测 CNAME 与 NS 地址依赖循环", "[trace][cycle]") {
    SECTION("别名循环") {
        const auto result = app::trace({name("loop.example"), 1, 1}, options(),
            [](const auto& q, const auto& server, const auto&) {
                dns::DnsMessage message; message.header.flags = 0x0400;
                message.answers = {{q.name, 5, 1, 60, dns::NameData{q.name}}};
                return reply(q, server, std::move(message));
            });
        REQUIRE(result);
        CHECK(result->status == "dependency_cycle");
        CHECK(result->steps.size() == 1);
    }
    SECTION("缺失 glue 的自依赖") {
        auto settings = options(); settings.max_queries = 12;
        const auto result = app::trace({name("www.example.com"), 1, 1}, settings,
            [](const auto& q, const auto& server, const auto&) {
                return reply(q, server, delegation("example.com", "ns.example.com"));
            });
        REQUIRE(result);
        CHECK(result->steps.size() <= 12);
        CHECK(std::ranges::any_of(result->events, [](const auto& event) { return event.code == "dependency_cycle"; }));
        CHECK(result->status != "answer");
    }
}

TEST_CASE("追踪仅凭 AA 和匹配区域 SOA 结束否定响应", "[trace][negative]") {
    for (const auto rcode : {0, 3}) {
        const auto result = app::trace({name("missing.example"), 1, 1}, options(),
            [&](const auto& q, const auto& server, const auto&) {
                dns::DnsMessage message; message.header.flags = static_cast<std::uint16_t>(0x0400 | rcode);
                message.authority = {soa(".")};
                return reply(q, server, std::move(message));
            });
        REQUIRE(result);
        CHECK(result->status == (rcode == 3 ? "nxdomain" : "nodata"));
        CHECK(result->final_step == 0);
    }
    for (const auto mode : {0, 1, 2}) {
        const auto result = app::trace({name("missing.example"), 1, 1}, options(),
            [&](const auto& q, const auto& server, const auto&) {
                dns::DnsMessage message;
                message.header.flags = mode == 0 ? 0 : 0x0400;
                if (mode != 1) { message.authority = {soa(mode == 2 ? "other.example" : ".")}; }
                return reply(q, server, std::move(message));
            });
        REQUIRE(result);
        CHECK(result->status == "no_usable_response");
    }
}

TEST_CASE("追踪限制查询次数深度并使用不晚于全程预算的绝对截止时间", "[trace][limits]") {
    auto settings = options(); settings.max_queries = 1; settings.total_timeout = 100ms;
    const auto result = app::trace({name("example.com"), 1, 1}, settings,
        [&](const auto& q, const auto& server, const auto& deadline) {
            CHECK(deadline.remaining() <= 100ms);
            return reply(q, server, delegation("com", "ns.com", 2));
        });
    REQUIRE(result);
    CHECK(result->status == "query_limit");
    CHECK(result->steps.size() == 1);
    settings.max_queries = 10; settings.max_depth = 1;
    const auto limited = app::trace({name("example.com"), 1, 1}, settings,
        [](const auto& q, const auto& server, const auto&) {
            if (server == endpoint(1)) {
                return reply(q, server, delegation("com", "ns.com", 2));
            }
            return reply(q, server, delegation("example.com", "ns.example.com", 3));
        });
    REQUIRE(limited);
    CHECK(limited->status != "answer");
    CHECK(std::ranges::any_of(limited->events, [](const auto& event) { return event.code == "depth_limit"; }));
}

TEST_CASE("追踪参数错误不调用查询器", "[trace][preflight]") {
    auto settings = options(); settings.max_queries = 0;
    const auto result = app::trace({name("example.com"), 1, 1}, settings,
        [](const auto&, const auto&, const auto&) -> std::expected<app::QueryResult, app::QueryError> {
            FAIL("预检失败仍执行查询");
            return std::unexpected(app::QueryError{app::QueryErrorCode::Timeout});
        });
    CHECK_FALSE(result);
}

} // 命名空间
