#include "app/mail.hpp"
#include "dns/name_codec.hpp"
#include "report/report.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace dnslab;
using app::MailSeverity;

dns::DnsName name(std::string_view text) { return *dns::parse_ascii_name(text, true); }

/// 用内存区域数据代替网络，记录每次查询的名称、类型和是否要求 TCP。
struct Zone {
    using Key = std::pair<std::string, std::uint16_t>;
    std::map<Key, std::vector<dns::ResourceRecord>> records;
    std::set<std::string> missing;
    std::set<Key> failing;
    // 模拟裁剪 UDP 响应的解析器：这些记录只在 TCP 查询中返回。
    std::map<Key, std::vector<dns::ResourceRecord>> tcp_only;
    app::QueryTransport transport{app::QueryTransport::Udp};
    bool fail_all_after_first{};
    std::vector<std::pair<Key, bool>> asked;

    static std::string key(const dns::DnsName& value) {
        auto text = dns::format_name(value);
        for (auto& byte : text) { if (byte >= 'A' && byte <= 'Z') { byte = static_cast<char>(byte - 'A' + 'a'); } }
        return text;
    }

    void txt(std::string_view owner, std::string_view text) {
        records[{key(name(owner)), 16}].push_back({name(owner), 16, 1, 300, dns::TxtData{{std::string{text}}}, {}});
    }
    void mx(std::string_view owner, std::uint16_t preference, std::string_view exchange) {
        records[{key(name(owner)), 15}].push_back({name(owner), 15, 1, 300,
            dns::MxData{preference, exchange == "." ? dns::DnsName{} : name(exchange)}, {}});
    }
    void a(std::string_view owner, unsigned char last = 1) {
        records[{key(name(owner)), 1}].push_back({name(owner), 1, 1, 300,
            dns::AData{{std::byte{192}, std::byte{0}, std::byte{2}, static_cast<std::byte>(last)}}, {}});
    }

    [[nodiscard]] app::MailResolver resolver() {
        return [this](const dns::DnsQuestion& question, bool over_tcp)
                   -> std::expected<app::TargetSuccess, app::QueryError> {
            const Key lookup{key(question.name), question.type};
            const bool first = asked.empty();
            asked.push_back({lookup, over_tcp});
            if (failing.contains(lookup) || (fail_all_after_first && !first)) {
                return std::unexpected(app::QueryError{app::QueryErrorCode::Timeout});
            }
            dns::DnsMessage message;
            message.header = {1, static_cast<std::uint16_t>(missing.contains(lookup.first) ? 0x8183 : 0x8180)};
            message.questions = {question};
            if (missing.contains(lookup.first)) {
                return app::QueryResult{net::Endpoint{}, question, 1, transport, std::move(message), {}, 0, {}};
            }
            if (const auto found = records.find(lookup); found != records.end()) { message.answers = found->second; }
            if (const auto found = tcp_only.find(lookup); over_tcp && found != tcp_only.end()) {
                message.answers.insert(message.answers.end(), found->second.begin(), found->second.end());
            }
            return app::QueryResult{net::Endpoint{}, question, 1,
                over_tcp ? app::QueryTransport::Tcp : transport, std::move(message), {}, 0, {}};
        };
    }
};

/// 一个各项配置都正确的域名，各用例在此基础上改动。
Zone healthy() {
    Zone zone;
    zone.mx("example.com", 20, "mx2.example.com");
    zone.mx("example.com", 10, "mx1.example.com");
    zone.a("mx1.example.com", 1);
    zone.a("mx2.example.com", 2);
    zone.txt("example.com", "google-site-verification=abc");
    zone.txt("example.com", "v=spf1 include:_spf.example.com -all");
    zone.txt("_spf.example.com", "v=spf1 ip4:192.0.2.0/24 a mx -all");
    zone.txt("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com");
    zone.txt("s1._domainkey.example.com", "v=DKIM1; k=rsa; p=QUJDRA==");
    zone.txt("_mta-sts.example.com", "v=STSv1; id=20240101T000000;");
    zone.txt("_smtp._tls.example.com", "v=TLSRPTv1; rua=mailto:tls@example.com");
    return zone;
}

app::MailRequest request(std::vector<std::string_view> selectors = {"s1"}, bool guess = false) {
    app::MailRequest result{name("example.com"), {}, guess, true};
    for (const auto selector : selectors) { result.selectors.push_back(name(selector)); }
    return result;
}

const app::MailSection& section(const app::MailResult& result, std::string_view id) {
    const auto found = std::ranges::find_if(result.sections, [&](const auto& item) { return item.id == id; });
    REQUIRE(found != result.sections.end());
    return *found;
}

const app::MailFinding* finding(const app::MailResult& result, std::string_view code) {
    for (const auto& item : result.sections) {
        for (const auto& entry : item.findings) { if (entry.code == code) { return &entry; } }
    }
    return nullptr;
}

const app::MailFinding& expect(const app::MailResult& result, std::string_view code) {
    const auto* found = finding(result, code);
    REQUIRE(found);
    return *found;
}

std::size_t count(const app::MailResult& result, MailSeverity severity) {
    std::size_t total = 0;
    for (const auto& item : result.sections) {
        total += static_cast<std::size_t>(std::ranges::count_if(item.findings,
            [&](const auto& entry) { return entry.severity == severity; }));
    }
    return total;
}

} // 匿名命名空间

TEST_CASE("配置正确的域名各分区均无警告和错误", "[mail]") {
    auto zone = healthy();
    const auto result = app::check_mail(request(), zone.resolver());
    REQUIRE(result.sections.size() == 6);
    CHECK(count(result, MailSeverity::Error) == 0);
    CHECK(count(result, MailSeverity::Warning) == 0);
    for (const auto* code : {"mx.resolvable", "spf.all_fail", "spf.lookup_count", "dmarc.policy_enforced",
                             "dkim.key_present", "mta_sts.published", "tls_rpt.published"}) {
        CAPTURE(code);
        CHECK(finding(result, code));
    }
    // MX 按优先级排序，每个主机查询 A 和 AAAA。
    CHECK(section(result, "mx").records == std::vector<std::string>{
        "10 mx1.example.com. -> 192.0.2.1", "20 mx2.example.com. -> 192.0.2.2"});
    // include 自身 1 次，被引用记录中的 a 和 mx 各 1 次。
    CHECK(expect(result, "spf.lookup_count").message.find("3 次") != std::string::npos);
    // MX 1 + 地址 4 + SPF 2 + DMARC、DKIM、MTA-STS、TLS-RPT 各 1。
    CHECK(result.lookups.size() == 11);
    CHECK(std::ranges::none_of(zone.asked, [](const auto& entry) { return entry.second; }));

    // 发现通过下标指向支持它的查询。
    const auto* dkim = finding(result, "dkim.key_present");
    REQUIRE(dkim->lookups.size() == 1);
    CHECK(result.lookups[dkim->lookups.front()].purpose == "dkim");
    CHECK(dns::format_name(result.lookups[dkim->lookups.front()].question.name) == "s1._domainkey.example.com.");
    CHECK(dkim->message.starts_with("选择器 s1："));
}

TEST_CASE("域名不存在或首个查询失败时只保留 MX 分区", "[mail]") {
    SECTION("NXDOMAIN") {
        Zone zone;
        zone.missing.insert("example.com.");
        const auto result = app::check_mail(request(), zone.resolver());
        REQUIRE(result.sections.size() == 1);
        CHECK(expect(result, "mx.nxdomain").severity == MailSeverity::Error);
        CHECK(result.lookups.size() == 1);
    }
    SECTION("查询失败") {
        auto zone = healthy();
        zone.failing.insert({"example.com.", 15});
        const auto result = app::check_mail(request(), zone.resolver());
        REQUIRE(result.sections.size() == 1);
        CHECK(expect(result, "mx.query_failed").lookups == std::vector<std::size_t>{0});
        CHECK(result.lookups.size() == 1);
    }
}

TEST_CASE("MX 分区区分空 MX、隐式 MX、别名和无法解析的主机", "[mail][mx]") {
    auto zone = healthy();
    zone.records.erase({"example.com.", 15});
    SECTION("空 MX") {
        zone.mx("example.com", 0, ".");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "mx.null").severity == MailSeverity::Info);
        CHECK(section(result, "mx").records == std::vector<std::string>{"0 ."});
    }
    SECTION("空 MX 与其他记录并存") {
        zone.mx("example.com", 0, ".");
        zone.mx("example.com", 10, "mx1.example.com");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "mx.null_mixed").severity == MailSeverity::Error);
    }
    SECTION("没有 MX 但域名有地址") {
        zone.a("example.com", 9);
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "mx.implicit").severity == MailSeverity::Info);
        CHECK_FALSE(finding(result, "mx.no_address"));
        CHECK(section(result, "mx").records == std::vector<std::string>{"example.com. -> 192.0.2.9"});
    }
    SECTION("没有 MX 也没有地址") {
        const auto result = app::check_mail(request(), zone.resolver());
        const auto* missing = finding(result, "mx.no_address");
        REQUIRE(missing);
        CHECK(missing->severity == MailSeverity::Warning);
        CHECK(missing->lookups == std::vector<std::size_t>{1, 2});
    }
    SECTION("主机没有地址") {
        zone.mx("example.com", 10, "mx1.example.com");
        zone.mx("example.com", 20, "lost.example.com");
        zone.missing.insert("lost.example.com.");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "mx.unresolvable").message.find("lost.example.com") != std::string::npos);
        CHECK_FALSE(finding(result, "mx.resolvable"));
    }
    SECTION("主机地址查询失败不等同于没有地址") {
        zone.mx("example.com", 10, "mx1.example.com");
        zone.failing.insert({"mx1.example.com.", 1});
        zone.failing.insert({"mx1.example.com.", 28});
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "mx.address_unknown").severity == MailSeverity::Warning);
        CHECK_FALSE(finding(result, "mx.unresolvable"));
    }
    SECTION("主机是别名") {
        zone.mx("example.com", 10, "alias.example.com");
        zone.records[{"alias.example.com.", 1}] = {
            {name("alias.example.com"), 5, 1, 300, dns::NameData{name("mx1.example.com")}, {}},
            {name("mx1.example.com"), 1, 1, 300, dns::AData{{std::byte{192}, std::byte{0}, std::byte{2}, std::byte{1}}}, {}}};
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "mx.cname").severity == MailSeverity::Warning);
        CHECK(finding(result, "mx.resolvable"));
    }
}

TEST_CASE("SPF 分区展开引用并识别超限、循环和缺失目标", "[mail][spf]") {
    auto zone = healthy();
    zone.records.erase({"example.com.", 16});
    SECTION("未发布") {
        zone.transport = app::QueryTransport::Doh;
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "spf.missing").severity == MailSeverity::Warning);
        CHECK(section(result, "spf").records.empty());
    }
    SECTION("多条记录") {
        zone.txt("example.com", "v=spf1 -all");
        zone.txt("example.com", "v=spf1 ~all");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "spf.multiple").severity == MailSeverity::Error);
        CHECK(section(result, "spf").records.size() == 2);
    }
    SECTION("查询次数超限") {
        zone.txt("example.com", "v=spf1 include:a.example.com include:b.example.com -all");
        zone.txt("a.example.com", "v=spf1 a mx a:h1.example.com a:h2.example.com a:h3.example.com -all");
        zone.txt("b.example.com", "v=spf1 a mx a:h1.example.com a:h2.example.com -all");
        const auto result = app::check_mail(request(), zone.resolver());
        const auto* limit = finding(result, "spf.lookup_limit");
        REQUIRE(limit);
        CHECK(limit->severity == MailSeverity::Error);
        CHECK(limit->message.find("最多需要 11 次") != std::string::npos);
        CHECK_FALSE(finding(result, "spf.lookup_count"));
    }
    SECTION("同一目标被多处引用时重复累计但只查询一次") {
        zone.txt("example.com", "v=spf1 include:a.example.com include:b.example.com -all");
        zone.txt("a.example.com", "v=spf1 include:shared.example.com -all");
        zone.txt("b.example.com", "v=spf1 include:shared.example.com -all");
        zone.txt("shared.example.com", "v=spf1 a -all");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "spf.lookup_count").message.find("6 次") != std::string::npos);
        CHECK(std::ranges::count_if(zone.asked, [](const auto& entry) {
            return entry.first == Zone::Key{"shared.example.com.", 16}; }) == 1);
        CHECK_FALSE(finding(result, "spf.loop"));
    }
    SECTION("循环引用") {
        zone.txt("example.com", "v=spf1 include:a.example.com -all");
        zone.txt("a.example.com", "v=spf1 include:EXAMPLE.com -all");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "spf.loop").severity == MailSeverity::Error);
    }
    SECTION("引用目标没有 SPF 记录") {
        zone.txt("example.com", "v=spf1 include:void.example.com redirect=also.example.com");
        zone.missing.insert("void.example.com.");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "spf.target_missing").severity == MailSeverity::Error);
        CHECK(std::ranges::count_if(section(result, "spf").findings,
            [](const auto& entry) { return entry.code == "spf.target_missing"; }) == 2);
    }
    SECTION("引用目标无效或语法错误") {
        zone.txt("example.com", "v=spf1 include:bad..name include:broken.example.com -all");
        zone.txt("broken.example.com", "v=spf1 nonsense -all");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(finding(result, "spf.target_invalid"));
        CHECK(finding(result, "spf.target_syntax"));
    }
}

TEST_CASE("UDP 响应缺少 SPF 时用 TCP 复查，无法复查则不下结论", "[mail][spf]") {
    auto zone = healthy();
    auto trimmed = std::move(zone.records[{"example.com.", 16}]);
    zone.records[{"example.com.", 16}] = {trimmed.front()};
    zone.tcp_only[{"example.com.", 16}] = {trimmed.back()};
    SECTION("TCP 返回完整记录") {
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(finding(result, "spf.all_fail"));
        CHECK_FALSE(finding(result, "spf.unconfirmed"));
        CHECK_FALSE(finding(result, "spf.missing"));
        CHECK(std::ranges::count_if(zone.asked, [](const auto& entry) { return entry.second; }) == 1);
        // 结论以 TCP 响应为证据。
        const auto index = expect(result, "spf.all_fail").lookups.front();
        CHECK(zone.asked[index].second);
    }
    SECTION("TCP 也没有记录") {
        zone.tcp_only.clear();
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "spf.missing").severity == MailSeverity::Warning);
    }
    SECTION("调用方未允许复查") {
        auto plain = request();
        plain.tcp_confirmation = false;
        const auto result = app::check_mail(plain, zone.resolver());
        CHECK(expect(result, "spf.unconfirmed").severity == MailSeverity::Warning);
        CHECK_FALSE(finding(result, "spf.missing"));
        CHECK(std::ranges::none_of(zone.asked, [](const auto& entry) { return entry.second; }));
    }
    SECTION("加密传输不存在裁剪，直接报告未发布") {
        zone.transport = app::QueryTransport::Doh;
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(finding(result, "spf.missing"));
        CHECK(std::ranges::none_of(zone.asked, [](const auto& entry) { return entry.second; }));
    }
}

TEST_CASE("DMARC、MTA-STS 和 TLS-RPT 分区处理缺失与重复", "[mail]") {
    auto zone = healthy();
    SECTION("缺失") {
        zone.records.erase({"_dmarc.example.com.", 16});
        zone.records.erase({"_mta-sts.example.com.", 16});
        zone.missing.insert("_smtp._tls.example.com.");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(expect(result, "dmarc.missing").severity == MailSeverity::Warning);
        CHECK(expect(result, "mta_sts.missing").severity == MailSeverity::Info);
        CHECK(expect(result, "tls_rpt.missing").severity == MailSeverity::Info);
        // example.com 只有两个标签，不提示组织域回退。
        CHECK_FALSE(finding(result, "dmarc.organizational"));
    }
    SECTION("子域名缺少 DMARC 时提示未检查组织域") {
        Zone sub;
        sub.mx("mail.example.com", 10, "mx1.example.com");
        sub.a("mx1.example.com");
        auto target = request();
        target.domain = name("mail.example.com");
        const auto result = app::check_mail(target, sub.resolver());
        CHECK(expect(result, "dmarc.organizational").severity == MailSeverity::Info);
    }
    SECTION("重复") {
        zone.txt("_dmarc.example.com", "v=DMARC1; p=none");
        zone.txt("_mta-sts.example.com", "v=STSv1; id=2;");
        zone.txt("_smtp._tls.example.com", "v=TLSRPTv1; rua=mailto:b@example.com");
        const auto result = app::check_mail(request(), zone.resolver());
        for (const auto* code : {"dmarc.multiple", "mta_sts.multiple", "tls_rpt.multiple"}) {
            CAPTURE(code);
            REQUIRE(finding(result, code));
            CHECK(expect(result, code).severity == MailSeverity::Error);
        }
    }
    SECTION("其他 TXT 不被当作策略记录") {
        zone.records[{"_dmarc.example.com.", 16}].clear();
        zone.txt("_dmarc.example.com", "v=spf1 -all");
        const auto result = app::check_mail(request(), zone.resolver());
        CHECK(finding(result, "dmarc.missing"));
    }
}

TEST_CASE("DKIM 分区区分指定选择器和猜测选择器", "[mail][dkim]") {
    auto zone = healthy();
    SECTION("指定的选择器不存在") {
        const auto result = app::check_mail(request({"s1", "absent"}), zone.resolver());
        CHECK(finding(result, "dkim.key_present"));
        const auto* missing = finding(result, "dkim.missing");
        REQUIRE(missing);
        CHECK(missing->severity == MailSeverity::Error);
        CHECK(missing->message.find("absent") != std::string::npos);
    }
    SECTION("猜测未命中只给提示") {
        zone.records.erase({"s1._domainkey.example.com.", 16});
        const auto result = app::check_mail(request({}, true), zone.resolver());
        CHECK(expect(result, "dkim.guess_none").severity == MailSeverity::Info);
        CHECK_FALSE(finding(result, "dkim.missing"));
        CHECK(std::ranges::count_if(result.lookups, [](const auto& lookup) { return lookup.purpose == "dkim"; }) == 9);
    }
    SECTION("猜测命中并跳过已指定的选择器") {
        zone.txt("google._domainkey.example.com", "v=DKIM1; p=");
        const auto result = app::check_mail(request({"S1"}, true), zone.resolver());
        CHECK(expect(result, "dkim.revoked").message.starts_with("选择器 google："));
        CHECK_FALSE(finding(result, "dkim.guess_none"));
        // s1 已由用户指定，猜测列表中的同名项不再重复查询。
        CHECK(std::ranges::count_if(result.lookups, [](const auto& lookup) { return lookup.purpose == "dkim"; }) == 9);
    }
    SECTION("通配 TXT 返回的其他记录不算命中") {
        zone.records.erase({"s1._domainkey.example.com.", 16});
        zone.txt("default._domainkey.example.com", "v=spf1 -all");
        const auto result = app::check_mail(request({}, true), zone.resolver());
        CHECK(finding(result, "dkim.guess_none"));
        CHECK(section(result, "dkim").records.empty());
    }
    SECTION("关闭猜测且未指定选择器") {
        const auto result = app::check_mail(request({}, false), zone.resolver());
        CHECK(expect(result, "dkim.not_checked").severity == MailSeverity::Info);
        CHECK(std::ranges::none_of(result.lookups, [](const auto& lookup) { return lookup.purpose == "dkim"; }));
    }
    SECTION("多标签选择器") {
        zone.txt("2024.mail._domainkey.example.com", "v=DKIM1; p=QUJDRA==");
        const auto result = app::check_mail(request({"2024.mail"}), zone.resolver());
        CHECK(expect(result, "dkim.key_present").message.starts_with("选择器 2024.mail："));
    }
}

TEST_CASE("连续失败达到上限后跳过剩余查询", "[mail]") {
    auto zone = healthy();
    zone.fail_all_after_first = true;
    const auto result = app::check_mail(request({}, true), zone.resolver());
    // MX 成功后三次失败即停止，不再为每个分区等待超时。
    CHECK(result.lookups.size() == 4);
    REQUIRE(result.sections.size() == 6);
    CHECK(expect(result, "spf.skipped").severity == MailSeverity::Info);
    CHECK(finding(result, "dmarc.skipped"));
    CHECK(finding(result, "tls_rpt.skipped"));
    // 猜测被中止时不能声称"常见选择器均未找到"。
    CHECK(finding(result, "dkim.skipped"));
    CHECK_FALSE(finding(result, "dkim.guess_none"));
}

TEST_CASE("来自 DNS 的非 ASCII 字节在记录和报告中保持可序列化", "[mail][report]") {
    auto zone = healthy();
    zone.records[{"_dmarc.example.com.", 16}].clear();
    zone.txt("_dmarc.example.com", "v=DMARC1; p=\xff\xfe");
    const auto target = request();
    const auto result = app::check_mail(target, zone.resolver());
    CHECK(section(result, "dmarc").records == std::vector<std::string>{"v=DMARC1; p=\\255\\254"});

    const report::Context context{"1.2.0", "mail", {target.domain, 15, 1}, "auto",
        std::chrono::milliseconds{1500}, "", std::chrono::system_clock::now()};
    const auto document = report::make_mail_document(context, target, result, "127.0.0.1:53");
    // 序列化不应因无效 UTF-8 抛出异常。
    CHECK_NOTHROW(document.dump());
    CHECK(document["command"] == "mail");
    CHECK(document["schema_version"] == 1);
    CHECK(document["options"]["selectors"] == nlohmann::json::array({"s1"}));
    CHECK(document["options"]["guess_selectors"] == false);
    CHECK(document["results"].size() == result.lookups.size());
    CHECK(document["mail"]["lookups"].size() == result.lookups.size());
    CHECK(document["mail"]["lookups"][0]["purpose"] == "mx");
    CHECK(document["mail"]["sections"].size() == 6);
    CHECK(document["mail"]["summary"]["error"] == count(result, MailSeverity::Error));
    CHECK(document["mail"]["summary"]["pass"] == count(result, MailSeverity::Pass));
    CHECK(document["mail"]["summary"]["error"].get<std::size_t>() >= 1);
}
