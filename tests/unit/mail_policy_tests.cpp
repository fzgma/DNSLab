#include "app/mail_policy.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string_view>

namespace {

using namespace dnslab::app;

bool has(const std::vector<MailFinding>& findings, std::string_view code) {
    return std::ranges::any_of(findings, [&](const MailFinding& finding) { return finding.code == code; });
}

MailSeverity severity(const std::vector<MailFinding>& findings, std::string_view code) {
    const auto found = std::ranges::find_if(findings, [&](const MailFinding& finding) { return finding.code == code; });
    REQUIRE(found != findings.end());
    return found->severity;
}

bool clean(const std::vector<MailFinding>& findings) {
    return std::ranges::none_of(findings, [](const MailFinding& finding) {
        return finding.severity == MailSeverity::Warning || finding.severity == MailSeverity::Error;
    });
}

} // 匿名命名空间

TEST_CASE("来自 DNS 的文本转义为可打印 ASCII", "[mail][policy]") {
    CHECK(printable_text("v=spf1 -all") == "v=spf1 -all");
    CHECK(printable_text(std::string_view{"a\x01\\\xe4\x7f", 5}) == "a\\001\\\\\\228\\127");
}

TEST_CASE("SPF 识别版本并统计触发查询的项", "[mail][policy][spf]") {
    CHECK(is_spf_record("v=spf1"));
    CHECK(is_spf_record("V=SPF1 -all"));
    CHECK_FALSE(is_spf_record("v=spf10 -all"));
    CHECK_FALSE(is_spf_record("spf2.0/pra -all"));

    const auto analysis = analyze_spf(
        "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx:mail.example.com/24//64 "
        "include:_spf.example.com exists:%{i}.bl.example.com -all");
    CHECK_FALSE(analysis.syntax_error);
    CHECK(analysis.lookup_terms == 4);
    CHECK(analysis.includes == std::vector<std::string>{"_spf.example.com"});
    CHECK_FALSE(analysis.redirect);
    CHECK(severity(analysis.findings, "spf.all_fail") == MailSeverity::Pass);
    CHECK(severity(analysis.findings, "spf.macro") == MailSeverity::Info);
    CHECK(clean(analysis.findings));
}

TEST_CASE("SPF 按 all 的限定符和位置给出发现", "[mail][policy][spf]") {
    CHECK(severity(analyze_spf("v=spf1 +all").findings, "spf.all_pass") == MailSeverity::Error);
    CHECK(severity(analyze_spf("v=spf1 all").findings, "spf.all_pass") == MailSeverity::Error);
    CHECK(severity(analyze_spf("v=spf1 ?all").findings, "spf.all_neutral") == MailSeverity::Warning);
    CHECK(severity(analyze_spf("v=spf1 ~ALL").findings, "spf.all_softfail") == MailSeverity::Pass);
    CHECK(severity(analyze_spf("v=spf1 a").findings, "spf.no_all") == MailSeverity::Warning);
    CHECK(severity(analyze_spf("v=spf1 ptr -all").findings, "spf.ptr") == MailSeverity::Warning);

    // all 之后的机制不求值也不计入查询次数，同时出现的 redirect 被忽略。
    const auto shadowed = analyze_spf("v=spf1 a -all mx include:late.example.com redirect=other.example.com");
    CHECK(shadowed.lookup_terms == 1);
    CHECK(shadowed.includes.empty());
    CHECK_FALSE(shadowed.redirect);
    CHECK(has(shadowed.findings, "spf.terms_after_all"));
    CHECK(has(shadowed.findings, "spf.redirect_ignored"));

    const auto redirected = analyze_spf("v=spf1 redirect=_spf.example.com");
    CHECK(redirected.lookup_terms == 1);
    CHECK(redirected.redirect == "_spf.example.com");
    CHECK_FALSE(has(redirected.findings, "spf.no_all"));
}

TEST_CASE("SPF 拒绝未知机制和格式错误的参数", "[mail][policy][spf]") {
    for (const std::string_view record : {
             "v=spf1 foo -all", "v=spf1 include -all", "v=spf1 include: -all", "v=spf1 all:x",
             "v=spf1 ip4:192.0.2.1/33 -all", "v=spf1 ip4:2001:db8::1 -all", "v=spf1 ip6:192.0.2.1 -all",
             "v=spf1 ip4 -all", "v=spf1 a/33 -all", "v=spf1 mx//129 -all", "v=spf1 a: -all",
             "v=spf1 redirect= -all", "v=spf1 - -all"}) {
        CAPTURE(record);
        const auto analysis = analyze_spf(record);
        CHECK(analysis.syntax_error);
        CHECK(severity(analysis.findings, "spf.syntax") == MailSeverity::Error);
    }
    const auto duplicated = analyze_spf("v=spf1 redirect=a.example redirect=b.example");
    CHECK(duplicated.syntax_error);
    CHECK(has(duplicated.findings, "spf.duplicate_modifier"));
    // 未知修饰符按规范忽略。
    CHECK_FALSE(analyze_spf("v=spf1 custom=value -all").syntax_error);
}

TEST_CASE("DMARC 检查策略、比例、对齐和报告地址", "[mail][policy][dmarc]") {
    CHECK(is_dmarc_record("v=DMARC1; p=none"));
    CHECK(is_dmarc_record("v = DMARC1 ;p=reject"));
    CHECK_FALSE(is_dmarc_record("v=dmarc1; p=none"));
    CHECK_FALSE(is_dmarc_record("p=none; v=DMARC1"));

    const auto strict = analyze_dmarc("v=DMARC1; p=reject; sp=quarantine; adkim=s; aspf=r; pct=100; rua=mailto:a@example.com");
    CHECK(severity(strict, "dmarc.policy_enforced") == MailSeverity::Pass);
    CHECK(clean(strict));
    CHECK_FALSE(has(strict, "dmarc.no_rua"));

    const auto monitor = analyze_dmarc("v=DMARC1; p=none");
    CHECK(severity(monitor, "dmarc.policy_none") == MailSeverity::Info);
    CHECK(severity(monitor, "dmarc.no_rua") == MailSeverity::Info);

    CHECK(severity(analyze_dmarc("v=DMARC1; rua=mailto:a@example.com"), "dmarc.policy_missing") == MailSeverity::Error);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=block"), "dmarc.policy_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; sp=none"), "dmarc.subdomain_policy_none") == MailSeverity::Warning);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; sp=drop"), "dmarc.subdomain_policy_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; pct=50"), "dmarc.pct_partial") == MailSeverity::Info);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; pct=101"), "dmarc.pct_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; adkim=x"), "dmarc.alignment_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; rua=mailto:a@example.com, https://example.com/r"),
                   "dmarc.report_uri") == MailSeverity::Warning);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; p=none"), "dmarc.syntax") == MailSeverity::Error);
    CHECK(severity(analyze_dmarc("v=DMARC1; p=reject; broken"), "dmarc.syntax") == MailSeverity::Error);
}

TEST_CASE("DKIM 检查版本、密钥和测试标志", "[mail][policy][dkim]") {
    CHECK(is_dkim_record("v=DKIM1; k=rsa; p=QUJDRA=="));
    CHECK(is_dkim_record("p=QUJDRA=="));
    // 通配 TXT 返回的其他记录不能被当作公钥。
    CHECK_FALSE(is_dkim_record("v=spf1 include:example.com -all"));
    CHECK_FALSE(is_dkim_record("google-site-verification=abc"));

    const auto valid = analyze_dkim("v=DKIM1; k=rsa; p=QUJD RA==");
    CHECK(severity(valid, "dkim.key_present") == MailSeverity::Pass);
    CHECK(clean(valid));
    CHECK(severity(analyze_dkim("v=DKIM1; k=ed25519; p=QUJDRA=="), "dkim.key_present") == MailSeverity::Pass);

    CHECK(severity(analyze_dkim("v=DKIM1; p="), "dkim.revoked") == MailSeverity::Warning);
    CHECK(severity(analyze_dkim("v=DKIM1; k=rsa"), "dkim.key_missing") == MailSeverity::Error);
    CHECK(severity(analyze_dkim("v=DKIM1; p=not*base64"), "dkim.key_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_dkim("v=DKIM1; p=QUJDR"), "dkim.key_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_dkim("k=rsa; v=DKIM1; p=QUJDRA=="), "dkim.version") == MailSeverity::Error);
    CHECK(severity(analyze_dkim("v=DKIM2; p=QUJDRA=="), "dkim.version") == MailSeverity::Error);
    CHECK(severity(analyze_dkim("v=DKIM1; k=dsa; p=QUJDRA=="), "dkim.key_type") == MailSeverity::Warning);
    CHECK(severity(analyze_dkim("v=DKIM1; t=y:s; p=QUJDRA=="), "dkim.testing") == MailSeverity::Info);
}

TEST_CASE("MTA-STS 和 TLS-RPT 检查必需标签", "[mail][policy]") {
    CHECK(is_mta_sts_record("v=STSv1; id=20240101T000000;"));
    CHECK_FALSE(is_mta_sts_record("v=STSv2; id=1"));
    CHECK(severity(analyze_mta_sts("v=STSv1; id=20240101T000000;"), "mta_sts.published") == MailSeverity::Info);
    CHECK(severity(analyze_mta_sts("v=STSv1;"), "mta_sts.id_invalid") == MailSeverity::Error);
    CHECK(severity(analyze_mta_sts("v=STSv1; id=bad-id"), "mta_sts.id_invalid") == MailSeverity::Error);

    CHECK(is_tls_rpt_record("v=TLSRPTv1;rua=mailto:tls@example.com"));
    CHECK_FALSE(is_tls_rpt_record("rua=mailto:tls@example.com"));
    CHECK(severity(analyze_tls_rpt("v=TLSRPTv1; rua=mailto:a@example.com,https://example.com/r"),
                   "tls_rpt.published") == MailSeverity::Pass);
    CHECK(severity(analyze_tls_rpt("v=TLSRPTv1"), "tls_rpt.rua_missing") == MailSeverity::Error);
    CHECK(severity(analyze_tls_rpt("v=TLSRPTv1; rua=ftp://example.com"), "tls_rpt.report_uri") == MailSeverity::Warning);
}
