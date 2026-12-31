#include "dns/idn.hpp"
#include "dns/name_codec.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

namespace {

using namespace dnslab::dns;
using namespace std::string_literals;

} // 匿名命名空间

TEST_CASE("国际化域名转换为 ASCII 形式并保留纯 ASCII 输入", "[idn]") {
    CHECK(to_ascii_name("例子.中国") == "xn--fsqu00a.xn--fiqs8s");
    CHECK(to_ascii_name("例子。中国.") == "xn--fsqu00a.xn--fiqs8s.");
    CHECK(to_ascii_name("ｅｘａｍｐｌｅ．ｃｏｍ") == "example.com");
    CHECK(to_ascii_name("BÜCHER.de") == "xn--bcher-kva.de");
    CHECK(to_ascii_name("bücher.DE") == "xn--bcher-kva.de");
    // 纯 ASCII 输入不经过 IDNA 映射，保持原有的大小写处理。
    CHECK(to_ascii_name("Example.COM") == "Example.COM");
    CHECK_FALSE(to_ascii_name("\xff\xfe.com"));
    CHECK_FALSE(to_ascii_name("例\0子.com"s));
    CHECK_FALSE(to_ascii_name("例\x01子.com"));
}

TEST_CASE("查询名称解析接受国际化域名并统一报告转换失败", "[idn]") {
    const auto name = parse_name("例子.中国");
    REQUIRE(name);
    CHECK(format_name(*name) == "xn--fsqu00a.xn--fiqs8s.");
    const auto policy = parse_name("_dmarc.例子.中国", true);
    REQUIRE(policy);
    CHECK(format_name(*policy) == "_dmarc.xn--fsqu00a.xn--fiqs8s.");

    for (const auto* input : {"-例子.中国", "_dmarc.例子.中国", "\xff\xfe.com", "例子..中国"}) {
        CAPTURE(input);
        const auto rejected = parse_name(input);
        REQUIRE_FALSE(rejected);
        CHECK(rejected.error().code == NameInputErrorCode::InvalidInternationalName);
        CHECK(rejected.error().offset == 0);
    }
    // ASCII 输入仍由原解析器处理，错误类别和偏移不变。
    const auto ascii = parse_name("bad..name");
    REQUIRE_FALSE(ascii);
    CHECK(ascii.error().code == NameInputErrorCode::EmptyLabel);
    CHECK(ascii.error().offset == 4);
}

TEST_CASE("只为可还原的国际化标签提供 Unicode 展示", "[idn]") {
    CHECK(to_unicode_name("xn--fsqu00a.xn--fiqs8s.") == "例子.中国.");
    CHECK(to_unicode_name("XN--FSQU00A.xn--fiqs8s") == "例子.中国");
    CHECK_FALSE(to_unicode_name("example.com."));
    // 解码结果为控制字符、编码无效或名称含转义字节时不展示。
    CHECK_FALSE(to_unicode_name("xn--a.com"));
    CHECK_FALSE(to_unicode_name("xn--zz-zz.com"));
    CHECK_FALSE(to_unicode_name("\\032x.xn--fiqs8s."));
    CHECK_FALSE(to_unicode_name("例子.中国"));

    CHECK(format_display_name(DnsName{{"xn--fsqu00a", "xn--fiqs8s"}}) == "xn--fsqu00a.xn--fiqs8s. (例子.中国.)");
    CHECK(format_display_name(DnsName{{"example", "com"}}) == "example.com.");
    CHECK(format_display_name(DnsName{}) == ".");
}
