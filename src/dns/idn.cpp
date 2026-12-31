#include "dns/idn.hpp"

#include "dns/name_codec.hpp"

#include <idn2.h>

#include <algorithm>
#include <memory>

namespace dnslab::dns {
namespace {

struct IdnFree {
    void operator()(char* text) const noexcept { idn2_free(text); }
};
using IdnString = std::unique_ptr<char, IdnFree>;

bool ascii_only(std::string_view text) noexcept {
    return std::ranges::all_of(text, [](char value) {
        return static_cast<unsigned char>(value) < 0x80;
    });
}

std::string fold_ascii(std::string_view text) {
    std::string result{text};
    for (auto& value : result) {
        if (value >= 'A' && value <= 'Z') { value = static_cast<char>(value - 'A' + 'a'); }
    }
    return result;
}

} // 匿名命名空间

std::optional<std::string> to_ascii_name(std::string_view input) {
    if (ascii_only(input)) { return std::string{input}; }
    if (input.find('\0') != std::string_view::npos) { return std::nullopt; }
    const std::string text{input};
    char* converted = nullptr;
    const int status = idn2_to_ascii_8z(text.c_str(), &converted,
                                        IDN2_NONTRANSITIONAL | IDN2_NFC_INPUT);
    const IdnString owner{converted};
    if (status != IDN2_OK || !converted) { return std::nullopt; }
    return std::string{converted};
}

std::optional<std::string> to_unicode_name(std::string_view ascii) {
    if (!ascii_only(ascii) || ascii.find_first_of(std::string_view{"\\\0", 2}) != std::string_view::npos) {
        return std::nullopt;
    }
    const auto folded = fold_ascii(ascii);
    if (folded.find("xn--") == std::string::npos) { return std::nullopt; }
    char* converted = nullptr;
    const int status = idn2_to_unicode_8z8z(folded.c_str(), &converted, 0);
    const IdnString owner{converted};
    if (status != IDN2_OK || !converted) { return std::nullopt; }
    std::string unicode{converted};
    if (unicode == folded) { return std::nullopt; }
    // 解码不校验码点，xn--a 会得到控制字符；只展示能还原为同一名称的结果。
    const auto restored = to_ascii_name(unicode);
    if (!restored || *restored != folded) { return std::nullopt; }
    return unicode;
}

std::expected<DnsName, NameInputError>
parse_name(std::string_view input, bool allow_underscore) {
    if (ascii_only(input)) { return parse_ascii_name(input, allow_underscore); }
    const auto ascii = to_ascii_name(input);
    if (!ascii) {
        return std::unexpected(NameInputError{NameInputErrorCode::InvalidInternationalName, 0});
    }
    auto name = parse_ascii_name(*ascii, allow_underscore);
    if (!name) {
        // 转换后的偏移与用户输入不对应，统一报告为整体无效。
        return std::unexpected(NameInputError{NameInputErrorCode::InvalidInternationalName, 0});
    }
    return name;
}

std::string format_display_name(const DnsName& name) {
    auto text = format_name(name);
    if (const auto unicode = to_unicode_name(text)) {
        text += " (" + *unicode + ")";
    }
    return text;
}

} // 命名空间 dnslab::dns
