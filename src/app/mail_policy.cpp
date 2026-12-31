#include "app/mail_policy.hpp"

#include "net/endpoint.hpp"

#include <algorithm>
#include <format>
#include <variant>

namespace dnslab::app {
namespace {

constexpr char fold(char value) noexcept {
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value - 'A' + 'a') : value;
}

std::string lower(std::string_view text) {
    std::string result{text};
    for (auto& value : result) { value = fold(value); }
    return result;
}

bool equals_ignoring_case(std::string_view first, std::string_view second) noexcept {
    return first.size() == second.size() &&
           std::equal(first.begin(), first.end(), second.begin(),
                      [](char a, char b) { return fold(a) == fold(b); });
}

std::string_view trim(std::string_view text) noexcept {
    const auto blank = [](char value) { return value == ' ' || value == '\t'; };
    while (!text.empty() && blank(text.front())) { text.remove_prefix(1); }
    while (!text.empty() && blank(text.back())) { text.remove_suffix(1); }
    return text;
}

/// 限制消息中引用的记录片段长度，避免超长记录淹没终端。
std::string excerpt(std::string_view text) {
    constexpr std::size_t limit = 60;
    auto result = printable_text(text.substr(0, limit));
    if (text.size() > limit) { result += "..."; }
    return result;
}

/// 解析不带前导零填充要求的十进制数，超过三位或上限即无效。
bool number_within(std::string_view text, unsigned maximum) noexcept {
    if (text.empty() || text.size() > 3) { return false; }
    unsigned value = 0;
    for (const char digit : text) {
        if (digit < '0' || digit > '9') { return false; }
        value = value * 10 + static_cast<unsigned>(digit - '0');
    }
    return value <= maximum;
}

struct Tag {
    std::string name;
    std::string value;
};

struct TagList {
    std::vector<Tag> tags;
    bool malformed{};
};

/// 按 DKIM 的 tag=value; 语法拆分，标签名区分大小写，重复标签视为格式错误。
TagList parse_tags(std::string_view record) {
    TagList result;
    std::size_t start = 0;
    for (;;) {
        const auto end = std::min(record.find(';', start), record.size());
        const auto item = trim(record.substr(start, end - start));
        if (!item.empty()) {
            const auto equals = item.find('=');
            const auto name = equals == std::string_view::npos ? std::string_view{} : trim(item.substr(0, equals));
            if (name.empty()) {
                result.malformed = true;
            } else {
                if (std::ranges::any_of(result.tags, [&](const Tag& tag) { return tag.name == name; })) {
                    result.malformed = true;
                }
                result.tags.push_back({std::string{name}, std::string{trim(item.substr(equals + 1))}});
            }
        }
        if (end == record.size()) { break; }
        start = end + 1;
    }
    return result;
}

const std::string* tag_value(const TagList& list, std::string_view name) {
    for (const auto& tag : list.tags) {
        if (tag.name == name) { return &tag.value; }
    }
    return nullptr;
}

bool first_tag_is(const TagList& list, std::string_view name, std::string_view value) {
    return !list.tags.empty() && list.tags.front().name == name && list.tags.front().value == value;
}

/// 拆分逗号分隔的报告地址并去除两端空白，忽略空项。
std::vector<std::string_view> split_list(std::string_view text, char separator) {
    std::vector<std::string_view> items;
    std::size_t start = 0;
    for (;;) {
        const auto end = std::min(text.find(separator, start), text.size());
        const auto item = trim(text.substr(start, end - start));
        if (!item.empty()) { items.push_back(item); }
        if (end == text.size()) { break; }
        start = end + 1;
    }
    return items;
}

bool has_scheme(std::string_view uri, std::string_view scheme) noexcept {
    return uri.size() > scheme.size() && equals_ignoring_case(uri.substr(0, scheme.size()), scheme);
}

bool valid_modifier_name(std::string_view name) noexcept {
    if (name.empty() || !((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z'))) {
        return false;
    }
    return std::ranges::all_of(name, [](char value) {
        return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
               (value >= '0' && value <= '9') || value == '-' || value == '_' || value == '.';
    });
}

/// 校验 a 和 mx 机制的 [/ip4前缀][//ip6前缀] 部分。
bool valid_dual_cidr(std::string_view text) noexcept {
    if (text.empty()) { return true; }
    if (!text.starts_with('/')) { return false; }
    text.remove_prefix(1);
    if (text.starts_with('/')) { return number_within(text.substr(1), 128); }
    const auto split = text.find("//");
    if (split == std::string_view::npos) { return number_within(text, 32); }
    return number_within(text.substr(0, split), 32) && number_within(text.substr(split + 2), 128);
}

/// 校验 ip4 和 ip6 机制的 :地址[/前缀]。
bool valid_network(std::string_view argument, bool ipv6) {
    if (!argument.starts_with(':')) { return false; }
    argument.remove_prefix(1);
    const auto slash = argument.find('/');
    const auto address = net::parse_ip_address(argument.substr(0, slash));
    if (!address || std::holds_alternative<net::Ipv6Address>(*address) != ipv6) { return false; }
    return slash == std::string_view::npos ||
           number_within(argument.substr(slash + 1), ipv6 ? 128U : 32U);
}

bool valid_base64(std::string_view text) noexcept {
    if (text.empty() || text.size() % 4 != 0) { return false; }
    std::size_t padding = 0;
    for (const char value : text) {
        if (value == '=') { ++padding; continue; }
        if (padding != 0) { return false; }
        const bool allowed = (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') ||
                             (value >= '0' && value <= '9') || value == '+' || value == '/';
        if (!allowed) { return false; }
    }
    return padding <= 2;
}

void add(std::vector<MailFinding>& findings, MailSeverity severity, std::string code, std::string message) {
    findings.push_back({severity, std::move(code), std::move(message)});
}

} // 匿名命名空间

std::string printable_text(std::string_view text) {
    std::string result;
    result.reserve(text.size());
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte == '\\') { result += "\\\\"; }
        else if (byte >= 0x20 && byte <= 0x7e) { result.push_back(character); }
        else { result += std::format("\\{:03}", byte); }
    }
    return result;
}

bool is_spf_record(std::string_view text) {
    constexpr std::string_view version = "v=spf1";
    return text.size() >= version.size() && equals_ignoring_case(text.substr(0, version.size()), version) &&
           (text.size() == version.size() || text[version.size()] == ' ');
}

SpfAnalysis analyze_spf(std::string_view record) {
    SpfAnalysis result;
    std::vector<std::string> invalid;
    std::optional<std::string> redirect;
    std::size_t redirects = 0, explanations = 0, after_all = 0;
    bool has_all = false, uses_ptr = false, uses_macro = false;
    char all_qualifier = '+';

    for (const auto term : split_list(record.substr(std::min<std::size_t>(record.size(), 6)), ' ')) {
        const auto separator = term.find_first_of(":/=");
        if (separator != std::string_view::npos && term[separator] == '=' &&
            valid_modifier_name(term.substr(0, separator))) {
            // 修饰符与位置无关，all 之后出现的 redirect 同样需要记录。
            const auto name = lower(term.substr(0, separator));
            const auto value = term.substr(separator + 1);
            if (name == "redirect") {
                ++redirects;
                redirect = std::string{value};
                if (value.empty()) { invalid.emplace_back(term); }
            } else if (name == "exp") {
                ++explanations;
                if (value.empty()) { invalid.emplace_back(term); }
            }
            continue;
        }
        if (has_all) { ++after_all; continue; }

        auto body = term;
        char qualifier = '+';
        if (body.front() == '+' || body.front() == '-' || body.front() == '~' || body.front() == '?') {
            qualifier = body.front();
            body.remove_prefix(1);
        }
        const auto split = body.find_first_of(":/");
        const auto mechanism = lower(body.substr(0, split));
        const auto argument = split == std::string_view::npos ? std::string_view{} : body.substr(split);
        // a、mx、include、exists、ptr 的域名部分到首个斜线为止。
        const auto domain_end = argument.find('/');
        const auto domain = argument.starts_with(':') ? argument.substr(1, domain_end == std::string_view::npos
            ? std::string_view::npos : domain_end - 1) : std::string_view{};
        const auto cidr = domain_end == std::string_view::npos ? std::string_view{} : argument.substr(domain_end);
        const bool domain_given = argument.starts_with(':');
        const bool domain_valid = !domain_given || !domain.empty();
        const bool macro = domain.find('%') != std::string_view::npos;

        if (mechanism == "all") {
            if (!argument.empty()) { invalid.emplace_back(term); continue; }
            has_all = true;
            all_qualifier = qualifier;
        } else if (mechanism == "include" || mechanism == "exists") {
            if (!domain_given || domain.empty() || !cidr.empty()) { invalid.emplace_back(term); continue; }
            ++result.lookup_terms;
            uses_macro = uses_macro || macro;
            if (mechanism == "include" && !macro) { result.includes.emplace_back(domain); }
        } else if (mechanism == "a" || mechanism == "mx") {
            if (!domain_valid || !valid_dual_cidr(cidr)) { invalid.emplace_back(term); continue; }
            ++result.lookup_terms;
            uses_macro = uses_macro || macro;
        } else if (mechanism == "ptr") {
            if (!domain_valid || !cidr.empty()) { invalid.emplace_back(term); continue; }
            ++result.lookup_terms;
            uses_ptr = true;
            uses_macro = uses_macro || macro;
        } else if (mechanism == "ip4" || mechanism == "ip6") {
            if (!valid_network(argument, mechanism == "ip6")) { invalid.emplace_back(term); }
        } else {
            invalid.emplace_back(term);
        }
    }

    if (!invalid.empty()) {
        result.syntax_error = true;
        std::string listed;
        for (std::size_t index = 0; index < invalid.size() && index < 3; ++index) {
            listed += (index == 0 ? "" : "、") + excerpt(invalid[index]);
        }
        add(result.findings, MailSeverity::Error, "spf.syntax",
            std::format("有 {} 项无法识别或格式错误：{}；接收方按 permerror 处理", invalid.size(), listed));
    }
    if (redirects > 1 || explanations > 1) {
        result.syntax_error = true;
        add(result.findings, MailSeverity::Error, "spf.duplicate_modifier",
            "redirect 或 exp 修饰符重复出现，接收方按 permerror 处理（RFC 7208 第 6 节）");
    }
    if (has_all) {
        switch (all_qualifier) {
        case '+':
            add(result.findings, MailSeverity::Error, "spf.all_pass", "+all 允许任何主机以该域名发信");
            break;
        case '?':
            add(result.findings, MailSeverity::Warning, "spf.all_neutral", "?all 对未列出的主机不作判断");
            break;
        case '~':
            add(result.findings, MailSeverity::Pass, "spf.all_softfail", "~all：未列出的主机判为软失败");
            break;
        default:
            add(result.findings, MailSeverity::Pass, "spf.all_fail", "-all：未列出的主机判为失败");
            break;
        }
        if (after_all != 0) {
            add(result.findings, MailSeverity::Info, "spf.terms_after_all",
                std::format("all 之后的 {} 项机制不会被求值", after_all));
        }
        if (redirect) {
            add(result.findings, MailSeverity::Info, "spf.redirect_ignored", "存在 all 机制时 redirect 不会生效");
        }
    } else if (redirect && !redirect->empty()) {
        ++result.lookup_terms;
        if (redirect->find('%') != std::string::npos) { uses_macro = true; }
        else { result.redirect = std::move(redirect); }
    } else {
        add(result.findings, MailSeverity::Warning, "spf.no_all",
            "没有 all 机制也没有 redirect，未匹配的主机结果为 neutral");
    }
    if (uses_ptr) {
        add(result.findings, MailSeverity::Warning, "spf.ptr", "使用了 ptr 机制，RFC 7208 第 5.5 节不建议使用");
    }
    if (uses_macro) {
        add(result.findings, MailSeverity::Info, "spf.macro", "记录含宏，带宏的目标未展开检查");
    }
    return result;
}

bool is_dmarc_record(std::string_view text) {
    return first_tag_is(parse_tags(text), "v", "DMARC1");
}

std::vector<MailFinding> analyze_dmarc(std::string_view record) {
    std::vector<MailFinding> findings;
    const auto tags = parse_tags(record);
    if (tags.malformed) {
        add(findings, MailSeverity::Error, "dmarc.syntax", "记录含缺少等号或重复的标签");
    }
    const auto valid_policy = [](std::string_view value) {
        return value == "none" || value == "quarantine" || value == "reject";
    };
    const auto* policy = tag_value(tags, "p");
    if (!policy) {
        add(findings, MailSeverity::Error, "dmarc.policy_missing", "缺少必需的 p 标签");
    } else if (!valid_policy(lower(*policy))) {
        add(findings, MailSeverity::Error, "dmarc.policy_invalid",
            std::format("p={} 不是 none、quarantine 或 reject", excerpt(*policy)));
    } else if (lower(*policy) == "none") {
        add(findings, MailSeverity::Info, "dmarc.policy_none", "p=none：仅监控，未通过验证的邮件不会被隔离或拒收");
    } else {
        add(findings, MailSeverity::Pass, "dmarc.policy_enforced", std::format("p={}", lower(*policy)));
    }
    if (const auto* subdomain = tag_value(tags, "sp")) {
        if (!valid_policy(lower(*subdomain))) {
            add(findings, MailSeverity::Error, "dmarc.subdomain_policy_invalid",
                std::format("sp={} 不是 none、quarantine 或 reject", excerpt(*subdomain)));
        } else if (lower(*subdomain) == "none" && policy && valid_policy(lower(*policy)) && lower(*policy) != "none") {
            add(findings, MailSeverity::Warning, "dmarc.subdomain_policy_none", "sp=none：子域名不受主域策略保护");
        }
    }
    for (const std::string_view name : {"adkim", "aspf"}) {
        if (const auto* value = tag_value(tags, name); value && lower(*value) != "r" && lower(*value) != "s") {
            add(findings, MailSeverity::Error, "dmarc.alignment_invalid",
                std::format("{}={} 只能为 r 或 s", name, excerpt(*value)));
        }
    }
    if (const auto* percent = tag_value(tags, "pct")) {
        if (!number_within(*percent, 100)) {
            add(findings, MailSeverity::Error, "dmarc.pct_invalid", std::format("pct={} 不在 0 到 100 之间", excerpt(*percent)));
        } else if (*percent != "100") {
            add(findings, MailSeverity::Info, "dmarc.pct_partial", std::format("pct={}：策略只应用于部分邮件", *percent));
        }
    }
    const auto* aggregate = tag_value(tags, "rua");
    if (!aggregate || split_list(*aggregate, ',').empty()) {
        add(findings, MailSeverity::Info, "dmarc.no_rua", "未设置 rua，不会收到聚合报告");
    }
    for (const std::string_view name : {"rua", "ruf"}) {
        const auto* value = tag_value(tags, name);
        if (!value) { continue; }
        for (const auto uri : split_list(*value, ',')) {
            if (!has_scheme(uri, "mailto:")) {
                add(findings, MailSeverity::Warning, "dmarc.report_uri",
                    std::format("{} 中的 {} 不是 mailto 地址", name, excerpt(uri)));
            }
        }
    }
    return findings;
}

bool is_dkim_record(std::string_view text) {
    const auto tags = parse_tags(text);
    return tag_value(tags, "p") != nullptr || first_tag_is(tags, "v", "DKIM1");
}

std::vector<MailFinding> analyze_dkim(std::string_view record) {
    std::vector<MailFinding> findings;
    const auto tags = parse_tags(record);
    if (tags.malformed) {
        add(findings, MailSeverity::Error, "dkim.syntax", "记录含缺少等号或重复的标签");
    }
    if (const auto* version = tag_value(tags, "v"); version && !first_tag_is(tags, "v", "DKIM1")) {
        add(findings, MailSeverity::Error, "dkim.version", "v 标签必须位于首位且值为 DKIM1");
    }
    std::string key_type = "rsa";
    if (const auto* type = tag_value(tags, "k")) {
        key_type = lower(*type);
        if (key_type != "rsa" && key_type != "ed25519") {
            add(findings, MailSeverity::Warning, "dkim.key_type", std::format("k={} 不是 rsa 或 ed25519", excerpt(*type)));
        }
    }
    const auto* key = tag_value(tags, "p");
    if (!key) {
        add(findings, MailSeverity::Error, "dkim.key_missing", "缺少必需的 p 标签");
    } else {
        std::string encoded;
        for (const char value : *key) {
            if (value != ' ' && value != '\t') { encoded.push_back(value); }
        }
        if (encoded.empty()) {
            add(findings, MailSeverity::Warning, "dkim.revoked", "p 为空：该密钥已吊销");
        } else if (!valid_base64(encoded)) {
            add(findings, MailSeverity::Error, "dkim.key_invalid", "p 不是有效的 Base64 编码");
        } else {
            add(findings, MailSeverity::Pass, "dkim.key_present",
                std::format("公钥已发布（{}，Base64 长度 {}）", printable_text(key_type), encoded.size()));
        }
    }
    if (const auto* flags = tag_value(tags, "t")) {
        const auto items = split_list(*flags, ':');
        if (std::ranges::find(items, std::string_view{"y"}) != items.end()) {
            add(findings, MailSeverity::Info, "dkim.testing", "t=y：域名声明 DKIM 仍在测试");
        }
    }
    return findings;
}

bool is_mta_sts_record(std::string_view text) {
    return first_tag_is(parse_tags(text), "v", "STSv1");
}

std::vector<MailFinding> analyze_mta_sts(std::string_view record) {
    std::vector<MailFinding> findings;
    const auto tags = parse_tags(record);
    const auto* id = tag_value(tags, "id");
    const bool valid = id && !id->empty() && id->size() <= 32 && std::ranges::all_of(*id, [](char value) {
        return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') || (value >= '0' && value <= '9');
    });
    if (tags.malformed || !valid) {
        add(findings, MailSeverity::Error, "mta_sts.id_invalid", "id 必须为 1 到 32 位字母或数字");
    } else {
        add(findings, MailSeverity::Info, "mta_sts.published",
            std::format("已发布（id={}）；策略文件未抓取，模式和 MX 匹配未验证", *id));
    }
    return findings;
}

bool is_tls_rpt_record(std::string_view text) {
    return first_tag_is(parse_tags(text), "v", "TLSRPTv1");
}

std::vector<MailFinding> analyze_tls_rpt(std::string_view record) {
    std::vector<MailFinding> findings;
    const auto tags = parse_tags(record);
    const auto* reports = tag_value(tags, "rua");
    const auto uris = reports ? split_list(*reports, ',') : std::vector<std::string_view>{};
    if (uris.empty()) {
        add(findings, MailSeverity::Error, "tls_rpt.rua_missing", "缺少必需的 rua 报告地址");
        return findings;
    }
    bool valid = true;
    for (const auto uri : uris) {
        if (!has_scheme(uri, "mailto:") && !has_scheme(uri, "https:")) {
            valid = false;
            add(findings, MailSeverity::Warning, "tls_rpt.report_uri",
                std::format("rua 中的 {} 不是 mailto 或 https 地址", excerpt(uri)));
        }
    }
    if (valid) { add(findings, MailSeverity::Pass, "tls_rpt.published", "已发布 TLS 报告地址"); }
    return findings;
}

} // 命名空间 dnslab::app
