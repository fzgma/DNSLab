#include "app/mail.hpp"

#include "dns/name_codec.hpp"
#include "net/endpoint.hpp"

#include <algorithm>
#include <array>
#include <deque>
#include <format>
#include <initializer_list>
#include <iterator>
#include <optional>
#include <string_view>
#include <variant>

namespace dnslab::app {
namespace {

constexpr std::size_t max_mx_hosts = 8;
constexpr std::size_t spf_lookup_limit = 10;
constexpr std::size_t spf_depth_limit = 10;
constexpr std::size_t max_failures = 3;
constexpr std::array<std::string_view, 9> guessed_selectors{
    "default", "google", "selector1", "selector2", "k1", "s1", "s2", "dkim", "mail"};

enum class Status { Records, Empty, NxDomain, Rcode, Failed, Skipped };

struct Answer {
    Status status{Status::Skipped};
    std::optional<std::size_t> index{};
    std::uint8_t rcode{};
    const dns::DnsMessage* response{};
    bool udp{};

    [[nodiscard]] std::vector<std::size_t> evidence() const {
        return index ? std::vector<std::size_t>{*index} : std::vector<std::size_t>{};
    }
    /// 服务器明确表示没有该类型记录。
    [[nodiscard]] bool absent() const noexcept {
        return status == Status::Empty || status == Status::NxDomain;
    }
};

std::string rcode_name(std::uint8_t rcode) {
    switch (rcode) {
    case 1: return "FORMERR";
    case 2: return "SERVFAIL";
    case 3: return "NXDOMAIN";
    case 4: return "NOTIMP";
    case 5: return "REFUSED";
    default: return std::format("RCODE {}", rcode);
    }
}

class Session {
public:
    Session(const MailResolver& resolve, MailResult& result) : resolve_(resolve), result_(result) {
        // Answer 持有指向已保存响应的指针，预留容量后不再重新分配。
        result_.lookups.reserve(mail_lookup_limit);
    }

    Answer ask(std::string_view purpose, const dns::DnsName& name, std::uint16_t type, bool over_tcp = false) {
        if (result_.lookups.size() >= mail_lookup_limit || failures_ >= max_failures) { return {}; }
        dns::DnsQuestion question{name, type, 1};
        auto outcome = resolve_(question, over_tcp);
        result_.lookups.push_back({std::string{purpose}, std::move(question), std::move(outcome)});
        const auto index = result_.lookups.size() - 1;
        const auto& stored = result_.lookups.back().outcome;
        if (!stored) {
            ++failures_;
            return {Status::Failed, index};
        }
        const auto& response = std::visit(
            [](const auto& value) -> const dns::DnsMessage& { return value.response; }, *stored);
        const bool udp = std::visit(
            [](const auto& value) { return value.transport == QueryTransport::Udp; }, *stored);
        const auto rcode = response.header.rcode();
        if (rcode == 3) { return {Status::NxDomain, index, rcode, &response, udp}; }
        if (rcode != 0) { return {Status::Rcode, index, rcode, &response, udp}; }
        const bool found = std::ranges::any_of(response.answers,
            [&](const dns::ResourceRecord& record) { return record.type == type; });
        return {found ? Status::Records : Status::Empty, index, rcode, &response, udp};
    }

private:
    const MailResolver& resolve_;
    MailResult& result_;
    std::size_t failures_{};
};

void add(MailSection& section, MailSeverity severity, std::string code, std::string message,
         std::vector<std::size_t> lookups = {}) {
    section.findings.push_back({severity, std::move(code), std::move(message), std::move(lookups)});
}

/// 将规则层的发现并入分区，补上证据下标和可选的消息前缀。
void merge(MailSection& section, std::vector<MailFinding> findings, const std::vector<std::size_t>& lookups,
           std::string_view prefix = {}) {
    for (auto& finding : findings) {
        finding.lookups = lookups;
        if (!prefix.empty()) { finding.message = std::string{prefix} + finding.message; }
        section.findings.push_back(std::move(finding));
    }
}

/// 查询未得到可用响应时记录原因并返回 true。
bool unusable(MailSection& section, const Answer& answer, std::string_view subject) {
    switch (answer.status) {
    case Status::Failed:
        add(section, MailSeverity::Error, section.id + ".query_failed",
            std::format("{} 查询失败，未得到有效响应", subject), answer.evidence());
        return true;
    case Status::Rcode:
        add(section, MailSeverity::Error, section.id + ".rcode",
            std::format("{} 查询返回 {}", subject, rcode_name(answer.rcode)), answer.evidence());
        return true;
    case Status::Skipped:
        add(section, MailSeverity::Info, section.id + ".skipped",
            std::format("已达到查询上限或连续失败，未检查 {}", subject));
        return true;
    default:
        return false;
    }
}

/// 取出全部 TXT 答案，同一条记录的分段按顺序直接拼接。
std::vector<std::string> txt_records(const Answer& answer) {
    std::vector<std::string> texts;
    if (answer.status != Status::Records) { return texts; }
    for (const auto& record : answer.response->answers) {
        if (const auto* text = std::get_if<dns::TxtData>(&record.rdata); text && record.type == 16) {
            std::string joined;
            for (const auto& part : text->strings) { joined += part; }
            texts.push_back(std::move(joined));
        }
    }
    return texts;
}

template <typename Predicate>
std::vector<std::string> matching(std::vector<std::string> texts, Predicate accept) {
    std::erase_if(texts, [&](const std::string& text) { return !accept(text); });
    return texts;
}

std::vector<std::string> addresses(const Answer& answer) {
    std::vector<std::string> result;
    if (!answer.response) { return result; }
    for (const auto& record : answer.response->answers) {
        if (const auto* v4 = std::get_if<dns::AData>(&record.rdata)) {
            result.push_back(std::format("{}.{}.{}.{}", std::to_integer<unsigned>(v4->address[0]),
                std::to_integer<unsigned>(v4->address[1]), std::to_integer<unsigned>(v4->address[2]),
                std::to_integer<unsigned>(v4->address[3])));
        } else if (const auto* v6 = std::get_if<dns::AaaaData>(&record.rdata)) {
            const auto endpoint = net::format_endpoint(net::Endpoint{net::IpAddress{v6->address}, 53});
            result.push_back(endpoint.substr(1, endpoint.find(']') - 1));
        }
    }
    return result;
}

bool is_alias(const Answer& answer, const dns::DnsName& name) {
    return answer.response && std::ranges::any_of(answer.response->answers,
        [&](const dns::ResourceRecord& record) {
            return record.type == 5 && dns::names_equal_case_insensitive(record.owner, name);
        });
}

dns::DnsName prefixed(std::initializer_list<std::string_view> labels, const dns::DnsName& domain) {
    dns::DnsName name;
    for (const auto label : labels) { name.labels.emplace_back(label); }
    name.labels.insert(name.labels.end(), domain.labels.begin(), domain.labels.end());
    return name;
}

/// 不带尾点的名称，用于消息中引用主机和选择器。
std::string plain_name(const dns::DnsName& name) {
    auto text = dns::format_name(name);
    if (text.size() > 1) { text.pop_back(); }
    return text;
}

std::string joined(const std::vector<std::string>& items) {
    std::string result;
    for (std::size_t index = 0; index < items.size(); ++index) {
        result += (index == 0 ? "" : ", ") + items[index];
    }
    return result;
}

void append(std::vector<std::size_t>& target, const Answer& answer) {
    if (answer.index) { target.push_back(*answer.index); }
}

MailSection check_mx(Session& session, const dns::DnsName& domain, bool& reachable) {
    MailSection section{"mx", {}, {}};
    const auto answer = session.ask("mx", domain, 15);
    if (answer.status == Status::NxDomain) {
        reachable = false;
        add(section, MailSeverity::Error, "mx.nxdomain", "域名不存在（NXDOMAIN），已跳过其余检查", answer.evidence());
        return section;
    }
    if (answer.status == Status::Failed) {
        reachable = false;
        add(section, MailSeverity::Error, "mx.query_failed", "MX 查询失败，未得到有效响应，已跳过其余检查", answer.evidence());
        return section;
    }
    if (unusable(section, answer, "MX")) { return section; }

    struct Host {
        std::uint16_t preference;
        dns::DnsName name;
    };
    std::vector<Host> hosts;
    bool null_mx = false;
    for (const auto& record : answer.response->answers) {
        const auto* mx = std::get_if<dns::MxData>(&record.rdata);
        if (!mx || record.type != 15) { continue; }
        if (mx->exchange.labels.empty()) { null_mx = true; continue; }
        if (std::ranges::none_of(hosts, [&](const Host& host) {
                return dns::names_equal_case_insensitive(host.name, mx->exchange); })) {
            hosts.push_back({mx->preference, mx->exchange});
        }
    }
    std::ranges::stable_sort(hosts, {}, &Host::preference);

    if (null_mx) {
        section.records.emplace_back("0 .");
        if (hosts.empty()) {
            add(section, MailSeverity::Info, "mx.null", "空 MX（0 .）：域名声明不接收邮件（RFC 7505）", answer.evidence());
            return section;
        }
        add(section, MailSeverity::Error, "mx.null_mixed", "空 MX 与其他 MX 记录并存，违反 RFC 7505", answer.evidence());
    }
    if (hosts.empty()) {
        add(section, MailSeverity::Info, "mx.implicit",
            "未发布 MX 记录，发信方会改用域名自身的 A/AAAA 地址（RFC 5321 第 5.1 节）", answer.evidence());
        const auto v4 = session.ask("domain_address", domain, 1);
        const auto v6 = session.ask("domain_address", domain, 28);
        auto found = addresses(v4);
        std::ranges::move(addresses(v6), std::back_inserter(found));
        std::vector<std::size_t> evidence;
        append(evidence, v4);
        append(evidence, v6);
        if (!found.empty()) {
            section.records.push_back(std::format("{} -> {}", dns::format_name(domain), joined(found)));
        } else if (v4.absent() && v6.absent()) {
            add(section, MailSeverity::Warning, "mx.no_address", "域名没有 MX 记录，也没有 A/AAAA 地址，无法接收邮件", std::move(evidence));
        } else {
            add(section, MailSeverity::Warning, "mx.address_unknown", "域名自身的地址查询未完成", std::move(evidence));
        }
        return section;
    }

    const auto checked = std::min(hosts.size(), max_mx_hosts);
    std::size_t resolvable = 0;
    for (std::size_t index = 0; index < checked; ++index) {
        const auto& host = hosts[index];
        const auto v4 = session.ask("mx_address", host.name, 1);
        const auto v6 = session.ask("mx_address", host.name, 28);
        std::vector<std::size_t> evidence;
        append(evidence, v4);
        append(evidence, v6);
        auto found = addresses(v4);
        std::ranges::move(addresses(v6), std::back_inserter(found));
        section.records.push_back(found.empty()
            ? std::format("{} {}", host.preference, dns::format_name(host.name))
            : std::format("{} {} -> {}", host.preference, dns::format_name(host.name), joined(found)));
        if (is_alias(v4, host.name) || is_alias(v6, host.name)) {
            add(section, MailSeverity::Warning, "mx.cname",
                std::format("MX 主机 {} 是别名（CNAME），RFC 2181 第 10.3 节不允许", plain_name(host.name)), evidence);
        }
        if (!found.empty()) {
            ++resolvable;
        } else if (v4.absent() && v6.absent()) {
            add(section, MailSeverity::Error, "mx.unresolvable",
                std::format("MX 主机 {} 没有 A/AAAA 地址", plain_name(host.name)), std::move(evidence));
        } else {
            add(section, MailSeverity::Warning, "mx.address_unknown",
                std::format("MX 主机 {} 的地址查询未完成", plain_name(host.name)), std::move(evidence));
        }
    }
    if (hosts.size() > checked) {
        add(section, MailSeverity::Info, "mx.truncated",
            std::format("共 {} 个 MX 主机，只检查了优先级最高的 {} 个", hosts.size(), checked), answer.evidence());
    }
    if (resolvable == checked) {
        add(section, MailSeverity::Pass, "mx.resolvable", std::format("{} 个 MX 主机均有地址记录", checked), answer.evidence());
    }
    return section;
}

/// 沿 include 和 redirect 展开 SPF，累计会触发 DNS 查询的项数。
class SpfExpansion {
public:
    SpfExpansion(Session& session, MailSection& section, const dns::DnsName& domain, std::size_t initial)
        : session_(session), section_(section), total_(initial) {
        path_.push_back(domain);
    }

    void expand(const SpfAnalysis& analysis) {
        auto targets = analysis.includes;
        if (analysis.redirect) { targets.push_back(*analysis.redirect); }
        for (const auto& target : targets) {
            if (total_ > spf_lookup_limit || path_.size() > spf_depth_limit) { complete_ = false; return; }
            const auto name = dns::parse_ascii_name(target, true);
            if (!name) {
                add(section_, MailSeverity::Error, "spf.target_invalid",
                    std::format("include 或 redirect 的目标 {} 不是有效域名", printable_text(target)));
                continue;
            }
            if (contains(path_, *name)) {
                add(section_, MailSeverity::Error, "spf.loop",
                    std::format("{} 形成循环引用，求值无法结束", plain_name(*name)));
                continue;
            }
            const auto* nested = resolve(*name);
            if (stopped_) { return; }
            if (!nested) { continue; }
            // 同一目标被多处引用时每次都会重新求值，查询项数重复累计。
            total_ += nested->lookup_terms;
            path_.push_back(*name);
            expand(*nested);
            path_.pop_back();
        }
    }

    [[nodiscard]] std::size_t total() const noexcept { return total_; }
    [[nodiscard]] bool complete() const noexcept { return complete_; }

private:
    struct Target {
        dns::DnsName name;
        std::optional<SpfAnalysis> analysis;
    };

    static bool contains(const std::vector<dns::DnsName>& names, const dns::DnsName& name) {
        return std::ranges::any_of(names, [&](const dns::DnsName& seen) {
            return dns::names_equal_case_insensitive(seen, name); });
    }

    /// 每个目标只查询一次；没有可用记录的目标同样缓存，避免重复报告。
    const SpfAnalysis* resolve(const dns::DnsName& name) {
        for (const auto& target : targets_) {
            if (dns::names_equal_case_insensitive(target.name, name)) {
                return target.analysis ? &*target.analysis : nullptr;
            }
        }
        const auto answer = session_.ask("spf_include", name, 16);
        if (answer.status == Status::Skipped) {
            complete_ = false;
            stopped_ = true;
            return nullptr;
        }
        auto& target = targets_.emplace_back(Target{name, std::nullopt});
        if (answer.status == Status::Failed || answer.status == Status::Rcode) {
            complete_ = false;
            add(section_, MailSeverity::Warning, "spf.target_unknown",
                std::format("{} 的 SPF 查询未完成", plain_name(name)), answer.evidence());
            return nullptr;
        }
        const auto records = matching(txt_records(answer), is_spf_record);
        if (records.size() != 1) {
            add(section_, MailSeverity::Error, "spf.target_missing",
                std::format("{} 有 {} 条 SPF 记录，引用它的求值结果为 permerror", plain_name(name), records.size()),
                answer.evidence());
            return nullptr;
        }
        target.analysis = analyze_spf(records.front());
        if (target.analysis->syntax_error) {
            add(section_, MailSeverity::Error, "spf.target_syntax",
                std::format("{} 的 SPF 记录有语法错误", plain_name(name)), answer.evidence());
        }
        return &*target.analysis;
    }

    Session& session_;
    MailSection& section_;
    std::vector<dns::DnsName> path_;
    // deque 追加元素不会使已返回的指针失效。
    std::deque<Target> targets_;
    std::size_t total_;
    bool complete_{true};
    bool stopped_{};
};

MailSection check_spf(Session& session, const MailRequest& request) {
    const auto& domain = request.domain;
    MailSection section{"spf", {}, {}};
    auto answer = session.ask("spf", domain, 16);
    if (unusable(section, answer, "SPF")) { return section; }
    auto records = matching(txt_records(answer), is_spf_record);
    if (records.empty() && answer.udp) {
        // 域名顶点的 TXT 记录常常很多；UDP 响应里没有 SPF 不足以证明未发布。
        const auto confirmed = request.tcp_confirmation ? session.ask("spf", domain, 16, true) : Answer{};
        if (confirmed.status != Status::Records && confirmed.status != Status::Empty) {
            auto evidence = answer.evidence();
            append(evidence, confirmed);
            add(section, MailSeverity::Warning, "spf.unconfirmed",
                "UDP 响应中没有 SPF 记录，但未能通过 TCP 复查；部分解析器会裁剪过长的 TXT 响应且不置 TC，"
                "建议改用 DoH 或 DoT 解析器重试", std::move(evidence));
            return section;
        }
        answer = confirmed;
        records = matching(txt_records(answer), is_spf_record);
    }
    if (records.empty()) {
        add(section, MailSeverity::Warning, "spf.missing", "未发布 SPF 记录", answer.evidence());
        return section;
    }
    for (const auto& record : records) { section.records.push_back(printable_text(record)); }
    if (records.size() > 1) {
        add(section, MailSeverity::Error, "spf.multiple",
            std::format("发布了 {} 条 SPF 记录，接收方按 permerror 处理（RFC 7208 第 4.5 节）", records.size()),
            answer.evidence());
        return section;
    }
    auto analysis = analyze_spf(records.front());
    SpfExpansion expansion{session, section, domain, analysis.lookup_terms};
    merge(section, std::move(analysis.findings), answer.evidence());
    expansion.expand(analysis);
    if (expansion.total() > spf_lookup_limit) {
        add(section, MailSeverity::Error, "spf.lookup_limit",
            std::format("求值{}需要 {} 次 DNS 查询，超过 10 次上限（RFC 7208 第 4.6.4 节）",
                        expansion.complete() ? "最多" : "至少", expansion.total()), answer.evidence());
    } else if (expansion.complete()) {
        add(section, MailSeverity::Pass, "spf.lookup_count",
            std::format("求值最多需要 {} 次 DNS 查询，未超过 10 次上限", expansion.total()), answer.evidence());
    } else {
        add(section, MailSeverity::Info, "spf.lookup_incomplete",
            std::format("include 展开未完成，已知需要 {} 次 DNS 查询", expansion.total()), answer.evidence());
    }
    return section;
}

MailSection check_dmarc(Session& session, const dns::DnsName& domain) {
    MailSection section{"dmarc", {}, {}};
    const auto answer = session.ask("dmarc", prefixed({"_dmarc"}, domain), 16);
    if (unusable(section, answer, "DMARC")) { return section; }
    const auto records = matching(txt_records(answer), is_dmarc_record);
    if (records.empty()) {
        add(section, MailSeverity::Warning, "dmarc.missing", "未发布 DMARC 记录", answer.evidence());
        if (domain.labels.size() > 2) {
            add(section, MailSeverity::Info, "dmarc.organizational",
                "若该名称是子域名，接收方会改用组织域的 DMARC 记录；上级域名未检查");
        }
        return section;
    }
    for (const auto& record : records) { section.records.push_back(printable_text(record)); }
    if (records.size() > 1) {
        add(section, MailSeverity::Error, "dmarc.multiple",
            std::format("发布了 {} 条 DMARC 记录，接收方会全部忽略（RFC 7489 第 6.6.3 节）", records.size()),
            answer.evidence());
        return section;
    }
    merge(section, analyze_dmarc(records.front()), answer.evidence());
    return section;
}

MailSection check_dkim(Session& session, const MailRequest& request) {
    MailSection section{"dkim", {}, {}};
    struct Selector {
        dns::DnsName name;
        bool guessed;
    };
    std::vector<Selector> selectors;
    for (const auto& selector : request.selectors) { selectors.push_back({selector, false}); }
    if (request.guess_selectors) {
        for (const auto guess : guessed_selectors) {
            const dns::DnsName name{{std::string{guess}}};
            if (std::ranges::none_of(selectors, [&](const Selector& known) {
                    return dns::names_equal_case_insensitive(known.name, name); })) {
                selectors.push_back({name, true});
            }
        }
    }
    if (selectors.empty()) {
        add(section, MailSeverity::Info, "dkim.not_checked", "未指定选择器且已关闭猜测，未检查 DKIM");
        return section;
    }

    std::size_t found = 0;
    bool skipped = false;
    for (const auto& selector : selectors) {
        auto name = selector.name;
        name.labels.emplace_back("_domainkey");
        name.labels.insert(name.labels.end(), request.domain.labels.begin(), request.domain.labels.end());
        const auto text = plain_name(selector.name);
        const auto answer = session.ask("dkim", name, 16);
        if (selector.guessed) {
            if (answer.status == Status::Skipped) { skipped = true; break; }
            if (answer.status != Status::Records) { continue; }
        } else if (unusable(section, answer, std::format("DKIM 选择器 {}", text))) {
            continue;
        }
        const auto records = matching(txt_records(answer), is_dkim_record);
        if (records.empty()) {
            if (!selector.guessed) {
                add(section, MailSeverity::Error, "dkim.missing",
                    std::format("选择器 {} 没有 DKIM 公钥记录", text), answer.evidence());
            }
            continue;
        }
        ++found;
        for (const auto& record : records) { section.records.push_back(text + ": " + printable_text(record)); }
        if (records.size() > 1) {
            add(section, MailSeverity::Error, "dkim.multiple",
                std::format("选择器 {} 有 {} 条公钥记录，验证结果不确定", text, records.size()), answer.evidence());
            continue;
        }
        merge(section, analyze_dkim(records.front()), answer.evidence(), std::format("选择器 {}：", text));
    }
    if (skipped) {
        add(section, MailSeverity::Info, "dkim.skipped", "已达到查询上限或连续失败，未检查其余 DKIM 选择器");
    } else if (found == 0 && request.guess_selectors) {
        add(section, MailSeverity::Info, "dkim.guess_none",
            "常见选择器均未找到公钥；选择器无法枚举，这不代表未配置 DKIM，可用 --selector 指定");
    }
    return section;
}

MailSection check_mta_sts(Session& session, const dns::DnsName& domain) {
    MailSection section{"mta_sts", {}, {}};
    const auto answer = session.ask("mta_sts", prefixed({"_mta-sts"}, domain), 16);
    if (unusable(section, answer, "MTA-STS")) { return section; }
    const auto records = matching(txt_records(answer), is_mta_sts_record);
    if (records.empty()) {
        add(section, MailSeverity::Info, "mta_sts.missing", "未启用 MTA-STS", answer.evidence());
        return section;
    }
    for (const auto& record : records) { section.records.push_back(printable_text(record)); }
    if (records.size() > 1) {
        add(section, MailSeverity::Error, "mta_sts.multiple",
            std::format("发布了 {} 条 MTA-STS 记录，发信方会视为未启用（RFC 8461 第 3.1 节）", records.size()),
            answer.evidence());
        return section;
    }
    merge(section, analyze_mta_sts(records.front()), answer.evidence());
    return section;
}

MailSection check_tls_rpt(Session& session, const dns::DnsName& domain) {
    MailSection section{"tls_rpt", {}, {}};
    const auto answer = session.ask("tls_rpt", prefixed({"_smtp", "_tls"}, domain), 16);
    if (unusable(section, answer, "TLS-RPT")) { return section; }
    const auto records = matching(txt_records(answer), is_tls_rpt_record);
    if (records.empty()) {
        add(section, MailSeverity::Info, "tls_rpt.missing", "未启用 TLS 报告（TLS-RPT）", answer.evidence());
        return section;
    }
    for (const auto& record : records) { section.records.push_back(printable_text(record)); }
    if (records.size() > 1) {
        add(section, MailSeverity::Error, "tls_rpt.multiple",
            std::format("发布了 {} 条 TLS-RPT 记录，发信方会视为未启用（RFC 8460 第 3 节）", records.size()),
            answer.evidence());
        return section;
    }
    merge(section, analyze_tls_rpt(records.front()), answer.evidence());
    return section;
}

} // 匿名命名空间

MailResult check_mail(const MailRequest& request, const MailResolver& resolve) {
    const auto started_at = std::chrono::steady_clock::now();
    MailResult result;
    Session session{resolve, result};
    bool reachable = true;
    result.sections.push_back(check_mx(session, request.domain, reachable));
    if (reachable) {
        result.sections.push_back(check_spf(session, request));
        result.sections.push_back(check_dmarc(session, request.domain));
        result.sections.push_back(check_dkim(session, request));
        result.sections.push_back(check_mta_sts(session, request.domain));
        result.sections.push_back(check_tls_rpt(session, request.domain));
    }
    result.elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - started_at);
    return result;
}

} // 命名空间 dnslab::app
