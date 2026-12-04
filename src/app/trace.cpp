#include "net/cancellation.hpp"
#include "app/trace.hpp"
#include "dns/query_type.hpp"

#include "dns/name_codec.hpp"
#include "dns/wire_codec.hpp"

#include <algorithm>
#include <array>
#include <set>
#include <utility>

namespace dnslab::app {
namespace {

struct Resolution {
    std::string status;
    dns::DnsName name;
    std::optional<std::size_t> step{};

    /// 只有权威答案和权威否定响应表示本次解析完整结束。
    [[nodiscard]] bool complete() const {
        return status == "answer" || status == "nxdomain" || status == "nodata";
    }
};

/// 将任意字节标签名称转为无歧义、忽略 ASCII 大小写的循环检测键。
std::string question_key(const dns::DnsQuestion& question) {
    auto name = question.name;
    for (auto& label : name.labels) {
        for (auto& value : label) {
            if (value >= 'A' && value <= 'Z') { value = static_cast<char>(value + ('a' - 'A')); }
        }
    }
    return dns::format_name(name) + "/" + std::to_string(question.type);
}

class TraceEngine {
public:
    /// 固定本次全程预算，准备实际根提示及可替换查询器。
    TraceEngine(TraceOptions options, TraceQuery query)
        : query_(std::move(query)), started_(net::Deadline::Clock::now()),
          deadline_(net::Deadline::after(options.total_timeout, started_)), custom_roots_(!options.roots.empty()) {
        if (options.roots.empty()) { options.roots = root_hints(); }
        result_.options = std::move(options);
    }

    /// 执行完整追踪，将最终状态和全部中间证据交给调用方。
    TraceResult run(const dns::DnsQuestion& question) {
        const auto resolution = resolve(question, 0, {});
        result_.status = stop_.empty() ? resolution.status : stop_;
        result_.final_name = resolution.name;
        result_.final_step = resolution.step;
        result_.elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
            net::Deadline::Clock::now() - started_);
        return std::move(result_);
    }

private:
    TraceQuery query_;
    net::Deadline::TimePoint started_;
    net::Deadline deadline_;
    bool custom_roots_;
    TraceResult result_;
    std::set<std::string> active_;
    std::string stop_;

    /// 有界保存无需额外网络请求的分支、拒绝和循环诊断。
    void event(std::string code, const dns::DnsName& name, std::optional<std::size_t> step) {
        if (result_.events.size() < result_.options.max_queries * 8 + 32) {
            result_.events.push_back({std::move(code), name, step});
        }
    }

    /// 在新请求前检查全程预算和请求数量，限制不因分支或地址依赖而重置。
    bool stopped() {
        net::check_cancellation();
        if (!stop_.empty()) { return true; }
        if (deadline_.expired()) { stop_ = "timeout"; }
        else if (result_.steps.size() >= result_.options.max_queries) { stop_ = "query_limit"; }
        return !stop_.empty();
    }

    /// 从根开始解析一个主问题、NS 地址问题或 CNAME 目标，并检测依赖循环。
    Resolution resolve(const dns::DnsQuestion& question, std::size_t depth, std::optional<std::size_t> parent) {
        if (stopped()) { return {stop_, question.name}; }
        if (depth > result_.options.max_depth) {
            event("depth_limit", question.name, parent);
            return {"depth_limit", question.name};
        }
        const auto key = question_key(question);
        if (!active_.insert(key).second) {
            event("dependency_cycle", question.name, parent);
            return {"dependency_cycle", question.name};
        }
        std::vector<TraceServer> roots;
        for (const auto& endpoint : result_.options.roots) {
            roots.push_back({endpoint, {}, custom_roots_ ? "custom_root" : "root_hint", {}});
        }
        const auto resolution = walk(question, {}, roots, depth, parent);
        active_.erase(key);
        return resolution;
    }

    /// 提取与目标名称及查询类型精确匹配的地址，拒绝旁支记录及不匹配类别。
    std::vector<TraceServer> addresses(const dns::DnsMessage& message, const dns::DnsName& name,
                                      const dns::DnsName& nameserver, std::string source,
                                      std::size_t address_step, bool additional) {
        std::vector<TraceServer> servers;
        for (const auto& record : additional ? message.additional : message.answers) {
            if (record.rr_class != 1 || !dns::names_equal_case_insensitive(record.owner, name)) { continue; }
            std::optional<net::Endpoint> endpoint;
            if (record.type == 1) {
                if (const auto* data = std::get_if<dns::AData>(&record.rdata)) {
                    endpoint = net::Endpoint{data->address, result_.options.authority_port};
                }
            } else if (record.type == 28) {
                if (const auto* data = std::get_if<dns::AaaaData>(&record.rdata)) {
                    endpoint = net::Endpoint{data->address, result_.options.authority_port};
                }
            }
            if (endpoint && std::ranges::none_of(servers, [&](const auto& server) { return server.endpoint == *endpoint; })) {
                servers.push_back({*endpoint, nameserver, source, address_step});
                if (servers.size() == 32) { break; }
            }
        }
        return servers;
    }

    /// 处理严格向下的区域委派，先尝试可信 glue，再独立解析所有候选 NS 地址。
    Resolution referral(const dns::DnsQuestion& question, const dns::DnsName& zone,
                        const dns::DnsMessage& message, std::size_t depth, std::size_t step) {
        std::optional<dns::DnsName> child;
        for (const auto& record : message.authority) {
            if (record.type == 2 && record.rr_class == 1 && std::holds_alternative<dns::NameData>(record.rdata) &&
                name_in_zone(question.name, record.owner) && name_in_zone(record.owner, zone) &&
                record.owner.labels.size() > zone.labels.size() &&
                (!child || record.owner.labels.size() > child->labels.size())) {
                child = record.owner;
            }
        }
        if (!child) {
            result_.steps[step].decision = "invalid_referral";
            return {"no_usable_response", question.name};
        }
        result_.steps[step].decision = "referral";
        std::vector<dns::DnsName> nameservers;
        std::vector<TraceServer> glue;
        for (const auto& record : message.authority) {
            if (record.type != 2 || record.rr_class != 1 ||
                !dns::names_equal_case_insensitive(record.owner, *child)) { continue; }
            const auto* target = std::get_if<dns::NameData>(&record.rdata);
            if (!target || std::ranges::any_of(nameservers, [&](const auto& name) {
                    return dns::names_equal_case_insensitive(name, target->name);
                })) { continue; }
            nameservers.push_back(target->name);
            if (name_in_zone(target->name, *child)) {
                auto candidates = addresses(message, target->name, target->name, "glue", step, true);
                for (auto& candidate : candidates) {
                    if (glue.size() == 32) { break; }
                    if (std::ranges::none_of(glue, [&](const auto& previous) {
                            return previous.endpoint == candidate.endpoint;
                        })) { glue.push_back(std::move(candidate)); }
                }
            } else if (!addresses(message, target->name, target->name, "glue", step, true).empty()) {
                event("ignored_out_of_bailiwick_glue", target->name, step);
            }
            if (nameservers.size() == 32) {
                event("candidate_limit", *child, step);
                break;
            }
        }
        if (glue.size() == 32) { event("candidate_limit", *child, step); }
        Resolution last{"no_usable_address", question.name};
        if (!glue.empty()) {
            last = walk(question, *child, glue, depth + 1, step);
            if (last.complete() || !stop_.empty()) { return last; }
        }
        for (const auto& nameserver : nameservers) {
            // 已有区域内 glue 的 NS 已尝试全部地址；避免再从根追问自身而耗尽备用根的预算。
            if (name_in_zone(nameserver, *child) &&
                !addresses(message, nameserver, nameserver, "glue", step, true).empty()) { continue; }
            for (const std::uint16_t type : {std::uint16_t{1}, std::uint16_t{28}}) {
                if (stopped()) { return {stop_, question.name}; }
                event("resolve_nameserver", nameserver, step);
                const auto resolved = resolve({nameserver, type, 1}, depth + 1, step);
                if (!resolved.complete()) { last = {resolved.status, question.name}; continue; }
                if (resolved.status != "answer" || !resolved.step) { continue; }
                // 复制地址列表后再递归，避免后续步骤扩容使响应引用失效。
                auto candidates = addresses(result_.steps[*resolved.step].outcome->response,
                    resolved.name, nameserver, "ns_resolution", *resolved.step, false);
                if (candidates.size() == 32) { event("candidate_limit", nameserver, *resolved.step); }
                // 同一委派中的 glue 已尝试过，不能再次以解析出的地址重复发包。
                std::erase_if(candidates, [&](const auto& candidate) {
                    return std::ranges::any_of(glue, [&](const auto& tried) { return tried.endpoint == candidate.endpoint; });
                });
                if (!candidates.empty()) {
                    last = walk(question, *child, candidates, depth + 1, step);
                    if (last.complete() || !stop_.empty()) { return last; }
                }
            }
        }
        event("delegation_exhausted", *child, step);
        return last;
    }

    /// 在当前区域尝试候选服务器，分支失败后回到同级候选而非提前结束。
    Resolution walk(const dns::DnsQuestion& question, const dns::DnsName& zone,
                    const std::vector<TraceServer>& servers, std::size_t depth,
                    std::optional<std::size_t> parent) {
        if (depth > result_.options.max_depth) {
            event("depth_limit", question.name, parent);
            return {"depth_limit", question.name};
        }
        Resolution last{"no_usable_response", question.name};
        for (const auto& server : servers) {
            if (stopped()) { return {stop_, question.name}; }
            const auto per_query = net::Deadline::after(result_.options.query_timeout);
            const net::Deadline deadline{std::min(deadline_.expires_at(), per_query.expires_at())};
            auto outcome = query_(question, server.endpoint, deadline);
            const auto step = result_.steps.size();
            result_.steps.push_back({question, zone, server, depth, parent, std::move(outcome), "query_failed"});
            if (deadline_.expired()) { stop_ = "timeout"; return {stop_, question.name}; }
            if (!result_.steps[step].outcome) {
                if (result_.steps[step].outcome.error().code == QueryErrorCode::IdGeneration) {
                    stop_ = "internal_error";
                    return {stop_, question.name};
                }
                continue;
            }
            // 接下来可能递归追加步骤，不能持有 steps 内部对象的引用。
            const auto message = result_.steps[step].outcome->response;
            if (message.header.truncated()) { result_.steps[step].decision = "truncated_response"; continue; }
            const bool authoritative = message.header.authoritative_answer();
            const bool soa = std::ranges::any_of(message.authority, [&](const auto& record) {
                return record.type == 6 && record.rr_class == 1 && std::holds_alternative<dns::SoaData>(record.rdata) &&
                       dns::names_equal_case_insensitive(record.owner, zone);
            });
            if (message.header.rcode() != 0 && message.header.rcode() != 3) {
                result_.steps[step].decision = "dns_error_response"; continue;
            }
            if (authoritative) {
                std::optional<dns::DnsName> alias;
                bool conflicting_alias = false;
                bool direct = false;
                for (const auto& record : message.answers) {
                    if (record.rr_class != 1 || !dns::names_equal_case_insensitive(record.owner, question.name)) { continue; }
                    direct = direct || record.type == question.type;
                    if (record.type == 5) {
                        if (const auto* target = std::get_if<dns::NameData>(&record.rdata)) {
                            conflicting_alias = conflicting_alias || (alias && !dns::names_equal_case_insensitive(*alias, target->name));
                            alias = target->name;
                        }
                    }
                }
                if (conflicting_alias || (direct && alias) || (direct && message.header.rcode() == 3)) {
                    result_.steps[step].decision = "invalid_alias"; continue;
                }
                if (alias) {
                    result_.steps[step].decision = "cname";
                    event("follow_cname", *alias, step);
                    last = resolve({*alias, question.type, 1}, depth + 1, step);
                    if (last.complete() || !stop_.empty()) { return last; }
                    continue;
                }
                if (message.header.rcode() == 3 && soa) {
                    result_.steps[step].decision = "nxdomain";
                    return {"nxdomain", question.name, step};
                }
                if (direct) { result_.steps[step].decision = "answer"; return {"answer", question.name, step}; }
                if (soa) { result_.steps[step].decision = "nodata"; return {"nodata", question.name, step}; }
                result_.steps[step].decision = "lame_response";
                continue;
            }
            if (message.header.rcode() == 3) { result_.steps[step].decision = "dns_error_response"; continue; }
            last = referral(question, zone, message, depth, step);
            if (last.complete() || !stop_.empty()) { return last; }
        }
        return last;
    }
};

} // 匿名命名空间

/// 按标签边界比较区域后缀，根区域包含所有合法名称。
bool name_in_zone(const dns::DnsName& name, const dns::DnsName& zone) {
    if (name.labels.size() < zone.labels.size()) { return false; }
    dns::DnsName suffix;
    suffix.labels.assign(name.labels.end() - static_cast<std::ptrdiff_t>(zone.labels.size()), name.labels.end());
    return dns::names_equal_case_insensitive(suffix, zone);
}

/// 内置根提示交错放置 IPv4/IPv6，避免只有一种地址族可用时耗尽全部候选预算。
std::vector<net::Endpoint> root_hints() {
    constexpr std::array addresses{
        "198.41.0.4", "2001:503:ba3e::2:30", "170.247.170.2", "2801:1b8:10::b",
        "192.33.4.12", "2001:500:2::c", "199.7.91.13", "2001:500:2d::d",
        "192.203.230.10", "2001:500:a8::e", "192.5.5.241", "2001:500:2f::f",
        "192.112.36.4", "2001:500:12::d0d", "198.97.190.53", "2001:500:1::53",
        "192.36.148.17", "2001:7fe::53", "192.58.128.30", "2001:503:c27::2:30",
        "193.0.14.129", "2001:7fd::1", "199.7.83.42", "2001:500:9f::42",
        "202.12.27.33", "2001:dc3::35"};
    std::vector<net::Endpoint> roots;
    for (const auto* address : addresses) { roots.push_back(*net::parse_endpoint(address)); }
    return roots;
}

/// 验证问题、全部起始端点和限制后，执行有界的非递归状态机。
std::expected<TraceResult, std::string>
trace(const dns::DnsQuestion& question, const TraceOptions& options, TraceQuery query) {
    if (!dns::parse_query_type(dns::query_type_name(question.type)) || !dns::encode_query(question, 0, false)) {
        return std::unexpected("trace 只接受有效的 IN A/AAAA/MX/TXT 问题。");
    }
    if (options.query_timeout < std::chrono::milliseconds{100} || options.query_timeout > std::chrono::milliseconds{30000} ||
        options.total_timeout < std::chrono::milliseconds{100} || options.total_timeout > std::chrono::milliseconds{30000} ||
        options.max_queries < 1 || options.max_queries > 512 || options.max_depth < 1 || options.max_depth > 64 ||
        options.authority_port == 0 || options.roots.size() > 26) {
        return std::unexpected("trace 的预算、查询次数、深度、端口或根服务器数量超出范围。");
    }
    for (std::size_t i = 0; i < options.roots.size(); ++i) {
        if (options.roots[i].port == 0 || options.roots[i].address.valueless_by_exception()) {
            return std::unexpected("根服务器端点无效。");
        }
        for (std::size_t j = 0; j < i; ++j) {
            if (options.roots[i] == options.roots[j]) { return std::unexpected("根服务器端点重复。"); }
        }
    }
    if (!query) {
        query = [](const auto& q, const auto& endpoint, const auto& deadline) {
            return query_server_until(q, endpoint, TransportMode::Auto, deadline);
        };
    }
    return TraceEngine(options, std::move(query)).run(question);
}

} // 命名空间 dnslab::app
