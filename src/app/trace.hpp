#pragma once

#include "app/query.hpp"

#include <functional>
#include <string>

namespace dnslab::app {

struct TraceOptions {
    // 留空使用内置根提示；显式根可用于私有 DNS 实验环境。
    std::vector<net::Endpoint> roots;
    std::chrono::milliseconds query_timeout{1500};
    std::chrono::milliseconds total_timeout{15000};
    std::size_t max_queries{128};
    std::size_t max_depth{32};
    std::uint16_t authority_port{53};
};

struct TraceServer {
    net::Endpoint endpoint;
    dns::DnsName nameserver;
    std::string source;
    std::optional<std::size_t> address_step{};
};

struct TraceStep {
    dns::DnsQuestion question;
    dns::DnsName zone;
    TraceServer server;
    std::size_t depth;
    std::optional<std::size_t> parent;
    std::expected<QueryResult, QueryError> outcome;
    std::string decision;
};

struct TraceEvent {
    std::string code;
    dns::DnsName name;
    std::optional<std::size_t> step;
};

struct TraceResult {
    TraceOptions options;
    std::vector<TraceStep> steps;
    std::vector<TraceEvent> events;
    std::string status;
    dns::DnsName final_name;
    std::optional<std::size_t> final_step;
    std::chrono::microseconds elapsed{};
};

// 注入查询器供状态机离线测试；生产实现始终发送 RD=0，使用调用方绝对截止时间。
using TraceQuery = std::function<std::expected<QueryResult, QueryError>(
    const dns::DnsQuestion&, const net::Endpoint&, const net::Deadline&)>;

/// 获取内置根服务器的 IPv4/IPv6 提示，不调用系统解析器。
[[nodiscard]] std::vector<net::Endpoint> root_hints();

/// 判断字节标签名称是否位于某区域内，按标签边界折叠 ASCII 大小写。
[[nodiscard]] bool name_in_zone(const dns::DnsName& name, const dns::DnsName& zone);

/// 从根迭代解析，完整记录委派、地址依赖、别名与失败；参数错误不发包。
[[nodiscard]] std::expected<TraceResult, std::string>
trace(const dns::DnsQuestion& question, const TraceOptions& options = {}, TraceQuery query = {});

} // 命名空间 dnslab::app
