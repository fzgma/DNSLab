#include "net/cancellation.hpp"
#include "app/query_target.hpp"

#include <type_traits>

namespace dnslab::app {

/// 目标地址由统一网络端点模型格式化。
std::string target_address(const QueryTarget& target) { return net::format_server_endpoint(target.endpoint); }

/// 加密目标按明确协议返回标识，普通目标返回 auto/udp/tcp。
std::string_view target_transport(const QueryTarget& target) {
    if (const auto* endpoint = std::get_if<net::EncryptedEndpoint>(&target.endpoint)) {
        return endpoint->transport == net::EncryptedTransport::Doh ? "doh" : "dot";
    }
    switch (target.mode) {
    case TransportMode::Auto: return "auto";
    case TransportMode::Udp: return "udp";
    case TransportMode::Tcp: return "tcp";
    }
    return "unknown";
}

/// 单目标查询保持原结果与全部尝试，供 query、compare 和 diagnose 共用。
std::expected<TargetSuccess, QueryError>
query_target(const dns::DnsQuestion& question, const QueryTarget& target, std::chrono::milliseconds budget) {
    net::check_cancellation();
    return std::visit([&](const auto& endpoint) -> std::expected<TargetSuccess, QueryError> {
        if constexpr (std::is_same_v<std::decay_t<decltype(endpoint)>, net::Endpoint>) {
            return query_server(question, endpoint, target.mode, budget)
                .transform([](QueryResult value) -> TargetSuccess { return value; });
        } else {
            return query_encrypted(question, endpoint, budget, target.tls)
                .transform([](EncryptedQueryResult value) -> TargetSuccess { return value; });
        }
    }, target.endpoint);
}

} // 命名空间 dnslab::app
