#pragma once

#include "app/encrypted_query.hpp"
#include "net/server_endpoint.hpp"

namespace dnslab::app {

struct QueryTarget {
    std::string id;
    net::ServerEndpoint endpoint;
    TransportMode mode{TransportMode::Auto};
    net::TlsOptions tls;
};

using TargetSuccess = std::variant<QueryResult, EncryptedQueryResult>;

struct TargetEntry {
    QueryTarget target;
    std::expected<TargetSuccess, QueryError> outcome;
};

/// 取得目标的规范地址。
[[nodiscard]] std::string target_address(const QueryTarget& target);
/// 取得目标实际请求的传输标识。
[[nodiscard]] std::string_view target_transport(const QueryTarget& target);
/// 复用普通/加密用例查询一个目标，加密失败不降级为普通 DNS。
[[nodiscard]] std::expected<TargetSuccess, QueryError>
query_target(const dns::DnsQuestion& question, const QueryTarget& target, std::chrono::milliseconds budget);

} // 命名空间 dnslab::app
