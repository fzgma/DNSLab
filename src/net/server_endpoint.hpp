#pragma once

#include "net/endpoint.hpp"
#include "net/encrypted_transport.hpp"

#include <variant>

namespace dnslab::net {

using ServerEndpoint = std::variant<Endpoint, EncryptedEndpoint>;

[[nodiscard]] std::optional<Endpoint> system_dns_server();

struct ServerInputError { std::size_t offset{}; };

/// IP 端点识别为普通 DNS，域名/HTTPS 地址识别为 DoH；不依据端口猜测协议。
[[nodiscard]] std::expected<ServerEndpoint, ServerInputError> parse_server_endpoint(std::string_view input);

/// 输出已识别目标的规范地址，保留协议和端口。
[[nodiscard]] std::string format_server_endpoint(const ServerEndpoint& server);

} // 命名空间 dnslab::net
