#include "net/server_endpoint.hpp"

#include <type_traits>

namespace dnslab::net {

/// 先匹配完整 IP 端点，其他输入复用严格 DoH 解析；IP 的 HTTPS 查询须显式写协议。
std::expected<ServerEndpoint, ServerInputError> parse_server_endpoint(std::string_view input) {
    const auto plain = parse_endpoint(input);
    if (plain) { return *plain; }
    if (input.find("://") == std::string_view::npos) {
        const auto authority = input.substr(0, input.find_first_of("/?"));
        if (parse_endpoint(authority)) { return std::unexpected(ServerInputError{authority.size()}); }
        // 方括号仅用于普通 IPv6:port；缺失端口等错误不能落入 HTTPS 分支。
        if (!input.empty() && input.front() == '[') { return std::unexpected(ServerInputError{plain.error().offset}); }
    }
    return parse_doh_endpoint(input)
        .transform([](EncryptedEndpoint endpoint) -> ServerEndpoint { return endpoint; })
        .transform_error([](const EncryptedError& error) { return ServerInputError{error.offset}; });
}

/// 普通目标保留 IP:port，加密目标保留完整规范地址。
std::string format_server_endpoint(const ServerEndpoint& server) {
    return std::visit([](const auto& endpoint) -> std::string {
        if constexpr (std::is_same_v<std::decay_t<decltype(endpoint)>, Endpoint>) { return format_endpoint(endpoint); }
        else { return endpoint.address; }
    }, server);
}

} // 命名空间 dnslab::net
