#include "net/server_endpoint.hpp"

#include <type_traits>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <cstring>
#else
#include <fstream>
#include <sstream>
#endif

namespace dnslab::net {

std::optional<Endpoint> system_dns_server() {
#ifdef _WIN32
    ULONG size = 15 * 1024;
    std::vector<std::byte> buffer;
    for (int attempt = 0; attempt < 3; ++attempt) {
        buffer.resize(size);
        auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        const auto status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
            GAA_FLAG_SKIP_FRIENDLY_NAME, nullptr, adapters, &size);
        if (status == ERROR_BUFFER_OVERFLOW) { continue; }
        if (status != NO_ERROR) { return std::nullopt; }
        for (auto* adapter = adapters; adapter; adapter = adapter->Next) {
            if (adapter->OperStatus != IfOperStatusUp) { continue; }
            for (auto* entry = adapter->FirstDnsServerAddress; entry; entry = entry->Next) {
                const auto* socket_address = entry->Address.lpSockaddr;
                if (socket_address->sa_family == AF_INET) {
                    const auto& ip = reinterpret_cast<const sockaddr_in*>(socket_address)->sin_addr;
                    if (ip.s_addr == INADDR_ANY) { continue; }
                    Ipv4Address address;
                    std::memcpy(address.data(), &ip, address.size());
                    return Endpoint{address};
                }
                if (socket_address->sa_family == AF_INET6) {
                    const auto& socket6 = *reinterpret_cast<const sockaddr_in6*>(socket_address);
                    const auto& ip = socket6.sin6_addr;
                    if (socket6.sin6_scope_id || IN6_IS_ADDR_UNSPECIFIED(&ip) || IN6_IS_ADDR_LINKLOCAL(&ip)) { continue; }
                    Ipv6Address address;
                    std::memcpy(address.data(), &ip, address.size());
                    // Windows 为没有 DNS 配置的接口填充 fec0:0:0:ffff::1 到 ::3。
                    static const auto placeholder = *parse_ip_address("fec0:0:0:ffff::1");
                    auto first = address;
                    first.back() = std::byte{1};
                    if (first == std::get<Ipv6Address>(placeholder) && address.back() >= std::byte{1} &&
                        address.back() <= std::byte{3}) { continue; }
                    return Endpoint{address};
                }
            }
        }
        break;
    }
#else
    std::ifstream config("/etc/resolv.conf");
    for (std::string line; std::getline(config, line);) {
        std::istringstream fields(line.substr(0, line.find_first_of("#;")));
        std::string key, value;
        if (fields >> key >> value && key == "nameserver") {
            if (auto address = parse_ip_address(value)) { return Endpoint{*address}; }
        }
    }
#endif
    return std::nullopt;
}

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
