#include "cli/interactive.hpp"
#include "cli/command.hpp"
#include "cli/line_editor.hpp"
#include "cli/terminal.hpp"
#include "net/cancellation.hpp"
#include "dns/idn.hpp"
#include "dns/query_type.hpp"
#include "net/deadline.hpp"
#include "net/server_endpoint.hpp"

#include <cstdio>
#include <exception>
#include <expected>
#include <print>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace dnslab::cli {
namespace {

/// 按空白拆分参数，单双引号保留空格，反斜线始终按字面保存以兼容 Windows 路径。
std::expected<std::vector<std::string>, std::string_view> split_line(std::string_view line) {
    std::vector<std::string> words;
    std::string word;
    char quote = 0;
    bool started = false;
    for (const char byte : line) {
        if (byte == '\0') { return std::unexpected("输入不能包含 NUL。"); }
        if (quote != 0) {
            if (byte == quote) { quote = 0; }
            else { word += byte; }
        } else if (byte == '\'' || byte == '"') {
            quote = byte;
            started = true;
        } else if (byte == ' ' || byte == '\t' || byte == '\r') {
            if (started) { words.push_back(std::move(word)); word.clear(); started = false; }
        } else {
            word += byte;
            started = true;
        }
    }
    if (quote != 0) { return std::unexpected("引号未闭合。"); }
    if (started) { words.push_back(std::move(word)); }
    return words;
}

/// 展示简短的会话命令及默认值覆盖规则。
void print_help() {
    std::println(R"(输入域名直接查询，输入 IPv4/IPv6 地址反向解析；默认使用系统 DNS。
  server <地址>           IP 使用普通 DNS，域名/HTTPS 使用 DoH，可带端口
  server system           恢复系统 DNS
  type A|AAAA|MX|TXT|PTR  设置默认记录类型
  timeout <毫秒>          设置超时，范围 100..30000
  show                    查看会话设置
  query / reverse / compare / diagnose / trace / mail  使用现有命令
  help [命令]             查看帮助
  exit                    退出（EOF 同样退出）
行内参数仅影响本次；server 仅用于 query 和 reverse，reverse 固定查询 PTR。
带空格路径使用单引号或双引号；反斜线不转义，不执行 shell 命令。
↑/↓ 浏览历史，Tab 补全，←/→、Home/End 编辑；Ctrl+C 取消输入或当前任务。)");
}

void show_server(const QueryDefaults& settings) {
    if (!settings.server.empty()) {
        std::println("DNS 服务器：{}", settings.server);
    } else if (const auto server = net::system_dns_server()) {
        std::println("DNS 服务器：{}（系统默认）", net::format_endpoint(*server));
    } else {
        std::println("DNS 服务器：系统默认不可用，请用 server <地址> 指定。");
    }
}

void show_settings(const QueryDefaults& settings) {
    show_server(settings);
    std::println("类型：{}；超时：{} 毫秒", settings.type, settings.timeout);
}

/// 判断是否为可在交互中复用的业务命令，避免嵌套会话。
bool business_command(std::string_view name) {
    return name == "query" || name == "reverse" || name == "compare" || name == "diagnose" || name == "trace" || name == "mail";
}

/// 执行一行并维护会话设置；返回 true 表示用户显式退出。
bool execute_line(std::vector<std::string> words, QueryDefaults& settings) {
    if (words.empty()) { return false; }
    const auto name = words.front();
    if (name == "exit" && words.size() == 1) { return true; }
    if (name == "show" && words.size() == 1) { show_settings(settings); return false; }
    if (name == "help") {
        if (words.size() == 1) { print_help(); return false; }
        if (words.size() == 2 && business_command(words[1])) {
            run_command(std::vector<std::string>{words[1], "--help"});
            return false;
        }
        std::println(stderr, "参数错误: 使用 help 或 help query|reverse|compare|diagnose|trace|mail。");
        return false;
    }
    if (name == "server" || name == "type" || name == "timeout" || name == "show" || name == "exit") {
        if (words.size() != 2 || name == "show" || name == "exit") {
            std::println(stderr, "参数错误: {} 的参数数量不正确，输入 help 查看用法。", name);
            return false;
        }
        if (name == "server") {
            if (words[1] == "system") {
                settings.server.clear();
            } else {
                const auto endpoint = net::parse_server_endpoint(words[1]);
                if (!endpoint) { std::println(stderr, "参数错误: 服务器地址无效。"); return false; }
                settings.server = net::format_server_endpoint(*endpoint);
            }
            show_server(settings);
        } else if (name == "type") {
            auto type = words[1];
            for (auto& byte : type) { if (byte >= 'a' && byte <= 'z') { byte = static_cast<char>(byte - 'a' + 'A'); } }
            if (!dns::parse_query_type(type)) {
                std::println(stderr, "参数错误: 类型只能为 A、AAAA、MX、TXT 或 PTR。"); return false;
            }
            settings.type = std::move(type);
            std::println("类型：{}", settings.type);
        } else {
            const auto budget = net::parse_timeout_ms(words[1]);
            if (!budget) { std::println(stderr, "参数错误: 超时必须是 100..30000 范围的十进制整数。"); return false; }
            settings.timeout = std::to_string(budget->count());
            std::println("超时：{} 毫秒", settings.timeout);
        }
        return false;
    }
    if (!business_command(name)) {
        if (net::parse_ip_address(name)) {
            words.insert(words.begin(), "reverse");
        } else if (name != "interactive" && dns::parse_name(name, true)) {
            words.insert(words.begin(), "query");
        } else {
            std::println(stderr, "参数错误: 未知命令或无效域名、IP，输入 help 查看用法。");
            return false;
        }
    }
    run_command(words, settings);
    return false;
}

} // 匿名命名空间

bool interactive_terminal() {
#ifdef _WIN32
    return _isatty(_fileno(stdin)) != 0 && _isatty(_fileno(stdout)) != 0;
#else
    return isatty(fileno(stdin)) != 0 && isatty(fileno(stdout)) != 0;
#endif
}

int run_interactive() {
    QueryDefaults settings;
    Terminal terminal;
    LineEditor editor;
    std::println("DNSLab 交互模式，输入 help 查看帮助，exit 退出。");
    show_server(settings);
    for (;;) {
        Terminal::reset_interrupt();
        const auto input = terminal.read(editor);
        if (input.kind == InputKind::Error) { std::println(stderr, "内部错误: {}", input.text); return 3; }
        if (input.kind == InputKind::End) { return 0; }
        if (input.kind == InputKind::Cancelled) { continue; }
        try {
            net::CancellationScope cancellation(&Terminal::interrupted);
            auto words = split_line(input.text);
            if (!words) { std::println(stderr, "参数错误: {}", words.error()); continue; }
            if (execute_line(std::move(*words), settings)) { return 0; }
        } catch (const net::Cancelled&) {
            std::println("已取消，返回会话。");
        } catch (const std::exception&) {
            std::println(stderr, "内部错误: 当前命令执行失败，可继续输入命令。");
        }
    }
}

} // 命名空间 dnslab::cli
