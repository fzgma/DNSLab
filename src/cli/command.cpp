#include "dnslab/version.hpp"
#include "cli/command.hpp"
#include "cli/interactive.hpp"

#include "app/compare.hpp"
#include "app/encrypted_query.hpp"
#include "app/query.hpp"
#include "cli/output.hpp"
#include "cli/diagnose.hpp"
#include "cli/mail.hpp"
#include "cli/trace.hpp"
#include "dns/idn.hpp"
#include "dns/name_codec.hpp"
#include "dns/query_type.hpp"
#include "net/deadline.hpp"
#include "net/encrypted_transport.hpp"
#include "net/server_endpoint.hpp"
#include "report/file_writer.hpp"
#include "report/report.hpp"

#include <CLI/CLI.hpp>

#include <chrono>
#include <cstdio>
#include <exception>
#include <expected>
#include <format>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace {

/// 输出中文参数错误并返回约定的参数错误退出码。
int argument_error(std::string_view message) {
    std::println(stderr, "参数错误: {}", message);
    return 2;
}

/// 将带值选项限制为恰好一个值，并拒绝重复指定。
CLI::Option* single_value(CLI::Option* option) {
    return option->expected(1)->multi_option_policy(CLI::MultiOptionPolicy::Throw);
}

/// 仅折叠 ASCII 小写字母，使记录类型不区分大小写。
std::string ascii_upper(std::string text) {
    for (auto& byte : text) {
        if (byte >= 'a' && byte <= 'z') {
            byte = static_cast<char>(byte - 'a' + 'A');
        }
    }
    return text;
}

/// 为第三方解析错误提供稳定的中文原因，不直接暴露其英文提示。
std::string_view parse_error_reason(int code) {
    switch (static_cast<CLI::ExitCodes>(code)) {
    case CLI::ExitCodes::RequiredError: return "缺少必填参数。";
    case CLI::ExitCodes::ArgumentMismatch: return "选项缺少值、值数量不符或重复指定了单值选项。";
    case CLI::ExitCodes::ExtrasError: return "存在未知选项、未知命令或多余参数。";
    case CLI::ExitCodes::ConversionError: return "选项值无法转换为要求的类型。";
    case CLI::ExitCodes::ValidationError: return "选项值不符合要求。";
    case CLI::ExitCodes::RequiresError: return "缺少与当前选项配套的参数。";
    case CLI::ExitCodes::ExcludesError: return "指定了不能同时使用的选项。";
    default: return "命令行参数无法解析。";
    }
}

/// 将查询失败映射为参数、查询或内部错误退出码。
int query_exit_code(const dnslab::app::QueryError& error) {
    using namespace dnslab;
    switch (error.code) {
    case app::QueryErrorCode::InvalidMode:
    case app::QueryErrorCode::InvalidTimeout:
    case app::QueryErrorCode::InvalidEndpoint:
    case app::QueryErrorCode::Encode:
        return 2;
    case app::QueryErrorCode::IdGeneration:
        return 3;
    default:
        break;
    }
    if (const auto* detail = std::get_if<net::EncryptedError>(&error.detail)) {
        if (detail->code == net::EncryptedErrorCode::InvalidEndpoint ||
            detail->code == net::EncryptedErrorCode::InvalidTlsOptions) {
            return 2;
        }
        if (detail->code == net::EncryptedErrorCode::BackendUnavailable) {
            return 3;
        }
    }
    return 1;
}

/// 将文件保存阶段转换为中文诊断。
std::string_view report_operation_name(dnslab::report::WriteOperation operation) {
    using dnslab::report::WriteOperation;
    switch (operation) {
    case WriteOperation::Path: return "检查文件路径";
    case WriteOperation::Create: return "创建临时文件";
    case WriteOperation::Write: return "写入报告";
    case WriteOperation::Close: return "关闭报告文件";
    case WriteOperation::Publish: return "发布报告，目标可能已存在或无法替换";
    }
    return "保存文件";
}

/// 保存完整报告，生成或写入失败时返回内部错误并保留终端查询结果。
template <typename MakeResults>
int save_report(const dnslab::report::Context& context, std::string_view path, bool overwrite,
                std::chrono::microseconds elapsed, MakeResults&& make_results, int exit_code) {
    try {
        const auto content = dnslab::report::make_document(context, elapsed, make_results()).dump(2) + "\n";
        const auto saved = dnslab::report::write_file(path, content, overwrite);
        if (!saved) {
            std::println(stderr, "报告保存失败: {}（系统错误码 {}）。",
                report_operation_name(saved.error().operation), saved.error().system_error.value());
            return 3;
        }
        std::println("报告已保存: {}", path);
        return exit_code;
    } catch (const std::exception&) {
        std::println(stderr, "报告生成或保存失败。");
        return 3;
    }
}

/// 统一普通和加密查询的终端输出、报告保存及退出码优先级。
int finish_query(const std::expected<dnslab::app::TargetSuccess, dnslab::app::QueryError>& result,
                 std::string_view server, const dnslab::report::Context& context,
                 std::string_view output_path, bool overwrite) {
    using namespace dnslab;
    int exit_code = 0;
    if (result) {
        cli::print_result(stdout, *result);
    } else {
        cli::print_error(stdout, stderr, server, context.transport, context.question, result.error());
        exit_code = query_exit_code(result.error());
    }
    if (output_path.empty()) {
        return exit_code;
    }
    const auto elapsed = result ? std::visit([](const auto& value) { return value.elapsed; }, *result) : result.error().elapsed;
    return save_report(context, output_path, overwrite, elapsed, [&] {
            auto item = result ? report::make_result(*result) : report::make_failure(server, result.error());
            return nlohmann::json::array({std::move(item)});
        }, exit_code);
}

/// 识别并完整预检混合目标后比较，普通传输和私有 CA 分别应用于对应目标。
int run_comparison(const dnslab::dns::DnsQuestion& question,
                   std::span<const std::string> server_inputs,
                   dnslab::app::TransportMode mode, std::chrono::milliseconds budget,
                   dnslab::report::Context context, std::string_view output_path, bool overwrite,
                   bool explicit_transport, bool explicit_ca) {
    using namespace dnslab;
    std::vector<app::QueryTarget> targets;
    bool has_plain = false, has_encrypted = false;
    for (std::size_t index = 0; index < server_inputs.size(); ++index) {
        auto endpoint = net::parse_server_endpoint(server_inputs[index]);
        if (!endpoint) {
            return argument_error(std::format("第 {} 个服务器地址无效，字节偏移为 {}。", index + 1, endpoint.error().offset));
        }
        const bool encrypted = std::holds_alternative<net::EncryptedEndpoint>(*endpoint);
        has_plain = has_plain || !encrypted;
        has_encrypted = has_encrypted || encrypted;
        targets.push_back({std::to_string(index + 1), std::move(*endpoint), mode, {encrypted ? context.ca_file : ""}});
    }
    if (explicit_transport && !has_plain && has_encrypted) { return argument_error("--transport 只适用于普通 DNS 目标。"); }
    if (explicit_ca && (!has_encrypted || context.ca_file.empty())) {
        return argument_error("--ca-file 须指定非空路径，且至少有一个 DoH 目标。");
    }
    context.plain_transport = context.transport;
    if (has_encrypted) { context.transport = "mixed"; }
    context.started_at = std::chrono::system_clock::now();
    const auto result = app::compare_targets(question, targets, budget);
    if (!result) { return argument_error(result.error()); }
    cli::print_comparison(stdout, stderr, *result);
    int exit_code = 0;
    for (const auto& entry : result->entries) {
        if (!entry.outcome) {
            if (query_exit_code(entry.outcome.error()) == 3) { exit_code = 3; break; }
            exit_code = 1;
        }
    }
    if (!output_path.empty()) {
        return save_report(context, output_path, overwrite, result->elapsed,
                           [&] { return report::make_results(*result); }, exit_code);
    }
    return exit_code;
}

/// 新版 CLI11 自动重排页脚；保留 JSON 缩进和示例换行，兼容旧版默认行为。
template <typename Formatter>
void preserve_help_footer(Formatter& formatter) {
    if constexpr (requires { formatter.enable_footer_formatting(false); }) {
        formatter.enable_footer_formatting(false);
    }
}

/// 中文化帮助模板和默认选项说明，并让后续子命令继承相同配置。
void localize_help(CLI::App& command) {
    const auto formatter = command.get_formatter();
    preserve_help_footer(*formatter);
    for (const auto& [key, value] : {
             std::pair{"Usage", "用法"}, {"OPTIONS", "选项"}, {"POSITIONALS", "位置参数"},
             {"SUBCOMMAND", "命令"}, {"SUBCOMMANDS", "命令"}, {"REQUIRED", "必填"},
             {"TEXT", "文本"}, {"Env", "环境变量"}, {"Needs", "需要"}, {"Excludes", "互斥"}}) {
        formatter->label(key, value);
    }
    command.option_defaults()->group("选项");
    command.set_help_flag("-h,--help", "显示帮助并退出");
    command.set_version_flag("-V,--version", "DNSLab " + std::string{dnslab::version},
                             "显示程序版本并退出");
}

/// 校验命令行输入后执行单服务器查询或多服务器比较，并统一展示结果。
int run(std::span<const std::string> arguments, const dnslab::cli::QueryDefaults& defaults) {
    using namespace dnslab;
    CLI::App command{"DNSLab：DNS 查询与诊断工具。", "dnslab"};
    localize_help(command);
    command.require_subcommand(0, 1);

    auto* interactive = command.add_subcommand("interactive", "进入交互模式，连续查询并保留会话设置");
    interactive->group("命令");
    interactive->set_help_flag("-h,--help", "显示帮助并退出");
    interactive->footer("默认使用系统 DNS，输入域名查询或输入 IP 反向解析；server <地址> 可切换服务器，server system 恢复默认，exit 或 EOF 退出。");

    auto* query = command.add_subcommand("query", "查询 DNS 记录，默认使用系统 DNS");
    auto* reverse = command.add_subcommand("reverse", "反向解析 IPv4 或 IPv6 地址（PTR），默认使用系统 DNS");
    reverse->footer(R"(示例:
  dnslab reverse 192.0.2.1
  dnslab reverse 2001:db8::1 -s 127.0.0.1:5353
自动转换为 in-addr.arpa 或 ip6.arpa 问题，固定查询 PTR。)");
    auto* mail = command.add_subcommand("mail", "检查域名的邮件 DNS 配置：MX、SPF、DMARC、DKIM、MTA-STS、TLS-RPT");
    mail->footer(R"(示例:
  dnslab mail example.com
  dnslab mail example.com --selector google --selector s1
  dnslab mail example.com -s 223.5.5.5 -o mail.json
只检查 DNS 记录，不连接 SMTP，不抓取 MTA-STS 策略文件，不查找组织域。
DKIM 选择器无法枚举：默认尝试 default、google、selector1、selector2、k1、s1、s2、dkim、mail，
未找到不代表未配置；--no-guess 只检查 --selector 指定的选择器。
存在错误级发现时退出码为 1。)");
    std::vector<std::string> selector_inputs;
    bool no_guess = false;
    query->footer(R"(示例:
  dnslab query example.com
  dnslab query example.com -s 223.5.5.5
  dnslab query example.com -s 223.5.5.5:5353
  dnslab query example.com -s dns.alidns.com:8443
  dnslab query example.com --dot dns.alidns.com:853
IP 默认 UDP 53，截断后回退 TCP；域名默认 DoH 443，补 https:// 与 /dns-query。
IP 使用 DoH 须显式写 https://；端口不改变协议；IPv6 带端口使用 [IPv6]:port。)");
    std::string name;
    std::string server_text{defaults.server};
    std::string dot_text;
    std::string type_text{defaults.type};
    std::string transport_text{"auto"};
    std::string timeout_text{defaults.timeout};
    std::string ca_file;
    std::string output_path;
    bool overwrite = false;

    for (auto* owner : {query, reverse, mail}) {
        owner->group("命令");
        owner->set_help_flag("-h,--help", "显示帮助并退出");
        if (owner == reverse) {
            single_value(owner->add_option("地址", name, "不含端口的 IPv4 或 IPv6 地址"))->type_name("IP")->required();
        } else if (owner == mail) {
            single_value(owner->add_option("域名", name, "待检查的邮件域名，即邮箱地址 @ 之后的部分"))->type_name("域名")->required();
            owner->add_option("--selector", selector_inputs, "要检查的 DKIM 选择器，可重复指定")
                ->expected(1)->allow_extra_args(false)->multi_option_policy(CLI::MultiOptionPolicy::TakeAll)
                ->type_name("选择器");
            owner->add_flag("--no-guess", no_guess, "不尝试常见 DKIM 选择器")
                ->multi_option_policy(CLI::MultiOptionPolicy::Throw);
        } else {
            single_value(owner->add_option("名称", name, "DNS 域名；根名称使用 '.'；PTR 也可输入 IP"))->type_name("域名")->required();
            single_value(owner->add_option("-t,--type", type_text, "记录类型，不区分大小写"))
                ->type_name("A|AAAA|MX|TXT|PTR")->default_str("A");
        }
        auto* server = single_value(owner->add_option("-s,--server", server_text,
            "默认使用系统 DNS（明文）；IP[:端口] 使用普通 DNS，域名或 HTTPS 地址使用 DoH"))->type_name("地址");
        single_value(owner->add_option("--dot", dot_text, "DoT 服务器的主机名或 IP，默认端口为 853"))
            ->type_name("主机[:端口]")->excludes(server);
        single_value(owner->add_option("-T,--transport", transport_text, "仅用于普通 DNS：auto 允许 UDP 截断后回退 TCP"))
            ->type_name("auto|udp|tcp")->default_str("auto");
        single_value(owner->add_option("--timeout-ms", timeout_text, "整个查询的超时预算，单位为毫秒"))
            ->type_name("100..30000")->default_str("1500");
        single_value(owner->add_option("--ca-file", ca_file, "DoH 或 DoT 使用的 PEM CA 文件，默认使用系统信任"))
            ->type_name("PEM文件");
        single_value(owner->add_option("-o,--output", output_path, "保存完整 JSON 报告，默认拒绝覆盖已有文件"))->type_name("路径");
        owner->add_flag("-f,--force", overwrite, "配合 --output 允许替换已有报告")
            ->multi_option_policy(CLI::MultiOptionPolicy::Throw);
    }

    auto* compare = command.add_subcommand("compare", "比较多个 DNS 服务器，仅显示参照结果和不同项");
    compare->group("命令");
    compare->set_help_flag("-h,--help", "显示帮助并退出");
    compare->footer("以首个成功响应为参照，一致服务器省略；+ 为新增，- 为缺失，~ 为 TTL 变化。-o 保存全部查询证据。");
    std::vector<std::string> compare_servers;
    // 顶层只允许一个子命令，共用查询参数不会合并两种命令的输入。
    single_value(compare->add_option("名称", name, "DNS 域名；根名称使用 '.'"))
        ->type_name("域名")->required();
    // 容器选项默认可吞并连续参数；显式限制每次只取一个值，重复选项的值则全部保留。
    compare->add_option("-s,--server", compare_servers, "IP、域名或 HTTPS 地址，重复指定至少两个不同目标")
        ->expected(1)->allow_extra_args(false)->multi_option_policy(CLI::MultiOptionPolicy::TakeAll)
        ->type_name("地址");
    single_value(compare->add_option("-t,--type", type_text, "记录类型，不区分大小写"))
        ->type_name("A|AAAA|MX|TXT|PTR")->default_str("A");
    auto* compare_transport_option = single_value(compare->add_option("-T,--transport", transport_text, "仅影响 IP 目标，DoH 始终使用 HTTPS"))
        ->type_name("auto|udp|tcp")->default_str("auto");
    single_value(compare->add_option("--timeout-ms", timeout_text, "每台服务器独立的查询总预算，单位为毫秒"))
        ->type_name("100..30000")->default_str("1500");
    auto* compare_ca_option = single_value(compare->add_option("--ca-file", ca_file, "所有 DoH 目标使用的 PEM CA 文件"))->type_name("PEM文件");
    auto* compare_output = single_value(compare->add_option(
        "-o,--output", output_path, "保存全部服务器的 JSON 报告，默认拒绝覆盖已有文件"))->type_name("路径");
    auto* compare_force = compare->add_flag("-f,--force", overwrite, "配合 --output 允许替换已有报告")
        ->multi_option_policy(CLI::MultiOptionPolicy::Throw);

    auto* diagnose = command.add_subcommand("diagnose", "比较多种 DNS 服务器的答案，显示分组、差异和失败");
    diagnose->group("命令");
    diagnose->set_help_flag("-h,--help", "显示帮助并退出");
    std::string profile_path;
    single_value(diagnose->add_option("名称", name, "DNS 域名；根名称使用 '.'"))
        ->type_name("域名")->required();
    single_value(diagnose->add_option("--profile", profile_path, "读取待比较服务器列表，格式见下方示例"))
        ->type_name("文件")->required();
    single_value(diagnose->add_option("-t,--type", type_text, "记录类型，不区分大小写"))
        ->type_name("A|AAAA|MX|TXT|PTR")->default_str("A");
    single_value(diagnose->add_option("--timeout-ms", timeout_text, "每目标独立的查询总预算，单位为毫秒"))
        ->type_name("100..30000")->default_str("1500");
    auto* diagnose_output = single_value(diagnose->add_option(
        "-o,--output", output_path, "保存诊断 JSON 报告，默认拒绝覆盖已有文件"))->type_name("路径");
    auto* diagnose_force = diagnose->add_flag("-f,--force", overwrite, "配合 --output 允许替换已有报告")
        ->multi_option_policy(CLI::MultiOptionPolicy::Throw);
    bool with_trace = false;
    auto* trace_flag = diagnose->add_flag("--trace", with_trace, "追加一次明文委派追踪，对照各答案组与本机权威查询结果")
        ->disable_flag_override()->multi_option_policy(CLI::MultiOptionPolicy::Throw);
    diagnose->footer(R"(示例:
  dnslab diagnose example.com --profile resolvers.json
  dnslab diagnose example.com --profile resolvers.json -t AAAA -o diagnosis.json
  dnslab diagnose example.com --profile resolvers.json --trace -o combined.json
追踪选项须与 --trace 配合使用；追踪独立计时，--timeout-ms 也限制每跳事务。

先创建 resolvers.json（至少两个目标）:
{
  "version": 1,
  "targets": [
    {"id": "plain", "transport": "udp", "server": "1.1.1.1"},
    {"id": "https", "transport": "doh", "server": "cloudflare-dns.com"}
  ]
}

每个目标包含 id（唯一名称）、transport（传输）和 server（服务器）。
  auto / udp / tcp: server 为 IP，可带端口；auto 允许截断后回退 TCP。
  doh: server 为 HTTPS 地址，可省略 https:// 和 /dns-query。
  dot: server 为主机名或 IP，可带端口，默认 853。
加密目标可加 "ca_file": "ca.pem" 使用私有 CA；所有相对路径基于当前目录。

结果按响应码和答案分组，TTL 差异单独列出；分组不代表答案正确性。
完整配置示例: examples/resolvers.json；完整规则: docs/cli.md。)");

    auto* trace = command.add_subcommand("trace", "从根逐级追踪委派、NS 地址依赖和 CNAME 到权威响应");
    trace->group("命令");
    trace->set_help_flag("-h,--help", "显示帮助并退出");
    cli::TraceInputs trace_inputs;
    trace->footer("默认每跳一行并显示最终答案；使用 --verbose 展开过程，-o trace.json 保存完整证据。");
    single_value(trace->add_option("名称", name, "DNS 域名；根名称使用 '.'"))->type_name("域名")->required();
    single_value(trace->add_option("-t,--type", type_text, "追踪的记录类型"))->type_name("A|AAAA|MX|TXT|PTR")->default_str("A");
    single_value(trace->add_option("--timeout-ms", timeout_text, "每次 DNS 事务预算，UDP/TCP 共用"))
        ->type_name("100..30000")->default_str("1500");
    for (auto* owner : {trace, diagnose}) {
        auto* verbose = owner->add_flag("-v,--verbose", trace_inputs.verbose, "显示每跳完整响应、尝试记录及地址来源");
        auto* roots = owner->add_option("--root", trace_inputs.roots, "起始根 IP 端点，可重复；默认使用内置根提示")
            ->expected(1)->allow_extra_args(false)->multi_option_policy(CLI::MultiOptionPolicy::TakeAll)->type_name("地址");
        auto* total = single_value(owner->add_option("--total-timeout-ms", trace_inputs.total_timeout, "追踪全程预算，含所有跳转和 NS 地址解析"))
            ->type_name("100..30000")->default_str("15000");
        auto* count = single_value(owner->add_option("--max-queries", trace_inputs.max_queries, "追踪 DNS 事务次数上限，回退属于同一事务"))
            ->type_name("1..512")->default_str("128");
        auto* depth = single_value(owner->add_option("--max-depth", trace_inputs.max_depth, "委派、别名及地址依赖的深度上限"))
            ->type_name("1..64")->default_str("32");
        auto* port = single_value(owner->add_option("--authority-port", trace_inputs.authority_port, "发现的权威服务器端口，可用于本地实验"))
            ->type_name("1..65535")->default_str("53");
        if (owner == diagnose) {
            for (auto* option : {verbose, roots, total, count, depth, port}) { option->needs(trace_flag); }
        }
    }
    auto* trace_output = single_value(trace->add_option("-o,--output", output_path, "保存完整追踪 JSON 报告"))->type_name("路径");
    auto* trace_force = trace->add_flag("-f,--force", overwrite, "配合 --output 允许替换已有报告")
        ->multi_option_policy(CLI::MultiOptionPolicy::Throw);

    try {
        // CLI11 的容器入口按逆序消费参数；所有调用方统一提供 UTF-8。
        std::vector<std::string> parsed(arguments.rbegin(), arguments.rend());
        command.parse(parsed);
    } catch (const CLI::CallForVersion&) {
        std::println("DNSLab {}", version);
        return 0;
    } catch (const CLI::CallForHelp&) {
        std::print("{}", command.help());
        return 0;
    } catch (const CLI::CallForAllHelp&) {
        std::print("{}", command.help("", CLI::AppFormatMode::All));
        return 0;
    } catch (const CLI::ParseError& error) {
        // 解析器只提供错误类别；提示由应用生成，避免第三方英文泄漏到终端。
        return argument_error(std::format("{}（解析错误码 {}）请使用 --help 或对应子命令 --help 查看用法。",
                                           parse_error_reason(error.get_exit_code()),
                                           error.get_exit_code()));
    }
    if (interactive->parsed()) { return cli::run_interactive(); }
    auto* single = reverse->parsed() ? reverse : mail->parsed() ? mail : query;
    if (!single->parsed() && !compare->parsed() && !diagnose->parsed() && !trace->parsed()) {
        std::print("{}", command.help());
        return 0;
    }
    if ((single->count("--output") || compare_output->count() || diagnose_output->count() || trace_output->count()) && output_path.empty()) {
        return argument_error("--output 必须指定非空文件路径。");
    }
    if ((single->count("--force") || compare_force->count() || diagnose_force->count() || trace_force->count()) && output_path.empty()) {
        return argument_error("--force 必须与 --output 配合使用。");
    }
    if (output_path.find('\0') != std::string::npos) {
        return argument_error("--output 路径不能包含 NUL。");
    }

    if (single->count("--ca-file") && ca_file.empty()) { return argument_error("--ca-file 必须指定可读的 PEM 文件。"); }
    type_text = reverse->parsed() ? "PTR" : mail->parsed() ? "MX" : ascii_upper(std::move(type_text));
    const auto query_type = dns::parse_query_type(type_text);
    if (!query_type) { return argument_error("--type 只能为 A、AAAA、MX、TXT 或 PTR。"); }
    if (*query_type == 12) {
        if (const auto address = net::parse_ip_address(name)) {
            name = net::reverse_lookup_name(*address);
        } else if (reverse->parsed()) {
            return argument_error("reverse 需要不含端口的 IPv4 或 IPv6 地址。");
        }
    }
    app::TransportMode mode;
    if (transport_text == "auto") {
        mode = app::TransportMode::Auto;
    } else if (transport_text == "udp") {
        mode = app::TransportMode::Udp;
    } else if (transport_text == "tcp") {
        mode = app::TransportMode::Tcp;
    } else {
        return argument_error("--transport 只能为 auto、udp 或 tcp。");
    }
    const auto budget = net::parse_timeout_ms(timeout_text);
    if (!budget) {
        return argument_error("--timeout-ms 只能包含十进制数字，取值范围为 100–30000。");
    }
    auto parsed_name = dns::parse_name(name, *query_type == 16);
    if (!parsed_name) {
        if (parsed_name.error().code == dns::NameInputErrorCode::InvalidInternationalName) {
            return argument_error("国际化域名无效，无法转换为 ASCII 形式。");
        }
        return argument_error(std::format("DNS 查询名称无效，字节偏移为 {}。",
                                           parsed_name.error().offset));
    }
    app::MailRequest mail_request{*parsed_name, {}, !no_guess};
    if (mail->parsed()) {
        if (parsed_name->labels.empty()) { return argument_error("mail 需要具体域名，不能使用根名称。"); }
        if (selector_inputs.size() > 16) { return argument_error("--selector 最多可指定 16 个。"); }
        for (std::size_t index = 0; index < selector_inputs.size(); ++index) {
            auto selector = dns::parse_ascii_name(selector_inputs[index], true);
            if (!selector || selector->labels.empty()) {
                return argument_error(std::format("第 {} 个 --selector 不是有效的 DKIM 选择器。", index + 1));
            }
            mail_request.selectors.push_back(std::move(*selector));
        }
    }
    const dns::DnsQuestion question{
        std::move(*parsed_name), *query_type, 1};
    report::Context report_context{std::string{version}, compare->parsed() ? "compare" : "query",
        question, transport_text, *budget, ca_file};

    std::optional<app::TraceOptions> trace_options;
    if (trace->parsed() || with_trace) {
        auto parsed = cli::parse_trace_options(trace_inputs, *budget);
        if (!parsed) { return argument_error(parsed.error()); }
        if (trace->parsed()) {
            return cli::run_trace(std::move(report_context), *parsed, trace_inputs.verbose, output_path, overwrite);
        }
        trace_options = std::move(*parsed);
    }

    if (diagnose->parsed()) {
        report_context.command = "diagnose";
        return cli::run_diagnosis(std::move(report_context), profile_path, output_path, overwrite,
                                  trace_options ? &*trace_options : nullptr, trace_inputs.verbose);
    }

    if (compare->parsed()) {
        return run_comparison(question, compare_servers, mode, *budget,
                              std::move(report_context), output_path, overwrite, compare_transport_option->count() != 0, compare_ca_option->count() != 0);
    }
    report_context.command = single->get_name();
    app::QueryTarget target{report_context.command, net::Endpoint{}, mode, {}};
    if (single->count("--dot")) {
        const auto endpoint = net::parse_dot_endpoint(dot_text);
        if (!endpoint) { return argument_error(std::format("TLS 服务器地址无效，字节偏移为 {}。", endpoint.error().offset)); }
        target.endpoint = *endpoint;
    } else if (single->count("--server") || !server_text.empty()) {
        auto endpoint = net::parse_server_endpoint(server_text);
        if (!endpoint) { return argument_error(std::format("服务器地址无效，字节偏移为 {}。", endpoint.error().offset)); }
        target.endpoint = std::move(*endpoint);
    }
    const bool encrypted = std::holds_alternative<net::EncryptedEndpoint>(target.endpoint);
    if (encrypted && single->count("--transport")) { return argument_error("--transport 只适用于普通 DNS 的 IP 目标。"); }
    if (!encrypted && single->count("--ca-file")) { return argument_error("--ca-file 只能用于 DoH 或 DoT 目标。"); }
    if (encrypted) {
        target.tls.ca_file = ca_file;
        if (!net::validate_tls_options(target.tls)) { return argument_error("--ca-file 必须是可读、非空且具有证书边界的 PEM 文件。"); }
    } else if (server_text.empty()) {
        const auto server = net::system_dns_server();
        if (!server) {
            std::println(stderr, "查询失败: 未找到可用的系统 DNS 服务器，请用 -s 或 --dot 指定。");
            return 1;
        }
        target.endpoint = *server;
    }
    report_context.transport = app::target_transport(target);
    if (mail->parsed()) {
        mail_request.tcp_confirmation = !encrypted && mode == app::TransportMode::Auto;
        return cli::run_mail(std::move(report_context), target, mail_request, output_path, overwrite);
    }
    report_context.started_at = std::chrono::system_clock::now();
    const auto result = app::query_target(question, target, *budget);
    return finish_query(result, app::target_address(target), report_context, output_path, overwrite);
}

} // 匿名命名空间

namespace dnslab::cli {

/// 每次创建独立解析器，执行 UTF-8 参数并允许会话提供查询默认值。
int run_command(std::span<const std::string> arguments, const QueryDefaults& defaults) {
    return run(arguments, defaults);
}

} // 命名空间 dnslab::cli
