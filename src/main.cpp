#include "dnslab/version.hpp"

#include "app/compare.hpp"
#include "app/encrypted_query.hpp"
#include "app/query.hpp"
#include "cli/output.hpp"
#include "dns/name_codec.hpp"
#include "net/deadline.hpp"
#include "net/encrypted_transport.hpp"
#include "net/endpoint.hpp"
#include "report/file_writer.hpp"
#include "report/report.hpp"

#include <CLI/CLI.hpp>

#include <chrono>
#include <cstdio>
#include <exception>
#include <format>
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

/// 将全量比较预检失败转换为中文参数错误，不启动任何服务器查询。
int compare_argument_error(const dnslab::app::CompareError& error) {
    using dnslab::app::CompareErrorCode;
    std::string message;
    switch (error.code) {
    case CompareErrorCode::TooFewServers:
        message = "compare 至少需要两个不同的 --server 端点。";
        break;
    case CompareErrorCode::DuplicateEndpoint:
        message = "compare 不接受规范化后相同的服务器端点。";
        break;
    case CompareErrorCode::InvalidMode:
        message = "--transport 只能为 auto、udp 或 tcp。";
        break;
    case CompareErrorCode::InvalidTimeout:
        message = "--timeout-ms 的取值范围为 100–30000。";
        break;
    case CompareErrorCode::InvalidEndpoint:
        message = "普通 DNS 的 IP 服务器端点无效。";
        break;
    case CompareErrorCode::Encode:
        message = "比较查询无法编码。";
        if (error.encode_error) {
            message += std::format("（错误码 {}，标签索引 {}）",
                static_cast<int>(error.encode_error->code), error.encode_error->label_index);
        }
        break;
    }
    if (error.input_index) {
        message += std::format("服务器序号为 {}。", *error.input_index + 1);
    }
    return argument_error(message);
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
int save_report(const dnslab::report::Context& context, std::string_view path, bool overwrite,
                std::chrono::microseconds elapsed, nlohmann::json results, int exit_code) {
    try {
        const auto content = dnslab::report::make_document(context, elapsed, std::move(results)).dump(2) + "\n";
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

/// 校验全部服务器后执行比较，展示每项结果并按内部错误优先的规则返回退出码。
int run_comparison(const dnslab::dns::DnsQuestion& question,
                   std::span<const std::string> server_inputs,
                   dnslab::app::TransportMode mode, std::chrono::milliseconds budget,
                   dnslab::report::Context context, std::string_view output_path, bool overwrite) {
    using namespace dnslab;
    if (server_inputs.size() < 2) {
        return argument_error("compare 至少需要两个不同的 --server 端点。");
    }
    std::vector<std::string_view> inputs;
    inputs.reserve(server_inputs.size());
    for (const auto& server : server_inputs) {
        inputs.emplace_back(server);
    }
    // 先解析完整列表并按地址字节与端口去重，后面的无效输入不能让前面的目标先收到请求。
    const auto servers = net::parse_unique_endpoints(inputs);
    if (!servers) {
        const auto& error = servers.error();
        if (error.first_duplicate_index) {
            return argument_error(std::format("第 {} 个服务器与第 {} 个服务器重复。",
                error.input_index + 1, *error.first_duplicate_index + 1));
        }
        return argument_error(std::format("第 {} 个 IP 服务器地址无效，字节偏移为 {}。",
            error.input_index + 1, error.error.offset));
    }
    context.started_at = std::chrono::system_clock::now();
    const auto result = app::compare_servers(question, *servers, mode, budget);
    if (!result) {
        return compare_argument_error(result.error());
    }
    cli::print_comparison(stdout, stderr, *result);
    int exit_code = 0;
    for (const auto& entry : result->entries) {
        if (!entry.outcome) {
            if (query_exit_code(entry.outcome.error()) == 3) {
                exit_code = 3;
                break;
            }
            exit_code = 1;
        }
    }
    if (!output_path.empty()) {
        return save_report(context, output_path, overwrite, result->elapsed,
                           report::make_results(*result), exit_code);
    }
    return exit_code;
}

/// 中文化帮助模板和默认选项说明，并让后续子命令继承相同配置。
void localize_help(CLI::App& command) {
    const auto formatter = command.get_formatter();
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
int run(int argc, char* argv[]) {
    using namespace dnslab;
    CLI::App command{"DNSLab：DNS 查询与诊断工具。", "dnslab"};
    localize_help(command);
    command.require_subcommand(0, 1);

    auto* query = command.add_subcommand("query", "通过 UDP、TCP、HTTPS 或 TLS 查询一个 DNS 服务器");
    query->group("命令");
    // CLI11 在复制选项默认分组前创建继承的帮助项，因此这里重建以应用中文分组。
    query->set_help_flag("-h,--help", "显示帮助并退出");
    std::string name;
    std::string server_text;
    std::string doh_text;
    std::string dot_text;
    std::string type_text{"A"};
    std::string transport_text{"auto"};
    std::string timeout_text{"1500"};
    std::string ca_file;
    std::string output_path;
    bool overwrite = false;

    single_value(query->add_option("名称", name, "DNS 域名；根名称使用 '.'"))
        ->type_name("域名")->required();
    auto* server_option = single_value(query->add_option(
        "-s,--server", server_text, "普通 DNS 的 IP 地址与可选端口，默认端口为 53"))->type_name("地址");
    auto* doh_option = single_value(query->add_option(
        "--doh", doh_text, "DoH 服务器的 HTTPS 地址"))->type_name("HTTPS地址");
    auto* dot_option = single_value(query->add_option(
        "--dot", dot_text, "DoT 服务器的主机名或 IP，默认端口为 853"))->type_name("主机[:端口]");
    single_value(query->add_option("-t,--type", type_text, "记录类型，不区分大小写"))
        ->type_name("A|AAAA")->default_str("A");
    auto* transport_option = single_value(query->add_option(
        "-T,--transport", transport_text, "普通 DNS 的传输方式，仅与 --server 配合使用"))
        ->type_name("auto|udp|tcp")->default_str("auto");
    single_value(query->add_option("--timeout-ms", timeout_text, "整个查询的超时预算，单位为毫秒"))
        ->type_name("100..30000")->default_str("1500");
    auto* ca_option = single_value(query->add_option(
        "--ca-file", ca_file, "DoH 或 DoT 使用的 PEM CA 文件，默认使用系统信任"))
        ->type_name("PEM文件");
    auto* query_output = single_value(query->add_option(
        "-o,--output", output_path, "保存完整 JSON 报告，默认拒绝覆盖已有文件"))->type_name("路径");
    auto* query_force = query->add_flag("-f,--force", overwrite, "配合 --output 允许替换已有报告")
        ->multi_option_policy(CLI::MultiOptionPolicy::Throw);

    auto* compare = command.add_subcommand("compare", "依次查询多个普通 DNS 服务器并展示响应差异");
    compare->group("命令");
    compare->set_help_flag("-h,--help", "显示帮助并退出");
    std::vector<std::string> compare_servers;
    // 顶层只允许一个子命令，共用查询参数不会合并两种命令的输入。
    single_value(compare->add_option("名称", name, "DNS 域名；根名称使用 '.'"))
        ->type_name("域名")->required();
    // 容器选项默认可吞并连续参数；显式限制每次只取一个值，重复选项的值则全部保留。
    compare->add_option("-s,--server", compare_servers, "普通 DNS 的 IP 端点，重复指定至少两个不同端点")
        ->expected(1)->allow_extra_args(false)->multi_option_policy(CLI::MultiOptionPolicy::TakeAll)
        ->type_name("地址");
    single_value(compare->add_option("-t,--type", type_text, "记录类型，不区分大小写"))
        ->type_name("A|AAAA")->default_str("A");
    single_value(compare->add_option("-T,--transport", transport_text, "每台服务器的普通 DNS 传输方式"))
        ->type_name("auto|udp|tcp")->default_str("auto");
    single_value(compare->add_option("--timeout-ms", timeout_text, "每台服务器独立的查询总预算，单位为毫秒"))
        ->type_name("100..30000")->default_str("1500");
    auto* compare_output = single_value(compare->add_option(
        "-o,--output", output_path, "保存全部服务器的 JSON 报告，默认拒绝覆盖已有文件"))->type_name("路径");
    auto* compare_force = compare->add_flag("-f,--force", overwrite, "配合 --output 允许替换已有报告")
        ->multi_option_policy(CLI::MultiOptionPolicy::Throw);

    try {
        // Windows 从宽字符命令行重建 UTF-8 参数，避免中文 CA 路径经过本机代码页后失真。
        command.parse(argc, command.ensure_utf8(argv));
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
        return argument_error(std::format("{}（解析错误码 {}）请使用 --help、query --help 或 compare --help 查看用法。",
                                           parse_error_reason(error.get_exit_code()),
                                           error.get_exit_code()));
    }
    if (!query->parsed() && !compare->parsed()) {
        std::print("{}", command.help());
        return 0;
    }
    if ((query_output->count() != 0 || compare_output->count() != 0) && output_path.empty()) {
        return argument_error("--output 必须指定非空文件路径。");
    }
    if ((query_force->count() != 0 || compare_force->count() != 0) && output_path.empty()) {
        return argument_error("--force 必须与 --output 配合使用。");
    }
    if (output_path.find('\0') != std::string::npos) {
        return argument_error("--output 路径不能包含 NUL。");
    }

    const bool encrypted = query->parsed() && server_option->count() == 0;
    if (query->parsed()) {
        const auto targets = server_option->count() + doh_option->count() + dot_option->count();
        if (targets != 1) {
            return argument_error("query 必须且只能指定 --server、--doh、--dot 中的一项。");
        }
        if (encrypted && transport_option->count() != 0) {
            return argument_error("--transport 只能与 --server 配合使用。");
        }
        if (!encrypted && ca_option->count() != 0) {
            return argument_error("--ca-file 只能与 --doh 或 --dot 配合使用。");
        }
        if (ca_option->count() != 0 && ca_file.empty()) {
            return argument_error("--ca-file 必须指定可读的 PEM 文件。");
        }
    }

    type_text = ascii_upper(std::move(type_text));
    if (type_text != "A" && type_text != "AAAA") {
        return argument_error("--type 只能为 A 或 AAAA。");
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
    auto parsed_name = dns::parse_ascii_name(name);
    if (!parsed_name) {
        return argument_error(std::format("DNS 查询名称无效，字节偏移为 {}。",
                                           parsed_name.error().offset));
    }
    const dns::DnsQuestion question{
        std::move(*parsed_name), static_cast<std::uint16_t>(type_text == "A" ? 1 : 28), 1};
    report::Context report_context{std::string{version}, compare->parsed() ? "compare" : "query",
        question, transport_text, *budget, ca_file};

    if (compare->parsed()) {
        return run_comparison(question, compare_servers, mode, *budget,
                              std::move(report_context), output_path, overwrite);
    }
    if (!encrypted) {
        const auto server = net::parse_endpoint(server_text);
        if (!server) {
            return argument_error(std::format("IP 服务器地址无效，字节偏移为 {}。",
                                               server.error().offset));
        }
        report_context.started_at = std::chrono::system_clock::now();
        const auto result = app::query_server(question, *server, mode, *budget);
        int exit_code = 0;
        if (!result) {
            cli::print_error(stdout, stderr, net::format_endpoint(*server),
                             transport_text, question, result.error());
            exit_code = query_exit_code(result.error());
        } else {
            cli::print_result(stdout, *result);
        }
        if (!output_path.empty()) {
            auto item = result ? report::make_result(*result) :
                report::make_failure(net::format_endpoint(*server), result.error());
            return save_report(report_context, output_path, overwrite,
                result ? result->elapsed : result.error().elapsed,
                nlohmann::json::array({std::move(item)}), exit_code);
        }
        return exit_code;
    }

    const bool doh = doh_option->count() != 0;
    const auto server = doh ? net::parse_doh_endpoint(doh_text) : net::parse_dot_endpoint(dot_text);
    if (!server) {
        return argument_error(std::format("{}无效，字节偏移为 {}。",
                                           doh ? "HTTPS 地址" : "TLS 服务器地址",
                                           server.error().offset));
    }
    const net::TlsOptions tls{ca_file};
    const auto valid_tls = net::validate_tls_options(tls);
    if (!valid_tls) {
        return argument_error("--ca-file 必须是可读、非空且具有证书边界的 PEM 文件。");
    }
    // 加密查询始终交给严格校验证书的用例；失败不能切换到普通 DNS。
    report_context.transport = doh ? "doh" : "dot";
    report_context.started_at = std::chrono::system_clock::now();
    const auto result = app::query_encrypted(question, *server, *budget, tls);
    int exit_code = 0;
    if (!result) {
        cli::print_error(stdout, stderr, server->address,
                         doh ? "doh" : "dot", question, result.error());
        exit_code = query_exit_code(result.error());
    } else {
        cli::print_result(stdout, *result);
    }
    if (!output_path.empty()) {
        auto item = result ? report::make_result(*result) :
            report::make_failure(server->address, result.error());
        return save_report(report_context, output_path, overwrite,
            result ? result->elapsed : result.error().elapsed,
            nlohmann::json::array({std::move(item)}), exit_code);
    }
    return exit_code;
}

/// 尽力输出内部错误，避免错误流失效时再次抛出而中止退出码处理。
void report_internal_error(std::string_view message, int system_code = 0) noexcept {
    try {
        if (system_code != 0) {
            std::println(stderr, "内部错误: {}（错误码 {}）。", message, system_code);
        } else {
            std::println(stderr, "内部错误: {}。", message);
        }
    } catch (...) {
        // 错误流本身可能已关闭；此时保留内部错误退出码，不继续写入同一通道。
    }
}

} // 匿名命名空间

/// 将未处理异常转换为中文诊断和内部错误退出码。
int main(int argc, char* argv[]) {
    try {
        return run(argc, argv);
    } catch (const std::system_error& error) {
        report_internal_error("系统操作异常", error.code().value());
    } catch (const std::exception&) {
        report_internal_error("程序运行异常");
    } catch (...) {
        report_internal_error("未知异常");
    }
    return 3;
}
