#include "cli/mail.hpp"

#include "cli/output.hpp"
#include "dns/idn.hpp"
#include "report/file_writer.hpp"

#include <array>
#include <chrono>
#include <cstdio>
#include <exception>
#include <format>
#include <print>
#include <string>

namespace dnslab::cli {
namespace {

std::string_view section_title(std::string_view id) {
    if (id == "mx") { return "MX"; }
    if (id == "spf") { return "SPF"; }
    if (id == "dmarc") { return "DMARC"; }
    if (id == "dkim") { return "DKIM"; }
    if (id == "mta_sts") { return "MTA-STS"; }
    if (id == "tls_rpt") { return "TLS-RPT"; }
    return id;
}

std::string_view severity_label(app::MailSeverity severity) {
    switch (severity) {
    case app::MailSeverity::Pass: return "通过";
    case app::MailSeverity::Info: return "提示";
    case app::MailSeverity::Warning: return "警告";
    case app::MailSeverity::Error: return "错误";
    }
    return "未知";
}

/// DKIM 公钥等长记录在终端截断展示，完整内容保留在报告中。
std::string shortened(const std::string& record) {
    constexpr std::size_t limit = 120;
    if (record.size() <= limit) { return record; }
    // 记录已转义为 ASCII，按字节截断不会破坏字符。
    return std::format("{}...（共 {} 字符）", record.substr(0, limit), record.size());
}

} // 匿名命名空间

int print_mail(const app::MailRequest& request, const app::MailResult& result, std::string_view server) {
    std::println("邮件体检: {}\nDNS 服务器: {}", dns::format_display_name(request.domain), server);
    std::array<std::size_t, 4> counts{};
    for (const auto& section : result.sections) {
        std::println("\n{}", section_title(section.id));
        for (const auto& record : section.records) { std::println("  记录: {}", shortened(record)); }
        for (const auto& finding : section.findings) {
            ++counts[static_cast<std::size_t>(finding.severity)];
            std::println("  [{}] {}", severity_label(finding.severity), finding.message);
            for (const auto index : finding.lookups) {
                if (const auto& outcome = result.lookups[index].outcome; !outcome) {
                    std::print("         原因: ");
                    print_query_error(stdout, outcome.error());
                    std::println("");
                    break;
                }
            }
        }
    }
    std::println("\n小结: 错误 {}，警告 {}，提示 {}，通过 {}；DNS 查询 {} 次，耗时 {:.1f} 毫秒",
        counts[static_cast<std::size_t>(app::MailSeverity::Error)],
        counts[static_cast<std::size_t>(app::MailSeverity::Warning)],
        counts[static_cast<std::size_t>(app::MailSeverity::Info)],
        counts[static_cast<std::size_t>(app::MailSeverity::Pass)], result.lookups.size(),
        std::chrono::duration<double, std::milli>(result.elapsed).count());
    std::println("仅检查 DNS 记录：未连接 SMTP，未抓取 MTA-STS 策略文件，未检查组织域回退。保存完整证据: -o <文件>");
    return counts[static_cast<std::size_t>(app::MailSeverity::Error)] != 0 ? 1 : 0;
}

int run_mail(report::Context context, const app::QueryTarget& target, const app::MailRequest& request,
             std::string_view output_path, bool overwrite) {
    context.command = "mail";
    context.started_at = std::chrono::system_clock::now();
    const auto server = app::target_address(target);
    const auto result = app::check_mail(request, [&](const dns::DnsQuestion& question, bool over_tcp) {
        if (!over_tcp) { return app::query_target(question, target, context.timeout); }
        auto confirmation = target;
        confirmation.mode = app::TransportMode::Tcp;
        return app::query_target(question, confirmation, context.timeout);
    });
    const int exit_code = print_mail(request, result, server);
    if (output_path.empty()) { return exit_code; }
    try {
        const auto content = report::make_mail_document(context, request, result, server).dump(2) + "\n";
        const auto saved = report::write_file(output_path, content, overwrite);
        if (!saved) {
            std::println(stderr, "报告保存失败（系统错误码 {}）。", saved.error().system_error.value());
            return 3;
        }
        std::println("报告已保存: {}", output_path);
    } catch (const std::exception&) {
        std::println(stderr, "报告生成或保存失败。");
        return 3;
    }
    return exit_code;
}

} // 命名空间 dnslab::cli
