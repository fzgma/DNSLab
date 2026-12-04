#include "cli/command.hpp"
#include "cli/interactive.hpp"

#include <CLI/CLI.hpp>

#include <cstdio>
#include <exception>
#include <print>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {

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
        CLI::App encoding;
        auto** utf8 = encoding.ensure_utf8(argv);
        std::vector<std::string> arguments;
        for (int index = 1; index < argc; ++index) { arguments.emplace_back(utf8[index]); }
        if (arguments.empty() && dnslab::cli::interactive_terminal()) {
            return dnslab::cli::run_interactive();
        }
        return dnslab::cli::run_command(arguments);
    } catch (const std::system_error& error) {
        report_internal_error("系统操作异常", error.code().value());
    } catch (const std::exception&) {
        report_internal_error("程序运行异常");
    } catch (...) {
        report_internal_error("未知异常");
    }
    return 3;
}
