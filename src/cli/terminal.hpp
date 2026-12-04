#pragma once

#include <memory>
#include <string>

namespace dnslab::cli {

class LineEditor;
enum class InputKind { Line, End, Cancelled, Error };
struct TerminalInput { InputKind kind; std::string text; };

class Terminal {
public:
    /// 安装会话级中断处理，退出时恢复原处理器。
    Terminal();
    /// 恢复控制台与信号资源。
    ~Terminal();
    /// 以平台终端事件编辑一行，重定向时读取 UTF-8 文本。
    TerminalInput read(LineEditor& editor);
    /// 在下一次输入或命令前清除上一次中断状态。
    static void reset_interrupt() noexcept;
    /// 读取信号处理器设置的取消标志，不执行任何终端操作。
    static bool interrupted() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // 命名空间 dnslab::cli
