#include "cli/terminal.hpp"
#include "cli/interactive.hpp"
#include "cli/line_editor.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <iostream>
#include <print>
#include <string_view>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <csignal>
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace dnslab::cli {
namespace {

#ifdef _WIN32
std::atomic<bool> interrupted_flag{false};
static_assert(std::atomic<bool>::is_always_lock_free);

/// 控制事件线程只置位取消标志，由主线程释放资源并输出。
BOOL WINAPI interrupt_handler(DWORD event) {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) { return FALSE; }
    interrupted_flag.store(true, std::memory_order_relaxed);
    return TRUE;
}
#else
volatile std::sig_atomic_t interrupted_flag = 0;

/// 异步信号处理器只写 sig_atomic_t，不执行分配、输出或资源清理。
void interrupt_handler(int) { interrupted_flag = 1; }
#endif

/// 清除并重绘当前行，按显示列将光标放回中文字符边界。
void redraw(const LineEditor& editor) {
    std::size_t width = 80;
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info) && info.dwSize.X > 6) {
        width = static_cast<std::size_t>(info.dwSize.X);
    }
#else
    winsize size{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 6) { width = size.ws_col; }
#endif
    const auto view = editor.viewport(width - 6);
    std::print("\r\x1b[2Kdns> {}", view.text);
    const auto trailing = view.trailing_columns;
    if (trailing != 0) { std::print("\x1b[{}D", trailing); }
    std::fflush(stdout);
}

/// Tab 扩展公共前缀；歧义候选分行展示后恢复编辑行。
void complete(LineEditor& editor) {
    const auto choices = editor.complete();
    if (choices.size() > 1) {
        std::println();
        const auto shown = std::min(choices.size(), std::size_t{20});
        for (std::size_t index = 0; index < shown; ++index) { std::println("  {}", choices[index]); }
        if (choices.size() > shown) { std::println("另有 {} 项，请继续输入以缩小范围。", choices.size() - shown); }
    }
}

/// 将一个有效 Unicode 码点转换成 UTF-8，拒绝孤立代理项。
std::string encode(unsigned int code) {
    std::string result;
    if (code >= 0xd800 && code <= 0xdfff) { return result; }
    if (code <= 0x7f) { result += static_cast<char>(code); }
    else if (code <= 0x7ff) {
        result += static_cast<char>(0xc0U | (code >> 6U));
        result += static_cast<char>(0x80U | (code & 0x3fU));
    } else if (code <= 0xffff) {
        result += static_cast<char>(0xe0U | (code >> 12U));
        result += static_cast<char>(0x80U | ((code >> 6U) & 0x3fU));
        result += static_cast<char>(0x80U | (code & 0x3fU));
    } else if (code <= 0x10ffff) {
        result += static_cast<char>(0xf0U | (code >> 18U));
        result += static_cast<char>(0x80U | ((code >> 12U) & 0x3fU));
        result += static_cast<char>(0x80U | ((code >> 6U) & 0x3fU));
        result += static_cast<char>(0x80U | (code & 0x3fU));
    }
    return result;
}

/// 处理两平台共用的控制键，返回已完成的行或取消状态。
bool control(unsigned int code, LineEditor& editor, TerminalInput& result) {
    if (code == 3) { editor.clear(); std::println("^C"); result = {InputKind::Cancelled, {}}; return true; }
    if (code == 4 || code == 26) {
        if (editor.line().empty()) { std::println(); result = {InputKind::End, {}}; return true; }
        editor.erase();
    } else if (code == 13 || code == 10) {
        std::println(); result = {InputKind::Line, editor.accept()}; return true;
    } else if (code == 8 || code == 127) { editor.backspace(); }
    else if (code == 9) { complete(editor); }
    else if (code == 1) { editor.home(); }
    else if (code == 5) { editor.end(); }
    else if (code == 21) { editor.clear(); }
    return false;
}

} // 匿名命名空间

struct Terminal::Impl {
#ifdef _WIN32
    bool handler{};
    HANDLE output{GetStdHandle(STD_OUTPUT_HANDLE)};
    DWORD output_mode{};
    bool restore_output{};
    HANDLE input{GetStdHandle(STD_INPUT_HANDLE)};
    DWORD input_mode{};
    bool restore_input{};
#else
    struct sigaction previous{};
    bool handler{};
#endif
    /// 安装只影响当前交互会话的系统处理器，Windows 启用 VT 重绘。
    Impl() {
#ifdef _WIN32
        handler = SetConsoleCtrlHandler(interrupt_handler, TRUE) != 0;
        // 启动器可能继承了忽略 Ctrl+C 的进程组状态；会话显式接收控制事件。
        SetConsoleCtrlHandler(nullptr, FALSE);
        if (GetConsoleMode(input, &input_mode)) {
            restore_input = SetConsoleMode(input, input_mode | ENABLE_PROCESSED_INPUT) != 0;
        }
        if (interactive_terminal() && GetConsoleMode(output, &output_mode)) {
            restore_output = SetConsoleMode(output, output_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
        }
#else
        struct sigaction action{};
        action.sa_handler = interrupt_handler;
        sigemptyset(&action.sa_mask);
        handler = sigaction(SIGINT, &action, &previous) == 0;
#endif
    }
    /// 恢复进入会话前的输出模式及信号处理器。
    ~Impl() {
#ifdef _WIN32
        if (restore_output) { SetConsoleMode(output, output_mode); }
        if (restore_input) { SetConsoleMode(input, input_mode); }
        if (handler) { SetConsoleCtrlHandler(interrupt_handler, FALSE); }
#else
        if (handler) { sigaction(SIGINT, &previous, nullptr); }
#endif
    }
};

Terminal::Terminal() : impl_(std::make_unique<Impl>()) { reset_interrupt(); }
Terminal::~Terminal() = default;
void Terminal::reset_interrupt() noexcept {
#ifdef _WIN32
    interrupted_flag.store(false, std::memory_order_relaxed);
#else
    interrupted_flag = 0;
#endif
}
bool Terminal::interrupted() noexcept {
#ifdef _WIN32
    return interrupted_flag.load(std::memory_order_relaxed);
#else
    return interrupted_flag != 0;
#endif
}

TerminalInput Terminal::read(LineEditor& editor) {
    if (!interactive_terminal()) {
        std::string line;
        if (std::getline(std::cin, line)) { return {InputKind::Line, std::move(line)}; }
        if (interrupted()) { std::cin.clear(); return {InputKind::Cancelled, {}}; }
        return {std::cin.eof() ? InputKind::End : InputKind::Error, {}};
    }
    if (!impl_->handler) { return {InputKind::Error, "无法安装终端中断处理。"}; }
#ifdef _WIN32
    if (!impl_->restore_output) { return {InputKind::Error, "终端不支持 VT 光标控制。"}; }
    struct InputMode {
        HANDLE input{GetStdHandle(STD_INPUT_HANDLE)};
        DWORD previous{};
        bool active{};
        /// 读取 Unicode 按键事件，停用行编辑与快速选择以避免阻塞。
        InputMode() {
            if (GetConsoleMode(input, &previous)) {
                const DWORD mode = (previous | ENABLE_EXTENDED_FLAGS) &
                    ~static_cast<DWORD>(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_QUICK_EDIT_MODE | ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_MOUSE_INPUT);
                active = SetConsoleMode(input, mode) != 0;
            }
        }
        /// 执行查询前恢复控制事件处理，使 Ctrl+C 能触发取消。
        ~InputMode() { if (active) { SetConsoleMode(input, previous); } }
    } mode;
    if (!mode.active) { return {InputKind::Error, "无法设置控制台输入模式。"}; }
    unsigned int surrogate = 0;
    redraw(editor);
    for (;;) {
        if (interrupted()) { editor.clear(); std::println("^C"); return {InputKind::Cancelled, {}}; }
        const auto waited = WaitForSingleObject(mode.input, 50);
        if (waited == WAIT_TIMEOUT) { continue; }
        if (waited != WAIT_OBJECT_0) { return {InputKind::Error, "控制台事件等待失败。"}; }
        INPUT_RECORD record{};
        DWORD count = 0;
        if (!ReadConsoleInputW(mode.input, &record, 1, &count)) { return {InputKind::Error, "控制台按键读取失败。"}; }
        if (count == 0 || record.EventType != KEY_EVENT || !record.Event.KeyEvent.bKeyDown) { continue; }
        const auto& key = record.Event.KeyEvent;
        for (WORD repeat = 0; repeat < key.wRepeatCount; ++repeat) {
            TerminalInput result{};
            const auto code = static_cast<unsigned int>(key.uChar.UnicodeChar);
            if (control(code, editor, result)) { return result; }
            switch (key.wVirtualKeyCode) {
            case VK_UP: editor.previous(); break;
            case VK_DOWN: editor.next(); break;
            case VK_LEFT: editor.left(); break;
            case VK_RIGHT: editor.right(); break;
            case VK_HOME: editor.home(); break;
            case VK_END: editor.end(); break;
            case VK_DELETE: editor.erase(); break;
            default:
                if (code >= 0xd800 && code <= 0xdbff) { surrogate = code; }
                else if (code >= 0xdc00 && code <= 0xdfff && surrogate != 0) {
                    editor.insert(encode(0x10000 + ((surrogate - 0xd800) << 10U) + code - 0xdc00)); surrogate = 0;
                } else if (code >= 32 && code != 127) { surrogate = 0; editor.insert(encode(code)); }
                break;
            }
        }
        redraw(editor);
    }
#else
    struct InputMode {
        termios previous{};
        bool active{};
        /// 设置非规范输入，控制字符由编辑器处理而不是内核回显。
        InputMode() {
            if (tcgetattr(STDIN_FILENO, &previous) == 0) {
                auto mode = previous;
                mode.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO | ISIG | IEXTEN));
                mode.c_iflag &= static_cast<tcflag_t>(~(IXON | ICRNL));
                mode.c_cc[VMIN] = 0;
                mode.c_cc[VTIME] = 0;
                active = tcsetattr(STDIN_FILENO, TCSANOW, &mode) == 0;
            }
        }
        /// 执行查询或退出前恢复规范模式及终端原有信号行为。
        ~InputMode() { if (active) { tcsetattr(STDIN_FILENO, TCSANOW, &previous); } }
    } mode;
    if (!mode.active) { return {InputKind::Error, "无法设置终端输入模式。"}; }
    // 返回 -1 表示无字节，-2 表示 EOF 或不可恢复的读取错误。
    const auto byte = [](int timeout) -> int {
        pollfd descriptor{STDIN_FILENO, POLLIN, 0};
        const int ready = poll(&descriptor, 1, timeout);
        if (ready < 0) { return errno == EINTR ? -1 : -2; }
        if (ready == 0) { return -1; }
        unsigned char value{};
        const auto count = ::read(STDIN_FILENO, &value, 1);
        if (count == 1) { return value; }
        return count < 0 && (errno == EINTR || errno == EAGAIN) ? -1 : -2;
    };
    std::string pending;
    int expected = 0;
    redraw(editor);
    for (;;) {
        if (interrupted()) { editor.clear(); std::println("^C"); return {InputKind::Cancelled, {}}; }
        const int code = byte(50);
        if (code == -1) { continue; }
        if (code == -2) { return {InputKind::End, {}}; }
        TerminalInput result{};
        if (control(static_cast<unsigned int>(code), editor, result)) { return result; }
        if (code == 27) {
            const int introducer = byte(30);
            if (introducer == '[' || introducer == 'O') {
                std::string sequence;
                for (int count = 0; count < 8; ++count) {
                    const int next = byte(30);
                    if (next < 0) { break; }
                    sequence += static_cast<char>(next);
                    if (next >= 0x40 && next <= 0x7e) { break; }
                }
                if (sequence == "A") { editor.previous(); }
                else if (sequence == "B") { editor.next(); }
                else if (sequence == "C") { editor.right(); }
                else if (sequence == "D") { editor.left(); }
                else if (sequence == "H" || sequence == "1~" || sequence == "7~") { editor.home(); }
                else if (sequence == "F" || sequence == "4~" || sequence == "8~") { editor.end(); }
                else if (sequence == "3~") { editor.erase(); }
            }
            pending.clear(); expected = 0;
        } else if (code >= 32 && code != 127) {
            if (code < 128) { pending.clear(); expected = 0; editor.insert(encode(static_cast<unsigned int>(code))); }
            else if (code >= 0xc2 && code <= 0xf4) {
                pending.assign(1, static_cast<char>(code)); expected = code < 0xe0 ? 2 : code < 0xf0 ? 3 : 4;
            } else if (code >= 0x80 && code <= 0xbf && expected != 0) {
                pending += static_cast<char>(code);
                if (pending.size() == static_cast<std::size_t>(expected)) {
                    unsigned int value = static_cast<unsigned char>(pending[0]) & (0x7fU >> expected);
                    for (std::size_t index = 1; index < pending.size(); ++index) {
                        value = (value << 6U) | (static_cast<unsigned char>(pending[index]) & 0x3fU);
                    }
                    if ((expected == 2 && value >= 0x80) || (expected == 3 && value >= 0x800) || (expected == 4 && value >= 0x10000)) {
                        editor.insert(encode(value));
                    }
                    pending.clear(); expected = 0;
                }
            }
        }
        redraw(editor);
    }
#endif
}

} // 命名空间 dnslab::cli
