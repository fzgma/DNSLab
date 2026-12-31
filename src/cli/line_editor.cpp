#include "cli/line_editor.hpp"
#include "dns/query_type.hpp"
#include "net/endpoint.hpp"

#include <algorithm>
#include <filesystem>
#include <system_error>

namespace dnslab::cli {
namespace {

/// 判断 UTF-8 后续字节，使移动和删除不会切开中文字符。
bool continuation(char byte) { return (static_cast<unsigned char>(byte) & 0xc0U) == 0x80U; }

/// 返回指定位置之前的码点边界。
std::size_t before(std::string_view text, std::size_t position) {
    if (position == 0) { return 0; }
    --position;
    while (position != 0 && continuation(text[position])) { --position; }
    return position;
}

/// 返回指定位置之后的码点边界。
std::size_t after(std::string_view text, std::size_t position) {
    if (position == text.size()) { return position; }
    ++position;
    while (position < text.size() && continuation(text[position])) { ++position; }
    return position;
}

struct Token { std::size_t start, end; std::string text; };

/// 为补全保留参数跨度，允许尚未闭合的引号。
std::vector<Token> tokens(std::string_view text) {
    std::vector<Token> result;
    std::size_t index = 0;
    while (index < text.size()) {
        if (text[index] == ' ' || text[index] == '\t') { ++index; continue; }
        Token token{index, index, {}};
        char quote = 0;
        for (; index < text.size(); ++index) {
            const auto byte = text[index];
            if (quote != 0) {
                if (byte == quote) { quote = 0; } else { token.text += byte; }
            } else if (byte == '\'' || byte == '"') { quote = byte; }
            else if (byte == ' ' || byte == '\t') { break; }
            else { token.text += byte; }
        }
        token.end = index;
        result.push_back(std::move(token));
    }
    return result;
}

/// 以 UTF-8 返回文件系统路径，避免 Windows 本地代码页转换。
std::string utf8_path(const std::filesystem::path& path) {
    const auto value = path.u8string();
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}

/// 枚举用户指定父目录中的匹配路径，不创建文件。
std::vector<std::string> paths(std::string_view prefix) {
    const auto separator = prefix.find_last_of("/\\");
    const auto parent = separator == std::string_view::npos ? "" : std::string(prefix.substr(0, separator + 1));
    const auto filename = separator == std::string_view::npos ? prefix : prefix.substr(separator + 1);
    std::error_code error;
    std::filesystem::directory_iterator entries(
        parent.empty() ? std::filesystem::path{"."} : std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(parent.data()), parent.size())), error);
    std::vector<std::string> result;
    while (!error && entries != std::filesystem::directory_iterator{}) {
        const auto name = utf8_path(entries->path().filename());
        if (name.starts_with(filename)) {
            auto candidate = parent + name;
            if (entries->is_directory(error)) { candidate += '/'; }
            if (!error) { result.push_back(std::move(candidate)); }
        }
        entries.increment(error);
    }
    return result;
}

/// 按当前命令选择可补全选项，避免推荐其他子命令专有参数。
std::vector<std::string> options(std::string_view command) {
    std::vector<std::string> result{"--help", "--timeout-ms", "--output", "--force"};
    if (command != "reverse" && command != "mail") { result.push_back("--type"); }
    if (command == "query" || command == "reverse" || command == "compare" || command == "mail") {
        result.insert(result.end(), {"--server", "--transport", "--ca-file"});
        if (command != "compare") { result.push_back("--dot"); }
        if (command == "mail") { result.insert(result.end(), {"--selector", "--no-guess"}); }
    } else if (command == "diagnose" || command == "trace") {
        if (command == "diagnose") { result.insert(result.end(), {"--profile", "--trace"}); }
        result.insert(result.end(), {"--root", "--total-timeout-ms", "--max-queries", "--max-depth", "--authority-port", "--verbose"});
    }
    return result;
}

/// 估算终端字符宽度，覆盖中文宽字符、组合符和常见补充平面字符。
std::size_t columns(std::string_view text) {
    std::size_t width = 0;
    for (std::size_t index = 0; index < text.size();) {
        const auto next = after(text, index);
        const auto first = static_cast<unsigned char>(text[index]);
        unsigned int code = first;
        if (next - index > 1) {
            code = first & (0x7fU >> (next - index));
            for (auto cursor = index + 1; cursor < next; ++cursor) {
                code = (code << 6U) | (static_cast<unsigned char>(text[cursor]) & 0x3fU);
            }
        }
        const bool combining = (code >= 0x300 && code <= 0x36f) || (code >= 0xfe00 && code <= 0xfe0f);
        const bool wide = (code >= 0x1100 && code <= 0x115f) || (code >= 0x2e80 && code <= 0xa4cf) ||
            (code >= 0xac00 && code <= 0xd7a3) || (code >= 0xf900 && code <= 0xfaff) ||
            (code >= 0xfe10 && code <= 0xfe6f) || (code >= 0xff01 && code <= 0xff60) ||
            (code >= 0x1f300 && code <= 0x1faff) || (code >= 0x20000 && code <= 0x3fffd);
        width += combining ? 0U : wide ? 2U : 1U;
        index = next;
    }
    return width;
}

} // 匿名命名空间

void LineEditor::insert(std::string_view text) { line_.insert(cursor_, text); cursor_ += text.size(); }
void LineEditor::backspace() { const auto start = before(line_, cursor_); line_.erase(start, cursor_ - start); cursor_ = start; }
void LineEditor::erase() { line_.erase(cursor_, after(line_, cursor_) - cursor_); }
void LineEditor::left() { cursor_ = before(line_, cursor_); }
void LineEditor::right() { cursor_ = after(line_, cursor_); }
void LineEditor::previous() {
    if (history_.empty() || history_index_ == 0) { return; }
    if (history_index_ == history_.size()) { draft_ = line_; }
    line_ = history_[--history_index_]; end();
}
void LineEditor::next() {
    if (history_index_ == history_.size()) { return; }
    ++history_index_;
    line_ = history_index_ == history_.size() ? draft_ : history_[history_index_]; end();
}
std::string LineEditor::accept() {
    const auto result = line_;
    if (line_.find_first_not_of(" \t\r") != std::string::npos && (history_.empty() || history_.back() != line_)) {
        if (history_.size() == 200) { history_.erase(history_.begin()); }
        history_.push_back(line_);
    }
    clear();
    return result;
}
void LineEditor::clear() { line_.clear(); cursor_ = 0; history_index_ = history_.size(); draft_.clear(); }
std::size_t LineEditor::trailing_columns() const { return columns(std::string_view(line_).substr(cursor_)); }

LineView LineEditor::viewport(std::size_t width) const {
    width = std::max(width, std::size_t{2});
    std::size_t start = cursor_;
    std::size_t used = 0;
    while (start != 0) {
        const auto previous = before(line_, start);
        const auto size = columns(std::string_view(line_).substr(previous, start - previous));
        if (used + size >= width) { break; }
        used += size; start = previous;
    }
    auto finish = cursor_;
    while (finish < line_.size()) {
        const auto next = after(line_, finish);
        const auto size = columns(std::string_view(line_).substr(finish, next - finish));
        if (used + size > width) { break; }
        used += size; finish = next;
    }
    return {line_.substr(start, finish - start), columns(std::string_view(line_).substr(cursor_, finish - cursor_))};
}

std::vector<std::string> LineEditor::complete() {
    const auto preceding = tokens(std::string_view(line_).substr(0, cursor_));
    auto words = preceding;
    const bool new_word = words.empty() || words.back().end != cursor_;
    if (new_word) { words.push_back({cursor_, cursor_, {}}); }
    const auto& token = words.back();
    const auto previous = words.size() > 1 ? words[words.size() - 2].text : "";
    const auto& prefix = token.text;
    std::vector<std::string> choices;
    bool file = previous == "--profile" || previous == "--ca-file" || previous == "--output" || previous == "-o";
    if (words.size() == 1 || (words.size() == 2 && words[0].text == "help")) {
        choices = {"server", "type", "timeout", "show", "help", "exit", "query", "reverse", "compare", "diagnose", "trace", "mail"};
    } else if (words.size() == 2 && previous == "server") { choices = {"system"}; }
    else if (previous == "type" || previous == "-t" || previous == "--type") { for (const auto& type : dns::supported_query_types) { choices.emplace_back(type.name); } }
    else if (previous == "-T" || previous == "--transport") { choices = {"auto", "udp", "tcp"}; }
    else if (file) { choices = paths(prefix); }
    else if (prefix.starts_with('-')) { const auto command = words[0].text;
        if (command == "reverse" || net::parse_ip_address(command)) { choices = options("reverse"); }
        else { choices = options(command == "compare" || command == "diagnose" || command == "trace" || command == "mail" ? command : "query"); }
    }
    std::erase_if(choices, [&](const auto& value) { return !value.starts_with(prefix); });
    std::ranges::sort(choices);
    if (choices.empty()) { return choices; }
    auto common = choices.front();
    for (const auto& value : choices) {
        std::size_t length = 0;
        while (length < common.size() && length < value.size() && common[length] == value[length]) { ++length; }
        common.resize(length);
    }
    // 公共前缀不能停在不同中文字符共享的 UTF-8 前导字节中间。
    while (!common.empty() && common.size() < choices.front().size() && continuation(choices.front()[common.size()])) { common.pop_back(); }
    if (common.size() <= prefix.size() && choices.size() != 1) { return choices; }
    const auto all = tokens(line_);
    auto finish = cursor_;
    for (const auto& item : all) { if (item.start == token.start) { finish = item.end; break; } }
    if (file && common.find_first_of(" \t") != std::string::npos) {
        const auto quote = common.find('"') == std::string::npos ? '"' : '\'';
        common = quote + common + quote;
    }
    const bool directory = choices.size() == 1 && (choices.front().ends_with('/') || choices.front().ends_with('\\'));
    if (choices.size() == 1 && !directory && (finish == line_.size() || line_[finish] != ' ')) { common += ' '; }
    line_.replace(token.start, finish - token.start, common);
    cursor_ = token.start + common.size();
    return choices;
}

} // 命名空间 dnslab::cli
