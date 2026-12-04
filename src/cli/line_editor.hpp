#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace dnslab::cli {

struct LineView { std::string text; std::size_t trailing_columns; };

class LineEditor {
public:
    /// 返回当前编辑行。
    const std::string& line() const noexcept { return line_; }
    /// 返回 UTF-8 字节游标。
    std::size_t cursor() const noexcept { return cursor_; }
    /// 插入一个完整 UTF-8 字符或文本。
    void insert(std::string_view text);
    /// 删除游标前一个 Unicode 码点。
    void backspace();
    /// 删除游标后一个 Unicode 码点。
    void erase();
    /// 将游标移到前一个码点。
    void left();
    /// 将游标移到下一个码点。
    void right();
    /// 将游标移到行首。
    void home() noexcept { cursor_ = 0; }
    /// 将游标移到行尾。
    void end() noexcept { cursor_ = line_.size(); }
    /// 查看上一条历史，保留尚未提交的草稿。
    void previous();
    /// 查看下一条历史，到末尾时恢复草稿。
    void next();
    /// 接受当前行并保存至有界会话历史，空行与相邻重复不入历史。
    std::string accept();
    /// 清空当前行而不保存历史。
    void clear();
    /// 补全命令、上下文选项和值或文件路径，返回候选列表。
    std::vector<std::string> complete();
    /// 计算游标之后文本占用的终端列数，用于中文光标定位。
    std::size_t trailing_columns() const;
    /// 将长输入水平滚动到游标附近，避免自动换行破坏重绘。
    LineView viewport(std::size_t width) const;
private:
    std::string line_;
    std::size_t cursor_{};
    std::vector<std::string> history_;
    std::size_t history_index_{};
    std::string draft_;
};

} // 命名空间 dnslab::cli
