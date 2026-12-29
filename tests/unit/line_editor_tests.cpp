#include "cli/line_editor.hpp"
#include "net/cancellation.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>

namespace {
using dnslab::cli::LineEditor;

/// 将测试路径转换成 UTF-8，与交互输入使用同一编码。
std::string path_text(const std::filesystem::path& path) {
    const auto text = path.generic_u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}

TEST_CASE("交互编辑保留中文码点与历史草稿", "[interactive]") {
    LineEditor editor;
    SECTION("中文插入移动和删除") {
        editor.insert("中文A");
        editor.home();
        CHECK(editor.trailing_columns() == 5);
        editor.right(); editor.erase();
        CHECK(editor.line() == "中A");
        editor.backspace();
        CHECK(editor.line() == "A");
        editor.insert("文"); editor.end(); editor.backspace();
        CHECK(editor.accept() == "文");
        CHECK(editor.line().empty());
    }
    SECTION("长行水平滚动保留中文边界") {
        editor.insert("abcdefghijklmnopqrstuvwxyz中文");
        CHECK(editor.viewport(8).text == "xyz中文");
        CHECK(editor.viewport(8).trailing_columns == 0);
        editor.home();
        CHECK(editor.viewport(8).text == "abcdefgh");
        CHECK(editor.viewport(8).trailing_columns == 8);
    }
    SECTION("草稿和相邻去重") {
        editor.insert("show"); editor.accept();
        editor.insert("show"); editor.accept();
        editor.insert("type AAAA"); editor.accept();
        editor.insert("草稿");
        editor.previous(); CHECK(editor.line() == "type AAAA");
        editor.previous(); CHECK(editor.line() == "show");
        editor.previous(); CHECK(editor.line() == "show");
        editor.next(); CHECK(editor.line() == "type AAAA");
        editor.next(); CHECK(editor.line() == "草稿");
        editor.clear(); editor.previous(); CHECK(editor.line() == "type AAAA");
    }
    SECTION("历史有界且空行不保存") {
        for (int index = 0; index < 205; ++index) { editor.insert(std::to_string(index)); editor.accept(); }
        editor.insert("  "); editor.accept();
        for (int index = 0; index < 210; ++index) { editor.previous(); }
        CHECK(editor.line() == "5");
    }
}

TEST_CASE("交互补全按命令上下文和文件路径定位", "[interactive]") {
    LineEditor editor;
    SECTION("唯一命令和上下文选项") {
        editor.insert("diag");
        CHECK(editor.complete().size() == 1);
        CHECK(editor.line() == "diagnose ");
        editor.insert("example.com --pr");
        CHECK(editor.complete() == std::vector<std::string>{"--profile"});
        CHECK(editor.line() == "diagnose example.com --profile ");
    }
    SECTION("反向解析和系统 DNS 补全") {
        editor.insert("rev");
        CHECK(editor.complete() == std::vector<std::string>{"reverse"});
        editor.insert("::1 --dot");
        CHECK(editor.complete() == std::vector<std::string>{"--dot"});
        editor.clear(); editor.insert("192.0.2.1 --ty");
        CHECK(editor.complete().empty());
        editor.clear(); editor.insert("server sys");
        CHECK(editor.complete() == std::vector<std::string>{"system"});
    }
    SECTION("诊断追加追踪及其限制") {
        editor.insert("diagnose example.com --tra");
        CHECK(editor.complete() == std::vector<std::string>{"--trace"});
        editor.insert("--roo");
        CHECK(editor.complete() == std::vector<std::string>{"--root"});
    }
    SECTION("补全不破坏游标后参数") {
        editor.insert("trace example.com --verb -t AAAA");
        for (int index = 0; index < 8; ++index) { editor.left(); }
        CHECK(editor.complete() == std::vector<std::string>{"--verbose"});
        CHECK(editor.line() == "trace example.com --verbose -t AAAA");
    }
    SECTION("类型歧义与空候选") {
        editor.insert("type A");
        CHECK(editor.complete().size() == 2);
        CHECK(editor.line() == "type A");
        editor.insert("AAA");
        CHECK(editor.complete().size() == 1);
        CHECK(editor.line() == "type AAAA ");
        editor.clear(); editor.insert("query example.com --profile");
        CHECK(editor.complete().empty());
    }
    SECTION("中文和空格路径及公共前缀不切开码点") {
        struct Directory {
            std::filesystem::path path = std::filesystem::temp_directory_path() /
                std::filesystem::path(std::u8string{u8"dnslab-补全 "} + std::filesystem::path(std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())).u8string());
            /// 清理仅供本用例使用的临时目录。
            ~Directory() { std::error_code error; std::filesystem::remove_all(path, error); }
        } directory;
        std::filesystem::create_directories(directory.path);
        std::ofstream{directory.path / std::filesystem::path(u8"中一.json")};
        std::ofstream{directory.path / std::filesystem::path(u8"中二.json")};
        const auto prefix = path_text(directory.path) + "/";
        editor.insert("diagnose example.com --profile \"" + prefix);
        CHECK(editor.complete().size() == 2);
        CHECK(editor.line() == "diagnose example.com --profile \"" + prefix + "中\"");
        editor.backspace(); editor.insert("一");
        CHECK(editor.complete().size() == 1);
        CHECK(editor.line() == "diagnose example.com --profile \"" + prefix + "中一.json\" ");
    }
}

TEST_CASE("取消作用域只影响当前调用并恢复嵌套探针", "[interactive][cancellation]") {
    using namespace dnslab::net;
    CHECK_FALSE(cancellation_enabled());
    CHECK(cancellable_wait(1500) == 1500);
    {
        CancellationScope scope(+[]() noexcept { return true; });
        CHECK(cancellable_wait(1500) == 50);
        CHECK_THROWS_AS(check_cancellation(), Cancelled);
        {
            CancellationScope nested(+[]() noexcept { return false; });
            CHECK_NOTHROW(check_cancellation());
        }
        CHECK_THROWS_AS(check_cancellation(), Cancelled);
    }
    CHECK_NOTHROW(check_cancellation());
    CHECK_FALSE(cancellation_enabled());
}

} // 匿名命名空间
