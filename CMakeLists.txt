cmake_minimum_required(VERSION 3.25)

project(DNSLab VERSION 1.2.0 LANGUAGES CXX)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(CTest)
include(CheckCXXSourceCompiles)
include(CMakePushCheckState)

check_cxx_source_compiles([[
    #include <expected>
    #if !defined(__cpp_lib_expected) || __cpp_lib_expected < 202202L
    #error "需要支持 std::expected 的 C++23 标准库。"
    #endif
    // 确认当前标准库能够构造并读取预期值。
    int main() {
        std::expected<int, int> value{42};
        return value.value() == 42 ? 0 : 1;
    }
]] DNSLAB_HAS_STD_EXPECTED)
if(NOT DNSLAB_HAS_STD_EXPECTED)
    message(FATAL_ERROR "DNSLab 需要支持 C++23 std::expected 的编译器与标准库，请升级工具链。")
endif()

check_cxx_source_compiles([[
    #include <expected>
    #if !defined(__cpp_lib_expected) || __cpp_lib_expected < 202211L
    #error "需要支持 std::expected 单子操作的 C++23 标准库。"
    #endif
    int main() {
        auto value = std::expected<int, int>{42}
            .transform_error([](int error) { return error; })
            .transform([](int result) { return result + 1; });
        return value.value() == 43 ? 0 : 1;
    }
]] DNSLAB_HAS_STD_EXPECTED_MONADIC)
if(NOT DNSLAB_HAS_STD_EXPECTED_MONADIC)
    message(FATAL_ERROR "DNSLab 需要支持 C++23 std::expected transform/transform_error 的标准库，请升级工具链。")
endif()

set(dnslab_print_probe [[
    #include <print>
    #if !defined(__cpp_lib_print) || __cpp_lib_print < 202207L
    #error "需要支持 std::print 的 C++23 标准库。"
    #endif
    // 确认当前标准库能够编译并链接格式化输出。
    int main() {
        std::print("{}", 42);
        return 0;
    }
]])
check_cxx_source_compiles("${dnslab_print_probe}" DNSLAB_HAS_STD_PRINT)
# 部分 libstdc++ 工具链将终端输出实现放在附加静态库中，按实际链接结果补齐。
if(NOT DNSLAB_HAS_STD_PRINT AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    cmake_push_check_state(RESET)
    set(CMAKE_REQUIRED_LIBRARIES stdc++exp)
    check_cxx_source_compiles("${dnslab_print_probe}" DNSLAB_HAS_STD_PRINT_WITH_STDCXXEXP)
    cmake_pop_check_state()
    if(DNSLAB_HAS_STD_PRINT_WITH_STDCXXEXP)
        set(dnslab_print_libraries stdc++exp)
    endif()
endif()
if(NOT DNSLAB_HAS_STD_PRINT AND NOT DNSLAB_HAS_STD_PRINT_WITH_STDCXXEXP)
    message(FATAL_ERROR "DNSLab 需要支持 C++23 std::print 的编译器与标准库，请升级工具链。")
endif()

# 查找配置包，并在缺少依赖时说明开发包准备方式。
macro(dnslab_require_package package)
    find_package(${package} ${ARGN} CONFIG QUIET)
    if(NOT ${package}_FOUND)
        message(FATAL_ERROR
            "未找到满足要求的 ${package} ${ARGN} CMake 配置包。"
            "请按 docs/build.md 准备对应开发包，已有依赖可设置 CMAKE_PREFIX_PATH。")
    endif()
endmacro()

dnslab_require_package(CLI11)
dnslab_require_package(nlohmann_json 3.11)
if(WIN32)
    set(CURL_USE_STATIC_LIBS ON)
    if(MINGW)
        # 原生包同时提供 .a 和 .dll.a；curl 的依赖查找也必须选择真正的静态库。
        set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
        set(CURL_USE_PKGCONFIG OFF)
        set(CURL_USE_CMAKECONFIG OFF)
        set(CARES_USE_STATIC_LIBS ON)
        set(NGHTTP2_USE_STATIC_LIBS ON)
    endif()
endif()
# 优先使用库提供的配置包，也支持发行版通过 CMake FindCURL 模块导出的目标。
find_package(CURL CONFIG QUIET)
if(NOT CURL_FOUND)
    find_package(CURL MODULE QUIET)
endif()
if(NOT CURL_FOUND OR NOT TARGET CURL::libcurl)
    message(FATAL_ERROR
        "未找到提供 CURL::libcurl 的 libcurl 开发包。请按 docs/build.md 准备依赖，"
        "需要 TLS、HTTP/2 和 c-ares 异步 DNS 支持。已有依赖可设置 CMAKE_PREFIX_PATH。")
endif()
set(dnslab_curl_target CURL::libcurl)
if(WIN32)
    if(TARGET CURL::libcurl_static)
        set(dnslab_curl_target CURL::libcurl_static)
    endif()
    get_target_property(dnslab_curl_type ${dnslab_curl_target} TYPE)
    if(dnslab_curl_type STREQUAL "SHARED_LIBRARY")
        message(FATAL_ERROR "Windows 需要静态 libcurl，请按 docs/build.md 准备静态依赖并重新配置。")
    endif()
endif()

# libidn2 只提供 pkg-config 元数据；直接查找头文件和库，静态库需自行补齐其依赖。
find_path(DNSLAB_IDN2_INCLUDE_DIR idn2.h)
find_library(DNSLAB_IDN2_LIBRARY NAMES idn2 libidn2)
if(NOT DNSLAB_IDN2_INCLUDE_DIR OR NOT DNSLAB_IDN2_LIBRARY)
    message(FATAL_ERROR
        "未找到 libidn2 开发包（idn2.h 和 idn2 库）。请按 docs/build.md 准备依赖，"
        "已有依赖可设置 CMAKE_PREFIX_PATH。")
endif()
add_library(dnslab_idn2 INTERFACE)
target_include_directories(dnslab_idn2 SYSTEM INTERFACE "${DNSLAB_IDN2_INCLUDE_DIR}")
target_link_libraries(dnslab_idn2 INTERFACE "${DNSLAB_IDN2_LIBRARY}")
if(DNSLAB_IDN2_LIBRARY MATCHES "\\.(a|lib)$" AND NOT DNSLAB_IDN2_LIBRARY MATCHES "\\.dll\\.a$")
    find_library(DNSLAB_UNISTRING_LIBRARY NAMES unistring libunistring)
    if(NOT DNSLAB_UNISTRING_LIBRARY)
        message(FATAL_ERROR "静态 libidn2 需要 libunistring，请按 docs/build.md 准备依赖。")
    endif()
    target_link_libraries(dnslab_idn2 INTERFACE "${DNSLAB_UNISTRING_LIBRARY}")
    # glibc 自带 iconv，只有独立提供 libiconv 的平台才需要链接。
    find_library(DNSLAB_ICONV_LIBRARY NAMES iconv libiconv)
    if(DNSLAB_ICONV_LIBRARY)
        target_link_libraries(dnslab_idn2 INTERFACE "${DNSLAB_ICONV_LIBRARY}")
    endif()
    target_compile_definitions(dnslab_idn2 INTERFACE IDN2_STATIC)
endif()

add_library(dnslab_core STATIC
    src/dns/byte_utils.cpp
    src/dns/name_codec.cpp
    src/dns/idn.cpp
    src/dns/query_encoder.cpp
    src/dns/message_parser.cpp
    src/net/endpoint.cpp
    src/net/server_endpoint.cpp
    src/net/socket.cpp
    src/net/deadline.cpp
    src/net/cancellation.cpp
    src/net/udp.cpp
    src/net/tcp.cpp
    src/net/encrypted_transport.cpp
    src/app/response_validator.cpp
    src/app/query.cpp
    src/app/query_target.cpp
    src/app/compare.cpp
    src/app/diagnose.cpp
    src/app/trace.cpp
    src/app/mail_policy.cpp
    src/app/mail.cpp
    src/app/udp_query.cpp
    src/app/encrypted_query.cpp
    src/report/report.cpp
    src/report/file_writer.cpp)
target_include_directories(dnslab_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(dnslab_core PUBLIC cxx_std_23)
target_link_libraries(dnslab_core PUBLIC ${dnslab_print_libraries} nlohmann_json::nlohmann_json)
target_link_libraries(dnslab_core PRIVATE ${dnslab_curl_target} dnslab_idn2)
if(WIN32)
    target_link_libraries(dnslab_core PUBLIC ws2_32 PRIVATE iphlpapi)
    target_compile_definitions(dnslab_core PRIVATE CURL_STATICLIB)
    if(MINGW)
        # 同时静态链接 libstdc++、libgcc、winpthread，系统导入库仍由 Windows 提供。
        target_link_options(dnslab_core INTERFACE -static -static-libgcc -static-libstdc++)
    endif()
endif()

configure_file(cmake/version.hpp.in generated/dnslab/version.hpp @ONLY)
add_executable(dnslab src/main.cpp src/cli/command.cpp src/cli/interactive.cpp src/cli/terminal.cpp src/cli/line_editor.cpp src/cli/output.cpp src/cli/diagnose.cpp src/cli/trace.cpp src/cli/mail.cpp)
target_include_directories(dnslab PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dnslab PRIVATE dnslab_core CLI11::CLI11)

# 随可执行文件交付与本次构建一致的报告结构说明，兼容单配置和多配置生成器。
file(GENERATE OUTPUT "$<TARGET_FILE_DIR:dnslab>/report-v1.schema.json"
    INPUT "${CMAKE_CURRENT_SOURCE_DIR}/schemas/report-v1.schema.json")
foreach(schema report-v2.schema.json diagnosis-v1.schema.json diagnosis-v2.schema.json diagnostic-profile-v1.schema.json trace-v1.schema.json mail-v1.schema.json)
    file(GENERATE OUTPUT "$<TARGET_FILE_DIR:dnslab>/${schema}"
        INPUT "${CMAKE_CURRENT_SOURCE_DIR}/schemas/${schema}")
endforeach()

# 为指定目标启用当前编译器对应的严格警告。
function(dnslab_enable_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    endif()
endfunction()

dnslab_enable_warnings(dnslab_core)
dnslab_enable_warnings(dnslab)

if(WIN32)
    include(cmake/DNSLabWindows.cmake)
    dnslab_check_windows_imports(dnslab)
endif()

if(BUILD_TESTING)
    dnslab_require_package(Catch2 3)
    find_package(Threads REQUIRED)
    add_executable(dnslab_tests
        tests/main.cpp
        tests/unit/byte_utils_tests.cpp
        tests/unit/dns_header_tests.cpp
        tests/unit/name_codec_tests.cpp
        tests/unit/idn_tests.cpp
        tests/unit/name_compression_tests.cpp
        tests/unit/query_encoder_tests.cpp
        tests/unit/message_parser_tests.cpp
        tests/unit/endpoint_tests.cpp
        tests/unit/encrypted_endpoint_tests.cpp
        tests/unit/deadline_tests.cpp
        tests/unit/line_editor_tests.cpp
        src/cli/line_editor.cpp
        tests/unit/compare_tests.cpp
        tests/unit/diagnose_tests.cpp
        tests/unit/trace_tests.cpp
        tests/unit/mail_policy_tests.cpp
        tests/unit/mail_tests.cpp
        tests/unit/report_tests.cpp
        tests/unit/response_validator_tests.cpp)
    target_link_libraries(dnslab_tests PRIVATE dnslab_core Catch2::Catch2 CLI11::CLI11)
    dnslab_enable_warnings(dnslab_tests)

    # 这些用例需要系统套接字和回环网络，按运行条件与纯内存单元测试分开。
    add_executable(dnslab_integration_tests
        tests/main.cpp
        tests/integration/socket_tests.cpp
        tests/integration/udp_transport_tests.cpp
        tests/integration/udp_query_tests.cpp
        tests/integration/tcp_transport_tests.cpp
        tests/integration/tcp_query_tests.cpp
        tests/integration/compare_tests.cpp
        tests/integration/query_fallback_tests.cpp)
    target_include_directories(dnslab_integration_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(dnslab_integration_tests PRIVATE
        dnslab_core Catch2::Catch2 CLI11::CLI11 Threads::Threads)
    dnslab_enable_warnings(dnslab_integration_tests)
    if(WIN32)
        dnslab_check_windows_imports(dnslab_tests)
        dnslab_check_windows_imports(dnslab_integration_tests)
    endif()

    include(cmake/DNSLabTests.cmake)
    dnslab_register_tests(dnslab dnslab_tests dnslab_integration_tests "${PROJECT_VERSION}")

    # 运行环境直接调用测试程序，无需 Catch2 的 CMake 发现脚本或编译器。
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/dnslab-test-metadata.cmake" CONTENT
"set(DNSLAB_EXPECTED_VERSION \"${PROJECT_VERSION}\")
set(DNSLAB_CLI_FILENAME \"$<TARGET_FILE_NAME:dnslab>\")
set(DNSLAB_UNIT_FILENAME \"$<TARGET_FILE_NAME:dnslab_tests>\")
set(DNSLAB_INTEGRATION_FILENAME \"$<TARGET_FILE_NAME:dnslab_integration_tests>\")
")
endif()
