include_guard(GLOBAL)

if(MINGW)
    set(dnslab_import_inspector "${CMAKE_OBJDUMP}")
    set(dnslab_import_inspector_kind objdump)
else()
    get_filename_component(dnslab_linker_directory "${CMAKE_LINKER}" DIRECTORY)
    find_program(dnslab_import_inspector NAMES dumpbin.exe dumpbin
        HINTS "${dnslab_linker_directory}" REQUIRED)
    set(dnslab_import_inspector_kind dumpbin)
endif()
if(NOT EXISTS "${dnslab_import_inspector}")
    message(FATAL_ERROR "缺少 PE 导入检查工具，请在完整的 UCRT64 或 MSVC 开发环境中构建。")
endif()

# 每次链接后拒绝第三方 DLL，主程序与测试程序使用同一交付要求。
function(dnslab_check_windows_imports target)
    add_custom_command(TARGET ${target} POST_BUILD
        COMMAND "${CMAKE_COMMAND}"
            "-DDNSLAB_EXECUTABLE=$<TARGET_FILE:${target}>"
            "-DDNSLAB_IMPORT_INSPECTOR=${dnslab_import_inspector}"
            "-DDNSLAB_IMPORT_INSPECTOR_KIND=${dnslab_import_inspector_kind}"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/CheckWindowsImports.cmake"
        VERBATIM)
endfunction()
