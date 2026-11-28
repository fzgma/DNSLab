cmake_minimum_required(VERSION 3.25)

if(DNSLAB_IMPORT_INSPECTOR_KIND STREQUAL "objdump")
    set(inspector_options -p)
elseif(DNSLAB_IMPORT_INSPECTOR_KIND STREQUAL "dumpbin")
    set(inspector_options /nologo /dependents)
else()
    message(FATAL_ERROR "未知 PE 导入检查工具。")
endif()
execute_process(COMMAND "${DNSLAB_IMPORT_INSPECTOR}" ${inspector_options} "${DNSLAB_EXECUTABLE}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "读取 PE 导入失败：${error}")
endif()
string(TOLOWER "${output}" output)
string(REGEX MATCHALL "[a-z0-9_.+-]+\\.dll" imports "${output}")
if(NOT imports)
    message(FATAL_ERROR "未发现 PE 导入项，不能确认 Windows 产物依赖。")
endif()
list(REMOVE_DUPLICATES imports)
# 仅允许 Windows 自带系统库及 API Set；不按文件是否存在判断，避免开发环境掩盖缺失。
set(system_libraries
    advapi32.dll bcrypt.dll bcryptprimitives.dll crypt32.dll cryptbase.dll
    dnsapi.dll gdi32.dll iphlpapi.dll kernel32.dll kernelbase.dll mswsock.dll
    ncrypt.dll normaliz.dll ntdll.dll ole32.dll oleaut32.dll rpcrt4.dll
    secur32.dll setupapi.dll shell32.dll shlwapi.dll user32.dll userenv.dll
    ucrtbase.dll version.dll winhttp.dll winmm.dll ws2_32.dll wldap32.dll)
foreach(library IN LISTS imports)
    if(NOT library IN_LIST system_libraries AND NOT library MATCHES "^(api|ext)-ms-[a-z0-9-]+\\.dll$")
        message(FATAL_ERROR "${DNSLAB_EXECUTABLE} 依赖第三方 DLL：${library}。请检查静态库及运行库配置。")
    endif()
endforeach()
message(STATUS "Windows 系统 DLL 检查通过：${DNSLAB_EXECUTABLE}；${imports}")
