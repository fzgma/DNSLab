include_guard(GLOBAL)

# 按职责注册套件，案例和 SECTION 的失败详情由各自运行器输出。
function(dnslab_register_tests cli_target unit_target integration_target version)
    find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
    add_test(NAME dnslab_unit COMMAND "$<TARGET_FILE:${unit_target}>" --order lex)
    set_tests_properties(dnslab_unit PROPERTIES TIMEOUT 30 LABELS unit)
    add_test(NAME dnslab_network COMMAND "$<TARGET_FILE:${integration_target}>" --order lex)
    set_tests_properties(dnslab_network PROPERTIES TIMEOUT 60 LABELS integration)

    add_test(NAME dnslab_cli_smoke
        COMMAND "${CMAKE_COMMAND}"
            "-DDNSLAB_EXECUTABLE=$<TARGET_FILE:${cli_target}>"
            "-DDNSLAB_EXPECTED_VERSION=${version}"
            -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tests/cli_smoke.cmake")
    set_tests_properties(dnslab_cli_smoke PROPERTIES TIMEOUT 30 LABELS smoke)

    foreach(suite encrypted_query plain_query_cli compare_cli report_cli diagnose_cli trace_cli mail_cli)
        set(script "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../tests/integration/${suite}_tests.py")
        string(REGEX REPLACE "_cli$" "" suite_name "${suite}")
        add_test(NAME "cli_${suite_name}"
            COMMAND "${Python3_EXECUTABLE}" "${script}"
                --executable "$<TARGET_FILE:${cli_target}>" --all)
        set_tests_properties("cli_${suite_name}" PROPERTIES TIMEOUT 90 LABELS integration)
        if(suite STREQUAL "encrypted_query" OR suite STREQUAL "report_cli" OR suite STREQUAL "diagnose_cli")
            set_tests_properties("cli_${suite_name}" PROPERTIES RESOURCE_LOCK dnslab_test_crl)
        endif()
    endforeach()
endfunction()
