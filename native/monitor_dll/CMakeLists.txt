cmake_minimum_required(VERSION 3.20)
project(clader_monitor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(clader_monitor SHARED
    src/dllmain.cpp
    src/hook_engine.cpp
    src/fs_hooks.cpp
    src/reg_hooks.cpp
    src/proc_mem_hooks.cpp
    src/net_hooks.cpp
    src/spy_amsi_hooks.cpp
    src/anti_evasion.cpp
)

target_include_directories(clader_monitor PRIVATE include)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_compile_options(clader_monitor PRIVATE /W4 /WX /permissive- /O2 /MT /GS- /EHsc)
    target_compile_definitions(clader_monitor PRIVATE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS
    )
    target_link_libraries(clader_monitor PRIVATE
        ntdll ws2_32 advapi32 crypt32 user32 gdi32 dnsapi winhttp wininet
    )
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set_target_properties(clader_monitor PROPERTIES OUTPUT_NAME "clader_monitor_x64")
else()
    set_target_properties(clader_monitor PROPERTIES OUTPUT_NAME "clader_monitor_x86")
endif()
