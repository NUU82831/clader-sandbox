cmake_minimum_required(VERSION 3.20)
project(clader_synthetic_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(synthetic_clean src/synthetic_clean.cpp)
add_executable(synthetic_stealer_canary src/synthetic_stealer_canary.cpp)
target_link_libraries(synthetic_stealer_canary PRIVATE advapi32 crypt32 ws2_32)

add_executable(synthetic_clipper_canary src/synthetic_clipper_canary.cpp)
target_link_libraries(synthetic_clipper_canary PRIVATE user32)

add_executable(synthetic_rwx_shellcode src/synthetic_rwx_shellcode.cpp)
add_executable(synthetic_hollow_sim src/synthetic_hollow_sim.cpp)
target_link_libraries(synthetic_hollow_sim PRIVATE ntdll)

add_executable(synthetic_rootkit_sim src/synthetic_rootkit_sim.cpp)
target_link_libraries(synthetic_rootkit_sim PRIVATE ntdll advapi32)

add_library(updater SHARED src/synthetic_sideload_dll.cpp)
target_link_libraries(updater PRIVATE crypt32)

add_executable(launcher src/synthetic_folder_launcher.cpp)
