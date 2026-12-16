# LinkHelm-UM beta0.1.0 — pure user-mode active-proxy gateway (no driver).
#
# UM drops WinDivert / WFP / Wintun / MinHook entirely. The Windows client is a
# normal Win32 EXE that opens a local SOCKS5 listener (127.0.0.1) and relays
# explicitly-proxied applications over the phone's RFC1929 SOCKS5 host.
# No admin rights, no virtual adapter, no route/DNS/proxy change, no capture.
#
# Release layout is an ALLOWLIST, never `copy build/*.exe`:
#   cmake -S . -B build -G "MinGW Makefiles" -DLH_BUILD_TESTS=OFF
#   cmake --build build --parallel
#   cmake --install build --prefix <staging>
cmake_minimum_required(VERSION 3.16)
project(LinkHelmUM LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(LH_BUILD_TESTS "Build CI test binaries (not shipped in win64.zip)" OFF)

if(NOT CMAKE_CXX_COMPILER)
    set(CMAKE_CXX_COMPILER "${CMAKE_CURRENT_SOURCE_DIR}/../toolchain/mingw64/bin/g++.exe")
endif()

# ---------------------------------------------------------------------------
# Production engine: the UM local active-proxy gateway. The SOCKS5 client core
# (exp_socks5) is shared with tests; no WinDivert headers or DLL/SYS.
# ---------------------------------------------------------------------------
add_executable(LinkHelmUM WIN32
    src/app_main.cpp
    src/net_control.cpp
    src/tray.cpp
    src/log_writer.cpp
    src/textconv.cpp
    src/file_transfer.cpp
    src/exp_socks5.cpp
    src/dns_shared.cpp
    src/um_gateway.cpp
)
target_include_directories(LinkHelmUM PRIVATE src)
target_compile_definitions(LinkHelmUM PRIVATE
    UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(LinkHelmUM PRIVATE -Os -ffunction-sections -fdata-sections)
target_link_libraries(LinkHelmUM PRIVATE
    winhttp iphlpapi shlwapi advapi32 comctl32 shell32 user32 gdi32 ws2_32
    wsock32 ole32 oleaut32 comdlg32)
set_target_properties(LinkHelmUM PROPERTIES
    OUTPUT_NAME "LinkHelm-UM"
    LINK_FLAGS "-municode -mwindows -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections")

install(TARGETS LinkHelmUM RUNTIME DESTINATION .)
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
    "${CMAKE_CURRENT_SOURCE_DIR}/README.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/README_zh.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/RELEASE_NOTES.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/SECURITY.md"
    "${CMAKE_CURRENT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md"
    DESTINATION .)
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/engine/" DESTINATION engine
        FILES_MATCHING PATTERN "linkhelm_ics.exe")

# ---------------------------------------------------------------------------
# CI-only tests. No WinDivert include path.
# ---------------------------------------------------------------------------
if(LH_BUILD_TESTS)
    add_executable(um_selftest
        tests/um_selftest.cpp src/exp_socks5.cpp)
    add_executable(coord_test tests/coord_test.cpp)
    add_executable(tcp_io_lane_test tests/tcp_io_lane_test.cpp)
    add_executable(event_groups_test tests/event_groups_test.cpp)
    target_compile_options(event_groups_test PRIVATE -UNDEBUG)
    add_executable(tcp_io_pool_test tests/tcp_io_pool_test.cpp)
    target_compile_options(tcp_io_pool_test PRIVATE -UNDEBUG)
    add_executable(deadline_recv_test tests/deadline_recv_test.cpp)
    add_executable(cancel_io_test tests/cancel_io_test.cpp)
    add_executable(file_transfer_test tests/file_transfer_test.cpp src/file_transfer.cpp src/textconv.cpp)
    target_compile_options(cancel_io_test PRIVATE -UNDEBUG)
    target_compile_options(coord_test PRIVATE -UNDEBUG)
    target_compile_options(tcp_io_lane_test PRIVATE -UNDEBUG)
    target_compile_options(deadline_recv_test PRIVATE -UNDEBUG)
    foreach(t um_selftest coord_test tcp_io_lane_test tcp_io_pool_test deadline_recv_test cancel_io_test event_groups_test file_transfer_test)
        target_include_directories(${t} PRIVATE src)
        target_compile_definitions(${t} PRIVATE
            UNICODE _UNICODE _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN NOMINMAX)
        target_compile_options(${t} PRIVATE -fno-exceptions)
        target_link_libraries(${t} PRIVATE ws2_32 wsock32 iphlpapi ole32 oleaut32 advapi32 shlwapi)
        set_target_properties(${t} PROPERTIES
            LINK_FLAGS "-static -static-libgcc -static-libstdc++ -s")
    endforeach()
endif()
