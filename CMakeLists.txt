cmake_minimum_required(VERSION 3.22)
project(conc C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_compile_definitions(_GNU_SOURCE)

add_executable(conc src/main.c
        src/filesystem/fs.h
        src/filesystem/fs.c
        src/sandbox/resources.h
        src/sandbox/resources.c
        src/sandbox/syscall.h
        src/sandbox/syscall.c
        src/sandbox/network.h
        src/sandbox/network.c
        src/sandbox/user.h
        src/sandbox/user.c
        src/sandbox/ipc.h
        src/sandbox/ipc.c
        src/config/parser.h
        src/config/parser.c
        libs/cJSON.h
        libs/cJSON.c
        src/sandbox/hook.h
        src/sandbox/hook.c
        src/include/types.h
        src/sandbox/scheduler.c
        src/sandbox/scheduler.h
        src/sandbox/capabilities.c
        src/sandbox/capabilities.h)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED libsystemd)

target_include_directories(conc PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}/libs
        ${SYSTEMD_INCLUDE_DIRS})

target_link_libraries(conc PRIVATE seccomp archive cap ${SYSTEMD_LIBRARIES})

option(ENABLE_ASAN "Enable AddressSanitizer" OFF)

if (ENABLE_ASAN)
    target_compile_options(conc PRIVATE -fsanitize=address -fno-omit-frame-pointer -g)
    target_link_options(conc PRIVATE -fsanitize=address)
endif()
