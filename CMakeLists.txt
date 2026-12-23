cmake_minimum_required(VERSION 3.22)
project(runner C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_compile_definitions(_GNU_SOURCE)

add_executable(runner main.c
        filesystem/fs.h
        filesystem/fs.c
        sandbox/resources.h
        sandbox/resources.c
        sandbox/syscall.h
        sandbox/syscall.c
        sandbox/network.h
        sandbox/network.c
        sandbox/user.h
        sandbox/user.c
        sandbox/ipc.h
        sandbox/ipc.c
        config/parser.h
        config/parser.c
        libs/cJSON.h
        libs/cJSON.c
        sandbox/hook.h
        sandbox/hook.c
        include/types.h
        sandbox/scheduler.c
        sandbox/scheduler.h
        sandbox/capabilities.c
        sandbox/capabilities.h)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED libsystemd)

target_include_directories(runner PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${SYSTEMD_INCLUDE_DIRS})

target_link_libraries(runner PRIVATE seccomp archive cap ${SYSTEMD_LIBRARIES})

option(ENABLE_ASAN "Enable AddressSanitizer" OFF)

if (ENABLE_ASAN)
    target_compile_options(runner PRIVATE -fsanitize=address -g)
    target_link_options(runner PRIVATE -fsanitize=address)
endif()
