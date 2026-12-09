#pragma once
#include <linux/limits.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct {
    char *key;
    char *value;
} object_t;

typedef struct {
    char rootfs_path[PATH_MAX];
    bool readonly_fs;
} filesystem_config_t;

typedef struct {
    int allow;
    char access[8];
    char path[256];
    int uid;
    int gid;
    int file_mode;
} device_t;

typedef struct {
    device_t *items;
    int global_allow;
    char global_access[8];
    int count;
} devices_config_t;

typedef struct {
    char *default_action;
    object_t *syscalls;
    int syscalls_count;
    char **architectures;
    int architectures_count;
    unsigned int default_errno;
} seccomp_config_t;

typedef struct {
    char source[PATH_MAX];
    char destination[PATH_MAX];
    char type[32];
    int readonly;
    int bind;
    int nosuid;
    int nodev;
    int noexec;
} mount_t;

typedef struct {
    int uid;
    int gid;
    int *additional_gids;
    int additional_gids_count;
} user_t;

typedef struct {
    uint32_t container_id;
    uint32_t host_id;
    uint32_t size;
} id_mapping_t;

typedef struct {
    char *path;
    char **args;
    int args_count;
} hook_t;

typedef struct {
    hook_t *create_runtime;
    int create_runtime_count;
    hook_t *create_container;
    int create_container_count;
    hook_t *start_container;
    int start_container_count;
    hook_t *post_start;
    int post_start_count;
    hook_t *post_stop;
    int post_stop_count;
} hooks_config_t;

typedef struct {
    char *type;
    uint64_t soft_limit;
    uint64_t hard_limit;
} rlimit_t;

typedef struct {
    char *policy;
    int priority;
    int changed;
    int nice;
    int nice_changed;
    uint64_t runtime;
    uint64_t deadline;
    uint64_t period;
    char **flags;
    int flags_count;
} scheduler_config_t;
