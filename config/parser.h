#pragma once
#include <stdbool.h>
#include <linux/limits.h>
#include "include/types.h"

typedef struct {
    bool shell_mode;
    char rootfs_path[PATH_MAX];
    bool readonly_fs;
    char custom_hostname[256];
    mount_t *mounts;
    int mounts_count;
    int uid;
    int gid;
    int *additional_gids;
    int additional_gids_count;
    id_mapping_t *uid_mappings;
    int uid_mappings_count;
    id_mapping_t *gid_mappings;
    int gid_mappings_count;
    int ram_limit;
    int cpu_limit;
    char **env_variables;
    int env_variables_count;
    char **command;
    int command_args_count;
    int namespaces;
    int pid_limit;
    char cwd[PATH_MAX];
    bool no_new_privileges;
    int console_width;
    int console_height;
    char **readonly_paths;
    int readonly_paths_count;
    char **masked_paths;
    int masked_paths_count;
    int oom_score_adj;
    object_t *sysctl;
    int sysctl_count;
    int umask;
    device_t *devices;
    int devices_global_allow;
    char devices_global_access[8];
    int devices_count;
    int disk_limit;
    object_t *annotations;
    int annotations_count;
    char *seccomp_default_action;
    object_t *seccomp_syscalls;
    int seccomp_syscalls_count;
    char **seccomp_architectures;
    int seccomp_architectures_count;
    unsigned int seccomp_default_errno;
    hooks_config_t hooks;
    rlimit_t *rlimits;
    int rlimits_count;
    char *scheduler_policy;
    int scheduler_priority;
    int scheduler_nice_changed;
    int scheduler_nice;
} config_t;

typedef struct {
    char oci_version[64];
    char container_id[256];
    char status[64];
    int pid;
    char bundle_path[PATH_MAX];
} state_t;

int read_config(config_t *config, const char *bundle_path);
void free_config(config_t *config);
