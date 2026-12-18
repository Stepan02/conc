#include "parser.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/limits.h>
#include <stdint.h>
#include <sched.h>
#include <errno.h>
#include "../libs/cJSON.h"

int read_config(config_t *config, const char *bundle_path) {
    char config_path[PATH_MAX * 2];

    if (bundle_path) {
        snprintf(config_path, sizeof(config_path), "%s/config.json", bundle_path);
    } else {
        // use current working directory as a bundle path if no bundle path is provided
        char current_working_directory[PATH_MAX];
        getcwd(current_working_directory, sizeof(current_working_directory));

        snprintf(config_path, sizeof(config_path), "%s/config.json", current_working_directory);
    }

    // clear config_t
    free_config(config);
    memset(config, 0, sizeof(config_t));

    // set default config values
    // shell runtime is enabled by default (1 = enabled, 0 = disabled)
    config->shell_mode = 1;

    // no additional gids by default
    config->user.additional_gids = NULL;
    config->user.additional_gids_count = 0;

    // default umask
    config->umask = -1;

    // default console size
    config->console_height = 24;
    config->console_width = 80;

    // default scheduler priority is 0
    config->scheduler.priority = 0;

    // default scheduler nice is 0
    config->scheduler.nice = 0;
    config->scheduler.nice_changed = 0;

    // default scheduler runtime is 0
    config->scheduler.runtime = 0;

    // default scheduler deadline is 0
    config->scheduler.deadline = 0;

    // default scheduler period is 0
    config->scheduler.period = 0;

    // default pid limit is 0
    config->pid_limit = 0;

    // default oom score adj is 0
    config->oom_score_adj = 0;

    // no readonly paths by default
    config->readonly_paths = NULL;
    config->readonly_paths_count = 0;

    // no masked paths by default
    config->masked_paths = NULL;

    // default seccomp errno is eperm
    config->seccomp.default_errno = EPERM;

    // writable filesystem by default
    config->filesystem.readonly_fs = false;

    // default rootfs path is rootfs
    snprintf(config->filesystem.rootfs_path, sizeof(config->filesystem.rootfs_path), "rootfs");

    // open config.json file
    FILE *fp = fopen(config_path, "rb");
    if (!fp) {
        fprintf(stderr, "failed to open config.json\n");
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    const long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    // read file content
    char *buffer = malloc(file_size + 1);
    if (!buffer) {
        fclose(fp);
        return -1;
    }

    const size_t read_bytes = fread(buffer, 1, file_size, fp);
    fclose(fp);
    buffer[read_bytes] = '\0'; // add null termination

    // parse config
    cJSON *config_file = cJSON_Parse(buffer);
    free(buffer);

    if (config_file == NULL) {
        const char *error_ptr = cJSON_GetErrorPtr();
        if (error_ptr != NULL) {
            fprintf(stderr, "failed to parse config.json: %s\n", error_ptr);
        }

        return -1;
    }

    // return config object
    const cJSON *oci_version = cJSON_GetObjectItemCaseSensitive(config_file, "ociVersion");
    if (cJSON_IsString(oci_version) && oci_version->valuestring != NULL && oci_version->valuestring[0] != '\0') {
        snprintf(config->oci_version, sizeof(config->oci_version), "%s", oci_version->valuestring);
    } else {
        fprintf(stderr, "missing required oci version\n");
        cJSON_Delete(config_file);

        return -1;
    }

    const cJSON *process = cJSON_GetObjectItemCaseSensitive(config_file, "process");
    if (cJSON_IsObject(process)) {
        const cJSON *terminal = cJSON_GetObjectItemCaseSensitive(process, "terminal");
        if (cJSON_IsBool(terminal)) {
            config->shell_mode = cJSON_IsTrue(terminal);
        }

        const cJSON *user = cJSON_GetObjectItemCaseSensitive(process, "user");
        if (cJSON_IsObject(user)) {
            const cJSON *uid = cJSON_GetObjectItemCaseSensitive(user, "uid");
            if (cJSON_IsNumber(uid)) {
                config->user.uid = (uint32_t)uid->valuedouble;
            }

            const cJSON *gid = cJSON_GetObjectItemCaseSensitive(user, "gid");
            if (cJSON_IsNumber(gid)) {
                config->user.gid = (uint32_t)gid->valuedouble;
            }

            const cJSON *additional_gids = cJSON_GetObjectItemCaseSensitive(user, "additionalGids");
            if (cJSON_IsArray(additional_gids)) {
                const int count = cJSON_GetArraySize(additional_gids);

                if (count > 0) {
                    config->user.additional_gids = calloc(count + 1, sizeof(gid_t)); // gids + null termination
                    if (!config->user.additional_gids) {
                        perror("failed to allocate additional gids");
                        cJSON_Delete(config_file);

                        return -1;
                    }

                    config->user.additional_gids_count = 0;

                    const cJSON *additional_gid = NULL;
                    cJSON_ArrayForEach(additional_gid, additional_gids) {
                        if (cJSON_IsNumber(additional_gid)) {
                            config->user.additional_gids[config->user.additional_gids_count++] = additional_gid->valueint;
                        }
                    }
                }
            }

            const cJSON *umask = cJSON_GetObjectItemCaseSensitive(user, "umask");
            if (cJSON_IsNumber(umask)) {
                config->umask = umask->valueint;
            }
        }

        const cJSON *cwd = cJSON_GetObjectItemCaseSensitive(process, "cwd");
        if (cJSON_IsString(cwd) && cwd->valuestring) {
            snprintf(config->cwd, sizeof(config->cwd), "%s", cwd->valuestring);
        }

        const cJSON *no_new_privileges = cJSON_GetObjectItemCaseSensitive(process, "noNewPrivileges");
        if (cJSON_IsBool(no_new_privileges)) {
            config->no_new_privileges = cJSON_IsTrue(no_new_privileges) ? 1 : 0;
        }

        const cJSON *env_variables = cJSON_GetObjectItemCaseSensitive(process, "env");
        if (cJSON_IsArray(env_variables)) {
            const int count = cJSON_GetArraySize(env_variables);

            if (count > 0) {
                config->env_variables = calloc(count + 1, sizeof(char *)); // variables + null termination
                if (!config->env_variables) {
                    perror("failed to allocate env variables");
                    cJSON_Delete(config_file);

                    return -1;
                }

                config->env_variables_count = 0;

                const cJSON *variable = NULL;
                cJSON_ArrayForEach(variable, env_variables) {
                    if (cJSON_IsString(variable) && variable->valuestring) {
                        config->env_variables[config->env_variables_count++] = strdup(variable->valuestring);
                    }
                }

                config->env_variables[config->env_variables_count] = NULL; // add null termination
            }
        }

        const cJSON *console_size = cJSON_GetObjectItemCaseSensitive(process, "consoleSize");
        if (cJSON_IsObject(console_size)) {
            const cJSON *height = cJSON_GetObjectItemCaseSensitive(console_size, "height");
            const cJSON *width = cJSON_GetObjectItemCaseSensitive(console_size, "width");

            if (cJSON_IsNumber(width)) {
                config->console_width = width->valueint;
            }

            if (cJSON_IsNumber(height)) {
                config->console_height = height->valueint;
            }
        }

        const cJSON *rlimits = cJSON_GetObjectItemCaseSensitive(process, "rlimits");
        if (cJSON_IsArray(rlimits)) {
            cJSON *rlimit = NULL;
            cJSON_ArrayForEach(rlimit, rlimits) {
                const cJSON *type = cJSON_GetObjectItemCaseSensitive(rlimit, "type");
                const cJSON *hard = cJSON_GetObjectItemCaseSensitive(rlimit, "hard");
                const cJSON *soft = cJSON_GetObjectItemCaseSensitive(rlimit, "soft");

                if (!cJSON_IsString(type) || !type->valuestring || !cJSON_IsNumber(hard) || !cJSON_IsNumber(soft)) {
                    continue;
                }

                int idx = config->rlimits_count;
                rlimit_t *next = realloc(config->rlimits, (size_t)(idx + 1) * sizeof(rlimit_t));
                if (!next) {
                    perror("failed to allocate rlimit");
                    cJSON_Delete(config_file);
                    return -1;
                }

                char *rlimit_type = strdup(type->valuestring);
                if (!rlimit_type) {
                    perror("failed to allocate rlimit");
                    cJSON_Delete(config_file);
                    return -1;
                }

                config->rlimits = next;
                config->rlimits[idx].type = rlimit_type;
                config->rlimits[idx].hard_limit = (uint64_t)hard->valuedouble;
                config->rlimits[idx].soft_limit = (uint64_t)soft->valuedouble;
                config->rlimits_count = idx + 1;
            }
        }

        const cJSON *scheduler = cJSON_GetObjectItemCaseSensitive(process, "scheduler");
        if (cJSON_IsObject(scheduler)) {
            const cJSON *policy = cJSON_GetObjectItemCaseSensitive(scheduler, "policy");
            if (cJSON_IsString(policy) && policy->valuestring) {
                config->scheduler.policy = strdup(policy->valuestring);
            }


            const cJSON *priority = cJSON_GetObjectItemCaseSensitive(scheduler, "priority");
            if (cJSON_IsNumber(priority)) {
                config->scheduler.priority = priority->valueint;
            }

            const cJSON *nice = cJSON_GetObjectItemCaseSensitive(scheduler, "nice");
            if (cJSON_IsNumber(nice)) {
                config->scheduler.nice = nice->valueint;
                config->scheduler.nice_changed = 1;
            }

            const cJSON *runtime = cJSON_GetObjectItemCaseSensitive(scheduler, "runtime");
            if (cJSON_IsNumber(runtime) && runtime->valuedouble >= 0) {
                config->scheduler.runtime = (uint64_t)runtime->valuedouble;
            }

            const cJSON *deadline = cJSON_GetObjectItemCaseSensitive(scheduler, "deadline");
            if (cJSON_IsNumber(deadline) && deadline->valuedouble >= 0) {
                config->scheduler.deadline = (uint64_t)deadline->valuedouble;
            }

            const cJSON *period = cJSON_GetObjectItemCaseSensitive(scheduler, "period");
            if (cJSON_IsNumber(period) && period->valuedouble >= 0) {
                config->scheduler.period = (uint64_t)period->valuedouble;
            }

            const cJSON *flags = cJSON_GetObjectItemCaseSensitive(scheduler, "flags");
            if (cJSON_IsArray(flags)) {
                const int count = cJSON_GetArraySize(flags);

                if (count > 0) {
                    config->scheduler.flags = calloc(count + 1, sizeof(char *)); // flags + null termination
                    if (!config->scheduler.flags) {
                        perror("failed to allocate scheduler flags");
                        cJSON_Delete(config_file);

                        return -1;
                    }

                    config->scheduler.flags_count = 0;

                    const cJSON *flag = NULL;
                    cJSON_ArrayForEach(flag, flags) {
                        if (cJSON_IsString(flag) && flag->valuestring) {
                            config->scheduler.flags[config->scheduler.flags_count++] = strdup(flag->valuestring);
                        }
                    }

                    config->scheduler.flags[config->scheduler.flags_count] = NULL; // add null termination
                }
            }
        }

        const cJSON *capabilities = cJSON_GetObjectItemCaseSensitive(process, "capabilities");
        if (cJSON_IsArray(capabilities)) {
            const int count = cJSON_GetArraySize(capabilities);
            if (count > 0) {
                config->capabilities = calloc(count + 1, sizeof(char *)); // capabilities + null termination

                if (!config->capabilities) {
                    perror("failed to allocate capabilities");
                    cJSON_Delete(config_file);

                    return -1;
                }

                config->capabilities_count = 0;

                const cJSON *capability = NULL;
                cJSON_ArrayForEach(capability, capabilities) {
                    if (cJSON_IsString(capability) && capability->valuestring) {
                        config->capabilities[config->capabilities_count++] = strdup(capability->valuestring);
                    }
                }

                config->capabilities[config->capabilities_count] = NULL; // add null termination
            }
        }
    }

    const cJSON *linux_object = cJSON_GetObjectItemCaseSensitive(config_file, "linux");
    if (cJSON_IsObject(linux_object)) {
        const cJSON *resources = cJSON_GetObjectItemCaseSensitive(linux_object, "resources");
        if (cJSON_IsObject(resources)) {
            // prepend default devices to the devices object
            device_t default_devices[] = {
                { .allow = 1, .access = "rwm", .path = "/dev/null", .uid = config->user.uid, .gid = config->user.gid, .file_mode = 0666 },
                { .allow = 1, .access = "rwm", .path = "/dev/zero", .uid = config->user.uid, .gid = config->user.gid, .file_mode = 0666 },
                { .allow = 1, .access = "rwm", .path = "/dev/tty", .uid = config->user.uid, .gid = config->user.gid,  .file_mode = 0666 },
                { .allow = 1, .access = "rwm", .path = "/dev/full", .uid = config->user.uid, .gid = config->user.gid,  .file_mode = 0666 },
                { .allow = 1, .access = "rwm", .path = "/dev/random", .uid = config->user.uid, .gid = config->user.gid,  .file_mode = 0666 },
                { .allow = 1, .access = "rwm", .path = "/dev/urandom", .uid = config->user.uid, .gid = config->user.gid,  .file_mode = 0666 }
            };

            config->devices.items = malloc(sizeof(device_t) * 6);
            config->devices.count = 6;

            for (int i = 0; i < 6; i++) {
                const device_t device = default_devices[i];
                config->devices.items[i].allow = device.allow;

                strncpy(config->devices.items[i].path, device.path, sizeof(config->devices.items[i].path) - 1);
                config->devices.items[i].path[sizeof(config->devices.items[i].path) - 1] = '\0';

                strncpy(config->devices.items[i].access, device.access, sizeof(config->devices.items[i].access) - 1);
                config->devices.items[i].access[sizeof(config->devices.items[i].access) - 1] = '\0';

                config->devices.items[i].uid = device.uid;
                config->devices.items[i].gid = device.gid;

                config->devices.items[i].file_mode = device.file_mode;
            }

            // add user defined devices if set
            const cJSON *devices = cJSON_GetObjectItemCaseSensitive(resources, "devices");

            if (cJSON_IsArray(devices)) {
                const int count = cJSON_GetArraySize(devices);

                if (count > 0) {
                    // reallocate memory for 6 default devices + user defined devices
                    device_t *resized_devices = realloc(config->devices.items, sizeof(device_t) * (size_t)(count + 6));
                    if (!resized_devices) {
                        perror("failed to reallocate devices");
                        return -1;
                    }

                    config->devices.items = resized_devices;

                    int di = 6; // device index starts after 6 default devices
                    for (int i = 0; i < count; i++) {
                        const cJSON *device = cJSON_GetArrayItem(devices, i);
                        const cJSON *path = cJSON_GetObjectItemCaseSensitive(device, "path");
                        const cJSON *allow = cJSON_GetObjectItemCaseSensitive(device, "allow");
                        const cJSON *access = cJSON_GetObjectItemCaseSensitive(device, "access");

                        // check for global rule (specified by access and allow)
                        if (!path && allow && access) {
                            if (cJSON_IsString(access) && access->valuestring && cJSON_IsBool(allow)) {
                                strncpy(config->devices.global_access, access->valuestring, sizeof(config->devices.global_access) - 1);
                                config->devices.global_access[sizeof(config->devices.global_access) - 1] = '\0';
                                config->devices.global_allow= cJSON_IsTrue(allow);
                            }

                            // do not attach global rule to the devices object
                            continue;
                        }

                        if (cJSON_IsString(path) && path->valuestring) {
                            strncpy(config->devices.items[di].path, path->valuestring, sizeof(config->devices.items[di].path) - 1);
                            config->devices.items[di].path[sizeof(config->devices.items[di].path) - 1] = '\0';
                        } else {
                            config->devices.items[di].path[0] = '\0';
                        }

                        if (cJSON_IsBool(allow)) {
                            config->devices.items[di].allow = cJSON_IsTrue(allow);
                        } else {
                            config->devices.items[di].allow = 0;
                        }

                        if (cJSON_IsString(access) && access->valuestring) {
                            strncpy(config->devices.items[di].access, access->valuestring, sizeof(config->devices.items[di].access) - 1);
                            config->devices.items[di].access[sizeof(config->devices.items[di].access) - 1] = '\0';
                        } else {
                            config->devices.items[di].access[0] = '\0';
                        }

                        config->devices.items[di].uid = 0;
                        config->devices.items[di].gid = 0;

                        const cJSON *device_uid = cJSON_GetObjectItemCaseSensitive(device, "uid");
                        if (cJSON_IsNumber(device_uid)) {
                            config->devices.items[di].uid = (uint32_t) device_uid->valuedouble;
                        }

                        const cJSON *device_gid = cJSON_GetObjectItemCaseSensitive(device, "gid");
                        if (cJSON_IsNumber(device_gid)) {
                            config->devices.items[di].gid = (uint32_t) device_gid->valuedouble;
                        }

                        config->devices.items[di].file_mode = 0666;

                        const cJSON *file_mode = cJSON_GetObjectItemCaseSensitive(device, "fileMode");
                        if (cJSON_IsNumber(file_mode)) {
                            config->devices.items[di].file_mode = (uint32_t) file_mode->valuedouble;
                        }

                        // increment devices index
                        di++;
                    }

                    config->devices.count = di;

                    // free devices object if only global rules were applied
                    if (di == 0) {
                        free(config->devices.items);
                        config->devices.items = NULL;
                    }
                }
            }

            const cJSON *memory = cJSON_GetObjectItemCaseSensitive(resources, "memory");
            if (cJSON_IsObject(memory)) {
                const cJSON *limit = cJSON_GetObjectItemCaseSensitive(memory, "limit");
                if (cJSON_IsNumber(limit)) {
                    config->ram_limit = (uint64_t)limit->valuedouble;
                }
            }

            const cJSON *cpu = cJSON_GetObjectItemCaseSensitive(resources, "cpu");
            if (cJSON_IsObject(cpu)) {
                const cJSON *quota = cJSON_GetObjectItemCaseSensitive(cpu, "quota");
                if (cJSON_IsNumber(quota)) {
                    config->cpu_limit = (uint64_t)quota->valuedouble;
                }
            }

            const cJSON *pids = cJSON_GetObjectItemCaseSensitive(resources, "pids");
            if (cJSON_IsObject(pids)) {
                const cJSON *limit = cJSON_GetObjectItemCaseSensitive(pids, "limit");
                if (cJSON_IsNumber(limit)) {
                    config->pid_limit = (uint64_t) limit->valuedouble;
                }
            }

            const cJSON *oom_score_adj = cJSON_GetObjectItemCaseSensitive(resources, "oomScoreAdj");
            if (cJSON_IsNumber(oom_score_adj)) {
                config->oom_score_adj = oom_score_adj->valueint;
            }
        }

        const cJSON *namespaces = cJSON_GetObjectItemCaseSensitive(linux_object, "namespaces");
        if (cJSON_IsArray(namespaces)) {
            const cJSON *namespace = NULL;

            cJSON_ArrayForEach(namespace, namespaces) {
                if (!cJSON_IsObject(namespace)) {
                    continue;
                }

                const cJSON *type = cJSON_GetObjectItemCaseSensitive(namespace, "type");
                if (cJSON_IsString(type) && type->valuestring) {
                    const char *value = type->valuestring;

                    if (strcmp(value, "pid") == 0) {
                        config->namespaces |= CLONE_NEWPID;
                    } else if (strcmp(value, "network") == 0) {
                        config->namespaces |= CLONE_NEWNET;
                    } else if (strcmp(value, "mount") == 0) {
                        config->namespaces |= CLONE_NEWNS;
                    } else if (strcmp(value, "ipc") == 0) {
                        config->namespaces |= CLONE_NEWIPC;
                    } else if (strcmp(value, "uts") == 0) {
                        config->namespaces |= CLONE_NEWUTS;
                    } else if (strcmp(value, "user") == 0) {
                        config->namespaces |= CLONE_NEWUSER;
                    } else if (strcmp(value, "cgroup") == 0) {
                        config->namespaces |= CLONE_NEWCGROUP;
                    } else if (strcmp(value, "time") == 0) {
                        config->namespaces |= CLONE_NEWTIME;
                    }
                }
            }
        }

        const cJSON *readonly_paths = cJSON_GetObjectItemCaseSensitive(linux_object, "readonlyPaths");
        if (cJSON_IsArray(readonly_paths)) {
            const int count = cJSON_GetArraySize(readonly_paths);

            if (count > 0) {
                config->readonly_paths = calloc(count + 1, sizeof(char *)); // paths + null termination
                if (!config->readonly_paths) {
                    perror("failed to allocate readonly paths");
                    cJSON_Delete(config_file);

                    return -1;
                }

                const cJSON *path = NULL;
                cJSON_ArrayForEach(path, readonly_paths) {
                    if (cJSON_IsString(path) && path->valuestring) {
                        config->readonly_paths[config->readonly_paths_count++] = strdup(path->valuestring);
                    }
                }

                config->readonly_paths[config->readonly_paths_count] = NULL; // add null termination
            }
        }


        const cJSON *masked_paths = cJSON_GetObjectItemCaseSensitive(linux_object, "maskedPaths");
        if (cJSON_IsArray(masked_paths)) {
            const int count = cJSON_GetArraySize(masked_paths);

            if (count > 0) {
                config->masked_paths = calloc(count + 1, sizeof(char *)); // paths + null termination
                if (!config->masked_paths) {
                    perror("failed to allocate masked paths");
                    cJSON_Delete(config_file);

                    return -1;
                }

                config->masked_paths_count = 0;

                const cJSON *path = NULL;
                cJSON_ArrayForEach(path, masked_paths) {
                    if (cJSON_IsString(path) && path->valuestring) {
                        config->masked_paths[config->masked_paths_count++] = strdup(path->valuestring);
                    }
                }

                config->masked_paths[config->masked_paths_count] = NULL; // add null termination
            }
        }

        const cJSON *sysctl = cJSON_GetObjectItemCaseSensitive(linux_object, "sysctl");
        if (cJSON_IsObject(sysctl)) {
            const int count = cJSON_GetArraySize(sysctl);

            if (count > 0) {
                config->sysctl = calloc(count + 1, sizeof(object_t)); // object + null termination
                if (!config->sysctl) {
                    perror("failed to allocate sysctl");
                    cJSON_Delete(config_file);

                    return -1;
                }

                const cJSON *item = NULL;
                int i = 0;
                cJSON_ArrayForEach(item, sysctl) {
                    if (cJSON_IsString(item) && item->valuestring && item->string) {
                        config->sysctl[i].key = strdup(item->string);
                        config->sysctl[i].value = strdup(item->valuestring);
                        i++;
                    }
                }

                config->sysctl_count = i;
                config->sysctl[config->sysctl_count].key = NULL; // add null termination
            }
        }

        const cJSON *seccomp = cJSON_GetObjectItemCaseSensitive(linux_object, "seccomp");
        if (cJSON_IsObject(seccomp)) {
            const cJSON *default_action = cJSON_GetObjectItemCaseSensitive(seccomp, "defaultAction");
            if (cJSON_IsString(default_action) && default_action->valuestring) {
                config->seccomp.default_action = strdup(default_action->valuestring);
            }

            const cJSON *default_errno_return = cJSON_GetObjectItemCaseSensitive(seccomp, "defaultErrnoRet");
            if (cJSON_IsNumber(default_errno_return)) {
                config->seccomp.default_errno = default_errno_return->valueint;
            }

            const cJSON *architectures = cJSON_GetObjectItemCaseSensitive(seccomp, "architectures");
            if (cJSON_IsArray(architectures)) {
                const int count = cJSON_GetArraySize(architectures);
                config->seccomp.architectures = malloc(count * sizeof(char *));

                int i = 0;
                const cJSON *architecture = NULL;
                cJSON_ArrayForEach(architecture, architectures) {
                    if (cJSON_IsString(architecture) && architecture->valuestring) {
                        config->seccomp.architectures[i++] = strdup(architecture->valuestring);
                    }
                }

                config->seccomp.architectures_count = count;
            }

            const cJSON *syscalls = cJSON_GetObjectItemCaseSensitive(seccomp, "syscalls");
            if (cJSON_IsArray(syscalls)) {
                const int count = cJSON_GetArraySize(syscalls);

                if (count > 0) {
                    int total_fields = 0;
                    const cJSON *rule = NULL;

                    // count every field for memory allocation
                    cJSON_ArrayForEach(rule, syscalls) {
                        const cJSON *action = cJSON_GetObjectItemCaseSensitive(rule, "action");
                        const cJSON *names = cJSON_GetObjectItemCaseSensitive(rule, "names");

                        if (cJSON_IsString(action) && action->valuestring && cJSON_IsArray(names)) {
                            total_fields += cJSON_GetArraySize(names);
                        }
                    }

                    if (total_fields > 0) {
                        config->seccomp.syscalls = calloc(total_fields + 1, sizeof(object_t));

                        int i = 0;
                        cJSON_ArrayForEach(rule, syscalls) {
                            const cJSON *action = cJSON_GetObjectItemCaseSensitive(rule, "action");
                            const cJSON *names = cJSON_GetObjectItemCaseSensitive(rule, "names");

                            if (cJSON_IsString(action) && action->valuestring && cJSON_IsArray(names)) {
                                const cJSON *name = NULL;

                                cJSON_ArrayForEach(name, names) {
                                    if (cJSON_IsString(name) && name->valuestring) {
                                        config->seccomp.syscalls[i].key = strdup(name->valuestring);
                                        config->seccomp.syscalls[i].value = strdup(action->valuestring);
                                        i++;
                                    }
                                }
                            }
                        }

                        config->seccomp.syscalls_count = i;
                    }
                }
            }
        }

        const cJSON *uid_mappings = cJSON_GetObjectItemCaseSensitive(linux_object, "uidMappings");
        if (cJSON_IsArray(uid_mappings)) {
            const int count = cJSON_GetArraySize(uid_mappings);

            if (count > 0) {
                config->uid_mappings = calloc(count, sizeof(id_mapping_t));
                config->uid_mappings_count = count;

                int i = 0;
                const cJSON *mapping = NULL;
                cJSON_ArrayForEach(mapping, uid_mappings) {
                    const cJSON *container_id = cJSON_GetObjectItemCaseSensitive(mapping, "containerID");
                    const cJSON *host_id = cJSON_GetObjectItemCaseSensitive(mapping, "hostID");
                    const cJSON *size = cJSON_GetObjectItemCaseSensitive(mapping, "size");

                    if (cJSON_IsNumber(container_id)) {
                        config->uid_mappings[i].container_id = container_id->valueint;
                    }

                    if (cJSON_IsNumber(host_id)) {
                        config->uid_mappings[i].host_id = host_id->valueint;
                    }

                    if (cJSON_IsNumber(size)) {
                        config->uid_mappings[i].size = size->valueint;
                    }

                    i++;
                }
            }
        }

        const cJSON *gid_mappings = cJSON_GetObjectItemCaseSensitive(linux_object, "gidMappings");
        if (cJSON_IsArray(gid_mappings)) {
            const int count = cJSON_GetArraySize(gid_mappings);

            if (count > 0) {
                config->gid_mappings = calloc(count, sizeof(id_mapping_t));
                config->gid_mappings_count = count;

                int i = 0;
                const cJSON *mapping = NULL;
                cJSON_ArrayForEach(mapping, gid_mappings) {
                    const cJSON *container_id = cJSON_GetObjectItemCaseSensitive(mapping, "containerID");
                    const cJSON *host_id = cJSON_GetObjectItemCaseSensitive(mapping, "hostID");
                    const cJSON *size = cJSON_GetObjectItemCaseSensitive(mapping, "size");

                    if (cJSON_IsNumber(container_id)) {
                        config->gid_mappings[i].container_id = container_id->valueint;
                    }

                    if (cJSON_IsNumber(host_id)) {
                        config->gid_mappings[i].host_id = host_id->valueint;
                    }

                    if (cJSON_IsNumber(size)) {
                        config->gid_mappings[i].size = size->valueint;
                    }

                    i++;
                }
            }
        }
    }

    const cJSON *root = cJSON_GetObjectItemCaseSensitive(config_file, "root");
    if (cJSON_IsObject(root)) {
        const cJSON *path = cJSON_GetObjectItemCaseSensitive(root, "path");

        if (cJSON_IsString(path) && path->valuestring) {
            snprintf(config->filesystem.rootfs_path, sizeof(config->filesystem.rootfs_path), "%s", path->valuestring);
        }

        const cJSON *readonly_fs = cJSON_GetObjectItemCaseSensitive(root, "readonly");
        if (cJSON_IsBool(readonly_fs)) {
            config->filesystem.readonly_fs = cJSON_IsTrue(readonly_fs);
        }
    }

    const cJSON *custom_hostname = cJSON_GetObjectItemCaseSensitive(config_file, "hostname");
    if (cJSON_IsString(custom_hostname) && custom_hostname->valuestring) {
        snprintf(config->custom_hostname, sizeof(config->custom_hostname), "%s", custom_hostname->valuestring);
    }

    const cJSON *mounts = cJSON_GetObjectItemCaseSensitive(config_file, "mounts");
    if (cJSON_IsArray(mounts)) {
        int count = cJSON_GetArraySize(mounts);

        if (count > 0) {
            config->mounts =calloc(count, sizeof(mount_t));
            config->mounts_count = 0;

            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, mounts) {
                const cJSON *destination = cJSON_GetObjectItemCaseSensitive(item, "destination");
                const cJSON *source = cJSON_GetObjectItemCaseSensitive(item, "source");
                const cJSON *type = cJSON_GetObjectItemCaseSensitive(item, "type");
                const cJSON *options = cJSON_GetObjectItemCaseSensitive(item, "options");

                if (cJSON_IsString(destination) && cJSON_IsString(source)) {
                    snprintf(config->mounts[config->mounts_count].destination, PATH_MAX, "%s", destination->valuestring);
                    snprintf(config->mounts[config->mounts_count].source, PATH_MAX, "%s", source->valuestring);

                    // default type is bind
                    snprintf(config->mounts[config->mounts_count].type, sizeof(config->mounts[config->mounts_count].type), "bind");

                    if (cJSON_IsString(type)) {
                        snprintf(config->mounts[config->mounts_count].type, sizeof(config->mounts[config->mounts_count].type), "%s", type->valuestring);
                    }

                    if (cJSON_IsArray(options)) {
                        const cJSON *option = NULL;
                        cJSON_ArrayForEach(option, options) {
                            if (cJSON_IsString(option) && option->valuestring) {
                                if (strcmp(option->valuestring, "bind") == 0) {
                                    config->mounts[config->mounts_count].bind = 1;
                                }

                                else if (strcmp(option->valuestring, "ro") == 0) {
                                    config->mounts[config->mounts_count].readonly = 1;
                                }

                                else if (strcmp(option->valuestring, "nosuid") == 0) {
                                    config->mounts[config->mounts_count].nosuid = 1;
                                }

                                else if (strcmp(option->valuestring, "nodev") == 0) {
                                    config->mounts[config->mounts_count].nodev = 1;
                                }

                                else if (strcmp(option->valuestring, "noexec") == 0) {
                                    config->mounts[config->mounts_count].noexec = 1;
                                }
                            }
                        }
                    }

                    config->mounts_count++;
                }
            }
        }
    }

    const cJSON *annotations = cJSON_GetObjectItemCaseSensitive(config_file, "annotations");
    if (cJSON_IsObject(annotations)) {
        const int count = cJSON_GetArraySize(annotations);

        if (count > 0) {
            /**
            config->annotations = calloc(count + 1, sizeof(object_t)); // object + null termination
            if (!config->annotations) {
                perror("failed to allocate annotations");
                cJSON_Delete(config_file);

                return -1;
            }
            **/
            const cJSON *item = NULL;
            // int i = 0;
            cJSON_ArrayForEach(item, annotations) {
                if (cJSON_IsString(item) && item->valuestring && item->string) {
                    if (strcmp(item->string, "runner.disk-limit") == 0) {
                        const int limit = atoi(item->valuestring);

                        if (limit > 0) {
                            config->disk_limit = limit;
                        }

                        break; // no further annotations to be processed
                    }

                    // i++;
                }
            }

            // config->annotations_count = i;
            // config->annotations[config->annotations_count].key = NULL; // add null termination
        }
    }

    const cJSON *args = cJSON_GetObjectItem(process, "args");
    if (cJSON_IsArray(args)) {
        const int count = cJSON_GetArraySize(args);

        if (count > 0) {
            config->command = calloc(count + 1, sizeof(char *)); // args + null termination
            if (!config->command) {
                perror("failed to allocate command");
                cJSON_Delete(config_file);

                return -1;
            }

            config->command_args_count = 0;

            const cJSON *command_arg = NULL;
            cJSON_ArrayForEach(command_arg, args) {
                if (cJSON_IsString(command_arg) && command_arg->valuestring) {
                    config->command[config->command_args_count++] = strdup(command_arg->valuestring);
                }
            }

            config->command[config->command_args_count] = NULL; // add null termination
        }
    }

    const cJSON *hooks = cJSON_GetObjectItem(config_file, "hooks");
    if (cJSON_IsObject(hooks)) {
        const cJSON *create_runtime = cJSON_GetObjectItem(hooks, "createRuntime");
        if (cJSON_IsArray(create_runtime)) {
            int create_runtime_count = cJSON_GetArraySize(create_runtime);
            config->hooks.create_runtime_count = create_runtime_count;
            config->hooks.create_runtime = malloc(create_runtime_count * sizeof(hook_t)); // createruntime hooks + null termination

            int i = 0;
            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, create_runtime) {
                if (cJSON_IsObject(item)) {
                    const cJSON *path = cJSON_GetObjectItem(item, "path");
                    const cJSON *hook_args = cJSON_GetObjectItem(item, "args");

                    config->hooks.create_runtime[i].path = NULL;

                    if (cJSON_IsString(path) && path->valuestring) {
                        config->hooks.create_runtime[i].path = strdup(path->valuestring);
                    }

                    config->hooks.create_runtime[i].args = NULL;
                    config->hooks.create_runtime[i].args_count = 0;

                    if (cJSON_IsArray(hook_args)) {
                        int arg_count = cJSON_GetArraySize(hook_args);
                        config->hooks.create_runtime[i].args_count = arg_count;
                        config->hooks.create_runtime[i].args = malloc((arg_count + 1) * sizeof(char *)); // args + null termination

                        const cJSON *arg = NULL;
                        int arg_i = 0;
                        cJSON_ArrayForEach(arg, hook_args) {
                            if (cJSON_IsString(arg) && arg->valuestring) {
                                config->hooks.create_runtime[i].args[arg_i++] = strdup(arg->valuestring);
                            }
                        }

                        config->hooks.create_runtime[i].args[arg_i] = NULL; // add null termination
                    }

                    i++;
                }
            }
        }

        const cJSON *create_container = cJSON_GetObjectItem(hooks, "createContainer");
        if (cJSON_IsArray(create_container)) {
            int create_container_count = cJSON_GetArraySize(create_container);
            config->hooks.create_container_count = create_container_count;
            config->hooks.create_container = malloc(create_container_count * sizeof(hook_t)); // createcontainer hooks + null termination

            int i = 0;
            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, create_container) {
                if (cJSON_IsObject(item)) {
                    const cJSON *path = cJSON_GetObjectItem(item, "path");
                    const cJSON *hook_args = cJSON_GetObjectItem(item, "args");

                    config->hooks.create_container[i].path = NULL;

                    if (cJSON_IsString(path) && path->valuestring) {
                        config->hooks.create_container[i].path = strdup(path->valuestring);
                    }

                    config->hooks.create_container[i].args = NULL;
                    config->hooks.create_container[i].args_count = 0;

                    if (cJSON_IsArray(hook_args)) {
                        int arg_count = cJSON_GetArraySize(hook_args);
                        config->hooks.create_container[i].args_count = arg_count;
                        config->hooks.create_container[i].args = malloc((arg_count + 1) * sizeof(char *)); // args + null termination

                        const cJSON *arg = NULL;
                        int arg_i = 0;
                        cJSON_ArrayForEach(arg, hook_args) {
                            if (cJSON_IsString(arg) && arg->valuestring) {
                                config->hooks.create_container[i].args[arg_i++] = strdup(arg->valuestring);
                            }
                        }

                        config->hooks.create_container[i].args[arg_i] = NULL; // add null termination
                    }

                    i++;
                }
            }
        }

        const cJSON *start_container = cJSON_GetObjectItem(hooks, "startContainer");
        if (cJSON_IsArray(start_container)) {
            int start_container_count = cJSON_GetArraySize(start_container);
            config->hooks.start_container_count = start_container_count;
            config->hooks.start_container = malloc(start_container_count * sizeof(hook_t)); // startcontainer hooks + null termination

            int i = 0;
            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, start_container) {
                if (cJSON_IsObject(item)) {
                    const cJSON *path = cJSON_GetObjectItem(item, "path");
                    const cJSON *hook_args = cJSON_GetObjectItem(item, "args");

                    config->hooks.start_container[i].path = NULL;

                    if (cJSON_IsString(path) && path->valuestring) {
                        config->hooks.start_container[i].path = strdup(path->valuestring);
                    }

                    config->hooks.start_container[i].args = NULL;
                    config->hooks.start_container[i].args_count = 0;

                    if (cJSON_IsArray(hook_args)) {
                        int arg_count = cJSON_GetArraySize(hook_args);
                        config->hooks.start_container[i].args_count = arg_count;
                        config->hooks.start_container[i].args = malloc((arg_count + 1) * sizeof(char *)); // args + null termination

                        const cJSON *arg = NULL;
                        int arg_i = 0;
                        cJSON_ArrayForEach(arg, hook_args) {
                            if (cJSON_IsString(arg) && arg->valuestring) {
                                config->hooks.start_container[i].args[arg_i++] = strdup(arg->valuestring);
                            }
                        }

                        config->hooks.start_container[i].args[arg_i] = NULL; // add null termination
                    }

                    i++;
                }
            }
        }

        const cJSON *post_start = cJSON_GetObjectItem(hooks, "poststart");
        if (cJSON_IsArray(post_start)) {
            int post_start_count = cJSON_GetArraySize(post_start);
            config->hooks.post_start_count = post_start_count;
            config->hooks.post_start = malloc(post_start_count * sizeof(hook_t)); // poststart hooks + null termination

            int i = 0;
            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, post_start) {
                if (cJSON_IsObject(item)) {
                    const cJSON *path = cJSON_GetObjectItem(item, "path");
                    const cJSON *hook_args = cJSON_GetObjectItem(item, "args");

                    config->hooks.post_start[i].path = NULL;

                    if (cJSON_IsString(path) && path->valuestring) {
                        config->hooks.post_start[i].path = strdup(path->valuestring);
                    }

                    config->hooks.post_start[i].args = NULL;
                    config->hooks.post_start[i].args_count = 0;

                    if (cJSON_IsArray(hook_args)) {
                        int arg_count = cJSON_GetArraySize(hook_args);
                        config->hooks.post_start[i].args_count = arg_count;
                        config->hooks.post_start[i].args = malloc((arg_count + 1) * sizeof(char *)); // args + null termination

                        const cJSON *arg = NULL;
                        int arg_i = 0;
                        cJSON_ArrayForEach(arg, hook_args) {
                            if (cJSON_IsString(arg) && arg->valuestring) {
                                config->hooks.post_start[i].args[arg_i++] = strdup(arg->valuestring);
                            }
                        }

                        config->hooks.post_start[i].args[arg_i] = NULL; // add null termination
                    }

                    i++;
                }
            }
        }

        const cJSON *post_stop = cJSON_GetObjectItem(hooks, "poststop");
        if (cJSON_IsArray(post_stop)) {
            int post_stop_count = cJSON_GetArraySize(post_stop);
            config->hooks.post_stop_count = post_stop_count;
            config->hooks.post_stop = malloc(post_stop_count * sizeof(hook_t)); // poststop hooks + null termination

            int i = 0;
            const cJSON *item = NULL;
            cJSON_ArrayForEach(item, post_stop) {
                if (cJSON_IsObject(item)) {
                    const cJSON *path = cJSON_GetObjectItem(item, "path");
                    const cJSON *hook_args = cJSON_GetObjectItem(item, "args");

                    config->hooks.post_stop[i].path = NULL;

                    if (cJSON_IsString(path) && path->valuestring) {
                        config->hooks.post_stop[i].path = strdup(path->valuestring);
                    }

                    config->hooks.post_stop[i].args = NULL;
                    config->hooks.post_stop[i].args_count = 0;

                    if (cJSON_IsArray(hook_args)) {
                        int arg_count = cJSON_GetArraySize(hook_args);
                        config->hooks.post_stop[i].args_count = arg_count;
                        config->hooks.post_stop[i].args = malloc((arg_count + 1) * sizeof(char *)); // args + null termination

                        const cJSON *arg = NULL;
                        int arg_i = 0;
                        cJSON_ArrayForEach(arg, hook_args) {
                            if (cJSON_IsString(arg) && arg->valuestring) {
                                config->hooks.post_stop[i].args[arg_i++] = strdup(arg->valuestring);
                            }
                        }

                        config->hooks.post_stop[i].args[arg_i] = NULL; // add null termination
                    }

                    i++;
                }
            }
        }
    }

    // empty command fallback
    if (config->command == NULL || config->command_args_count == 0) {
        if (config->command != NULL) {
            for (int i = 0; config->command[i] != NULL; i++) {
                free(config->command[i]);
            }

            free(config->command);
            config->command = NULL;
        }

        config->command = calloc(2, sizeof(char *));
        if (!config->command) {
            perror("failed to allocate command");
            cJSON_Delete(config_file);

            return -1;
        }

        config->command[0] = strdup("/bin/sh");
        config->command[1] = NULL;
        config->command_args_count = 1;
    }

    // delete json object
    cJSON_Delete(config_file);

    return 0;
}

void free_config(config_t *config) {
    if (!config) {
        return;
    }

    if (config->env_variables) {
        for (int i = 0; config->env_variables[i] != NULL; i++) {
            free(config->env_variables[i]);
        }

        free(config->env_variables);
        config->env_variables = NULL;
    }

    if (config->command != NULL) {
        for (int i = 0; config->command[i] != NULL; i++) {
            free(config->command[i]);
        }

        free(config->command);
        config->command = NULL;
    }

    if (config->sysctl != NULL) {
        for (int i = 0; config->sysctl[i].key != NULL; i++) {
            free(config->sysctl[i].key);
            free(config->sysctl[i].value);
        }

        free(config->sysctl);
        config->sysctl = NULL;
    }

    if (config->devices.items != NULL) {
        free(config->devices.items);
        config->devices.items = NULL;
    }

    if (config->user.additional_gids != NULL) {
        free(config->user.additional_gids);
        config->user.additional_gids = NULL;
    }

    if (config->uid_mappings != NULL) {
        free(config->uid_mappings);
        config->uid_mappings = NULL;
        config->uid_mappings_count = 0;
    }

    if (config->gid_mappings != NULL) {
        free(config->gid_mappings);
        config->gid_mappings = NULL;
        config->gid_mappings_count = 0;
    }

    if (config->readonly_paths != NULL) {
        for (int i = 0; i < config->readonly_paths_count; i++) {
            free(config->readonly_paths[i]);
        }

        free(config->readonly_paths);
        config->readonly_paths = NULL;
    }

    if (config->masked_paths != NULL) {
        for (int i = 0; i < config->masked_paths_count; i++) {
            free(config->masked_paths[i]);
        }

        free(config->masked_paths);
        config->masked_paths = NULL;
    }

    if (config->mounts != NULL) {
        free(config->mounts);
        config->mounts = NULL;
    }

    if (config->annotations != NULL) {
        for (int i = 0; i < config->annotations_count; i++) {
            free(config->annotations[i].key);
            free(config->annotations[i].value);
        }

        free(config->annotations);
        config->annotations = NULL;
    }

    if (config->seccomp.syscalls != NULL) {
        for (int i = 0; i < config->seccomp.syscalls_count; i++) {
            free(config->seccomp.syscalls[i].key);
            free(config->seccomp.syscalls[i].value);
        }

        free(config->seccomp.syscalls);
        config->seccomp.syscalls = NULL;
    }

    if (config->seccomp.architectures != NULL) {
        for (int i = 0; i < config->seccomp.architectures_count; i++) {
            free(config->seccomp.architectures[i]);
        }

        free(config->seccomp.architectures);
        config->seccomp.architectures = NULL;
    }

    if (config->seccomp.default_action != NULL) {
        free(config->seccomp.default_action);
        config->seccomp.default_action = NULL;
    }

    if (config->hooks.create_runtime != NULL) {
        for (int i = 0; i < config->hooks.create_runtime_count; i++) {
            free(config->hooks.create_runtime[i].path);

            if (config->hooks.create_runtime[i].args != NULL) {
                for (int j = 0; j < config->hooks.create_runtime[i].args_count; j++) {
                    free(config->hooks.create_runtime[i].args[j]);
                }

                free(config->hooks.create_runtime[i].args);
            }
        }

        free(config->hooks.create_runtime);
        config->hooks.create_runtime = NULL;
        config->hooks.create_runtime_count = 0;
    }

    if (config->hooks.create_container != NULL) {
        for (int i = 0; i < config->hooks.create_container_count; i++) {
            free(config->hooks.create_container[i].path);

            if (config->hooks.create_container[i].args != NULL) {
                for (int j = 0; j < config->hooks.create_container[i].args_count; j++) {
                    free(config->hooks.create_container[i].args[j]);
                }

                free(config->hooks.create_container[i].args);
            }
        }

        free(config->hooks.create_container);
        config->hooks.create_container = NULL;
        config->hooks.create_container_count = 0;
    }

    if (config->hooks.start_container != NULL) {
        for (int i = 0; i < config->hooks.start_container_count; i++) {
            free(config->hooks.start_container[i].path);

            if (config->hooks.start_container[i].args != NULL) {
                for (int j = 0; j < config->hooks.start_container[i].args_count; j++) {
                    free(config->hooks.start_container[i].args[j]);
                }

                free(config->hooks.start_container[i].args);
            }
        }

        free(config->hooks.start_container);
        config->hooks.start_container = NULL;
        config->hooks.start_container_count = 0;
    }

    if (config->hooks.post_start != NULL) {
        for (int i = 0; i < config->hooks.post_start_count; i++) {
            free(config->hooks.post_start[i].path);

            if (config->hooks.post_start[i].args != NULL) {
                for (int j = 0; j < config->hooks.post_start[i].args_count; j++) {
                    free(config->hooks.post_start[i].args[j]);
                }

                free(config->hooks.post_start[i].args);
            }
        }

        free(config->hooks.post_start);
        config->hooks.post_start = NULL;
        config->hooks.post_start_count = 0;
    }

    if (config->hooks.post_stop != NULL) {
        for (int i = 0; i < config->hooks.post_stop_count; i++) {
            free(config->hooks.post_stop[i].path);

            if (config->hooks.post_stop[i].args != NULL) {
                for (int j = 0; j < config->hooks.post_stop[i].args_count; j++) {
                    free(config->hooks.post_stop[i].args[j]);
                }

                free(config->hooks.post_stop[i].args);
            }
        }

        free(config->hooks.post_stop);
        config->hooks.post_stop = NULL;
        config->hooks.post_stop_count = 0;
    }

    if (config->rlimits != NULL) {
        for (int i = 0; i < config->rlimits_count; i++) {
            free(config->rlimits[i].type);
        }

        free(config->rlimits);
        config->rlimits = NULL;
    }

    if (config->scheduler.policy != NULL) {
        free(config->scheduler.policy);
        config->scheduler.policy = NULL;
    }

    if (config->scheduler.flags != NULL) {
        for (int i = 0; config->scheduler.flags[i] != NULL; i++) {
            free(config->scheduler.flags[i]);
        }

        free(config->scheduler.flags);
        config->scheduler.flags = NULL;
    }

    if (config->capabilities) {
        for (int i = 0; config->capabilities[i] != NULL; i++) {
            free(config->capabilities[i]);
        }

        free(config->capabilities);
        config->capabilities = NULL;
    }
}
