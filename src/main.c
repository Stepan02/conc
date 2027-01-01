#include <dirent.h>
#include <sched.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/un.h>
#include <errno.h>
#include <pty.h>
#include <string.h>
#include <termios.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <grp.h>
#include <sys/prctl.h>
#include <stdalign.h>
#include "config/parser.h"
#include "filesystem/fs.h"
#include "sandbox/resources.h"
#include "sandbox/syscall.h"
#include "sandbox/network.h"
#include "sandbox/user.h"
#include "sandbox/ipc.h"
#include "sandbox/hook.h"
#include "sandbox/scheduler.h"
#include "sandbox/capabilities.h"

// global container name variable
static char container_name[64];

// setup child process stack
static alignas(16) char child_stack[1024 * 1024];

static int container_runtime(void *arg) {
    const uintptr_t *args = arg;
    const config_t *config = (const config_t *)args[0];
    const int sync_sock = (int)args[1];
    const int slave_fd = (int)args[2];

    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == -1) {
        perror("mount root");
    }

    char sync_pipe;
    if (read(sync_sock, &sync_pipe, 1) != 1) {
        fprintf(stderr, "child_fn sync_pipe");
        _exit(1);
    }

    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        _exit(1);
    }

    // resolve container directory
    char container_directory[PATH_MAX * 2];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // read bundle path if set
    char bundle_path[PATH_MAX] = {0};
    char container_bundle_path[PATH_MAX];
    snprintf(container_bundle_path, sizeof(container_bundle_path), "%s/bundle-path", container_directory);

    // read it if the file exists
    const int fd = open(container_bundle_path, O_RDONLY);
    if (fd >= 0) {
        char path_buffer[PATH_MAX] = {0};
        const ssize_t bytes = read(fd, path_buffer, sizeof(path_buffer) - 1);
        close(fd);

        if (bytes > 0) {
            snprintf(bundle_path, sizeof(bundle_path), "%s", path_buffer);
        }
    }

    // resolve rootfs path
    char resolved_path[PATH_MAX * 2];
    if (config->filesystem.rootfs_path[0] == '/') {
        snprintf(resolved_path, sizeof(resolved_path), "%s", config->filesystem.rootfs_path);
    } else {
        snprintf(resolved_path, sizeof(resolved_path), "%s/%s", bundle_path, config->filesystem.rootfs_path);
    }

    char full_rootfs_path[PATH_MAX];
    if (realpath(resolved_path, full_rootfs_path) == NULL) {
        fprintf(stderr, "failed to resolve full rootfs path\n");
        _exit(1);
    }

    // check rootfs
    if (access(full_rootfs_path, F_OK) < 0) {
        fprintf(stderr, "rootfs not found in %s\n", full_rootfs_path);
        _exit(1);
    }

    if (mount_overlayfs(full_rootfs_path, container_name, config->disk_limit) == -1) {
        fprintf(stderr, "failed to mount overlayfs\n");
        _exit(1);
    }

    snprintf(merged, sizeof(merged), "%s/merged", container_directory);

    // check merged mountpoint
    if (mount(merged, merged, NULL, MS_BIND, NULL) == -1) {
        perror("mount bind merged");
        _exit(1);
    }

    // mount procfs
    char path[PATH_MAX + 64];
    snprintf(path, sizeof(path), "%s/proc", merged);
    if (mount("proc", path, "proc", 0, NULL) == -1) {
        perror("mount /proc");
    }

    snprintf(path, sizeof(path), "%s/tmp", merged);
    mkdir(path, 0777);

    char sys_path[PATH_MAX + 64];
    snprintf(sys_path, sizeof(sys_path), "%s/proc/sys", merged);
    if (mount(sys_path, sys_path, NULL, MS_BIND | MS_REC, NULL) == -1) {
        perror("bind mount /proc/sys");
    }

    // set sysctl flags
    if (setup_sysctl(config->sysctl, config->sysctl_count) < 0) {
        _exit(1);
    }

    snprintf(path, sizeof(path), "%s/dev", merged);
    mkdir(path, 0755);

    // mounted devices cache
    char mounted_devices[128][sizeof(path)];
    int mounted_devices_count = 0;

    // mount devices
    for (int i = 0; i < config->devices.count; i++) {
        // ignore disallowed or invalid devices
        if (!config->devices.items[i].allow || config->devices.items[i].path[0] == '\0') {
            continue;
        }

        snprintf(path, sizeof(path), "%s%s", merged, config->devices.items[i].path);

        // check whether the device has been already mounted
        int mounted = 0;
        for (int j = 0; j < mounted_devices_count; j++) {
            if (strcmp(mounted_devices[j], path) == 0) {
                mounted = 1;
                break;
            }
        }

        // do not mount already mounted devices
        if (mounted) {
            continue;
        }

        const int path_fd = open(path, O_WRONLY | O_CREAT, 0666);
        if (path_fd != -1) {
            close(path_fd);
        }

        if (mount(config->devices.items[i].path, path, NULL, MS_BIND, NULL) == -1) {
            perror(config->devices.items[i].path);
            _exit(1);
        }

        // set device owner
        if (chown(path, config->devices.items[i].uid, config->devices.items[i].gid) == -1 && errno != EPERM) {
            perror("chown device");
            _exit(1);
        }

        // set device file mode
        if (chmod(path, config->devices.items[i].file_mode) == -1 && errno != EPERM) {
            perror("chmod device");
            _exit(1);
        }

        // save mounted device to the mounted devices list
        if (mounted_devices_count < 128) {
            snprintf(mounted_devices[mounted_devices_count], sizeof(mounted_devices[0]), "%s", path);
            mounted_devices_count++;
        }
    }

    snprintf(path, sizeof(path), "%s/dev/bashm", merged);
    mkdir(path, 0777);

    snprintf(path, sizeof(path), "%s/dev/pts", merged);
    mkdir(path, 0755);

    if (mount("devpts", path, "devpts", 0, "newinstance,mode=0620,ptmxmode=0666") == -1) {
        perror("mount devpts");
    }

    // mount hosts mounts
    if (config->mounts_count > 0) {
        for (int i = 0; i < config->mounts_count; i++) {
            char target_path[PATH_MAX * 2];
            snprintf(target_path, sizeof(target_path), "%s%s", merged, config->mounts[i].destination);

            // ensure the target path exits
            mkdir(target_path, 0755);

            // setup mount flags
            unsigned int flags = 0;
            if (config->mounts[i].readonly || config->mounts[i].nosuid || config->mounts[i].nodev || config->mounts[i].noexec) {
                if (config->mounts[i].bind) {
                    flags |= MS_BIND;
                }

                if (config->mounts[i].readonly) {
                    flags |= MS_RDONLY;
                }

                if (config->mounts[i].nosuid) {
                    flags |= MS_NOSUID;
                }

                if (config->mounts[i].nodev) {
                    flags |= MS_NODEV;
                }

                if (config->mounts[i].noexec) {
                    flags |= MS_NOEXEC;
                }
            }

            // explicit type bind or bind flag mount
            if (strcmp(config->mounts[i].type, "bind") == 0 || (config->mounts[i].bind && strcmp(config->mounts[i].type, "tmpfs") != 0) != 0) {
                // bind mount
                if (mount(config->mounts[i].source, target_path, NULL, MS_BIND | MS_REC, NULL) < 0) {
                    fprintf(stderr, "failed to bind mount %s to %s\n", config->mounts[i].source, config->mounts[i].destination);
                    _exit(1);
                }

                if (mount(NULL, target_path, NULL, MS_REMOUNT | MS_BIND | MS_REC | flags, NULL) < 0) {
                    fprintf(stderr, "failed to bind remount %s to %s\n", config->mounts[i].source, config->mounts[i].destination);
                    _exit(1);
                }
            } else {
                // vfs mount
                if (mount(config->mounts[i].source, target_path, config->mounts[i].type, flags, NULL) < 0) {
                    fprintf(stderr, "failed to mount %s to %s\n", config->mounts[i].source, config->mounts[i].destination);
                    _exit(1);
                }
            }
        }
    }

    // set scheduler policy if set
    if (config->scheduler.policy != NULL) {
        const struct sched_param sched_param = {.sched_priority = config->scheduler.priority};
        if (set_scheduler_policy(getpid(), config->scheduler.policy, config->scheduler.runtime, config->scheduler.deadline,
                                 config->scheduler.period, config->scheduler.flags, &sched_param) < 0) {
            _exit(1);
        }
    }

    // set process nice if set
    if (config->scheduler.nice_changed) {
        if (set_process_nice(getpid(), config->scheduler.nice) < 0) {
            _exit(1);
        }
    }

    // run createcontainer hooks
    if (config->hooks.create_container_count > 0) {
        for (int i = 0; i < config->hooks.create_container_count; i++) {
            if (run_hook(&config->hooks.create_container[i]) != 0) {
                _exit(1);
            }
        }
    }

    /*
    // save old root
    char put_old[256];
    snprintf(put_old, sizeof(put_old), "%s/old_root", merged);
    mkdir(put_old, 0700);
    */

    // change root
    if (chdir(merged) == -1) {
        perror("chdir merged");
        _exit(1);
    }

    if (chroot(merged) == -1) {
        perror("chroot");
        _exit(1);
    }

    if (chdir(config->cwd) == -1) {
        perror("chdir cwd");
        _exit(1);
    }

    /*
    if (syscall(SYS_pivot_root, merged, put_old) == -1) {
        perror("pivot_root");
        _exit(1);
    }

    if (chdir("/") == -1) {
        perror("chdir");
        _exit(1);
    }

    // detach old root
    if (umount2("/old_root", MNT_DETACH) == -1) {
        perror("umount old_root");
    }

    // remove old root
    if (rmdir("/old_root") == -1) {
        perror("rmdir /old_root");
    }
    */

    // create symlinks for ptmx and fds
    unlink("/dev/ptmx");
    if (symlink("pts/ptmx", "/dev/ptmx") == -1) {
        perror("symlink /dev/ptmx");
    }

    unlink("/dev/fd");
    if (symlink("/proc/self/fd", "/dev/fd") == -1) {
        perror("symlink /dev/fd");
    }

    unlink("/dev/stdin");
    if (symlink("/proc/self/fd/0", "/dev/stdin") == -1) {
        perror("symlink /dev/stdin");
    }

    unlink("/dev/stdout");
    if (symlink("/proc/self/fd/1", "/dev/stdout") == -1) {
        perror("symlink /dev/stdout");
    }

    unlink("/dev/stderr");
    if (symlink("/proc/self/fd/2", "/dev/stderr") == -1) {
        perror("symlink /dev/stderr");
    }

    chmod("/dev/ptmx", 0666);
    chmod("/dev/pts", 0755);

    // mount read-only paths
    for (int i = 0; i < config->readonly_paths_count; i++) {
        const char *readonly_path = config->readonly_paths[i];

        // read-only remount
        if (mount(NULL, readonly_path, NULL, MS_REMOUNT | MS_RDONLY | MS_BIND, NULL) < 0) {
            // the path might not be mounted
            if (mount(readonly_path, readonly_path, NULL, MS_BIND | MS_REC, NULL) < 0) {
                fprintf(stderr, "bind mount %s", readonly_path);
                continue;
            }

            // retry read-only mount
            if (mount(readonly_path, readonly_path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | MS_REC, NULL) < 0) {
                perror("remount readonly paths");
                _exit(1);
            }
        }
    }

    // mount masked paths
    for (int i = 0; i < config->masked_paths_count; i++) {
        const char *masked_path = config->masked_paths[i];

        // skip nonexisting paths
        struct stat st;
        if (stat(masked_path, &st) < 0) {
            continue;
        }

        // mask directory to tmpfs
        if (S_ISDIR(st.st_mode)) {
            if (mount("tmpfs", masked_path, "tmpfs", MS_RDONLY, "size=0") < 0) {
                fprintf(stderr, "mount masked directory %s\n", masked_path);
                continue;
            }
        } else {
            // mask file to /dev/null
            if (mount("/dev/null", masked_path, NULL, MS_BIND, NULL) < 0) {
                fprintf(stderr, "mount masked file %s\n", masked_path);
                continue;
            }
        }
    }

    // setup loopback if network is isolated
    if (!(config->namespaces & CLONE_NEWNET)) {
        if (setup_loopback() != 0) {
            perror("setup lo");
            _exit(1);
        }
    }

    // set filesystem as read-only if read-only flag is provided
    if (config->filesystem.readonly_fs) {
        if (mount(NULL, "/", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) == -1) {
            perror("remount read-only rootfs");
        }
    }

    // setup hostname
    if (strlen(config->custom_hostname) > 0) {
        if (sethostname(config->custom_hostname, strlen(config->custom_hostname)) == -1) {
            perror("hostname");
        }
    } else {
        if (sethostname(container_name, strlen(container_name)) == -1) {
            perror("hostname");
        }
    }

    // set oom score limit
    if (set_limits(config->oom_score_adj) < 0) {
        _exit(1);
    }

    // clear environment variables
    clearenv();

    // set environment variables
    if (config->user.uid == 0) {
        setenv("HOME", "/root", 1);
        setenv("USER", "root", 1);
    } else {
        setenv("HOME", "/", 1);
        setenv("USER", "runner", 1);
    }

    for (int i = 0; i < config->env_variables_count; i++) {
        putenv(config->env_variables[i]);
    }

    // disallow elevating privileges if nonewprivileges is set
    if (config->no_new_privileges) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            perror("pr_set_no_new_privs");
            _exit(1);
        }
    }

    int notify_fd = -1;

    // init syscall blacklist if set
    if (config->seccomp.default_action && config->seccomp.default_action[0] != '\0' && config->seccomp.syscalls_count > 0) {
        notify_fd = setup_syscall_filter(config->seccomp.default_action, config->seccomp.default_errno, config->seccomp.syscalls,
                                         config->seccomp.syscalls_count, config->seccomp.architectures, config->seccomp.architectures_count);

        // -1 = blacklist fail, -2 = no user notif set
        if (notify_fd == -1) {
            perror("syscall blacklist");
            _exit(1);
        }
    }

    const uint8_t user_notif_enabled = (notify_fd >= 0) ? 1 : 0;
    if (write(sync_sock, &user_notif_enabled, sizeof(user_notif_enabled)) != sizeof(user_notif_enabled)) {
        perror("write user_notif_enabled");
        _exit(1);
    }

    if (user_notif_enabled) {
        if (send_fd(sync_sock, notify_fd) < 0) {
            perror("send_fd");
            _exit(1);
        }

        close(notify_fd);
    }

    close(sync_sock);

    // no shell mode
    if (config->shell_mode == 0) {
        // disable stdin
        const int null_fd = open("/dev/null", O_RDONLY);
        if (null_fd != -1) {
            dup2(null_fd, STDIN_FILENO);
            close(null_fd);
        }
    } else {
        // shell mode
        dup2(slave_fd, STDIN_FILENO);
        dup2(slave_fd, STDOUT_FILENO);
        dup2(slave_fd, STDERR_FILENO);
        close(slave_fd);

        setsid();
        if (ioctl(STDIN_FILENO, TIOCSCTTY, 0) == -1) {
            perror("ioctl tiocsctty");
        }
    }

    // set groups
    if (setgroups(config->user.additional_gids_count, (const gid_t *) config->user.additional_gids) < 0) {
        perror("setgroups");
        _exit(1);
    }

    // set capabilities
    if (config->capabilities && config->capabilities_count > 0) {
        if (set_capabilities(config->capabilities, config->capabilities_count) < 0) {
            _exit(1);
        }
    }

    // set uid and gid
    if (config->user.uid != 0 || config->user.gid != 0) {
        if (setgid(config->user.gid) < 0) {
            perror("setgid");
            _exit(1);
        }

        if (setuid(config->user.uid) < 0) {
            perror("setuid");
            _exit(1);
        }
    }

    // set umask if specified
    if (config->umask != -1) {
        umask((mode_t) config->umask);
    }

    // set rlimits
    if (config->rlimits && config->rlimits_count > 0) {
        if (set_rlimits(config->rlimits, config->rlimits_count) < 0) {
            _exit(1);
        }
    }

    // run startcontainer hooks
    if (config->hooks.start_container_count > 0) {
        for (int i = 0; i < config->hooks.start_container_count; i++) {
            if (run_hook(&config->hooks.start_container[i]) != 0) {
                _exit(1);
            }
        }
    }

    if (!config->command || !config->command[0]) {
        fprintf(stderr, "missing command\n");
        _exit(1);
    }

    // close descriptors
    syscall(SYS_close_range, 3, ~0U, 0);
    execvp(config->command[0], config->command);
    perror("execvp");
    _exit(1);
}

static int create_container(char *argv[], int argc, int verbose_output) {
    char *bundle_set_value = NULL;
    char *console_socket_path = NULL;
    char *pid_file_path = NULL;

    for (int i = 2; i < argc; i++) {
        // parse bundle flag
        if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) {
            bundle_set_value = argv[i + 1];
            i++; // skip path value next loop
        }

        // save container name
        if (argv[i][0] != '-' && container_name[0] == '\0') {
            snprintf(container_name, sizeof(container_name), "%s", argv[i]);
        }

        // parse console-socket flag
        if (strcmp(argv[i], "--console-socket") == 0 && i + 1 < argc) {
            console_socket_path = argv[i + 1];
            i++; // skip path value next loop
        }

        // parse pid-file flag
        if (strcmp(argv[i], "--pid-file") == 0 && i + 1 < argc) {
            pid_file_path = argv[i + 1];
            i++; // skip path value next loop
        }
    }

    if (container_name[0] == '\0') {
        fprintf(stderr, "missing container name\n");
        return 1;
    }

    // read container config
    config_t config = {0};

    if (read_config(&config, bundle_set_value) < 0) {
        free_config(&config);
        perror("read config");
        return 1;
    }

    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return 1;
    }

    // create containers root directory
    if (mkdir(containers_directory, 0777) < 0 && errno != EEXIST) {
        perror("failed to create containers directory");
        free_config(&config);
        return 1;
    }

    // prepare container base directory
    char base_dir[256];
    snprintf(base_dir, sizeof(base_dir), "%s/%s", containers_directory, container_name);

    if (mkdir(base_dir, 0755) < 0) {
        perror("failed to create base directory");
        free_config(&config);
        return 1;
    }

    // write oci version to a file
    char oci_version_path[512];
    snprintf(oci_version_path, sizeof(oci_version_path), "%s/oci-version", base_dir);

    const int oci_version_fd = open(oci_version_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (oci_version_fd != -1) {
        char oci_version_value[64];
        const int len = snprintf(oci_version_value, sizeof(oci_version_value), "%s\n", config.oci_version);

        if (write(oci_version_fd, oci_version_value, len) < 0) {
            perror("failed to set oci version");
            close(oci_version_fd);
            return 1;
        }

        close(oci_version_fd);
    }

    // write shell mode to a file
    char shell_mode_path[PATH_MAX];
    snprintf(shell_mode_path, sizeof(shell_mode_path), "%s/shell-mode", base_dir);

    const int shell_mode_fd = open(shell_mode_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (shell_mode_fd != -1) {
        const char *shell_mode_value = config.shell_mode ? "1\n" : "0\n";

        if (write(shell_mode_fd, shell_mode_value, 2) < 0) {
            perror("failed to set shell mode");
            close(shell_mode_fd);
            return 1;
        }

        close(shell_mode_fd);
    }

    // write bundle path to a file
    char bundle_path[PATH_MAX];
    snprintf(bundle_path, sizeof(bundle_path), "%s/bundle-path", base_dir);

    char bundle_path_value[512];
    if (bundle_set_value) {
        snprintf(bundle_path_value, sizeof(bundle_path_value), "%s", bundle_set_value);
    } else {
        // use current working directory as a bundle path if no bundle path is provided
        getcwd(bundle_path_value, sizeof(bundle_path_value));
    }

    const int bundle_path_fd = open(bundle_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (bundle_path_fd != -1) {
        if (write(bundle_path_fd, bundle_path_value, strlen(bundle_path_value)) < 0) {
            perror("failed to set bundle path");
            close(bundle_path_fd);
            return 1;
        }

        close(bundle_path_fd);
    }

    // write console size to a file
    char console_size_path[512];
    snprintf(console_size_path, sizeof(console_size_path), "%s/console-size", base_dir);

    const int console_size_fd = open(console_size_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (console_size_fd != -1) {
        char console_size_value[64];
        const int console_size = snprintf(console_size_value, sizeof(console_size_value), "%d %d\n", config.console_height, config.console_width);

        if (write(console_size_fd, console_size_value, console_size) < 0) {
            perror("failed to set console size");
            close(console_size_fd);
            return 1;
        }

        close(console_size_fd);
    }

    // create sync socket
    char socket_path[512];
    snprintf(socket_path, sizeof(socket_path), "%s/sync.sock", base_dir);

    const int socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (socket_fd < 0) {
        perror("failed to create socket");
        return 1;
    }

    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, socket_path, sizeof(address.sun_path) - 1);
    address.sun_path[sizeof(address.sun_path) - 1] = '\0';

    unlink(socket_path);

    if (bind(socket_fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        perror("failed to bind socket");
        close(socket_fd);
        return 1;
    }

    if (listen(socket_fd, 1) < 0) {
        perror("failed to listen socket");
        close(socket_fd);
        return 1;
    }

    // fork supervisor
    const pid_t supervisor_pid = fork();
    if (supervisor_pid < 0) {
        perror("failed to fork supervisor");
        close(socket_fd);
        return 1;
    }

    char supervisor_pid_path[512];
    snprintf(supervisor_pid_path, sizeof(supervisor_pid_path), "%s/supervisor.pid", base_dir);

    if (supervisor_pid > 0) {
        // save supervisor pid
        FILE *f_pid = fopen(supervisor_pid_path, "w");

        if (f_pid) {
            fprintf(f_pid, "%d\n", supervisor_pid);
            fclose(f_pid);
        }

        // save supervisor pid to pid file
        if (pid_file_path) {
            FILE *f_pid_set = fopen(pid_file_path, "w");

            if (f_pid_set) {
                fprintf(f_pid_set, "%d\n", supervisor_pid);
                fclose(f_pid_set);
            }
        }

        // console socket handshake
        if (console_socket_path && console_socket_path[0] != '\0') {
            int master_fd = -1;
            int slave_fd = -1;

            if (openpty(&master_fd, &slave_fd, NULL, NULL, NULL) == 0) {
                int console_socket = socket(AF_UNIX, SOCK_STREAM, 0);
                if (console_socket >= 0) {
                    struct sockaddr_un console_address = {0};
                    console_address.sun_family = AF_UNIX;
                    strncpy(console_address.sun_path, console_socket_path, sizeof(console_address.sun_path) - 1);

                    if (connect(console_socket, (struct sockaddr *) &console_address, sizeof(console_address)) == 0) {
                        send_fd(console_socket, master_fd);
                    }

                    close(console_socket);
                }

                close(master_fd);
                close(slave_fd);
            }
        }

        // print container details if verbose output is enabled
        if (verbose_output) {
            fprintf(stdout, "{\n");
            fprintf(stdout, "  \"ociVersion\": \"%s\",\n", config.oci_version);
            fprintf(stdout, "  \"id\": \"%s\",\n", container_name);
            fprintf(stdout, "  \"status\": \"created\",\n");
            fprintf(stdout, "  \"bundle\": \"%s\"\n", bundle_path_value);
            fprintf(stdout, "}\n");
            fflush(stdout);
        }

        close(socket_fd);
        free_config(&config);
        _exit(0);
    }

    // disconnect from shell
    setsid();

    // wait for container start
    const int start_fd = accept(socket_fd, NULL, NULL);
    if (start_fd < 0) {
        perror("failed to accept connection");
        close(socket_fd);
        _exit(1);
    }

    close(socket_fd);

    // prepare pty
    int master_fd = -1;
    int slave_fd = -1;
    if (config.shell_mode) {
        if (openpty(&master_fd, &slave_fd, NULL, NULL, NULL) < 0) {
            perror("openpty");
            exit(1);
        }
    }

    int sync_sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sync_sockets) < 0) {
        perror("socketpair");
        exit(1);
    }

    // clone child
    uintptr_t child_args[3] = {(uintptr_t) &config, sync_sockets[1], slave_fd};
    const pid_t child_pid = clone(container_runtime, child_stack + sizeof(child_stack), config.namespaces | SIGCHLD, child_args);

    if (child_pid == -1) {
        perror("clone");
        exit(1);
    }

    close(sync_sockets[1]);

    // save container pid
    char container_pid_path[PATH_MAX];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", base_dir);
    FILE *f_pid = fopen(container_pid_path, "w");

    if (f_pid) {
        fprintf(f_pid, "%d\n", child_pid);
        fclose(f_pid);
    }

    // map namespace
    if (config.namespaces & CLONE_NEWUSER) {
        if (map_user(child_pid, config.uid_mappings, config.uid_mappings_count, config.gid_mappings, config.gid_mappings_count) != 0) {
            perror("map_user");

            // kill child
            kill(child_pid, SIGKILL);
            waitpid(child_pid, NULL, 0);

            unlink(container_pid_path);
            unlink(supervisor_pid_path);
            close(sync_sockets[0]);
            close(start_fd);

            exit(1);
        }
    }

    // create and assign cgroup
    if (allocate_resources(child_pid, config.ram_limit, config.cpu_limit,
                           config.pid_limit, config.devices.items, config.devices.count, config.devices.global_allow) < 0) {
        fprintf(stderr, "allocate_resources\n");

        // kill child
        kill(child_pid, SIGKILL);
        waitpid(child_pid, NULL, 0);

        unlink(container_pid_path);
        unlink(supervisor_pid_path);
        close(sync_sockets[0]);
        close(start_fd);

        exit(1);
    }

    // save container cgroup path
    char cgroup_slice[PATH_MAX];
    uid_t uid = getuid();

    // rootful cgroups are located in /sys/fs/cgroup/system.slice
    if (uid == 0) {
        snprintf(cgroup_slice, sizeof(cgroup_slice), "/sys/fs/cgroup/system.slice/sandbox-%d.scope", child_pid);
    } else {
        // rootless cgroups are located in /sys/fs/cgroup/user.slice
        snprintf(cgroup_slice, sizeof(cgroup_slice), "/sys/fs/cgroup/user.slice/user-%u.slice/user@%u.service/app.slice/sandbox-%d.scope",
                 (unsigned int)uid, (unsigned int)uid, child_pid);
    }

    char cgroup_slice_path[PATH_MAX];
    snprintf(cgroup_slice_path, sizeof(cgroup_slice_path), "%s/cgroup-path", base_dir);
    FILE *cf_pid = fopen(cgroup_slice_path, "w");

    if (cf_pid) {
        fprintf(cf_pid, "%s\n", cgroup_slice);
        fclose(cf_pid);
    }

    // run createcruntime hooks
    if (config.hooks.create_runtime_count > 0) {
        for (int i = 0; i < config.hooks.create_runtime_count; i++) {
            if (run_hook(&config.hooks.create_runtime[i]) != 0) {
                kill(child_pid, SIGKILL);
                waitpid(child_pid, NULL, 0);
                close(sync_sockets[0]);
                close(start_fd);
                _exit(1);
            }
        }
    }

    if (write(sync_sockets[0], "1", 1) != 1) {
        perror("write sync_sockets");
        exit(1);
    }

    // listen to child notifications for syscalls if user notif is enabled
    uint8_t user_notif_enabled = 0;
    int notify_fd = -1;

    if (read(sync_sockets[0], &user_notif_enabled, sizeof(user_notif_enabled)) != sizeof(user_notif_enabled)) {
        perror("read user_notif_enabled");

        int status;
        waitpid(child_pid, &status, 0);
        unlink(container_pid_path);
        unlink(supervisor_pid_path);
        close(start_fd);
        close(sync_sockets[0]);

        exit(1);
    }

    if (user_notif_enabled) {
        notify_fd = recv_fd(sync_sockets[0]);
        if (notify_fd < 0) {
            fprintf(stderr, "receive notify_fd\n");

            int status;
            waitpid(child_pid, &status, 0);
            unlink(container_pid_path);
            unlink(supervisor_pid_path);
            close(start_fd);
            close(sync_sockets[0]);

            exit(1);
        }
    }

    close(sync_sockets[0]);

    if (slave_fd != -1) {
        close(slave_fd);
    }

    // send fds to container run process
    if (config.shell_mode) {
        if (send_fd(start_fd, master_fd) < 0) {
            perror("send master_fd");
        }
    }

    if (write(start_fd, &user_notif_enabled, sizeof(user_notif_enabled)) != sizeof(user_notif_enabled)) {
        perror("write user_notif_enabled");
    }

    if (user_notif_enabled) {
        if (send_fd(start_fd, notify_fd) < 0) {
            perror("send notify_fd");
        }
    }

    if (master_fd != -1) {
        close(master_fd);
    }

    if (notify_fd >= 0) {
        close(notify_fd);
    }

    // run poststart hooks
    if (config.hooks.post_start_count > 0) {
        for (int i = 0; i < config.hooks.post_start_count; i++) {
            if (run_hook(&config.hooks.post_start[i]) != 0) {
                fprintf(stderr, "poststart hook failed: %d\n", i);
            }
        }
    }

    // wait for container exit
    int status;
    waitpid(child_pid, &status, 0);

    // save container exit code
    int exit_code = 0;
    if (WIFEXITED(status)) {
        exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        exit_code = 128 + WTERMSIG(status);
    }

    char exit_code_path[512];
    snprintf(exit_code_path, sizeof(exit_code_path), "%s/exit-code", base_dir);
    FILE *f_exit_code = fopen(exit_code_path, "w");
    if (f_exit_code) {
        fprintf(f_exit_code, "%d\n", exit_code);
        fclose(f_exit_code);
    }

    // delete container.pid file
    unlink(container_pid_path);

    // delete supervisor.pid file
    unlink(supervisor_pid_path);

    // run poststop hooks
    if (config.hooks.post_stop_count > 0) {
        for (int i = 0; i < config.hooks.post_stop_count; i++) {
            if (run_hook(&config.hooks.post_stop[i]) != 0) {
                fprintf(stderr, "poststop hook failed: %d\n", i);
            }
        }
    }

    // clear config
    free_config(&config);

    fflush(stdout);

    close(start_fd);

    return 0;
}

static int start_container() {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return -1;
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // connect to container sync socket
    char socket_path[512];
    snprintf(socket_path, sizeof(socket_path), "%s/sync.sock", container_directory);

    const int socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (socket_fd < 0) {
        perror("failed to create socket");
        return -1;
    }

    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    strncpy(address.sun_path, socket_path, sizeof(address.sun_path) - 1);
    address.sun_path[sizeof(address.sun_path) - 1] = '\0';

    if (connect(socket_fd, (struct sockaddr *) &address, sizeof(address)) < 0) {
        perror("failed to connect socket");
        close(socket_fd);
        return -1;
    }

    // send start byte to supervisor
    const char buffer = '1';
    if (write(socket_fd, &buffer, sizeof(buffer)) < 0) {
        perror("failed to send start byte");
    }

    // load shell mode from shell-mode file
    char shell_mode_path[512];
    snprintf(shell_mode_path, sizeof(shell_mode_path), "%s/shell-mode", container_directory);

    int shell_mode = 0;
    const int shell_mode_fd = open(shell_mode_path, O_RDONLY);
    if (shell_mode_fd != -1) {
        char shell_mode_value;
        if (read(shell_mode_fd, &shell_mode_value, sizeof(shell_mode_value)) == 1) {
            shell_mode = shell_mode_value == '1';
        }
        close(shell_mode_fd);
    }

    // load console width and height from console-size file
    char console_size_path[512];
    snprintf(console_size_path, sizeof(console_size_path), "%s/console-size", container_directory);

    int console_height = 0;
    int console_width = 0;

    const int console_size_fd = open(console_size_path, O_RDONLY);
    if (console_size_fd != -1) {
        char console_size_value[64];
        const ssize_t value = read(console_size_fd, console_size_value, sizeof(console_size_value) - 1);

        if (value > 0) {
            console_size_value[value] = '\0'; // add null termination

            char *endptr = NULL;
            errno = 0;

            const long rows = strtol(console_size_value, &endptr, 10);
            if (errno == 0 && endptr != console_size_value) {
                const long columns = strtol(endptr, NULL, 10);

                if (errno == 0 && rows > 0 && columns > 0 && rows <= 65535 && columns <= 65535) {
                    console_height = (int) rows;
                    console_width = (int) columns;
                }
            }
        }

        close(console_size_fd);
    }

    // receive fds from supervisor
    int master_fd = -1;
    if (shell_mode) {
        master_fd = recv_fd(socket_fd);
    }

    uint8_t user_notif_enabled = 0;
    int notify_fd = -1;

    if (read(socket_fd, &user_notif_enabled, sizeof(user_notif_enabled)) != sizeof(user_notif_enabled)) {
        perror("failed to read user notif status");
        return -1;
    }

    if (user_notif_enabled) {
        notify_fd = recv_fd(socket_fd);
    }

    if ((shell_mode && master_fd < 0) || (user_notif_enabled && notify_fd < 0)) {
        perror("failed to receive fds from supervisor");
        return -1;
    }

    // start tty
    struct termios orig_termios, raw;
    const int is_tty = isatty(STDIN_FILENO);

    if (is_tty) {
        tcgetattr(STDIN_FILENO, &orig_termios);

        if (shell_mode) {
            raw = orig_termios;
            cfmakeraw(&raw);
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        }
    }

    fd_set fds;
    char buf[256];
    int max_fd = -1;
    if (notify_fd >= 0 && notify_fd > max_fd) {
        max_fd = notify_fd;
    }

    if (shell_mode && master_fd != -1) {
        if (master_fd > max_fd) {
            max_fd = master_fd;
        }

        if (STDIN_FILENO > max_fd) {
            max_fd = STDIN_FILENO;
        }

        // set console size
        if (console_height > 0 && console_width > 0) {
            struct winsize ws = {
                .ws_row = console_height,
                .ws_col = console_width,
            };

            if (ioctl(master_fd, TIOCSWINSZ, &ws) == -1) {
                perror("failed to set console size");
            }
        }
    }

    if (max_fd >= 0) {
        ssize_t n;
        while (1) {
            FD_ZERO(&fds);

            // monitor input and output in shell mode
            if (shell_mode && master_fd != -1) {
                FD_SET(STDIN_FILENO, &fds);
                FD_SET(master_fd, &fds);
            }

            // monitor syscalls if user notif is enabled
            if (notify_fd >= 0) {
                FD_SET(notify_fd, &fds);
            }

            // pty loop
            const int sel_ret = select(max_fd + 1, &fds, NULL, NULL, NULL);
            if (sel_ret == -1) {
                if (errno == EINTR) {
                    continue;
                }

                perror("select");
                break;
            }

            // continue to another iteration after timeout
            if (sel_ret == 0) {
                continue;
            }

            if (shell_mode) {
                // direct input to child
                if (master_fd != -1 && FD_ISSET(STDIN_FILENO, &fds)) {
                    n = read(STDIN_FILENO, buf, sizeof(buf));
                    if (n <= 0) {
                        break;
                    }

                    if (write(master_fd, buf, n) != n) {
                        break;
                    }
                }

                // direct child output to pty
                if (master_fd != -1 && FD_ISSET(master_fd, &fds)) {
                    n = read(master_fd, buf, sizeof(buf));
                    if (n <= 0) {
                        break;
                    }

                    if (write(STDOUT_FILENO, buf, n) != n) {
                        break;
                    }
                }
            }

            // intercept syscall notifications
            if (notify_fd >= 0 && FD_ISSET(notify_fd, &fds)) {
                if (syscall_handler(notify_fd) < 0) {
                    break;
                }
            }
        }
    }

    if (is_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &orig_termios);
    }

    if (master_fd != -1) {
        close(master_fd);
    }

    char sync;
    while (read(socket_fd, &sync, 1) > 0) {
    }
    close(socket_fd);

    if (notify_fd >= 0) {
        close(notify_fd);
    }

    return 0;
}

static int execute_container_command(char **command) {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return 1;
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // get container pid
    char container_pid_path[PATH_MAX];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", container_directory);

    const int fd = open(container_pid_path, O_RDONLY);
    if (fd < 0) {
        perror("container is not running");
        return 1;
    }

    char pid_buffer[32] = {0};
    const ssize_t bytes = read(fd, pid_buffer, sizeof(pid_buffer) - 1);
    close(fd);

    if (bytes <= 0) {
        fprintf(stderr, "read container pid\n");
        return 1;
    }

    errno = 0;
    char *end = NULL;
    const long pid = strtol(pid_buffer, &end, 10);
    if (errno != 0 || end == pid_buffer || pid <= 0) {
        fprintf(stderr, "invalid container pid\n");
        return 1;
    }

    // read /proc/<pid>/ns entries
    char container_namespaces_path[PATH_MAX];
    snprintf(container_namespaces_path, sizeof(container_namespaces_path), "/proc/%ld/ns", pid);

    DIR *directory = opendir(container_namespaces_path);
    if (!directory) {
        perror("failed to open container procfs directory");
        return 1;
    }

    char **used_namespaces = NULL;
    size_t namespaces_count = 0;
    size_t namespaces_capacity = 0;

    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        // skip . and ..
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        if (namespaces_count == namespaces_capacity) {
            // increment namespaces buffer capacity non-linearly to avoid frequent buffer reallocations
            size_t next_capacity = namespaces_capacity ? namespaces_capacity * 2 : 16;
            char **buffer = realloc(used_namespaces, next_capacity * sizeof(*buffer));

            if (!buffer) {
                perror("realloc used namespaces buffer");

                for (size_t i = 0; i < namespaces_count; i++) {
                    free(used_namespaces[i]);
                }

                free(used_namespaces);
                closedir(directory);

                return 1;
            }

            used_namespaces = buffer;
            namespaces_capacity = next_capacity;
        }

        // add current namespace to used namespaces
        char *current_namespace = strdup(entry->d_name);
        if (!current_namespace) {
            perror("strdup namespace");

            for (size_t i = 0; i < namespaces_count; i++) {
                free(used_namespaces[i]);
            }

            free(used_namespaces);
            closedir(directory);

            return 1;
        }

        used_namespaces[namespaces_count++] = current_namespace;
    }

    closedir(directory);

    // user namespace must be set first if present
    if (namespaces_count > 0) {
        for (size_t i = 0; i < namespaces_count; i++) {
            // swap used namespaces index 0 with user namespace current index
            if (strcmp(used_namespaces[i], "user") == 0) {
                char *previous_namespace = used_namespaces[0];
                used_namespaces[0] = used_namespaces[i];
                used_namespaces[i] = previous_namespace;
                break;
            }
        }
    }

    // set used namespaces
    for (size_t i = 0; i < namespaces_count; i++) {
        // some namespaces might be already applied therefore we compare and attach missing namespaces
        char current_namespaces[PATH_MAX];
        char target_namespaces[PATH_MAX];
        struct stat current_namespaces_stat;
        struct stat target_namespaces_stat;

        snprintf(current_namespaces, sizeof(current_namespaces), "/proc/self/ns/%s", used_namespaces[i]);
        snprintf(target_namespaces, sizeof(target_namespaces), "/proc/%ld/ns/%s", pid, used_namespaces[i]);

        // ignore applied namespace
        if (stat(current_namespaces, &current_namespaces_stat) == 0 &&
            stat(target_namespaces, &target_namespaces_stat) == 0 &&
            current_namespaces_stat.st_dev == target_namespaces_stat.st_dev &&
            current_namespaces_stat.st_ino == target_namespaces_stat.st_ino) {
            continue;
        }

        const int namespace_fd = open(target_namespaces, O_RDONLY | O_CLOEXEC);
        if (namespace_fd < 0) {
            const int open_errno = errno;
            fprintf(stderr, "failed to open namespace fd for %s namespace: %s\n", used_namespaces[i], strerror(open_errno));

            for (size_t j = 0; j < namespaces_count; j++) {
                free(used_namespaces[j]);
            }

            free(used_namespaces);

            return 1;
        }

        if (setns(namespace_fd, 0) < 0) {
            // abort on fail to avoid partial isolation
            const int setns_errno = errno;
            fprintf(stderr, "failed to apply %s namespace: %s\n", used_namespaces[i], strerror(setns_errno));

            close(namespace_fd);
            for (size_t j = 0; j < namespaces_count; j++) {
                free(used_namespaces[j]);
            }

            free(used_namespaces);

            return 1;
        }

        close(namespace_fd);
    }

    // read container root path from /proc/<pid>/root
    char target_root_path[PATH_MAX];
    snprintf(target_root_path, sizeof(target_root_path), "/proc/%ld/root", pid);

    const int root_fd = open(target_root_path, O_PATH | O_DIRECTORY | O_CLOEXEC);

    // chroot to the container rootfs
    if (root_fd < 0 ||
        fchdir(root_fd) < 0 ||
        chroot(".") < 0) {
        if (root_fd >= 0) {
            close(root_fd);
        }

        fprintf(stderr, "failed to chroot to container\n");
        for (size_t i = 0; i < namespaces_count; i++) {
            free(used_namespaces[i]);
        }

        free(used_namespaces);
        return 1;
    }

    // change directory to container rootfs
    if (chdir("/") < 0) {
        fprintf(stderr, "failed to chdir to container\n");

        close(root_fd);
        for (size_t i = 0; i < namespaces_count; i++) {
            free(used_namespaces[i]);
        }

        free(used_namespaces);
        return 1;
    }

    close(root_fd);

    for (size_t i = 0; i < namespaces_count; i++) {
        free(used_namespaces[i]);
    }

    free(used_namespaces);

    // execute command in the container
    const pid_t container_pid = fork();
    if (container_pid < 0) {
        perror("fork");
        return 1;
    }

    if (container_pid == 0) {
        // change to the container root directory
        if (chdir("/") < 0) {
            _exit(1);
        }

        // execute the command
        execve(command[0], command, environ);

        // exit on error
        fprintf(stderr, "failed to execute %s: %s\n", command[0], strerror(errno));
        _exit(127);
    }

    int status = 0;
    while (waitpid(container_pid, &status, 0) < 0) {
        if (errno != EINTR) {
            perror("waitpid");
            return 1;
        }
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }

    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }

    return 1;
}

static int list_container_processes() {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return 1;
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // get container pid
    char container_pid_path[PATH_MAX];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", container_directory);

    const int fd = open(container_pid_path, O_RDONLY);
    if (fd < 0) {
        perror("container is not running");
        return 1;
    }

    char pid_buffer[32] = {0};
    const ssize_t bytes = read(fd, pid_buffer, sizeof(pid_buffer) - 1);
    close(fd);

    if (bytes <= 0) {
        fprintf(stderr, "read container pid\n");
        return 1;
    }

    const pid_t pid = (pid_t) strtol(pid_buffer, NULL, 10);

    // verify the container is running by sending signal 0 (https://man7.org/linux/man-pages/man2/kill.2.html)
    if (kill(pid, 0) != 0) {
        perror("failed to get processes");
        return 1;
    }

    // read init process from cmdline file
    char cmdline_path[PATH_MAX];
    snprintf(cmdline_path, sizeof(cmdline_path), "/proc/%d/cmdline", (int)pid);

    const int cmdline_fd = open(cmdline_path, O_RDONLY);
    if (cmdline_fd < 0) {
        perror("open cmdline");
        return 1;
    }

    char command[4096];
    const ssize_t r = read(cmdline_fd, command, sizeof(command) - 1);
    close(cmdline_fd);

    if (r <= 0) {
        printf("%-8d %s\n", (int)pid, "(unknown)");
        return 0;
    }

    for (ssize_t i = 0; i + 1 < r; i++) {
        if (command[i] == '\0' && i + 1 < r) {
            command[i] = ' ';
        }
    }

    command[r] = '\0';

    printf("%-8d %s\n", (int)pid, command);
    return 0;
}

static int kill_container(const int signal_number) {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return 1;
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // get container pid
    char container_pid_path[PATH_MAX];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", container_directory);

    const int fd = open(container_pid_path, O_RDONLY);
    if (fd < 0) {
        perror("container is not running");
        return 1;
    }

    char pid_buffer[32] = {0};
    const ssize_t bytes = read(fd, pid_buffer, sizeof(pid_buffer) - 1);
    close(fd);

    if (bytes <= 0) {
        fprintf(stderr, "read container pid\n");
        return 1;
    }

    const pid_t pid = (pid_t) strtol(pid_buffer, NULL, 10);

    // send signal
    if (kill(pid, signal_number) < 0) {
        perror("send signal");
        return 1;
    }

    return 0;
}

static int delete_container() {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return 1;
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    if (access(container_directory, F_OK) < 0) {
        fprintf(stderr, "container does not exist\n");
        return 1;
    }

    // check whether the container is running
    char container_pid_path[1024];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", container_directory);

    if (access(container_pid_path, F_OK) == 0) {
        fprintf(stderr, "container is running\n");
        return 1;
    }

    // kill supervisor process
    char supervisor_pid_path[1024];
    snprintf(supervisor_pid_path, sizeof(supervisor_pid_path), "%s/supervisor.pid", container_directory);

    const int fd = open(supervisor_pid_path, O_RDONLY);

    if (fd >= 0) {
        char pid_buffer[32] = {0};
        const ssize_t bytes = read(fd, pid_buffer, sizeof(pid_buffer) - 1);
        close(fd);

        if (bytes <= 0) {
            fprintf(stderr, "read supervisor pid\n");
            return 1;
        }

        const pid_t pid = (pid_t) strtol(pid_buffer, NULL, 10);
        kill(pid, SIGKILL);
    }

    // remove container directory
    if (remove_directory(container_directory) < 0) {
        perror("remove container directory");
        return 1;
    }

    return 0;
}

static state_t get_container_state() {
    // create state object
    state_t state = {0};

    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        _exit(1);
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // check whether the container exists
    if (access(container_directory, F_OK) < 0) {
        fprintf(stderr, "container does not exist\n");
        _exit(1);
    }

    // get container status
    char container_oci_version_path[PATH_MAX];
    snprintf(container_oci_version_path, sizeof(container_oci_version_path), "%s/oci-version", container_directory);

    char container_pid_path[PATH_MAX];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", container_directory);

    char container_exit_code_path[PATH_MAX];
    snprintf(container_exit_code_path, sizeof(container_exit_code_path), "%s/exit-code", container_directory);

    char container_sync_socket_path[PATH_MAX];
    snprintf(container_sync_socket_path, sizeof(container_sync_socket_path), "%s/sync.sock", container_directory);

    char container_bundle_path[PATH_MAX];
    snprintf(container_bundle_path, sizeof(container_bundle_path), "%s/bundle-path", container_directory);

    char container_paused_file_path[PATH_MAX];
    snprintf(container_paused_file_path, sizeof(container_paused_file_path), "%s/paused", container_directory);

    // get container oci version
    if (access(container_oci_version_path, F_OK) == 0) {
        const int fd = open(container_oci_version_path, O_RDONLY);
        if (fd < 0) {
            perror("open container oci version");
            _exit(1);
        }

        char oci_version_buffer[64] = {0};
        const ssize_t bytes = read(fd, oci_version_buffer, sizeof(oci_version_buffer) - 1);
        close(fd);

        if (bytes < 0) {
            fprintf(stderr, "read container oci version\n");
            _exit(1);
        }

        // add null termination
        oci_version_buffer[bytes] = '\0';
        oci_version_buffer[strcspn(oci_version_buffer, "\r\n")] = '\0';

        snprintf(state.oci_version, sizeof(state.oci_version), "%s", oci_version_buffer);
    }

    if (access(container_pid_path, F_OK) == 0) {
        snprintf(state.status, sizeof(state.status), "running");

        if (access(container_paused_file_path, F_OK) == 0) {
            snprintf(state.status, sizeof(state.status), "paused");
        }

        // get container pid
        const int fd = open(container_pid_path, O_RDONLY);
        if (fd < 0) {
            perror("open container pid");
            _exit(1);
        }

        char pid_buffer[32] = {0};
        const ssize_t bytes = read(fd, pid_buffer, sizeof(pid_buffer) - 1);
        close(fd);

        if (bytes <= 0) {
            fprintf(stderr, "read container pid\n");
            _exit(1);
        }

        const pid_t pid = (pid_t) strtol(pid_buffer, NULL, 10);

        state.pid = pid;
    } else if (access(container_exit_code_path, F_OK) == 0) {
        snprintf(state.status, sizeof(state.status), "stopped");
    } else if (access(container_sync_socket_path, F_OK) == 0) {
        snprintf(state.status, sizeof(state.status), "created");
    }

    // set container id
    snprintf(state.container_id, sizeof(state.container_id), "%s", container_name);

    // set container bundle path
    const int fd = open(container_bundle_path, O_RDONLY);
    if (fd < 0) {
        perror("open container bundle path");
        _exit(1);
    }

    char path_buffer[PATH_MAX] = {0};
    const ssize_t bytes = read(fd, path_buffer, sizeof(path_buffer) - 1);
    close(fd);

    if (bytes <= 0) {
        fprintf(stderr, "read container bundle path\n");
        _exit(1);
    }

    snprintf(state.bundle_path, sizeof(state.bundle_path), "%s", path_buffer);

    return state;
}

static int set_container_state(const int state) {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return 1;
    }

    // resolve container directory
    char container_directory[PATH_MAX];
    snprintf(container_directory, sizeof(container_directory), "%s/%s", containers_directory, container_name);

    // get container pid
    char container_pid_path[PATH_MAX];
    snprintf(container_pid_path, sizeof(container_pid_path), "%s/container.pid", container_directory);

    const int fd = open(container_pid_path, O_RDONLY);
    if (fd < 0) {
        perror("container is not running");
        return 1;
    }

    char pid_buffer[32] = {0};
    const ssize_t bytes = read(fd, pid_buffer, sizeof(pid_buffer) - 1);
    close(fd);

    if (bytes <= 0) {
        fprintf(stderr, "read container pid\n");
        return 1;
    }

    const pid_t pid = (pid_t) strtol(pid_buffer, NULL, 10);

    // set the container state
    // 0 = running state; 1 = paused state
    if (set_state(pid, state) < 0) {
        fprintf(stderr, "set container state\n");
        return 1;
    }

    char container_paused_file_path[PATH_MAX];
    snprintf(container_paused_file_path, sizeof(container_paused_file_path), "%s/paused", container_directory);

    // create paused file if the container is paused
    if (state == 1) {
        const int paused_fd = open(container_paused_file_path, O_CREAT | O_WRONLY, 0644);
        if (paused_fd >= 0) {
            close(paused_fd);
        }
    }

    // delete paused file if the container is resumed
    if (state == 0) {
        if (unlink(container_paused_file_path) < 0 && errno != ENOENT) {
            perror("failed to remove paused file");
            return -1;
        }
    }

    return 0;
}

static void list_containers() {
    // resolve containers directory
    char containers_directory[PATH_MAX];
    if (get_containers_directory(containers_directory, sizeof(containers_directory)) < 0) {
        fprintf(stderr, "get containers directory\n");
        return;
    }

    printf("ID\t\tPID\tSTATUS\t\tBUNDLE\n");

    DIR *directory = opendir(containers_directory);
    if (!directory) {
        // nonexistent containers directory means no containers exists
        if (errno != ENOENT) {
            perror("failed to open containers directory");
        }

        return;
    }

    struct dirent *entry;
    while ((entry = readdir(directory)) != NULL) {
        // skip . and ..
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        if (entry->d_type != DT_DIR) {
            continue;
        }

        snprintf(container_name, sizeof(container_name), "%s", entry->d_name);

        // get container state
        state_t state = get_container_state();

        // print container metadata
        printf("%-10s\t%d\t%-10s\t%s\n",
               state.container_id,
               state.pid,
               state.status,
               state.bundle_path);
    }

    closedir(directory);
}

int main(const int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "please specify a command\n");
        return 1;
    }

    // create command
    if (strcmp(argv[1], "create") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        return create_container(argv, argc, 1); // print container creation details
    }

    // start command
    if (strcmp(argv[1], "start") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);
        return start_container();
    }

    // run command
    if (strcmp(argv[1], "run") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        // fork container create process
        const pid_t create_container_pid = fork();
        if (create_container_pid < 0) {
            perror("fork create container");
            return 1;
        }

        if (create_container_pid == 0) {
            _exit(create_container(argv, argc, 0)); // do not print container creation details
        }

        // create container
        int status = 0;
        if (waitpid(create_container_pid, &status, 0) < 0) {
            perror("waitpid");
            return 1;
        }

        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return 1;
        }

        // start container
        snprintf(container_name, sizeof(container_name), "%s", argv[2]);
        return start_container();
    }

    // exec command
    if (strcmp(argv[1], "exec") == 0) {
        if (argc < 4) {
            fprintf(stderr, "missing container name or command\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);

        return execute_container_command(&argv[3]);
    }

    // ps command
    if (strcmp(argv[1], "ps") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);

        return list_container_processes();
    }

    // kill command
    if (strcmp(argv[1], "kill") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);

        int signal_number = 15; // default sigterm
        if (argc > 3) {
            signal_number = (int) strtol(argv[3], NULL, 10);
        }

        return kill_container(signal_number);
    }

    // delete command
    if (strcmp(argv[1], "delete") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);

        return delete_container();
    }

    // state command
    if (strcmp(argv[1], "state") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);
        state_t state = get_container_state();

        printf("{\n");
        printf("  \"ociVersion\": \"%s\",\n", state.oci_version);
        printf("  \"id\": \"%s\",\n", state.container_id);
        printf("  \"status\": \"%s\",\n", state.status);
        if (state.pid > 0) {
            printf("  \"pid\": %d,\n", state.pid);
        }
        printf("  \"bundle\": \"%s\"\n", state.bundle_path);
        printf("}\n");

        return 0;
    }

    // pause command
    if (strcmp(argv[1], "pause") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);

        // 1 = paused state
        return set_container_state(1);
    }

    // resume command
    if (strcmp(argv[1], "resume") == 0) {
        if (argc < 3) {
            fprintf(stderr, "missing container name\n");
            return 1;
        }

        snprintf(container_name, sizeof(container_name), "%s", argv[2]);

        // 0 = running state
        return set_container_state(0);
    }

    // list command
    if (strcmp(argv[1], "list") == 0) {
        list_containers();
        return 0;
    }

    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 1;
}
