#pragma once
#include <linux/limits.h>
#include <stddef.h>

int get_containers_directory(char *buffer, size_t buffer_size);
int remove_directory(const char *path);
int mount_overlayfs(const char *rootfs_path, const char *container_name, int disk_limit);
int unmount_fs(const char *container_name);

extern char merged[PATH_MAX + 32];
