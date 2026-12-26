#pragma once
#include <linux/limits.h>

int remove_directory(const char *path);
int mount_overlayfs(const char *rootfs_path, const char *container_name, int disk_limit);
int unmount_fs(const char *container_name);

extern char merged[PATH_MAX + 32];
