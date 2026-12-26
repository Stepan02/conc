#pragma once
#include <sched.h>
#include <stdint.h>
#include "include/types.h"

int allocate_resources(pid_t child_pid, uint64_t ram_bytes, uint64_t cpu_us, uint64_t pid_limit,
                       const device_t *devices, int device_count, int devices_allow);
int set_limits(int oom_score_adj);
int set_rlimits(const rlimit_t *rlimits, int rlimits_count);
int setup_sysctl(const object_t *sysctl, int sysctl_count);
int set_state(pid_t child_pid, int freeze);
