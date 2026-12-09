#pragma once
#include <sched.h>
#include <stdint.h>

typedef struct {
    uint32_t size;
    uint32_t policy;
    uint64_t flags;
    int32_t nice;
    uint32_t priority;
    uint64_t runtime;
    uint64_t deadline;
    uint64_t period;
} scheduler_attributes_t;

int set_scheduler_policy(pid_t pid, char *policy_name, uint64_t runtime, uint64_t deadline, uint64_t period, char **flags,
                         const struct sched_param *param);
int set_process_nice(pid_t pid, int nice_value);
