#pragma once
#include <sched.h>

int set_scheduler_policy(pid_t pid, char *policy_name, const struct sched_param *param);
int set_process_nice(pid_t pid, int nice_value);
