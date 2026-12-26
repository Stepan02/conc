#include "scheduler.h"
#include <sched.h>
#include <linux/sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/syscall.h>

static int get_policy(char *policy_name) {
    if (!policy_name) return -1;

    if (strcmp(policy_name, "SCHED_OTHER") == 0) return SCHED_OTHER;
    if (strcmp(policy_name, "SCHED_FIFO") == 0) return SCHED_FIFO;
    if (strcmp(policy_name, "SCHED_RR") == 0) return SCHED_RR;
    if (strcmp(policy_name, "SCHED_BATCH") == 0) return SCHED_BATCH;
    if (strcmp(policy_name, "SCHED_ISO") == 0) return SCHED_ISO;
    if (strcmp(policy_name, "SCHED_IDLE") == 0) return SCHED_IDLE;
    if (strcmp(policy_name, "SCHED_DEADLINE") == 0) return SCHED_DEADLINE;

    return -1;
}

static int get_flag(char *flag_name) {
    if (!flag_name) return -1;

    if (strcmp(flag_name, "SCHED_FLAG_RESET_ON_FORK") == 0) return SCHED_FLAG_RESET_ON_FORK;
    if (strcmp(flag_name, "SCHED_FLAG_RECLAIM") == 0) return SCHED_FLAG_RECLAIM;
    if (strcmp(flag_name, "SCHED_FLAG_DL_OVERRUN") == 0) return SCHED_FLAG_DL_OVERRUN;
    if (strcmp(flag_name, "SCHED_FLAG_KEEP_POLICY") == 0) return SCHED_FLAG_KEEP_POLICY;
    if (strcmp(flag_name, "SCHED_FLAG_KEEP_PARAMS") == 0) return SCHED_FLAG_KEEP_PARAMS;
    if (strcmp(flag_name, "SCHED_FLAG_UTIL_CLAMP_MIN") == 0) return SCHED_FLAG_UTIL_CLAMP_MIN;
    if (strcmp(flag_name, "SCHED_FLAG_UTIL_CLAMP_MAX") == 0) return SCHED_FLAG_UTIL_CLAMP_MAX;

    return -1;
}

int set_scheduler_policy(const pid_t pid, char *policy_name, const uint64_t runtime, const uint64_t deadline,
                         const uint64_t period, char **flags, const struct sched_param *param) {
    if (!policy_name) {
        fprintf(stderr, "missing policy\n");
        return -1;
    }

    if (!param) {
        fprintf(stderr, "missing param\n");
        return -1;
    }

    const int policy = get_policy(policy_name);
    if (policy < 0) {
        fprintf(stderr, "invalid policy\n");
        return -1;
    }

    if (policy == SCHED_FIFO || policy == SCHED_RR) {
        const int min_priority = sched_get_priority_min(policy);
        const int max_priority = sched_get_priority_max(policy);

        if (min_priority < 0 || max_priority < 0 || param->sched_priority < min_priority || param->sched_priority > max_priority) {
            fprintf(stderr, "invalid real-time sched_priority\n");
            return -1;
        }
    }

    // check priority
    if ((policy == SCHED_OTHER || policy == SCHED_BATCH || policy == SCHED_IDLE) && param->sched_priority != 0) {
        fprintf(stderr, "invalid non-real-time sched_priority\n");
        return -1;
    }

    // create flags mask
    uint64_t flags_mask = 0;
    if (flags) {
        for (size_t i = 0; flags[i] != NULL; i++) {
            const int flag = get_flag(flags[i]);
            if (flag < 0) {
                fprintf(stderr, "invalid scheduler flag %s\n", flags[i]);
                return -1;
            }

            flags_mask |= (uint64_t)flag;
        }
    }

    // add scheduler attributes
    if (policy == SCHED_DEADLINE || flags_mask != 0) {
        scheduler_attributes_t attributes = {
            .size = sizeof(attributes),
            .policy = policy,
            .flags = flags_mask
        };

        // attach priority for sched_fifo and sched_rr
        if (policy == SCHED_FIFO || policy == SCHED_RR) {
            attributes.priority = (uint32_t)param->sched_priority;
        }

        // attach runtime, deadline and period for sched_deadline
        if (policy == SCHED_DEADLINE) {
            attributes.runtime = runtime;
            attributes.deadline = deadline;
            attributes.period = period;
        }

        if (syscall(SYS_sched_setattr, pid, &attributes, 0) < 0) {
            perror("sched_attributes"); // use perror to print kernel errno
            return -1;
        }

        return 0;
    }

    if (sched_setscheduler(pid, policy, param) < 0) {
        perror("sched_setscheduler"); // use perror to print kernel errno
        return -1;
    }

    return 0;
}

int set_process_nice(const pid_t pid, const int nice_value) {
    // nice value must be between -20 and 19
    if (nice_value < -20 || nice_value > 19) {
        fprintf(stderr, "invalid nice value %d\n", nice_value);
        return -1;
    }

    errno = 0;
    if (setpriority(PRIO_PROCESS, pid, nice_value) == -1 && errno != 0) {
        perror("setpriority"); // use perror to print kernel errno
        return -1;
    }

    return 0;
}
