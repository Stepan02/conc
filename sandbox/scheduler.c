#include "scheduler.h"
#include <sched.h>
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

int set_scheduler_policy(const pid_t pid, char *policy_name, const uint64_t runtime, const uint64_t deadline,
                         const uint64_t period, const struct sched_param *param) {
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

    // add runtime and deadline for deadline policy if set
    if (policy == SCHED_DEADLINE) {
        const scheduler_attributes_t attributes = {
            .size = sizeof(attributes),
            .policy = policy,
            .runtime = runtime,
            .deadline = deadline,
            .period = period,
            .flags = 0
        };

        if (syscall(SYS_sched_setattr, pid, &attributes, 0) < 0) {
            perror("sched_deadline"); // use perror to print kernel errno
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
