#include "capabilities.h"
#include <stdio.h>
#include <sys/capability.h>
#include <sys/prctl.h>

int set_capabilities(char **capabilities, int capabilities_count) {
    if (!capabilities || capabilities_count == 0) {
        return 0;
    }

    // read current capabilities
    const cap_t state = cap_get_proc();
    if (!state) {
        perror("cap_get_proc");
        cap_free(state);
        return -1;
    }

    if (cap_clear_flag(state, CAP_EFFECTIVE) < 0 ||
        cap_clear_flag(state, CAP_PERMITTED) < 0 ||
        cap_clear_flag(state, CAP_INHERITABLE) < 0) {
        perror("cap_clear_flag");
        cap_free(state);
        return -1;
    }

    // capabilities list
    cap_value_t capabilities_list[capabilities_count];

    for (int i = 0; i < capabilities_count; i++) {
        cap_value_t capability = 0;

        if (!capabilities[i] || cap_from_name(capabilities[i], &capability) < 0) {
            fprintf(stderr, "unknown capability %s\n", capabilities[i] ? capabilities[i] : "");

            cap_free(state);
            return -1;
        }

        // set capability in cap_permitted, cap_effective and cap_inheritable
        if (cap_set_flag(state, CAP_EFFECTIVE, 1, &capability, CAP_SET) < 0 ||
            cap_set_flag(state, CAP_PERMITTED, 1, &capability, CAP_SET) < 0 ||
            cap_set_flag(state, CAP_INHERITABLE, 1, &capability, CAP_SET) < 0) {
            perror("set capabilities");
            cap_free(state);
            return -1;
        }

        // add parsed capability to capabilities list
        capabilities_list[i] = capability;
    }

    // push capabilities to kernel
    if (cap_set_proc(state) < 0) {
        perror("set capabilities");
        cap_free(state);
        return -1;
    }

    // raise capabilities
    for (int i = 0; i < capabilities_count; i++) {
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, capabilities_list[i], 0L, 0L) < 0) {
            perror("prctl pr_cap_ambient_raise");
            cap_free(state);
            return -1;
        }
    }

    // free capabilities memory
    cap_free(state);

    return 0;
}
