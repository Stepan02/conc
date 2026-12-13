#include "capabilities.h"
#include <stdio.h>
#include <sys/capability.h>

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
        cap_clear_flag(state, CAP_PERMITTED) < 0) {
        perror("cap_clear_flag");
        cap_free(state);
        return -1;
    }

    for (int i = 0; i < capabilities_count; i++) {
        cap_value_t capability = 0;

        if (!capabilities[i] || cap_from_name(capabilities[i], &capability) < 0) {
            fprintf(stderr, "unknown capability %s\n", capabilities[i] ? capabilities[i] : "");

            cap_free(state);
            return -1;
        }

        // set capability in cap_permitted and cap_effective
        if (cap_set_flag(state, CAP_EFFECTIVE, 1, &capability, CAP_SET) < 0 ||
            cap_set_flag(state, CAP_PERMITTED, 1, &capability, CAP_SET) < 0) {
            perror("set capabilities");
            cap_free(state);
            return -1;
        }
    }

    // push capabilities to kernel
    if (cap_set_proc(state) < 0) {
        perror("set capabilities");
        cap_free(state);
        return -1;
    }

    // free capabilities memory
    cap_free(state);

    return 0;
}
