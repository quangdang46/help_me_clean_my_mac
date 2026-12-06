// Minimal os_log bridge (bead yrl). Rust cannot invoke clang's
// __builtin_os_log_format that packs the buffer for _os_log_impl, and
// the legacy variadic symbols are stubbed on current macOS, so the
// public os_log*() macros can only be driven from C. This shim is the
// entire bridge: one bounded write, no state, no allocation beyond
// what os_log_create itself manages.
#include <os/log.h>
#include <stddef.h>

void hmcm_os_log_write(int type, const char *subsystem, const char *category,
                       const char *message) {
    os_log_t log = os_log_create(subsystem, category);
    if (message == NULL) {
        message = "";
    }
    switch ((os_log_type_t)type) {
        case OS_LOG_TYPE_DEBUG:
            os_log_debug(log, "%{public}s", message);
            break;
        case OS_LOG_TYPE_INFO:
            os_log_info(log, "%{public}s", message);
            break;
        case OS_LOG_TYPE_ERROR:
            os_log_error(log, "%{public}s", message);
            break;
        case OS_LOG_TYPE_FAULT:
            os_log_fault(log, "%{public}s", message);
            break;
        default:
            os_log(log, "%{public}s", message);
            break;
    }
}
