/*
 * Minimal mock `<libcryptsetup.h>` subset for offline CI ABI compilation & testing
 * of `libcryptsetup-token-lanlock.so` without requiring root LUKS devices (`T024`, `SC-022`).
 */
#ifndef LANLOCK_MOCK_LIBCRYPTSETUP_H
#define LANLOCK_MOCK_LIBCRYPTSETUP_H

#include <stddef.h>

struct crypt_device {
    const char *token_json;
};

static inline int crypt_token_json_get(struct crypt_device *cd, int token, const char **json) {
    (void)token;
    if (!cd || !cd->token_json || !json) {
        return -22; /* -EINVAL */
    }
    *json = cd->token_json;
    return 0;
}

static inline void crypt_log(struct crypt_device *cd, int level, const char *msg) {
    (void)cd;
    (void)level;
    (void)msg;
}

#define CRYPT_LOG_NORMAL 0

#endif /* LANLOCK_MOCK_LIBCRYPTSETUP_H */
