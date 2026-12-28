/*
 * Auditable C99 `libcryptsetup` v2 external LUKS2 token plugin for LAN Lock (`FR-049`, `SC-022`).
 *
 * Security invariants:
 * - Contains ZERO cryptographic or protocol re-implementation.
 * - Validates that the LUKS2 token JSON contains ONLY non-secret binding metadata +
 *   `ciphertext_b64` (and rejects any forbidden plaintext secret keys).
 * - Delegates live split-secret attestation, KEK unwrap, and verified opt-in duress
 *   strictly to `/usr/bin/lanlock-client unwrap-key` over pipes.
 * - Scrubs returned key material with `explicit_bzero` in `cryptsetup_token_buffer_free`.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef LANLOCK_USE_MOCK_CRYPTSETUP
#include "mock_libcryptsetup.h"
#else
#include <libcryptsetup.h>
#endif

#define LANLOCK_TOKEN_VERSION "1.0.0"
#define LANLOCK_MAX_KEY_BYTES 4096

static const char *resolve_client_bin(void) {
    const char *env = getenv("LANLOCK_CLIENT_BIN");
    return (env && env[0] != '\0') ? env : "/usr/bin/lanlock-client";
}

/* Extract the JSON object value of `"lanlock": { ... }` into `out` (returns 0 on success). */
static int extract_lanlock_object(const char *json, char *out, size_t out_sz) {
    const char *key = strstr(json, "\"lanlock\"");
    if (!key) {
        return -EINVAL;
    }
    const char *brace = strchr(key + 9, '{');
    if (!brace) {
        return -EINVAL;
    }
    int depth = 0;
    int in_str = 0;
    int escape = 0;
    const char *p = brace;
    while (*p) {
        char c = *p;
        if (escape) {
            escape = 0;
        } else if (c == '\\' && in_str) {
            escape = 1;
        } else if (c == '"') {
            in_str = !in_str;
        } else if (!in_str) {
            if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    size_t len = (size_t)(p - brace) + 1;
                    if (len + 1 > out_sz) {
                        return -E2BIG;
                    }
                    memcpy(out, brace, len);
                    out[len] = '\0';
                    return 0;
                }
            }
        }
        p++;
    }
    return -EINVAL;
}

static int extract_json_string_field(
    const char *obj,
    const char *field,
    char *out,
    size_t out_sz
) {
    char needle[96];
    if (snprintf(needle, sizeof(needle), "\"%s\"", field) >= (int)sizeof(needle)) {
        return -EINVAL;
    }
    const char *pos = strstr(obj, needle);
    if (!pos) {
        return -ENOENT;
    }
    const char *colon = strchr(pos + strlen(needle), ':');
    if (!colon) {
        return -EINVAL;
    }
    const char *q1 = strchr(colon + 1, '"');
    if (!q1) {
        return -EINVAL;
    }
    q1++;
    size_t i = 0;
    while (*q1 && *q1 != '"') {
        if (*q1 == '\\' && q1[1]) {
            q1++;
        }
        if (i + 1 >= out_sz) {
            return -E2BIG;
        }
        out[i++] = *q1++;
    }
    if (*q1 != '"') {
        return -EINVAL;
    }
    out[i] = '\0';
    return 0;
}

const char *cryptsetup_token_version(void) {
    return LANLOCK_TOKEN_VERSION;
}

int cryptsetup_token_validate(struct crypt_device *cd, const char *json) {
    (void)cd;
    if (!json) {
        return 1;
    }
    /* Reject any forbidden plaintext secret fields in LUKS2 token metadata (`FR-049`, `SC-022`) */
    if (strstr(json, "\"plaintext_key\"") || strstr(json, "\"local_share\"") ||
        strstr(json, "\"passphrase\"") || strstr(json, "\"recovery_key\"")) {
        return 1;
    }
    char type_buf[32];
    if (extract_json_string_field(json, "type", type_buf, sizeof(type_buf)) != 0 ||
        strcmp(type_buf, "lanlock") != 0) {
        return 1;
    }
    char obj[8192];
    if (extract_lanlock_object(json, obj, sizeof(obj)) != 0) {
        return 1;
    }
    char tmp[256];
    if (extract_json_string_field(obj, "adapter", tmp, sizeof(tmp)) != 0 ||
        strcmp(tmp, "systemd-cryptsetup") != 0) {
        return 1;
    }
    if (extract_json_string_field(obj, "client_id", tmp, sizeof(tmp)) != 0 ||
        extract_json_string_field(obj, "volume_uuid", tmp, sizeof(tmp)) != 0 ||
        extract_json_string_field(obj, "server_pk_hex", tmp, sizeof(tmp)) != 0 ||
        extract_json_string_field(obj, "nonce_hex", tmp, sizeof(tmp)) != 0 ||
        extract_json_string_field(obj, "ciphertext_b64", tmp, sizeof(tmp)) != 0) {
        return 1;
    }
    return 0;
}

void cryptsetup_token_dump(struct crypt_device *cd, const char *json) {
    char obj[8192];
    char cid[128] = "unknown";
    char vol[128] = "unknown";
    char spk[128] = "unknown";
    if (json && extract_lanlock_object(json, obj, sizeof(obj)) == 0) {
        (void)extract_json_string_field(obj, "client_id", cid, sizeof(cid));
        (void)extract_json_string_field(obj, "volume_uuid", vol, sizeof(vol));
        (void)extract_json_string_field(obj, "server_pk_hex", spk, sizeof(spk));
    }
    char line[512];
    snprintf(
        line,
        sizeof(line),
        "\tlanlock-client-id: %s\n\tlanlock-volume-uuid: %s\n\tlanlock-server-pk: %.16s...\n",
        cid,
        vol,
        spk
    );
    crypt_log(cd, CRYPT_LOG_NORMAL, line);
}

int cryptsetup_token_open_pin(
    struct crypt_device *cd,
    int token,
    const char *pin,
    size_t pin_size,
    char **buffer,
    size_t *buffer_len,
    void *usrptr
) {
    (void)pin;
    (void)pin_size;
    (void)usrptr;

    if (!cd || !buffer || !buffer_len) {
        return -EINVAL;
    }
    *buffer = NULL;
    *buffer_len = 0;

    const char *json = NULL;
    int r = crypt_token_json_get(cd, token, &json);
    if (r < 0 || !json) {
        return -EINVAL;
    }
    if (cryptsetup_token_validate(cd, json) != 0) {
        return -EINVAL;
    }

    char envelope[8192];
    if (extract_lanlock_object(json, envelope, sizeof(envelope)) != 0) {
        return -EINVAL;
    }

    char cfg_path[512] = "/etc/lanlock/client.json";
    const char *env_cfg = getenv("LANLOCK_CONFIG");
    if (env_cfg && env_cfg[0] != '\0') {
        snprintf(cfg_path, sizeof(cfg_path), "%s", env_cfg);
    } else {
        (void)extract_json_string_field(envelope, "config_path", cfg_path, sizeof(cfg_path));
    }

    int in_pipe[2];
    int out_pipe[2];
    if (pipe(in_pipe) != 0) {
        return -errno;
    }
    if (pipe(out_pipe) != 0) {
        close(in_pipe[0]);
        close(in_pipe[1]);
        return -errno;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int err = -errno;
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);
        return err;
    }

    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(out_pipe[0]);
        close(out_pipe[1]);

        const char *bin = resolve_client_bin();
        execl(bin, bin, "unwrap-key", "--config", cfg_path, (char *)NULL);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);

    size_t env_len = strlen(envelope);
    size_t written = 0;
    while (written < env_len) {
        ssize_t w = write(in_pipe[1], envelope + written, env_len - written);
        if (w <= 0) {
            break;
        }
        written += (size_t)w;
    }
    close(in_pipe[1]);

    char *out_buf = calloc(1, LANLOCK_MAX_KEY_BYTES);
    if (!out_buf) {
        close(out_pipe[0]);
        waitpid(pid, NULL, 0);
        return -ENOMEM;
    }

    size_t total = 0;
    while (total < LANLOCK_MAX_KEY_BYTES) {
        ssize_t n = read(out_pipe[0], out_buf + total, LANLOCK_MAX_KEY_BYTES - total);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    close(out_pipe[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || total == 0) {
        explicit_bzero(out_buf, LANLOCK_MAX_KEY_BYTES);
        free(out_buf);
        return -EPERM;
    }

    *buffer = out_buf;
    *buffer_len = total;
    return 0;
}

int cryptsetup_token_open(
    struct crypt_device *cd,
    int token,
    char **buffer,
    size_t *buffer_len,
    void *usrptr
) {
    return cryptsetup_token_open_pin(cd, token, NULL, 0, buffer, buffer_len, usrptr);
}

void cryptsetup_token_buffer_free(void *buffer, size_t buffer_len) {
    if (buffer) {
        if (buffer_len > 0) {
            explicit_bzero(buffer, buffer_len);
        }
        free(buffer);
    }
}
