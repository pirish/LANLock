#!/usr/bin/bash
# Dracut module 90lanlock: minimal RHEL 9+ / Fedora early-boot split-secret LUKS unlock agent.
# shellcheck disable=SC2154

check() {
    if [[ ! -f /etc/lanlock/client.json ]]; then
        return 255
    fi
    if [[ ! -x /usr/libexec/lanlock/lanlock-client && ! -x /usr/bin/lanlock-client ]]; then
        return 255
    fi
    return 0
}

depends() {
    echo "network crypt systemd"
    return 0
}

installkernel() {
    local cfg="/etc/lanlock/client.json"
    if [[ -r "$cfg" ]] && grep -q '"identity_key_mode"[[:space:]]*:[[:space:]]*"tpm2"' "$cfg"; then
        hostonly="" instmods tpm_tis tpm_crb
    fi
}

install() {
    local client_bin=""
    if [[ -x /usr/libexec/lanlock/lanlock-client ]]; then
        client_bin="/usr/libexec/lanlock/lanlock-client"
    elif [[ -x /usr/bin/lanlock-client ]]; then
        client_bin="/usr/bin/lanlock-client"
    else
        derror "lanlock-client binary not found"
        return 1
    fi

    # Install lanlock-client deterministically to /usr/libexec/lanlock/lanlock-client
    inst "$client_bin" /usr/libexec/lanlock/lanlock-client

    # Install non-secret ClientConfigBundle (NEVER contains secret shares or LUKS keys)
    inst_simple /etc/lanlock/client.json /etc/lanlock/client.json

    # Conditionally install TPM 2.0 unseal tools OR 0600 fallback identity keyfile
    if grep -q '"identity_key_mode"[[:space:]]*:[[:space:]]*"tpm2"' /etc/lanlock/client.json; then
        if [[ -r /etc/lanlock/identity.tpm2.json ]]; then
            inst_simple /etc/lanlock/identity.tpm2.json /etc/lanlock/identity.tpm2.json
        fi
        inst_multiple tpm2_createprimary tpm2_load tpm2_unseal
    elif [[ -r /etc/lanlock/identity.key ]]; then
        inst_simple /etc/lanlock/identity.key /etc/lanlock/identity.key
    fi

    # Install minimal early-boot systemd ask-password units (terminated before switch-root)
    inst_simple "${moddir}/lanlock-luks-askpass.path" "${systemdsystemunitdir}/lanlock-luks-askpass.path"
    inst_simple "${moddir}/lanlock-luks-askpass.service" "${systemdsystemunitdir}/lanlock-luks-askpass.service"

    mkdir -p "${initdir}${systemdsystemunitdir}/cryptsetup.target.wants"
    ln_r "${systemdsystemunitdir}/lanlock-luks-askpass.path" \
        "${systemdsystemunitdir}/cryptsetup.target.wants/lanlock-luks-askpass.path"
}
