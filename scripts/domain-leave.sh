#!/bin/bash
set -euo pipefail

die() {
    echo "$1: $2" >&2
    exit 1
}

sanitize() {
    local text="$1"
    if [[ -n "${AD_PASSWORD:-}" ]]; then
        text="${text//${AD_PASSWORD}/[REDACTED]}"
    fi
    echo "${text}"
}

validate_env() {
    echo "==> Validating environment"
    if [[ -z "${AD_USERNAME:-}" ]]; then
        die "DOMAIN_LEAVE_VALIDATION_FAILED" "AD_USERNAME is required"
    fi
    if [[ -z "${AD_PASSWORD:-}" ]]; then
        die "DOMAIN_LEAVE_VALIDATION_FAILED" "AD_PASSWORD is required"
    fi
}

leave_domain() {
    echo "==> Leaving domain (user: ${AD_USERNAME})"
    local output
    if ! output=$(net ads leave -U "${AD_USERNAME}"%"${AD_PASSWORD}" 2>&1); then
        die "DOMAIN_LEAVE_FAILED" "$(sanitize "${output}")"
    fi
}

cleanup() {
    echo "==> Stopping domain service and cleaning up"
    pkill winbindd 2>/dev/null || true
    sleep 1
    # Wipe every directory the pod writes into so a re-join starts from a
    # blank slate AND the AGNI-side hostPath dir on the node can be safely
    # rmdir'd by the follow-up cleanup Job. Use `find -mindepth 1 -delete`
    # (not rm -rf .../*) so the bind-mount roots themselves stay put --
    # /etc/samba, /var/lib/samba/private, /var/log/samba are mount points;
    # only their contents belong to this pod. Supersedes the earlier
    # per-file rm -f secrets.tdb / smb.conf; the find sweeps those too.
    find /var/lib/samba/private -mindepth 1 -delete 2>/dev/null || true
    find /etc/samba             -mindepth 1 -delete 2>/dev/null || true
    find /var/log/samba         -mindepth 1 -delete 2>/dev/null || true
    # /etc/krb5.conf is a K8s single-file subPath bind-mount; unlink returns
    # EBUSY, which under `set -e` aborts the whole leave (secrets.tdb already
    # gone by this point, AD account already deleted -- leaves AGNI's leave
    # path stuck retrying). Truncate in place instead; the next domain-join
    # rewrites it via `cat > /etc/krb5.conf` (which is bind-mount-safe).
    : > /etc/krb5.conf
}

main() {
    validate_env

    echo "=========================================="
    echo "Leaving domain (member mode)"
    echo "  Leave user:   ${AD_USERNAME}"
    echo "=========================================="

    leave_domain
    cleanup

    echo "=========================================="
    echo "Domain leave succeeded."
    echo "=========================================="
}

main "$@"
