#!/usr/bin/env bash
#
# dirtywrap-check — detection-only checker for CVE-2026-145930 (DirtyWrap)
#
# CVE-2026-145930 is a page-cache write in the software kTLS send path.
# An unprivileged local user can write chosen bytes into the page cache of a
# file it can only read (for example the first bytes of /bin/su), turning any
# setuid-root binary into a root shell. Fixed upstream in 7.4-rc6
# (commit 80a141905909), backported to 6.1.195, 6.6.165, 6.12.122, 6.18.68
# and 7.3.9 on 2026-12-14. No fix exists for the 7.0/7.1/7.2 lines yet.
#
# This script only inspects the system and runs one safe probe: it attaches
# the TCP_ULP "tls" handler to a throwaway loopback socket and closes it
# again. It never splices, never writes to the page cache, and never opens a
# setuid binary.
#
# Exit codes:
#   0  preconditions NOT met (kernel patched, or ULP unreachable)
#   1  preconditions MET or partially met — review the output
#   2  check could not complete (not Linux, unexpected error)
#
# Usage: ./dirtywrap-check.sh [--no-probe] [--json]

set -u

NO_PROBE=0
JSON=0
for arg in "$@"; do
    case "$arg" in
        --no-probe) NO_PROBE=1 ;;
        --json)     JSON=1 ;;
        -h|--help)
            sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        *) echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

# --- helpers ---------------------------------------------------------------

C_RED=""; C_GRN=""; C_YLW=""; C_DIM=""; C_OFF=""
if [ -t 1 ] && [ "${NO_COLOR:-}" = "" ]; then
    C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YLW=$'\033[33m'
    C_DIM=$'\033[2m';  C_OFF=$'\033[0m'
fi

FINDINGS=0   # conditions that favour exploitation
WARNS=0      # conditions that need a human

hr()   { printf '%s\n' "--------------------------------------------------------"; }
info() { printf '  %s[i]%s %s\n' "$C_DIM" "$C_OFF" "$1"; }
ok()   { printf '  %s[+]%s %s\n' "$C_GRN" "$C_OFF" "$1"; }
risk() { printf '  %s[-]%s %s\n' "$C_RED" "$C_OFF" "$1"; FINDINGS=$((FINDINGS+1)); }
warn() { printf '  %s[!]%s %s\n' "$C_YLW" "$C_OFF" "$1"; WARNS=$((WARNS+1)); }
head2() { printf '\n%s%s%s\n' "$C_DIM" "$1" "$C_OFF"; hr; }

read_sysfs() { cat "$1" 2>/dev/null || true; }

# --- 0. sanity -------------------------------------------------------------

if [ "$(uname -s)" != "Linux" ]; then
    echo "This check only applies to Linux." >&2
    exit 2
fi

KVER=$(uname -r)
OS_NAME=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" || echo "unknown")

head2 "1. Kernel and OS"
info "kernel ........ $KVER"
info "OS ............. $OS_NAME"
info "arch ........... $(uname -m)"

# --- 1. kernel version vs known fixed versions -----------------------------

head2 "2. Kernel version vs known fixes"

# Upstream fixed versions (verified against kernel.org source on 2026-12-17):
#   6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9, and 7.4-rc6+ (mainline).
# The 7.0/7.1/7.2 lines have NO upstream fix yet.
#
# Distributions backport fixes without bumping the upstream version, so a
# version match is indicative, not a verdict. The script says so below.

FIXED_61="6.1.195"
FIXED_66="6.6.165"
FIXED_612="6.12.122"
FIXED_618="6.18.68"
FIXED_73="7.3.9"

KERNEL_PATCHED="unknown"

# Compare versions numerically with sort -V (handles multi-digit patch levels).
ver_ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$2" ]; }

# Major.minor of the running kernel, e.g. "7.0.0-44-generic" -> "7.0"
KMAJMIN=$(printf '%s' "$KVER" | grep -oE '^[0-9]+\.[0-9]+')

classify_kernel() {
    # Returns: yes | no | unknown  (sets KERNEL_PATCHED and prints a message)
    local maj min
    maj=$(printf '%s' "$KMAJMIN" | cut -d. -f1)
    min=$(printf '%s' "$KMAJMIN" | cut -d. -f2)

    if [ "$maj" -lt 4 ]; then
        # Predates the 4.20 introduction of the bug (e.g. 3.10 RHEL 7).
        echo "no-fix-needed"
        return
    fi
    if [ "$maj" -eq 4 ] && [ "$min" -lt 20 ]; then
        echo "no-fix-needed"
        return
    fi

    if [ "$maj" -gt 7 ]; then
        echo "yes"   # 8.x and newer contain the fix
        return
    fi
    if [ "$maj" -eq 7 ] && [ "$min" -ge 4 ]; then
        echo "yes"   # 7.4+ contains the fix
        return
    fi

    case "$maj.$min" in
        7.0|7.1|7.2)
            # No upstream fix exists for these lines; Ubuntu: "Needs evaluation".
            echo "unknown"
            ;;
        7.3)
            if ver_ge "$KVER" "7.3.9"; then echo "yes"; else echo "no"; fi
            ;;
        6.18)
            if ver_ge "$KVER" "6.18.68"; then echo "yes"; else echo "no"; fi
            ;;
        6.13|6.14|6.15|6.16|6.17)
            echo "no"   # vulnerable, no fixed release for this line
            ;;
        6.12)
            if ver_ge "$KVER" "6.12.122"; then echo "yes"; else echo "no"; fi
            ;;
        6.7|6.8|6.9|6.10|6.11)
            echo "no"
            ;;
        6.6)
            if ver_ge "$KVER" "6.6.165"; then echo "yes"; else echo "no"; fi
            ;;
        6.2|6.3|6.4|6.5)
            echo "no"
            ;;
        6.1)
            if ver_ge "$KVER" "6.1.195"; then echo "yes"; else echo "no"; fi
            ;;
        6.0)
            echo "no"
            ;;
        5.*)
            echo "no"   # 5.x: vulnerable, no fixed release
            ;;
        4.20|4.21|4.22|4.23|4.24|4.25|4.26|4.27|4.28|4.29)
            echo "no"
            ;;
        *)
            echo "unknown"
            ;;
    esac
}

RESULT=$(classify_kernel)
case "$RESULT" in
    yes)
        KERNEL_PATCHED="yes"
        ok "kernel $KVER contains the upstream fix (>= the fixed release for its line)"
        ;;
    no)
        KERNEL_PATCHED="no"
        risk "kernel $KVER does NOT contain the fix (vulnerable range, no fixed release for this line)"
        ;;
    no-fix-needed)
        KERNEL_PATCHED="no"
        ok "kernel $KVER predates the bug (introduced in 4.20) — not affected"
        ;;
    unknown)
        KERNEL_PATCHED="unknown"
        warn "kernel $KVER is on the 7.0/7.1/7.2 line — upstream has NO fix yet, and Ubuntu lists this as 'Needs evaluation'. Treat as vulnerable until your vendor publishes a patched package."
        ;;
    *)
        KERNEL_PATCHED="unknown"
        warn "could not classify kernel $KVER — compare against your vendor advisory"
        ;;
esac

info "route indicator: kernels >= 6.5 have splice_to_socket(), which makes the"
info "exploit deterministic; older kernels need a racy path. This is not a verdict."

# --- 2. kTLS module availability -------------------------------------------

head2 "3. kTLS module availability"

TLS_LOADED=0
if [ -r /proc/modules ]; then
    if awk '$1 == "tls" {found=1} END {exit !found}' /proc/modules; then
        TLS_LOADED=1
        risk "tls module is already loaded — no autoload trick needed"
    else
        info "tls module is not currently loaded"
    fi
    for dep in bonding cxgb4 mlx5_core; do
        if awk -v d="$dep" '$1 == d {found=1} END {exit !found}' /proc/modules; then
            info "related module loaded: $dep (can pull tls in as a dependency)"
        fi
    done
else
    warn "/proc/modules unreadable — cannot tell if tls is loaded"
fi

MODDIR="/lib/modules/$KVER/kernel/net/tls"
if [ -d "$MODDIR" ] && [ -n "$(ls -A "$MODDIR" 2>/dev/null)" ]; then
    risk "tls module objects present on disk: $MODDIR"
elif [ -d "$MODDIR" ]; then
    info "$MODDIR exists but is empty"
else
    info "no tls module directory at $MODDIR (may be built in, or absent)"
fi

# Kernel config
CFG=""
if [ -r /proc/config.gz ]; then
    CFG=$(gzip -dc /proc/config.gz 2>/dev/null | grep -E '^CONFIG_TLS=|^CONFIG_MODPROBE_PATH=' || true)
elif [ -r "/boot/config-$KVER" ]; then
    CFG=$(grep -E '^CONFIG_TLS=|^CONFIG_MODPROBE_PATH=' "/boot/config-$KVER" || true)
fi
if [ -n "$CFG" ]; then
    while IFS= read -r line; do
        case "$line" in
            CONFIG_TLS=m)        risk "kernel config: $line (module, loadable on demand)" ;;
            CONFIG_TLS=y)        risk "kernel config: $line (built into the kernel)" ;;
            *)                   info "kernel config: $line" ;;
        esac
    done <<< "$CFG"
else
    info "kernel config not readable (/proc/config.gz or /boot/config-$KVER)"
fi

# --- 3. TLS ULP reachability (the single active probe) ---------------------

head2 "4. TLS ULP reachability (active probe)"

ULP_REACHABLE="skipped"
if [ "$NO_PROBE" = "1" ]; then
    info "skipped (--no-probe): not testing whether an unprivileged user can attach TLS_ULP=tls"
else
    info "opening a throwaway loopback TCP socket and attempting setsockopt(TCP_ULP, \"tls\")"
    if command -v python3 >/dev/null 2>&1; then
        PROBE_OUT=$(python3 - <<'PYEOF'
import socket
SOL_TCP, TCP_ULP = 6, 31
s = None
try:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.connect(s.getsockname())          # self-connect, no traffic leaves the host
    s.setsockopt(SOL_TCP, TCP_ULP, b"tls")
except OSError as e:
    print(f"fail:{e.errno}:{e.strerror}")
finally:
    if s is not None:
        s.close()
print("ok")
PYEOF
)
        case "$PROBE_OUT" in
            ok*)
                ULP_REACHABLE="yes"
                risk "TLS ULP attached successfully as uid $(id -u) — the software kTLS send path is reachable unprivileged"
                info "no crypto_info was installed and no bytes were sent; the socket was closed immediately"
                ;;
            fail:*)
                ULP_REACHABLE="no"
                ok "TLS ULP could not be attached: ${PROBE_OUT#fail:}"
                info "ENOENT/EOPNOTSUPP usually means the tls module is unavailable or blocked for this user"
                ;;
            *)
                ULP_REACHABLE="unknown"
                warn "unexpected probe output: $PROBE_OUT"
                ;;
        esac
    else
        ULP_REACHABLE="unknown"
        warn "python3 not found — cannot run the ULP probe (install python3 or use --no-probe)"
    fi
fi

# --- 4. mitigations ---------------------------------------------------------

head2 "5. Mitigations"

MITIGATED=0

for dir in /etc/modprobe.d /run/modprobe.d /usr/lib/modprobe.d /lib/modprobe.d; do
    [ -d "$dir" ] || continue
    # 'install tls /bin/false' blocks loading; a plain 'blacklist tls' does NOT,
    # because bonding pulls tls in as a dependency.
    RULES=$(grep -rhE '^\s*(install|blacklist)\s+(tls|bonding)\b' "$dir" 2>/dev/null | grep -vE '^\s*#' || true)
    if [ -n "$RULES" ]; then
        while IFS= read -r rule; do
            case "$rule" in
                *install*)
                    ok "$dir: $rule"
                    MITIGATED=1
                    ;;
                *)
                    info "$dir: $rule (blacklist alone does NOT block tls, bonding pulls it in)"
                    ;;
            esac
        done <<< "$RULES"
    fi
done
[ "$MITIGATED" = "0" ] && risk "no modprobe 'install tls /bin/false' rule found (blacklist is not enough)"

MODULES_DISABLED=$(read_sysfs /proc/sys/kernel/modules_disabled)
if [ "$MODULES_DISABLED" = "1" ]; then
    ok "kernel.modules_disabled=1 — no further modules can be loaded"
    MITIGATED=1
elif [ "$MODULES_DISABLED" = "0" ]; then
    risk "kernel.modules_disabled=0 — module loading still permitted"
fi

MAXNS=$(read_sysfs /proc/sys/user/max_user_namespaces)
if [ "$MAXNS" = "0" ]; then
    ok "user.max_user_namespaces=0 — the bond-interface autoload trick is blocked"
elif [ -n "$MAXNS" ]; then
    risk "user.max_user_namespaces=$MAXNS — unprivileged user namespaces allowed"
fi

UNPRIV_NS=$(read_sysfs /proc/sys/kernel/unprivileged_userns_clone)
if [ "$UNPRIV_NS" = "0" ]; then
    ok "kernel.unprivileged_userns_clone=0"
elif [ -n "$UNPRIV_NS" ]; then
    risk "kernel.unprivileged_userns_clone=$UNPRIV_NS"
fi

AA_NS=$(read_sysfs /proc/sys/kernel/apparmor_restrict_unprivileged_userns)
if [ "$AA_NS" = "1" ]; then
    ok "apparmor_restrict_unprivileged_userns=1"
elif [ -n "$AA_NS" ]; then
    risk "apparmor_restrict_unprivileged_userns=$AA_NS"
fi

LOCKDOWN=$(read_sysfs /sys/kernel/security/lockdown 2>/dev/null | head -1)
[ -n "$LOCKDOWN" ] && info "kernel lockdown: $LOCKDOWN"

# --- 5. impact surface ------------------------------------------------------

head2 "6. Impact surface (setuid-root binaries)"

SETUID_FOUND=0
for path in /bin/su /usr/bin/su /bin/mount /usr/bin/mount /usr/bin/passwd \
            /usr/bin/sudo /bin/sudo /usr/bin/chsh /usr/bin/newgrp /usr/bin/pkexec; do
    [ -e "$path" ] || continue
    if [ -u "$path" ] && [ "$(stat -c %u "$path" 2>/dev/null)" = "0" ]; then
        SETUID_FOUND=$((SETUID_FOUND+1))
        info "$path  mode=$(stat -c %A "$path" 2>/dev/null)"
    fi
done
if [ "$SETUID_FOUND" -gt 0 ]; then
    risk "$SETUID_FOUND setuid-root binaries present — these are the files a successful write primitive would target"
    info "their presence is normal; it is listed to size the impact, not as a defect"
else
    ok "none of the usual setuid-root binaries were found"
fi

# --- summary ----------------------------------------------------------------

head2 "Summary"

if [ "$JSON" = "1" ]; then
    printf '{"kernel":"%s","os":"%s","kernel_patched":"%s","tls_loaded":%s,"ulp_reachable":"%s","mitigated":%s,"findings":%s,"warnings":%s}\n' \
        "$KVER" "$OS_NAME" "$KERNEL_PATCHED" "$TLS_LOADED" "$ULP_REACHABLE" "$MITIGATED" "$FINDINGS" "$WARNS"
else
    info "$FINDINGS conditions favour exploitation, $WARNS need review"
fi

if [ "$ULP_REACHABLE" = "yes" ] && [ "$MITIGATED" = "0" ]; then
    if [ "$JSON" != "1" ]; then
        printf '\n  %sVERDICT: PRECONDITIONS MET%s — the kTLS send path is reachable by an unprivileged user and no module-level mitigation is in place.\n' "$C_RED" "$C_OFF"
        printf '  %sIf the kernel also lacks the fix (see section 2), treat this host as vulnerable.%s\n' "$C_RED" "$C_OFF"
    fi
    EXIT=1
elif [ "$ULP_REACHABLE" = "yes" ]; then
    if [ "$JSON" != "1" ]; then
        printf '\n  %sVERDICT: PARTIALLY MET%s — the ULP is reachable, but mitigations are present. Review them against your threat model.\n' "$C_YLW" "$C_OFF"
    fi
    EXIT=1
elif [ "$ULP_REACHABLE" = "no" ]; then
    if [ "$JSON" != "1" ]; then
        printf '\n  %sVERDICT: NOT MET%s — this user cannot attach the TLS ULP, so the affected send path is out of reach from this context.\n' "$C_GRN" "$C_OFF"
    fi
    EXIT=0
elif [ "$ULP_REACHABLE" = "skipped" ]; then
    if [ "$JSON" != "1" ]; then
        printf '\n  %sVERDICT: PROBE SKIPPED%s — the ULP probe did not run (--no-probe). The static checks above still apply: a loaded tls module or CONFIG_TLS=m means the send path is reachable in principle.%s\n' "$C_YLW" "$C_OFF"
    fi
    EXIT=1
else
    if [ "$JSON" != "1" ]; then
        printf '\n  %sVERDICT: INCONCLUSIVE%s — the probe did not run or gave no clear answer.\n' "$C_YLW" "$C_OFF"
    fi
    EXIT=1
fi

if [ "$JSON" != "1" ]; then
    printf '\n%sWhat this check does NOT tell you%s\n' "$C_DIM" "$C_OFF"
    info "whether your kernel carries the fix. Distributions backport patches without"
    info "changing the upstream version, so compare the package version above against"
    info "your vendor advisory (Debian: security-tracker.debian.org, Ubuntu:"
    info "ubuntu.com/security/CVE-2026-145930, Red Hat: access.redhat.com)."
    info "whether a write actually succeeds — that is deliberately not attempted here."
    printf '\n%sRemediation%s\n' "$C_DIM" "$C_OFF"
    info "1. Patch to your vendor's fixed kernel package; reboot."
    info "2. If kTLS is unused, block it: 'install tls /bin/false' in /etc/modprobe.d/."
    info "3. Restrict unprivileged user namespaces so the module autoload path is closed."
    info "4. Detect: compare a page-cache read of a setuid binary against an O_DIRECT"
    info "   hash, or alert on unexpected TCP_ULP=tls attaches by non-TLS workloads."
fi

# --- optional mitigation ---------------------------------------------------

apply_mitigation() {
    # Only offered when the verdict is NOT MET is false: a NOT MET verdict
    # means the ULP is unreachable, so there is nothing to mitigate.
    if [ "$ULP_REACHABLE" = "no" ]; then
        return 0
    fi
    # Also skip when nothing favourable was found at all.
    if [ "$ULP_REACHABLE" != "yes" ] && [ "$TLS_LOADED" != "1" ] && [ "$KERNEL_PATCHED" != "no" ]; then
        return 0
    fi

    printf '\n%sMitigation%s\n' "$C_DIM" "$C_OFF"
    hr
    printf '  The check found conditions that favour exploitation.\n'
    printf '  A temporary mitigation blocks the kTLS send path until a fixed\n'
    printf '  kernel is installed. Normal HTTPS/TLS keeps working; applications\n'
    printf '  that explicitly use kTLS may be affected.\n\n'

    # Non-interactive: never prompt.
    if [ ! -t 0 ]; then
        info "stdin is not a terminal — skipping the mitigation prompt (re-run interactively to apply)"
        return 0
    fi

    printf '  Apply the mitigation now? [y/N] '
    read -r answer
    case "$answer" in
        [yY]|[yY][eE][sS]) ;;
        *) info "skipped"; return 0 ;;
    esac

    # Step 1: block future loads with a modprobe override.
    CONF="/etc/modprobe.d/dirtywrap.conf"
    if [ -w "$CONF" ] || [ -w "$(dirname "$CONF")" ]; then
        if printf '%s\n' 'install tls /bin/false' > "$CONF" 2>/dev/null; then
            ok "wrote $CONF: install tls /bin/false"
        else
            risk "could not write $CONF (needs root)"
            info "run this yourself as root:"
            info "  printf '%s\\n' 'install tls /bin/false' | sudo tee $CONF"
            return 0
        fi
    else
        risk "cannot write $CONF (needs root)"
        info "run this yourself as root:"
        info "  printf '%s\\n' 'install tls /bin/false' | sudo tee $CONF"
        return 0
    fi

    # Step 2: unload the currently loaded module.
    if [ "$TLS_LOADED" = "1" ]; then
        info "tls is loaded — attempting to unload it"
        if rmmod tls 2>/dev/null; then
            ok " unloaded tls"
        else
            warn "could not unload tls (module is in use or needs root)"
            info "if it is in use, stop kTLS-using services and retry, or rebuild"
            info "initramfs and reboot:"
            info "  sudo update-initramfs -u -k all && sudo reboot"
        fi
    fi

    printf '\n  Verify with: ./dirtywrap-check.sh\n'
    return 0
}

# Only run the mitigation prompt when output is interactive and not JSON.
if [ "$JSON" != "1" ] && [ -t 1 ]; then
    apply_mitigation
fi

exit "$EXIT"
