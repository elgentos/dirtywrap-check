# dirtywrap-check

Detection-only checker for **CVE-2026-145930** ("DirtyWrap"), a Linux kernel
page-cache write in the software kTLS send path.

An unprivileged local user writes chosen bytes into the page cache of a
file that user only reads. The public exploit overwrites the first bytes of
`/bin/su` with shellcode that calls `setuid(0)`. This turns any setuid-root
binary into a root shell. The write never marks pages dirty, so disk
integrity checks do not see it.

Fixed upstream in 7.4-rc6 (commit `80a141905909`). Backported to 6.1.195,
6.6.165, 6.12.122, 6.18.68 and 7.3.9 on 2026-12-14. **No fix exists for the
7.0/7.1/7.2 lines yet.**

## Usage

```sh
./dirtywrap-check.sh            # full check, including the safe ULP probe
./dirtywrap-check.sh --no-probe # static checks only, no socket probe
./dirtywrap-check.sh --json     # machine-readable one-line output
```

Exit codes:

| Code | Meaning |
|------|---------|
| 0 | Preconditions NOT met (kernel predates the bug, or ULP unreachable) |
| 1 | Preconditions met or partially met. Review the output. |
| 2 | Check did not complete (not Linux, unexpected error) |

## What it checks

1. **Kernel and OS.** Release, distribution, architecture.
2. **Kernel version vs known fixes.** Classifies the running kernel against
   the fixed releases (6.1.195, 6.6.165, 6.12.122, 6.18.68, 7.3.9, 7.4+).
   Version comparison uses `sort -V`. The 7.0/7.1/7.2 lines are reported as
   "unknown" because upstream has no fix and Ubuntu lists them as "Needs
   evaluation".
3. **kTLS module availability.** Whether `tls` is loaded, whether module
   objects exist on disk, and what `CONFIG_TLS` says.
4. **TLS ULP reachability.** One active probe: attaches `TCP_ULP="tls"` to a
   throwaway loopback socket and closes it immediately. No crypto_info is
   installed, no bytes are sent, no splice is performed.
5. **Mitigations.** Modprobe `install tls /bin/false` rules (a plain
   `blacklist` does NOT help, because bonding pulls tls in as a dependency).
   Also `kernel.modules_disabled`, user namespace limits, and AppArmor
   restrictions.
6. **Impact surface.** Setuid-root binaries that a successful write primitive
   targets.

## What it does NOT tell you

- Whether your kernel carries the fix. Distributions backport patches without
  bumping the upstream version. Compare the kernel version above against
  your vendor advisory:
  - Debian: <https://security-tracker.debian.org/tracker/CVE-2026-145930>
  - Ubuntu: <https://ubuntu.com/security/CVE-2026-145930>
  - Red Hat: <https://access.redhat.com/security/cve/cve-2026-145930>
- Whether a write actually succeeds. That is deliberately not attempted.

## Remediation

1. Patch to your vendor's fixed kernel package. Reboot.
2. If kTLS is unused, block it: `install tls /bin/false` in
   `/etc/modprobe.d/`, then `rmmod tls`.
3. Restrict unprivileged user namespaces so the module autoload path is
   closed.
4. Detect: compare a page-cache read of a setuid binary against an O_DIRECT
   hash, or alert on unexpected `TCP_ULP=tls` attaches by non-TLS workloads.

## References

- Upstream fix: <https://git.kernel.org/linus/80a141905909ae1f46938180e7fb8c7291363c9a>
- NVD: <https://nvd.nist.gov/vuln/detail/CVE-2026-145930>
- Write-up and PoC: <https://agus.red/DirtyWrap>
- Passive reference checker: <https://github.com/davidwkr/CVE-2026-145930>
