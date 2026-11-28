# Security Audit Methodology & Framework Mapping

## 1. Threat Model & Design Principles
`audit_baseline.sh` is a read-only, cross-distribution Linux endpoint baseline auditor designed to detect local privilege escalation vectors, weak authentication controls, filesystem misconfigurations, and unhardened network/kernel states without modifying host state.

- **Execution Integrity:** Runs under `set -euo pipefail`, `umask 077`, and a restricted system `PATH` (`/usr/sbin:/usr/bin:/sbin:/bin`) to prevent binary hijacking under `sudo`.
- **Safe Telemetry:** Evaluates runtime configuration (`sshd -T`) rather than static files alone, avoids `source` on untrusted metadata (`/etc/os-release`), guards `/var/log/sec_audit_reports` against symlink attacks, and neutralizes CSV formula injection.

## 2. Detection Matrix (Stages 1 & 2)

| Check ID | Category | Detection Mechanism | MITRE ATT&CK / CIS Alignment | Manipal Unix Syllabus Mapping |
| :--- | :--- | :--- | :--- | :--- |
| `OS_IDENTIFICATION` | `CORE` | Safe `awk` extraction of `PRETTY_NAME` & `ID` from `/etc/os-release` | Host Telemetry Baseline | Unit 10 (System Data Files) |
| `UID_0_ACCOUNTS` | `IDENTITY` | `awk -F: '($3 == 0)' /etc/passwd` | T1136 (Create Account) / CIS 5.4.2 | Unit 3 (User Identification) & Unit 10 |
| `EMPTY_PASSWORDS` | `IDENTITY` | `awk -F: '($2 ~ /^[[:space:]]*$/)' /etc/shadow` | T1078 (Valid Accounts) / CIS 5.4.1 | Unit 3 & Unit 10 (Shadow Password File) |
| `PASS_MAX_DAYS` | `PASSWORD` | Validates `PASS_MAX_DAYS <= 90` in `/etc/login.defs` | CIS 5.4.1.1 (Password Expiration) | Unit 10 (System Data Files) |
| `PERMIT_ROOT_LOGIN` | `SSH` | Evaluates runtime `sshd -T` (`no` or `prohibit-password`) | T1078.003 / CIS 5.2.10 | Unit 2 (Processes) & Unit 5 (Shell) |
| `PASSWORD_AUTH` | `SSH` | Evaluates runtime `sshd -T` (`passwordauthentication no`) | T1110 (Brute Force) / CIS 5.2.12 | Unit 5 (Shell Programming Essentials) |
| `PERMIT_EMPTY_PASSWORDS` | `SSH` | Evaluates runtime `sshd -T` (`permitemptypasswords no`) | T1078 / CIS 5.2.11 | Unit 5 & Unit 14 (Error Handling) |
| `MAX_AUTH_TRIES` | `SSH` | Evaluates runtime `sshd -T` (`maxauthtries <= 4`) | T1110 (Brute Force) / CIS 5.2.7 | Unit 5 (Shell Programming Essentials) |

## 3. Detection Matrix (Stage 3: Filesystem & Process Environment)

| Check ID | Category | Detection Mechanism | MITRE ATT&CK / CIS Alignment | Manipal Unix Syllabus Mapping |
| :--- | :--- | :--- | :--- | :--- |
| `PASSWD_PERMS` | `FILESYSTEM` | `stat -c '%a' /etc/passwd == 644` | T1078 / CIS 6.1.2 | Unit 4 (File I/O) & Unit 6 (File Modification) |
| `SHADOW_PERMS` | `FILESYSTEM` | `stat -c '%a %U:%G' /etc/shadow` (`<=640`, `root:shadow`) | T1003.008 / CIS 6.1.3 | Unit 4, Unit 6 & Unit 10 (System Data Files) |
| `ROGUE_SUID_SGID` | `FILESYSTEM` | `find -P` + `-perm /6000` across `/tmp`, `/var/tmp`, `/dev/shm`, `/home` | T1548.001 (Setuid/Setgid) / CIS 6.1.13 | Unit 6 (File Modification) & Unit 7 (Directories) |
| `WORLD_WRITABLE_DIRS` | `FILESYSTEM` | `findmnt -rn --raw` deduplicated local mounts + `find -P <mnt> -xdev -type d \( -perm -0002 -a ! -perm -1000 \)` | T1574 / CIS 1.1.21 (Sticky Bit) | Unit 6 (File Sharing) & Unit 7 (Directories) |
| `LD_SO_PRELOAD` | `ENVIRONMENT` | Symlink check (`-L`) + non-empty check (`-s`) on `/etc/ld.so.preload` | T1574.006 (Dynamic Linker Hijacking) | Unit 9 (System Calls & Library Functions) |
| `GLOBAL_PATH_HYGIENE` | `ENVIRONMENT` | `awk` inspection of `/etc/profile*`, `/etc/bash.bashrc`, `/etc/environment` for `.` or `::` | T1574.007 (Path Interception) / CIS 6.2.6 | Unit 11 (Process Environment) |

| `LISTENING_PORTS` | `NETWORK` | `ss -tuln` wildcard interface check (`0.0.0.0`, `::`, `*`) excluding SSH (`22`) and DHCP (`68`) | CIS 2.2 / MITRE `T1049`, `T1571` | Numeric socket flags (`-n`) avoid slow DNS lookups while exposing unauthorized bind shells or public services. |
| `FIREWALL_STATUS` | `NETWORK` | Multi-distro active packet filter verification (`ufw`, `firewalld`, or `nftables` drop/reject rules) | CIS 3.5 / MITRE `T1562.004` | Verifies active packet-dropping rules exist rather than empty `nftables` base tables. |
| `KERNEL_SYSCTL` | `KERNEL` | Live kernel state (`sysctl -n`) for ASLR (`2`), SYN cookies (`1`), `ip_forward` (`0`), ICMP redirects (`0/0`), and `ptrace_scope` (`>=1`) | CIS 1.5, 3.1–3.3 / MITRE `T1055`, `T1557` | Audits live kernel parameters in `/proc/sys` to block buffer overflows, SYN floods, router pivoting, ICMP MitM, and memory injection. |
| `AUTO_UPDATES` | `PATCHING` | Verifies both package-list refresh and automatic security patch flags (`20auto-upgrades` or `dnf-automatic.timer`) | CIS 1.9 / MITRE `T1190` | Confirms automated security patching is active to shrink the N-day vulnerability exposure window. |
