# Empirical Runtime & Detection Benchmarks

**Target Host:** `seclab01` (Ubuntu 26.04.1 LTS, VirtualBox VM)  
**Measurement Method:** Built-in nanosecond monotonic delta (`date +%s%N` start-to-summary)

## 1. Stage-by-Stage Runtime Complexity Analysis

| Build Milestone | Active Checks | Measured Runtime | Primary Bottleneck / Systems Mechanism |
| :--- | :---: | :---: | :--- |
| **Stages 1 + 2** *(Identity, Shadow, Login Policy & `sshd -T`)* | 8 | `~140 ms` (`0.14s`) | Pure in-memory text parsing (`awk`) on small `/etc` files + single `sshd -T` subprocess call. Near-zero disk I/O. |
| **Stages 1 + 2 + 3** *(Adds File Perms, SUID/SGID, World-Writable Dirs & Env)* | 14 | `8,248 ms` (`8.248s`) | Full root filesystem directory-tree inode traversal (`find -P / -xdev -type d`) inspecting every directory `stat()` entry on `/`. |

### Systems-Level Engineering Takeaway
- **58.9x Runtime Overhead from Full-Tree `stat()` Traversal:** Moving from targeted configuration file parsing (`~140 ms`) to full-filesystem world-writable directory discovery (`8,248 ms`) introduces an `~8.1s` I/O latency penalty dominated by `getdents64()` and `newfstatat()` system calls across `/usr`, `/var`, and `/lib`.
- **Operational Implication:** Identity, SSH, and `/etc/ld.so.preload` checks can safely run every 5 minutes in continuous monitoring with negligible overhead, whereas full-filesystem directory scans (`WORLD_WRITABLE_DIRS`) should be scheduled hourly or on-demand to avoid I/O contention.

## 2. Detection Accuracy Matrix (Clean vs. Misconfigured States)

| Audit Scope | Clean Baseline (`FAIL` / `WARN`) | Injected Misconfigurations | Detected (`FAIL`) | False Positives | Exit Code Verified |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Stages 1–2 (Identity & SSH)** | `0 / 0` | Pending final 3x suite | — | `0` | `0` (Clean) |
| **Stage 3 (Filesystem & Env)** | `0 / 0` | *Pending Stage 3 Exploit Lab* | — | `0` | `0` (Clean) |
| **Stage 4 (Network, Kernel & Patch)** | — | *Pending Stage 4 Build* | — | — | — |

## 3. Adversarial Red-Team Validation & False-Negative Analysis (Stage 3)

To validate detection fidelity against real-world post-exploitation techniques on `seclab01`, three privilege-escalation and persistence vectors were executed under an unprivileged account (`ana`, UID 1000):

| Attack Vector | MITRE ATT&CK | Exploit Execution & Kernel Observation | Initial Audit Result | Root-Cause Analysis & Engineering Fix |
| :--- | :--- | :--- | :---: | :--- |
| **SUID Binary Escalation** (`/home/ana/vuln_find`, `4755`) | `T1548.001` | Ubuntu 26.04 mounts `/tmp` with `nosuid`, blocking SUID in `/tmp`. Relocating to `/home/ana` (on `/`) bypassed `nosuid` and executed `whoami` as `root`. | `FAIL` *(Caught)* | `ROGUE_SUID_SGID` explicitly scans `/home` alongside `/tmp`, `/var/tmp`, and `/dev/shm`. |
| **Dynamic Linker Hijack** (`/etc/ld.so.preload`) | `T1574.006` | Populating `/etc/ld.so.preload` forced `ld.so` to attempt library injection into every spawned process (`awk`, `stat`, `find`, `sudo`). | `FAIL` *(Caught)* | `LD_SO_PRELOAD` detected non-empty preload file immediately (`289 ms` cached runtime). |
| **Missing Sticky Bit** (`/tmp/vuln_drop`, `0777`) | `CIS 1.1.21` | Unprivileged user `ana` deleted and replaced a `0600 root:root` file inside `/tmp/vuln_drop`. | `PASS` *(False Negative)* | **Mount-Boundary Blind Spot:** `find -P / -xdev` stopped at the `/` mount boundary and skipped `/tmp` because Ubuntu mounts `/tmp` as a separate `tmpfs` filesystem. **Fix:** Enumerate all local block/tmpfs mounts via `findmnt` (`ext4,xfs,btrfs,tmpfs`) instead of scanning `/` alone. |

## 4. Full 18-Check Baseline & Stage 4 Network/Kernel Validation

After integrating Stage 4 (`LISTENING_PORTS`, `FIREWALL_STATUS`, `KERNEL_SYSCTL`, and `AUTO_UPDATES`) and the `findmnt -rn --raw` multi-mount enhancement, full-suite benchmarks were captured on `seclab01` (Ubuntu 26.04.1 LTS):

| Test Scenario | Checks Executed | Result Breakdown | Execution Time | Key Observation |
| :--- | :---: | :---: | :---: | :--- |
| **Full 18-Check Cold-Cache Baseline** | 18 | `PASS: 18 \| WARN: 0 \| FAIL: 0` | `9,900 ms` (`9.900s`) | Full multi-mount traversal (`findmnt`) across `/` and `tmpfs` mounts with zero false positives. |
| **Stage 4 Red-Team Simulation (Warm Cache)** | 18 | `PASS: 14 \| WARN: 2 \| FAIL: 2` | `404 ms` (`0.404s`) | Caught exposed `tcp/4444` listener (`WARN`), disabled `ufw` (`FAIL`), `ip_forward=1` & `ptrace_scope=0` (`FAIL`), and disabled `unattended-upgrades` (`WARN`) with exit code `2`. |
