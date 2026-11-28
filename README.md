# Linux Security Baseline & Hardening Auditor (`sec-audit-lab`)

A zero-dependency, POSIX/Bash endpoint posture auditing tool for Linux servers (`Ubuntu`, `Debian`, `RHEL`, `Fedora`, `Rocky`, `AlmaLinux`), engineered with defensive shell coding practices, CIS Linux Benchmark mappings, and MITRE ATT&CK detection coverage.

## Key Engineering & Security Features
- **Hardened Self-Defense:** Enforces strict `PATH`, `umask 077`, `set -euo pipefail`, symlink validation on output directories (`0700`), and CSV formula-injection sanitization (`=`, `+`, `-`, `@`).
- **Live Runtime State over Static Configs:** Evaluates effective SSH daemon parameters via `sshd -T` (catching vendor drop-in overrides in `/etc/ssh/sshd_config.d/`) and live kernel controls via `sysctl -n`.
- **Multi-Mount Traversal (`findmnt`):** Enumerates deduplicated local disk and `tmpfs` mounts (`findmnt -rn --raw`) with `find -P -xdev` so separate partitions (such as `/tmp` and `/var`) are never skipped.
- **CI/CD & SIEM Ready:** Emits structured, injection-safe CSV telemetry and deterministic exit codes (`0` = Clean, `1` = Warnings only, `2` = Critical Failures).

## Audit Coverage (18 Controls Across 4 Stages)

| Domain | Check IDs | Standards & ATT&CK Mapping |
| :--- | :--- | :--- |
| **Core & Identity** | `OS_IDENTIFICATION`, `UID_0_ACCOUNTS`, `EMPTY_PASSWORDS`, `PASS_MAX_DAYS` | CIS 5.4, 6.2 / MITRE `T1082`, `T1136` |
| **SSH Hardening** | `PERMIT_ROOT_LOGIN`, `PASSWORD_AUTH`, `PERMIT_EMPTY_PASSWORDS`, `MAX_AUTH_TRIES` | CIS 5.2 / MITRE `T1078`, `T1110` |
| **Filesystem & Env** | `PASSWD_PERMS`, `SHADOW_PERMS`, `ROGUE_SUID_SGID`, `WORLD_WRITABLE_DIRS`, `LD_SO_PRELOAD`, `GLOBAL_PATH_HYGIENE` | CIS 1.1.21, 6.1 / MITRE `T1548.001`, `T1574.006`, `T1574.007` |
| **Network, Kernel & Patching** | `LISTENING_PORTS`, `FIREWALL_STATUS`, `KERNEL_SYSCTL`, `AUTO_UPDATES` | CIS 1.5, 1.9, 2.2, 3.1–3.5 / MITRE `T1049`, `T1055`, `T1562.004`, `T1190` |

## Empirical Benchmarks & Adversarial Validation (`seclab01` — Ubuntu 26.04.1 LTS)
- **Cold-Cache Full Suite (18 Checks):** `9,900 ms` (`9.900s`) — `PASS: 18 | WARN: 0 | FAIL: 0`
- **Warm-Cache Full Suite (18 Checks):** `393 ms` (`0.393s`) — `PASS: 18 | WARN: 0 | FAIL: 0`
- **Adversarial Red-Team Validation:** Verified against simulated privilege-escalation and persistence vectors (rogue `4755` SUID binary in `/home`, `/etc/ld.so.preload` library injection, `0777` world-writable directory on `tmpfs`, exposed `0.0.0.0:4444` listener, disabled `ufw`, weakened `ip_forward`/`ptrace_scope`, and disabled `unattended-upgrades`).

## Quick Start
```bash
git clone https://github.com<your-username>/sec-audit-lab.git
cd sec-audit-lab/src
chmod +x audit_baseline.sh
sudo ./audit_baseline.sh
```

## Repository Structure
- `src/audit_baseline.sh` — Hardened 18-check security baseline auditor
- `docs/METHODOLOGY.md` — Technical specifications, CIS/MITRE mappings, and false-negative mitigations
- `docs/BENCHMARKS.md` — Cold vs. warm execution latency analysis and red-team validation results
- `samples/` — Verified clean and misconfigured CSV telemetry outputs
