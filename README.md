# Linux Security Baseline & Hardening Auditor (`sec-audit-lab`)

[![DOI](https://zenodo.org/badge/github/1475885812.svg)](https://doi.org/10.5281/zenodo.25427930)

A zero-dependency, POSIX/Bash endpoint posture auditing tool for Linux servers (`Ubuntu`, `Debian`, `RHEL`, `Fedora`, `Rocky`, `AlmaLinux`), engineered with defensive shell coding practices, CIS Linux Benchmark mappings, and MITRE ATT&CK detection coverage.

`sec-audit-lab` is **Layer 1** of the neuro-symbolic defense stack (alongside `net-db-sentinel` and `runtime-watchdog`).

---

## System Architecture

```mermaid
flowchart TD
    A["Linux Target Host<br/>(Ubuntu / Debian / RHEL / Fedora)"] --> B["audit_baseline.sh<br/>Hardened Root-Only Execution<br/>(set -euo pipefail, umask 077, PATH)"]
    B --> C["Stage 1 & 2: Core, Identity & SSH<br/>(sshd -T Effective Runtime Check)"]
    B --> D["Stage 3: Filesystem & Env Hygiene<br/>(findmnt Multi-Mount SUID/SGID & LD_PRELOAD)"]
    B --> E["Stage 4: Network, Kernel & Patching<br/>(ufw/nftables, sysctl -n, unattended-upgrades)"]
    C --> F["RFC-4180 Formula-Safe CSV<br/>(0600 Root-Only Output + Exit Codes 0/1/2)"]
    D --> F
    E --> F
    F --> G["Token-Compressed Posture Summary<br/>Local Ollama SLM Triage Ready"]
```

---

## Verification & Live Telemetry Screenshots

### 1. Live Two-VM Baseline Audit (`seclab01` — `192.168.56.20`)
![Live Host Baseline Audit](docs/images/live_seclab01_audit.png)

### 2. Clean Hardened Baseline vs. Red-Team Misconfigured Host (`PASS` vs. `FAIL`)
![Clean vs Misconfigured Baseline](docs/images/baseline_comparison.png)

---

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
git clone https://github.comarnabhembrom/sec-audit-lab.git
cd sec-audit-lab/src
chmod +x audit_baseline.sh
sudo ./audit_baseline.sh
```

## Repository Structure
- `src/audit_baseline.sh` — Hardened 18-check security baseline auditor
- `docs/METHODOLOGY.md` — Technical specifications, CIS/MITRE mappings, and false-negative mitigations
- `docs/BENCHMARKS.md` — Cold vs. warm execution latency analysis and red-team validation results
- `docs/images/` — Live two-VM verification screenshots
- `samples/` — Verified clean and misconfigured CSV telemetry outputs

---

## Author & Attribution

* **Author:** Arnab Hembrom
* **Project:** Neuro-Symbolic Autonomous Cyber Defense & Purple-Team Research Stack (Layer 1: Host & Endpoint Posture Auditor)
* **License:** Released under the [MIT License](LICENSE).

---

## Ethical Use & Disclaimer
This software is engineered strictly for authorized defensive auditing, academic research, and isolated laboratory testing. Operators must ensure explicit written authorization before executing posture audits on any host.
