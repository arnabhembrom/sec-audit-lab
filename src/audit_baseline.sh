#!/usr/bin/env bash
# ==============================================================================
# Script Name : audit_baseline.sh
# Description : Read-only Linux Security Baseline Auditor (CIS-aligned).
#               Stage 1: Core Execution Engine, Safe Parsing & CSV Reporting
#               Stage 2: Identity, Password Policy & OpenSSH Daemon Hardening
# Security    : - Strict execution mode (set -euo pipefail) + safe IFS
#               - Restrictive umask (077) so all generated logs are 0600/0700
#               - Hardcoded root-only PATH to prevent binary hijacking under sudo
#               - Deferred temp directory creation (only after EUID 0 check)
#               - Path-asserted rm -rf inside signal-safe EXIT/INT/TERM trap
#               - Safe awk parsing on /etc/os-release (never executes 'source')
#               - Symlink-resistance validation on /var/log/sec_audit_reports
#               - RFC-4180 CSV escaping + spreadsheet formula injection defense
# Usage       : sudo ./audit_baseline.sh
# ==============================================================================

# -e: abort on unhandled non-zero exit | -u: error on unset vars | -o pipefail: catch pipe errors
set -euo pipefail

# Prevent word-splitting bugs on spaces in filenames or command outputs
IFS=$'\n\t'

# Ensure all newly created directories (0700) and report files (0600) are root-accessible only
umask 077

# Enforce a minimal, trusted system PATH and deterministic C locale for predictable parsing
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export LC_ALL=C

# ------------------------------------------------------------------------------
# Immutable Global Constants & Runtime State
# ------------------------------------------------------------------------------
readonly START_TIME_NS=$(date +%s%N)
readonly TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
readonly HOSTNAME_STR=$(hostname -s 2>/dev/null || hostname)
readonly REPORT_DIR="/var/log/sec_audit_reports"
readonly CSV_FILE="${REPORT_DIR}/audit_${HOSTNAME_STR}_${TIMESTAMP}.csv"

# Initialized lazily inside init_environment() ONLY after root privilege check passes
TMP_DIR=""

# Global audit counters
PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

# Enable ANSI color codes only when stdout is an interactive terminal (prevents ANSI garbage in logs)
if [[ -t 1 ]]; then
    readonly RED='\033[0;31m'
    readonly GREEN='\033[0;32m'
    readonly YELLOW='\033[1;33m'
    readonly CYAN='\033[0;36m'
    readonly NC='\033[0m'
else
    readonly RED='' GREEN='' YELLOW='' CYAN='' NC=''
fi

# ------------------------------------------------------------------------------
# Function: cleanup
# Purpose : Safely removes the temporary directory on normal exit or signal abort.
# Security: Verifies TMP_DIR matches '/tmp/sec_audit.*' before invoking rm -rf.
# ------------------------------------------------------------------------------
cleanup() {
    local exit_code=$?
    if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" && "$TMP_DIR" == /tmp/sec_audit.* ]]; then
        rm -rf -- "$TMP_DIR"
    fi
    if [[ $exit_code -eq 130 ]]; then
        echo -e "\n${YELLOW}[!] Audit interrupted by user (SIGINT). Temp files cleaned.${NC}" >&2
    fi
}
trap cleanup EXIT INT TERM

# ------------------------------------------------------------------------------
# Function: check_privileges
# Purpose : Verifies effective UID is 0 (root) before touching system files or /tmp.
# ------------------------------------------------------------------------------
check_privileges() {
    if [[ "$EUID" -ne 0 ]]; then
        echo -e "${RED}[ERROR] Root privileges required. Run with: sudo $0${NC}" >&2
        exit 1
    fi
}

# ------------------------------------------------------------------------------
# Function: init_environment
# Purpose : Creates the root-owned temp workspace and symlink-checked log folder,
#           then initializes the CSV report header.
# Security: Rejects symlinks on REPORT_DIR to prevent root arbitrary-file clobber.
# ------------------------------------------------------------------------------
init_environment() {
    # Create secure temp workspace only after root privileges are confirmed
    TMP_DIR=$(mktemp -d /tmp/sec_audit.XXXXXX)

    # Guard against symlink attacks on the log directory path
    if [[ -L "$REPORT_DIR" ]]; then
        echo -e "${RED}[ERROR] Security violation: $REPORT_DIR is a symlink.${NC}" >&2
        exit 1
    fi

    mkdir -p -- "$REPORT_DIR"
    chmod 700 -- "$REPORT_DIR"
    printf 'Timestamp,Hostname,OS,Category,Check_ID,Status,Details\n' > "$CSV_FILE"
}

# ------------------------------------------------------------------------------
# Function: detect_os
# Purpose : Safely extracts PRETTY_NAME and ID from /etc/os-release WITHOUT
#           calling 'source' (prevents arbitrary code execution if tampered).
# ------------------------------------------------------------------------------
detect_os() {
    OS_NAME="Unknown Linux"
    OS_ID="unknown"

    if [[ -r /etc/os-release ]]; then
        local parsed_name parsed_id
        parsed_name=$(awk -F= '$1=="PRETTY_NAME" {gsub(/^["'\'']|["'\'']$/, "", $2); print $2; exit}' /etc/os-release)
        parsed_id=$(awk -F= '$1=="ID" {gsub(/^["'\'']|["'\'']$/, "", $2); print $2; exit}' /etc/os-release)

        if [[ -n "$parsed_name" ]]; then
            OS_NAME="$parsed_name"
        fi
        if [[ -n "$parsed_id" ]]; then
            OS_ID="$parsed_id"
        fi
    fi
}

# ------------------------------------------------------------------------------
# Function: sanitize_csv_field
# Purpose : Neutralizes CSV formula injection (=, +, -, @) and flattens newlines.
# Args    : $1 - Raw unescaped string
# ------------------------------------------------------------------------------
sanitize_csv_field() {
    local input="$1"
    # Replace newlines and carriage returns with spaces so CSV rows stay single-line
    input="${input//$'\n'/ }"
    input="${input//$'\r'/ }"
    # Escape internal double quotes per RFC 4180
    input="${input//\"/\"\"}"
    # Prefix spreadsheet formula triggers with a leading single quote
    if [[ "$input" =~ ^[=+\-@] ]]; then
        input="'${input}"
    fi
    printf '%s' "$input"
}

# ------------------------------------------------------------------------------
# Function: log_result
# Purpose : Writes a sanitized audit record to the CSV report and stdout.
# Args    : $1=Category, $2=Check_ID, $3=Status (PASS|WARN|FAIL), $4=Details
# ------------------------------------------------------------------------------
log_result() {
    local category="$1"
    local check_id="$2"
    local status="$3"
    local details="$4"

    local safe_host safe_os safe_cat safe_id safe_details
    safe_host=$(sanitize_csv_field "$HOSTNAME_STR")
    safe_os=$(sanitize_csv_field "$OS_ID")
    safe_cat=$(sanitize_csv_field "$category")
    safe_id=$(sanitize_csv_field "$check_id")
    safe_details=$(sanitize_csv_field "$details")

    printf '%s,"%s","%s","%s","%s","%s","%s"\n' \
        "$(date -Iseconds)" "$safe_host" "$safe_os" "$safe_cat" "$safe_id" "$status" "$safe_details" >> "$CSV_FILE"

    case "$status" in
        PASS)
            PASS_COUNT=$((PASS_COUNT + 1))
            echo -e "[${GREEN}PASS${NC}] [$category] $check_id: $details"
            ;;
        WARN)
            WARN_COUNT=$((WARN_COUNT + 1))
            echo -e "[${YELLOW}WARN${NC}] [$category] $check_id: $details"
            ;;
        FAIL)
            FAIL_COUNT=$((FAIL_COUNT + 1))
            echo -e "[${RED}FAIL${NC}] [$category] $check_id: $details"
            ;;
        *)
            echo -e "${RED}[ERROR] Invalid audit status '$status' for $check_id${NC}" >&2
            exit 1
            ;;
    esac
}

# ------------------------------------------------------------------------------
# Function: audit_identity_and_ssh
# Purpose : Stage 2 checks for UID 0 accounts, empty password hashes, password
#           expiration policy, and effective OpenSSH daemon parameters.
# ------------------------------------------------------------------------------
audit_identity_and_ssh() {
    # Check 1: Verify only 'root' is assigned UID 0 in /etc/passwd
    local uid0_users
    uid0_users=$(awk -F: '($3 == 0) {print $1}' /etc/passwd | paste -sd' ' -)
    if [[ "$uid0_users" == "root" ]]; then
        log_result "IDENTITY" "UID_0_ACCOUNTS" "PASS" "Only root has UID 0"
    else
        log_result "IDENTITY" "UID_0_ACCOUNTS" "FAIL" "Unexpected UID 0 accounts detected: ${uid0_users:-none}"
    fi

    # Check 2: Verify no account in /etc/shadow has an empty password field
    local empty_pw
    empty_pw=$(awk -F: '($2 ~ /^[[:space:]]*$/) {print $1}' /etc/shadow | paste -sd' ' -)
    if [[ -z "$empty_pw" ]]; then
        log_result "IDENTITY" "EMPTY_PASSWORDS" "PASS" "No accounts with empty password fields"
    else
        log_result "IDENTITY" "EMPTY_PASSWORDS" "FAIL" "Accounts with empty passwords: $empty_pw"
    fi

    # Check 3: Validate PASS_MAX_DAYS is an integer <= 90 in /etc/login.defs
    local max_days
    max_days=$(awk '/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+/ {print $2; exit}' /etc/login.defs || true)
    if [[ "$max_days" =~ ^[0-9]+$ ]] && [[ "$max_days" -le 90 ]]; then
        log_result "PASSWORD" "PASS_MAX_DAYS" "PASS" "PASS_MAX_DAYS is $max_days (<= 90 days)"
    else
        log_result "PASSWORD" "PASS_MAX_DAYS" "WARN" "PASS_MAX_DAYS is '${max_days:-unset}' (CIS recommends <= 90)"
    fi

    # Check 4: Audit runtime SSH configuration via 'sshd -T'
    if command -v sshd >/dev/null 2>&1; then
        local sshd_dump
        if ! sshd_dump=$(sshd -T 2>/dev/null); then
            log_result "SSH" "SSHD_CONFIG_SYNTAX" "FAIL" "sshd -T failed; check /etc/ssh/sshd_config for syntax errors"
            return
        fi

        local root_login pw_auth empty_ssh max_tries
        root_login=$(awk '/^permitrootlogin / {print $2; exit}' <<< "$sshd_dump")
        pw_auth=$(awk '/^passwordauthentication / {print $2; exit}' <<< "$sshd_dump")
        empty_ssh=$(awk '/^permitemptypasswords / {print $2; exit}' <<< "$sshd_dump")
        max_tries=$(awk '/^maxauthtries / {print $2; exit}' <<< "$sshd_dump")

        if [[ "$root_login" == "no" || "$root_login" == "prohibit-password" ]]; then
            log_result "SSH" "PERMIT_ROOT_LOGIN" "PASS" "PermitRootLogin is '$root_login'"
        else
            log_result "SSH" "PERMIT_ROOT_LOGIN" "FAIL" "PermitRootLogin is '${root_login:-unset}' (must be no or prohibit-password)"
        fi

        if [[ "$pw_auth" == "no" ]]; then
            log_result "SSH" "PASSWORD_AUTH" "PASS" "PasswordAuthentication is disabled ('no')"
        else
            log_result "SSH" "PASSWORD_AUTH" "WARN" "PasswordAuthentication is '${pw_auth:-unset}' (key-based auth recommended)"
        fi

        if [[ "$empty_ssh" == "no" ]]; then
            log_result "SSH" "PERMIT_EMPTY_PASSWORDS" "PASS" "PermitEmptyPasswords is 'no'"
        else
            log_result "SSH" "PERMIT_EMPTY_PASSWORDS" "FAIL" "PermitEmptyPasswords is '${empty_ssh:-unset}'"
        fi

        if [[ "$max_tries" =~ ^[0-9]+$ ]] && [[ "$max_tries" -le 4 ]]; then
            log_result "SSH" "MAX_AUTH_TRIES" "PASS" "MaxAuthTries is $max_tries (<= 4)"
        else
            log_result "SSH" "MAX_AUTH_TRIES" "WARN" "MaxAuthTries is '${max_tries:-unset}' (CIS recommends <= 4)"
        fi
    else
        log_result "SSH" "SSHD_BINARY" "WARN" "sshd binary not installed on system"
    fi
}

# ------------------------------------------------------------------------------
# Function: audit_filesystem_and_env
# Purpose : Stage 3 checks for critical identity file permissions, rogue
#           SUID/SGID binaries, world-writable directories missing the sticky
#           bit (+t), dynamic linker preload tampering, and PATH hijacking.
# Security: - Uses '-P' (no symlink dereference) and '-xdev' on find.
#           - Enumerates deduplicated local mounts via 'findmnt -rn --raw'.
#           - Explicitly rejects symlinks on /etc/ld.so.preload.
#           - Detects both '.' and trailing/empty '::' entries in global PATH.
#           - Bounds output length to prevent log-flooding DoS.
# ------------------------------------------------------------------------------
audit_filesystem_and_env() {
    # Check 1: Critical identity file permissions (/etc/passwd == 644, /etc/shadow <= 640)
    local passwd_mode shadow_mode shadow_owner
    passwd_mode=$(stat -c '%a' /etc/passwd 2>/dev/null || echo "missing")
    shadow_mode=$(stat -c '%a' /etc/shadow 2>/dev/null || echo "missing")
    shadow_owner=$(stat -c '%U:%G' /etc/shadow 2>/dev/null || echo "missing")

    if [[ "$passwd_mode" == "644" ]]; then
        log_result "FILESYSTEM" "PASSWD_PERMS" "PASS" "/etc/passwd permissions are 644"
    else
        log_result "FILESYSTEM" "PASSWD_PERMS" "FAIL" "/etc/passwd permissions are $passwd_mode (expected 644)"
    fi

    if [[ "$shadow_mode" =~ ^(0|600|640)$ ]] && [[ "$shadow_owner" =~ ^root:(root|shadow)$ ]]; then
        log_result "FILESYSTEM" "SHADOW_PERMS" "PASS" "/etc/shadow permissions are $shadow_mode ($shadow_owner)"
    else
        log_result "FILESYSTEM" "SHADOW_PERMS" "FAIL" "/etc/shadow permissions/owner insecure: $shadow_mode ($shadow_owner)"
    fi

    # Check 2: Rogue SUID/SGID binaries across high-risk user-writable mount points
    local rogue_suid target_dir
    rogue_suid=""
    for target_dir in /tmp /var/tmp /dev/shm /home; do
        if [[ -d "$target_dir" ]]; then
            local found_bins
            found_bins=$(find -P "$target_dir" -xdev -type f -perm /6000 2>/dev/null | head -n 10 | paste -sd';' - || true)
            if [[ -n "$found_bins" ]]; then
                rogue_suid="${rogue_suid:+$rogue_suid; }$found_bins"
            fi
        fi
    done

    if [[ -z "$rogue_suid" ]]; then
        log_result "FILESYSTEM" "ROGUE_SUID_SGID" "PASS" "No SUID/SGID binaries found in /tmp, /var/tmp, /dev/shm, or /home"
    else
        log_result "FILESYSTEM" "ROGUE_SUID_SGID" "FAIL" "Rogue SUID/SGID binaries detected: $rogue_suid"
    fi

    # Check 3: World-writable directories missing the sticky bit (+t / 1000)
    # Enumerates deduplicated local non-virtual mounts via 'findmnt -rn --raw'
    # (FSTYPE first so spaces in mount TARGET paths are preserved cleanly).
    local unsafe_ww_dirs mnt_list mnt_point
    unsafe_ww_dirs=""
    mnt_list=$(findmnt -rn --raw -o FSTYPE,TARGET 2>/dev/null | awk '
        $1 !~ "^(proc|sysfs|devtmpfs|devpts|cgroup.*|securityfs|pstore|bpf|tracefs|debugfs|hugetlbfs|mqueue|fusectl|configfs|squashfs|nsfs|overlay|autofs)$" {
            tgt = $0
            sub(/^[^ ]+ /, "", tgt)
            if (tgt !~ "^/(dev|proc|sys|run|snap)(/|$)" && !seen[tgt]++) {
                print tgt
            }
        }
    ' || true)
    [[ -z "$mnt_list" ]] && mnt_list="/"

    while IFS= read -r mnt_point; do
        [[ -z "$mnt_point" || ! -d "$mnt_point" ]] && continue
        local found_dirs
        found_dirs=$(find -P "$mnt_point" -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null | head -n 10 | paste -sd';' - || true)
        if [[ -n "$found_dirs" ]]; then
            unsafe_ww_dirs="${unsafe_ww_dirs:+$unsafe_ww_dirs; }$found_dirs"
        fi
    done <<< "$mnt_list"

    if [[ -z "$unsafe_ww_dirs" ]]; then
        log_result "FILESYSTEM" "WORLD_WRITABLE_DIRS" "PASS" "All world-writable directories across local mounts have the sticky bit (+t) set"
    else
        log_result "FILESYSTEM" "WORLD_WRITABLE_DIRS" "FAIL" "World-writable directories missing sticky bit: $unsafe_ww_dirs"
    fi

    # Check 4: Dynamic linker preload hijack check (/etc/ld.so.preload)
    if [[ -L /etc/ld.so.preload ]]; then
        log_result "ENVIRONMENT" "LD_SO_PRELOAD" "FAIL" "/etc/ld.so.preload is a symlink (potential tampering)"
    elif [[ ! -s /etc/ld.so.preload ]]; then
        log_result "ENVIRONMENT" "LD_SO_PRELOAD" "PASS" "/etc/ld.so.preload is absent or empty"
    else
        local preload_entries
        preload_entries=$(head -c 256 /etc/ld.so.preload | tr '\n' ' ')
        log_result "ENVIRONMENT" "LD_SO_PRELOAD" "FAIL" "/etc/ld.so.preload is populated: $preload_entries"
    fi

    # Check 5: Global PATH hygiene (flags '.' or empty '::' / trailing ':' segments)
    local dot_in_path
    dot_in_path=$(awk -F: '
        /^[[:space:]]*(export[[:space:]]+)?PATH=/ {
            val = $0
            sub(/^[[:space:]]*(export[[:space:]]+)?PATH=/, "", val)
            gsub(/^["\x27]|["\x27]$/, "", val)
            if (val ~ /(^|:)\.?(:|$)/) {
                print FILENAME ":" FNR
            }
        }
    ' /etc/profile /etc/bash.bashrc /etc/environment /etc/profile.d/*.sh 2>/dev/null | head -n 5 | paste -sd';' - || true)

    if [[ -z "$dot_in_path" ]]; then
        log_result "ENVIRONMENT" "GLOBAL_PATH_HYGIENE" "PASS" "No relative '.' or empty '::' entries found in global PATH configs"
    else
        log_result "ENVIRONMENT" "GLOBAL_PATH_HYGIENE" "WARN" "Unsafe relative/empty PATH segment in: $dot_in_path"
    fi
}

# ------------------------------------------------------------------------------
# Function: audit_network_and_kernel
# Purpose : Stage 4 checks for exposed listening network sockets, active host
#           firewall protection, hardened kernel sysctl parameters, and
#           unattended security patch automation.
# Security: - Uses numeric socket flags ('ss -tuln') to avoid slow DNS lookups.
#           - Verifies active packet-dropping rules for ufw, firewalld, or nftables.
#           - Audits ASLR, SYN cookies, IP forwarding, ICMP redirects (all + default),
#             and Yama ptrace_scope via 'sysctl -n' without altering kernel state.
#           - Bounds output length to prevent CSV log-flooding DoS.
# ------------------------------------------------------------------------------
audit_network_and_kernel() {
    # Check 1: Listening TCP/UDP sockets bound to wildcard interfaces (0.0.0.0 / :: / *)
    # Flags any externally bound services other than SSH (22) and DHCP client (68).
    local exposed_ports
    exposed_ports=$(ss -tuln 2>/dev/null | awk '
        NR > 1 && ($1 == "tcp" || $1 == "udp") {
            local_addr = $5
            if (local_addr ~ /^(0\.0\.0\.0|\*|\[::\]|::):/) {
                port = local_addr
                sub(/^.*:/, "", port)
                if (port != "22" && port != "68" && !seen[$1 ":" port]++) {
                    print $1 "/" port
                }
            }
        }
    ' | head -n 10 | paste -sd';' - || true)

    if [[ -z "$exposed_ports" ]]; then
        log_result "NETWORK" "LISTENING_PORTS" "PASS" "No unexpected TCP/UDP ports exposed on wildcard interfaces (0.0.0.0 / ::)"
    else
        log_result "NETWORK" "LISTENING_PORTS" "WARN" "Non-SSH ports listening on all interfaces: $exposed_ports"
    fi

    # Check 2: Active host firewall verification (ufw, firewalld, or nftables)
    # Ensures an active packet filter with drop/reject enforcement is running.
    local fw_state="inactive"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "^Status:[[:space:]]*active"; then
        fw_state="active (ufw)"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -qi "^running"; then
        fw_state="active (firewalld)"
    elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -Eq 'policy (drop|reject)|[[:space:]](drop|reject)([[:space:]]|$)'; then
        fw_state="active (nftables)"
    fi

    if [[ "$fw_state" != "inactive" ]]; then
        log_result "NETWORK" "FIREWALL_STATUS" "PASS" "Host firewall is $fw_state"
    else
        log_result "NETWORK" "FIREWALL_STATUS" "FAIL" "No active host firewall detected (ufw/firewalld/nftables inactive)"
    fi

    # Check 3: Critical kernel security parameters (CIS Section 3 & Memory Protection)
    # Audits ASLR, TCP SYN cookies, IP forwarding, ICMP redirects (all + default),
    # and Yama ptrace_scope (blocks unprivileged process memory injection).
    local aslr syncookies ip_fwd redir_all redir_def ptrace weak_sysctl
    aslr=$(sysctl -n kernel.randomize_va_space 2>/dev/null || echo "missing")
    syncookies=$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo "missing")
    ip_fwd=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo "missing")
    redir_all=$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null || echo "missing")
    redir_def=$(sysctl -n net.ipv4.conf.default.accept_redirects 2>/dev/null || echo "missing")
    ptrace=$(sysctl -n kernel.yama.ptrace_scope 2>/dev/null || echo "missing")

    weak_sysctl=""
    [[ "$aslr" != "2" ]] && weak_sysctl="${weak_sysctl:+$weak_sysctl; }randomize_va_space=$aslr(want 2)"
    [[ "$syncookies" != "1" ]] && weak_sysctl="${weak_sysctl:+$weak_sysctl; }tcp_syncookies=$syncookies(want 1)"
    [[ "$ip_fwd" != "0" ]] && weak_sysctl="${weak_sysctl:+$weak_sysctl; }ip_forward=$ip_fwd(want 0)"
    [[ "$redir_all" != "0" || "$redir_def" != "0" ]] && weak_sysctl="${weak_sysctl:+$weak_sysctl; }accept_redirects=$redir_all/$redir_def(want 0/0)"
    [[ "$ptrace" =~ ^[0-9]+$ && "$ptrace" -lt 1 ]] && weak_sysctl="${weak_sysctl:+$weak_sysctl; }ptrace_scope=$ptrace(want >=1)"

    if [[ -z "$weak_sysctl" ]]; then
        log_result "KERNEL" "KERNEL_SYSCTL" "PASS" "Kernel parameters hardened (ASLR=2, syncookies=1, ip_forward=0, redirects=0/0, ptrace_scope=$ptrace)"
    else
        log_result "KERNEL" "KERNEL_SYSCTL" "FAIL" "Weak kernel sysctl parameters: $weak_sysctl"
    fi

    # Check 4: Unattended security updates (Debian/Ubuntu unattended-upgrades or RHEL dnf-automatic)
    # Verifies both package-list refresh and automatic security upgrade flags are enabled.
    local auto_patch="disabled"
    if [[ -r /etc/apt/apt.conf.d/20auto-upgrades ]] \
        && grep -qE '^[[:space:]]*APT::Periodic::Update-Package-Lists[[:space:]]+"1";' /etc/apt/apt.conf.d/20auto-upgrades \
        && grep -qE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1";' /etc/apt/apt.conf.d/20auto-upgrades; then
        auto_patch="enabled (unattended-upgrades)"
    elif command -v systemctl >/dev/null 2>&1 && systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
        auto_patch="enabled (dnf-automatic)"
    fi

    if [[ "$auto_patch" != "disabled" ]]; then
        log_result "PATCHING" "AUTO_UPDATES" "PASS" "Automatic security updates are $auto_patch"
    else
        log_result "PATCHING" "AUTO_UPDATES" "WARN" "Unattended security updates are not enabled"
    fi
}

# ------------------------------------------------------------------------------
# Function: print_summary
# Purpose : Displays aggregate PASS/WARN/FAIL counts, total runtime, and log path.
# ------------------------------------------------------------------------------
print_summary() {
    local end_time_ns elapsed_ms elapsed_sec
    end_time_ns=$(date +%s%N)
    elapsed_ms=$(( (end_time_ns - START_TIME_NS) / 1000000 ))
    elapsed_sec=$(awk "BEGIN {printf \"%.3f\", $elapsed_ms / 1000}")

    echo "=================================================================="
    echo -e "${CYAN}AUDIT SUMMARY | Host: $HOSTNAME_STR | OS: $OS_NAME${NC}"
    echo -e "Results  : ${GREEN}PASS: $PASS_COUNT${NC} | ${YELLOW}WARN: $WARN_COUNT${NC} | ${RED}FAIL: $FAIL_COUNT${NC}"
    echo "Duration : ${elapsed_sec}s (${elapsed_ms} ms)"
    echo "CSV Log  : $CSV_FILE"
    echo "=================================================================="
}

# ------------------------------------------------------------------------------
# Function: main
# Purpose : Entrypoint orchestrating privilege checks, setup, audits, and summary.
# ------------------------------------------------------------------------------
main() {
    check_privileges
    init_environment
    detect_os

    echo "=================================================================="
    echo -e "${CYAN}Starting Linux Security Baseline Audit on $HOSTNAME_STR ($OS_NAME)${NC}"
    echo "Author   : Arnab Hembrom (@arnabhembrom)"
    echo "=================================================================="

    log_result "CORE" "OS_IDENTIFICATION" "PASS" "Detected OS: $OS_NAME ($OS_ID)"
    audit_identity_and_ssh
    audit_filesystem_and_env
    audit_network_and_kernel
    print_summary
}

main "$@"; [[ $FAIL_COUNT -gt 0 ]] && exit 2 || exit 0
