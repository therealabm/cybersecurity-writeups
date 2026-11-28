#!/bin/bash
# ============================================================
# ABJSEC Linux Privilege Escalation Enumeration
# ============================================================
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}╔════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║  ABJSEC Linux PrivEsc Enumeration     ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════╝${NC}"
echo ""
echo "[*] Hostname: $(hostname)"
echo "[*] Kernel: $(uname -a)"
echo "[*] User: $(whoami) (uid=$(id -u))"
echo "[*] Groups: $(groups)"
echo ""

# ─── 1. Kernel Exploit Suggester ───
echo -e "${YELLOW}[*] 1. Kernel Vulnerability Detection${NC}"
echo ""

# Check kernel version
KERNEL=$(uname -r)
echo "[*] Kernel: $KERNEL"

# Common vulnerable kernels
case "$KERNEL" in
    2.6.*)      echo -e "${GREEN}  [+] CVE-2016-5195 (DirtyCow) possible${NC}" ;;
    3.*|4.*)    
        if [[ "$(echo "$KERNEL" | cut -d. -f2)" -lt 8 ]]; then
            echo -e "${GREEN}  [+] CVE-2016-5195 (DirtyCow) possible${NC}"
        fi
        if [[ "$(echo "$KERNEL" | cut -d. -f2)" -lt 18 ]]; then
            echo -e "${GREEN}  [+] CVE-2017-1000112 (aio) possible${NC}"
        fi
        ;;
    5.*)
        if [[ "$(echo "$KERNEL" | cut -d. -f2)" -lt 8 ]]; then
            echo -e "${GREEN}  [+] CVE-2022-0847 (DirtyPipe) possible${NC}"
        fi
        ;;
esac

# ─── 2. SUID/SGID Enumeration ───
echo ""
echo -e "${YELLOW}[*] 2. SUID/SGID Binaries${NC}"
echo ""

# Find all SUID binaries
SUID_FILES=$(find / -perm -4000 -type f 2>/dev/null)
if [ -n "$SUID_FILES" ]; then
    echo "$SUID_FILES" | while read -r file; do
        # Check for known vulnerable SUID binaries
        basename=$(basename "$file")
        case "$basename" in
            pkexec)
                echo -e "${GREEN}  [+] $file (CVE-2021-4034 PwnKit)${NC}"
                ;;
            sudo|passwd|su|mount|umount)
                echo -e "${YELLOW}  [!] $file (standard SUID)${NC}"
                ;;
            *) echo "  [*] $file" ;;
        esac
    done
fi

# ─── 3. Sudo Misconfiguration ───
echo ""
echo -e "${YELLOW}[*] 3. Sudo Privileges${NC}"
echo ""

sudo -l 2>/dev/null | grep -E "\(ALL\)" | while read -r line; do
    if echo "$line" | grep -q "NOPASSWD"; then
        echo -e "${GREEN}  [+] NOPASSWD privilege:${NC} $line"
    else
        echo -e "${YELLOW}  [!] Sudo entry:${NC} $line"
    fi
done

if command -v sudo 2>/dev/null && sudo -V 2>/dev/null | grep -q "1.8."; then
    echo -e "${GREEN}  [+] CVE-2021-3156 (Baron Samedit) possible${NC}"
fi

# ─── 4. World-Writable Files ───
echo ""
echo -e "${YELLOW}[*] 4. World-Writable Sensitive Files${NC}"
echo ""

# Check sensitive files
for f in /etc/passwd /etc/shadow /etc/sudoers /etc/crontab /etc/ssh/sshd_config; do
    if [ -f "$f" ] && [ -w "$f" ]; then
        echo -e "${GREEN}  [+] World-writable: $f${NC}"
    fi
done

# ─── 5. Cron Jobs ───
echo ""
echo -e "${YELLOW}[*] 5. Cron Jobs${NC}"
echo ""

for dir in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly; do
    if [ -d "$dir" ]; then
        ls -la "$dir" 2>/dev/null | grep -v "^total" | while read -r line; do
            echo "  $dir: $line"
        done
    fi
done

# Check for writable cron scripts
find /etc/cron* -type f -writable 2>/dev/null | while read -r f; do
    echo -e "${GREEN}  [+] Writable cron job: $f${NC}"
done

# ─── 6. Path Hijacking ───
echo ""
echo -e "${YELLOW}[*] 6. PATH Hijacking${NC}"
echo ""

# Check if current dir is in PATH
echo "$PATH" | tr ':' '\n' | while read -r p; do
    if [ "$p" = "." ] || [ "$p" = "" ]; then
        echo -e "${GREEN}  [+] Current directory in PATH: '$p'${NC}"
    fi
    if [ -w "$p" ]; then
        echo -e "${GREEN}  [+] Writable PATH directory: $p${NC}"
    fi
done

# ─── 7. Capabilities ───
echo ""
echo -e "${YELLOW}[*] 7. Linux Capabilities${NC}"
echo ""

getcap -r / 2>/dev/null | while read -r line; do
    if echo "$line" | grep -q "cap_setuid\|cap_sys_admin\|cap_dac_override"; then
        echo -e "${GREEN}  [+} $line${NC}"
    else
        echo "  [*] $line"
    fi
done

# ─── 8. Docker/LXC Escape ───
echo ""
echo -e "${YELLOW}[*] 8. Container Detection${NC}"
echo ""

if [ -f /.dockerenv ]; then
    echo -e "${GREEN}  [+] Docker container detected${NC}"
    # Check for docker socket
    if [ -w /var/run/docker.sock ]; then
        echo -e "${GREEN}  [+] Docker socket writable — escape possible!${NC}"
    fi
fi

if grep -q "lxc\|container" /proc/1/cgroup 2>/dev/null; then
    echo -e "${GREEN}  [+] LXC container detected${NC}"
fi

# ─── 9. Interesting Files ───
echo ""
echo -e "${YELLOW}[*] 9. Interesting Files${NC}"
echo ""

# SSH keys
find /home /root /opt /etc -name "id_rsa" -o -name "id_dsa" -o -name "*.pem" 2>/dev/null | head -5 | while read -r f; do
    echo -e "${GREEN}  [+] SSH key: $f${NC}"
done

# Database credentials
find /var/www /opt /home -name "*.env" -o -name "config.php" -o -name "wp-config.php" 2>/dev/null | head -5 | while read -r f; do
    echo "  [*] Config file: $f"
    grep -i "password\|pwd\|secret\|key" "$f" 2>/dev/null | head -3
done

# ─── 10. Summary ───
echo ""
echo -e "${GREEN}[+] PrivEsc enum completed${NC}"
echo "[*] Check above results for privilege escalation vectors"