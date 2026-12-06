#!/usr/bin/env bash
# ==============================================================================
# linux-health-audit.sh
# Audit rapide en lecture seule d'un hôte Linux (Debian, Ubuntu, RHEL/Rocky).
# Ne modifie aucun fichier système et n'installe aucun paquet.
#
# Usage :
#   ./linux-health-audit.sh [-o /tmp/audit-linux.md]
# ==============================================================================
set -u

OUT_FILE=""
while getopts "o:h" opt; do
    case "$opt" in
        o) OUT_FILE="$OPTARG" ;;
        h)
            echo "Usage: $0 [-o chemin_rapport.md]"
            exit 0
            ;;
        *) exit 1 ;;
    esac
done

run_cmd() {
    local title="$1"
    shift
    echo "## ${title}"
    echo '```text'
    "$@" 2>&1 || true
    echo '```'
    echo ""
}

generate_report() {
    echo "# Audit Santé Linux : $(hostname -f 2>/dev/null || hostname)"
    echo ""
    echo "- Date : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "- Noyau : $(uname -r)"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        echo "- OS : ${PRETTY_NAME:-Unknown}"
    fi
    echo "- Uptime : $(uptime -p 2>/dev/null || uptime)"
    echo ""

    run_cmd "1. Mémoire et Charge CPU" bash -c "free -h && echo '---' && uptime"
    run_cmd "2. Systèmes de fichiers et Inodes" bash -c "df -hT && echo '---' && df -ih"
    run_cmd "3. Périphériques blocs et Stockage (LVM / RAID / ZFS)" bash -c "
        lsblk -f
        if command -v lvs >/dev/null 2>&1; then echo '--- LVM ---'; lvs -a 2>/dev/null; fi
        if [ -r /proc/mdstat ]; then echo '--- MDSTAT ---'; cat /proc/mdstat; fi
        if command -v zpool >/dev/null 2>&1; then echo '--- ZFS ---'; zpool status -x 2>/dev/null; fi
    "
    run_cmd "4. Interfaces réseau et Routage" bash -c "ip -br addr && echo '---' && ip route"
    run_cmd "5. Ports TCP/UDP en écoute" bash -c "ss -tulpn"

    run_cmd "6. Pare-feu local" bash -c "
        if command -v ufw >/dev/null 2>&1; then ufw status verbose; fi
        if command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --state && firewall-cmd --list-all; fi
        if command -v nft >/dev/null 2>&1; then nft list ruleset | head -n 60; fi
    "

    run_cmd "7. Configuration SSH (points clés)" bash -c "
        if [ -r /etc/ssh/sshd_config ]; then
            grep -iE '^(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AllowUsers|AllowGroups)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || echo 'Paramètres par défaut ou non lisibles sans root'
        else
            echo '/etc/ssh/sshd_config non lisible'
        fi
    "

    run_cmd "8. Unités systemd en échec & Erreurs récentes" bash -c "
        systemctl --failed --no-pager
        echo '--- Derniers logs priorité err ---'
        journalctl -p 3 -n 25 --no-pager 2>/dev/null || true
    "

    run_cmd "9. Mises à jour disponibles (lecture seule)" bash -c "
        if command -v apt >/dev/null 2>&1; then
            apt list --upgradable 2>/dev/null | head -n 40
        elif command -v dnf >/dev/null 2>&1; then
            dnf check-update -q 2>/dev/null | head -n 40
        fi
    "
}

if [ -n "$OUT_FILE" ]; then
    generate_report > "$OUT_FILE"
    echo "Rapport écrit dans : $OUT_FILE"
else
    generate_report
fi
