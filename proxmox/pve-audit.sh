#!/usr/bin/env bash
# ==============================================================================
# proxmox-cluster-audit.sh
# Audit en lecture seule d'un nœud ou cluster Proxmox VE avant intervention,
# mise à jour majeure ou reprise d'exploitation.
#
# Usage :
#   ./proxmox-cluster-audit.sh [-o /tmp/audit-proxmox.md]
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

if ! command -v pveversion >/dev/null 2>&1; then
    echo "ERREUR : pveversion introuvable. Ce script doit être exécuté sur un hôte Proxmox VE." >&2
    exit 1
fi

run_section() {
    local title="$1"
    shift
    echo "## ${title}"
    echo '```text'
    "$@" 2>&1 || true
    echo '```'
    echo ""
}

generate_report() {
    echo "# Audit Proxmox VE : $(hostname -f 2>/dev/null || hostname)"
    echo ""
    echo "- Date : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo ""

    run_section "1. Version Proxmox VE & Noyau" pveversion -v
    run_section "2. Dépôts APT actifs" bash -c "grep -rnE '^deb|^Types:' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null"
    run_section "3. État Cluster & Quorum (pvecm / Corosync)" bash -c "
        pvecm status 2>&1 || echo 'Hôte autonome (hors cluster).'
        if [ -f /etc/corosync/corosync.conf ]; then
            echo '--- corosync.conf (extrait quorum/qdevice) ---'
            grep -E 'ring|link|expected_votes|two_node|qdevice|host:' /etc/corosync/corosync.conf || true
        fi
    "
    run_section "4. Stockages déclarés (pvesm status)" pvesm status
    run_section "5. Santé ZFS (si présent)" bash -c "
        if command -v zpool >/dev/null 2>&1 && [ -n \"\$(zpool list -H 2>/dev/null)\" ]; then
            zpool status -v
        else
            echo 'Aucun pool ZFS détecté.'
        fi
    "
    run_section "6. Inventaire VMs QEMU (qm list) et Guest Agent" bash -c "
        qm list
        echo '--- Vérification QEMU Guest Agent par VM ---'
        for vmid in \$(qm list 2>/dev/null | awk 'NR>1 {print \$1}'); do
            agent=\$(qm config \"\$vmid\" 2>/dev/null | grep -E '^agent:' || echo 'agent: non configuré')
            echo \"VM \$vmid : \$agent\"
        done
    "
    run_section "7. Inventaire Conteneurs LXC (pct list)" pct list
    run_section "8. Snapshots existants à surveiller" bash -c "
        for vmid in \$(qm list 2>/dev/null | awk 'NR>1 {print \$1}'); do
            snaps=\$(qm listsnapshot \"\$vmid\" 2>/dev/null | grep -v 'current' || true)
            if [ -n \"\$snaps\" ]; then
                echo \"=== VM \$vmid ===\"
                echo \"\$snaps\"
            fi
        done
    "
    run_section "9. Planifications de sauvegarde (/etc/pve/jobs.cfg)" bash -c "
        if [ -f /etc/pve/jobs.cfg ]; then
            cat /etc/pve/jobs.cfg
        elif [ -f /etc/pve/vzdump.cron ]; then
            cat /etc/pve/vzdump.cron
        else
            echo 'Aucun fichier de planification backup trouvé.'
        fi
    "
}

if [ -n "$OUT_FILE" ]; then
    generate_report > "$OUT_FILE"
    echo "Rapport Proxmox écrit dans : $OUT_FILE"
else
    generate_report
fi
