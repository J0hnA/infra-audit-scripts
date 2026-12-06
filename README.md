# infra-toolbox

Scripts autonomes lecture seule (PowerShell, Python stdlib, Bash) pour inventorier et auditer rapidement une infra client sans dépendance externe.

- [`vmware/vmware-inventory.ps1`](vmware/vmware-inventory.ps1) : export CSV vCenter/ESXi (hôtes, VMs, disques, Tools, snapshots, portgroups) via PowerCLI.
- [`network/check_tcp_matrix.py`](network/check_tcp_matrix.py) : test parallèle d'une liste `host:port [label]` (OK / REFUSED / TIMEOUT + latence ms + export CSV) pour valider une matrice de flux.
- [`network/check-mail-tls.ps1`](network/check-mail-tls.ps1) : vérif MX, SPF (comptage lookups /10), DMARC, sélecteurs DKIM, CAA et expiration TLS sous Windows.
- [`network/check_mail_tls.py`](network/check_mail_tls.py) : équivalent Python 3 stdlib multiplateforme (JSON / Markdown).
- [`windows/ad-audit.ps1`](windows/ad-audit.ps1) : santé AD (FSMO, `repadmin`, groupes admin, comptes inactifs, âge `krbtgt`, SPNs, GPOs).
- [`windows/win-pre-mig.ps1`](windows/win-pre-mig.ps1) : capture IP/MAC/routes/DNS, UEFI/BIOS, BitLocker, disques, pilotes VMware/VirtIO et services avant bascule V2V.
- [`windows/site-inventory.ps1`](windows/site-inventory.ps1) : inventaire site avant convergence (réseau, partages SMB, DFS, imprimantes/ports TCP, DNS, DHCP).
- [`linux/linux-diag.sh`](linux/linux-diag.sh) : état OS, ressources, disques/inodes, LVM/RAID/ZFS, `ss -tulpn`, pare-feu, `sshd_config` et unités failed.
- [`proxmox/pve-audit.sh`](proxmox/pve-audit.sh) : version PVE, dépôts, quorum/QDevice, stockages, ZFS, VMs/CTs + Guest Agent, snapshots et jobs backup.

Exemples :

```powershell
.\vmware\vmware-inventory.ps1 -VCenter vcenter.corp.local -OutDir .\export
.\windows\ad-audit.ps1 -OutputDir .\rapports
.\network\check-mail-tls.ps1 -Domain exemple.fr -TlsHosts exemple.fr,mail.exemple.fr
```

```bash
python3 network/check_tcp_matrix.py flux.txt --timeout 2 --csv resultat.csv
sudo bash linux/linux-diag.sh -o /tmp/linux-diag.md
bash proxmox/pve-audit.sh -o /tmp/pve-audit.md
```
