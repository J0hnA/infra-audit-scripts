<#
.SYNOPSIS
    Capture en lecture seule l'état complet d'un serveur Windows avant migration V2V (VMware vers Proxmox / Hyper-V).
.DESCRIPTION
    Enregistre la configuration réseau (IP, masque, passerelle, DNS, MAC, routes statiques),
    le mode de boot (BIOS/UEFI), l'état BitLocker, les disques/volumes, les pilotes VMware/VirtIO,
    les partages SMB et les administrateurs locaux afin de sécuriser la bascule et la réattribution d'IP fixe.
.EXAMPLE
    .\Get-WindowsPreMigrationSnapshot.ps1 -OutputDir C:\Temp\pre-migration
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "."
)

$ErrorActionPreference = "Continue"

$stamp = Get-Date -Format "yyyy-MM-dd_HHmmss"
$hostDir = Join-Path $OutputDir ("{0}_{1}" -f $env:COMPUTERNAME, $stamp)
New-Item -ItemType Directory -Force -Path $hostDir | Out-Null

$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$Text = "") { $lines.Add($Text) }

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$fwType = try {
    $pe = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control" -Name PEFirmwareType -ErrorAction SilentlyContinue).PEFirmwareType
    if ($pe -eq 2) { "UEFI" } elseif ($pe -eq 1) { "BIOS (Legacy)" } else { "Inconnu" }
} catch { "Inconnu" }

Add-Line "# Snapshot pré-migration Windows : $($env:COMPUTERNAME)"
Add-Line ""
Add-Line "- Date capture : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line "- OS : $($os.Caption) ($($os.Version), Build $($os.BuildNumber))"
Add-Line "- Architecture / Modèle : $($os.OSArchitecture) | $($cs.Manufacturer) / $($cs.Model)"
Add-Line "- Domaine / Workgroup : $($cs.Domain)"
Add-Line "- Firmware détecté : $fwType"
Add-Line ""

Add-Line "## 1. Interfaces réseau (IP, Masque, Passerelle, DNS, MAC)"
$netConfigs = Get-NetIPConfiguration -Detailed -ErrorAction SilentlyContinue
if ($netConfigs) {
    $netText = ($netConfigs | Format-List | Out-String)
    [System.IO.File]::WriteAllText((Join-Path $hostDir "01-net-ipconfig.txt"), $netText, (New-Object System.Text.UTF8Encoding $false))
    foreach ($nc in $netConfigs) {
        $mac = ($nc.NetAdapter.MacAddress)
        $ips = ($nc.IPv4Address | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ", "
        $gw = ($nc.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ", "
        $dns = ($nc.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses -join ", " }) -join ", "
        Add-Line ("- **{0}** ({1}) | MAC : ``{2}`` | IP : ``{3}`` | GW : ``{4}`` | DNS : ``{5}``" -f $nc.InterfaceAlias, $nc.NetAdapter.InterfaceDescription, $mac, $ips, $gw, $dns)
    }
} else {
    $ipconfigAll = (& ipconfig.exe /all 2>&1) -join "`n"
    [System.IO.File]::WriteAllText((Join-Path $hostDir "01-ipconfig-all.txt"), $ipconfigAll, (New-Object System.Text.UTF8Encoding $false))
    Add-Line "- Détail exporté dans `01-ipconfig-all.txt`."
}
Add-Line ""

Add-Line "## 2. Routes persistantes & table de routage"
$routePrint = (& route.exe print 2>&1) -join "`n"
[System.IO.File]::WriteAllText((Join-Path $hostDir "02-routes.txt"), $routePrint, (New-Object System.Text.UTF8Encoding $false))
Add-Line "- Exporté dans `02-routes.txt`."
Add-Line ""

Add-Line "## 3. Disques, partitions et volumes"
$disks = Get-Disk -ErrorAction SilentlyContinue
$vols = Get-Volume -ErrorAction SilentlyContinue
if ($disks) {
    foreach ($d in $disks) {
        Add-Line "- Disque $($d.Number) : $($d.FriendlyName) | Bus : $($d.BusType) | PartitionStyle : $($d.PartitionStyle) | Taille : $([math]::Round($d.Size/1GB, 1)) Go"
    }
}
if ($vols) {
    foreach ($v in ($vols | Where-Object { $_.DriveLetter })) {
        Add-Line "- Volume $($v.DriveLetter): ($($v.FileSystemLabel)) | FS : $($v.FileSystem) | Taille : $([math]::Round($v.Size/1GB, 1)) Go | Libre : $([math]::Round($v.SizeRemaining/1GB, 1)) Go"
    }
}
Add-Line ""

Add-Line "## 4. État BitLocker"
if (Get-Command manage-bde.exe -ErrorAction SilentlyContinue) {
    $bde = (& manage-bde.exe -status 2>&1) -join "`n"
    [System.IO.File]::WriteAllText((Join-Path $hostDir "04-bitlocker.txt"), $bde, (New-Object System.Text.UTF8Encoding $false))
    Add-Line "- Export BitLocker enregistré dans `04-bitlocker.txt` (vérifier qu'aucun volume n'est chiffré avant bascule)."
} else {
    Add-Line "- `manage-bde.exe` non présent."
}
Add-Line ""

Add-Line "## 5. Pilotes VMware et VirtIO détectés"
$drivers = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -match 'vmx|vmci|vmmemctl|pvscsi|lsi_sas|vio|virtio|qemufwcfg|balloon'
}
if ($drivers) {
    foreach ($drv in $drivers) {
        Add-Line "- $($drv.Name) ($($drv.DisplayName)) | State : $($drv.State) | StartMode : $($drv.StartMode)"
    }
} else {
    Add-Line "- Aucun pilote spécifique VMware ou VirtIO détecté via Win32_SystemDriver."
}
Add-Line ""

Add-Line "## 6. Partages SMB et Services Automatiques"
$shares = Get-SmbShare -ErrorAction SilentlyContinue
if ($shares) {
    $sharesText = ($shares | Select-Object Name, Path, Description | Format-Table -AutoSize | Out-String)
    [System.IO.File]::WriteAllText((Join-Path $hostDir "06-smb-shares.txt"), $sharesText, (New-Object System.Text.UTF8Encoding $false))
    Add-Line "- $($shares.Count) partages SMB exportés dans `06-smb-shares.txt`."
}
$servicesText = (Get-Service | Where-Object { $_.StartType -eq 'Automatic' } | Select-Object Name, DisplayName, Status | Format-Table -AutoSize | Out-String)
[System.IO.File]::WriteAllText((Join-Path $hostDir "06-services-auto.txt"), $servicesText, (New-Object System.Text.UTF8Encoding $false))
Add-Line "- Services automatiques exportés dans `06-services-auto.txt`."
Add-Line ""

Add-Line "## 7. Administrateurs locaux"
$admins = (& net.exe localgroup Administrators 2>&1)
if ($LASTEXITCODE -ne 0) { $admins = (& net.exe localgroup Administrateurs 2>&1) }
[System.IO.File]::WriteAllText((Join-Path $hostDir "07-local-admins.txt"), ($admins -join "`n"), (New-Object System.Text.UTF8Encoding $false))
Add-Line "- Liste exportée dans `07-local-admins.txt`."

$summaryPath = Join-Path $hostDir "SUMMARY.md"
[System.IO.File]::WriteAllText($summaryPath, ($lines -join "`n"), (New-Object System.Text.UTF8Encoding $false))
Write-Host "Snapshot pré-migration terminé : $hostDir" -ForegroundColor Green
