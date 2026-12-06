<#
.SYNOPSIS
    Inventaire lecture seule d'un environnement VMware vCenter / ESXi via PowerCLI.
.DESCRIPTION
    Exporte deux fichiers CSV horodatés sans aucune modification :
      - vmware-vms.csv : Name, PowerState, NumCpu, MemoryGB, ProvisionedGB, UsedGB, OS, ToolsStatus, Snapshots, HardwareVersion, Host, Datastore, Portgroups
      - vmware-hosts.csv : Name, Version, Build, ConnectionState, NumCpu, MemoryTotalGB
.EXAMPLE
    .\vmware-inventory.ps1 -VCenter vcenter.corp.local -OutDir .\export
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$VCenter,
    [string]$OutDir = "."
)

$ErrorActionPreference = "Stop"

if (-not (Get-Module -ListAvailable -Name VMware.PowerCLI)) {
    Write-Error "Module VMware.PowerCLI introuvable. Installez-le (Install-Module VMware.PowerCLI) ou utilisez un poste d'admin équipé."
    exit 1
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

Import-Module VMware.PowerCLI -ErrorAction Stop
$stamp = Get-Date -Format "yyyy-MM-dd_HHmmss"

Write-Host "Connexion lecture seule à $VCenter..." -ForegroundColor Cyan
$vi = Connect-VIServer -Server $VCenter -ErrorAction Stop

try {
    $vmCsv = Join-Path $OutDir "vmware-vms_${stamp}.csv"
    $hostCsv = Join-Path $OutDir "vmware-hosts_${stamp}.csv"

    Write-Host "Collecte des hôtes ESXi..."
    Get-VMHost -Server $vi | Select-Object `
        Name,
        Version,
        Build,
        ConnectionState,
        NumCpu,
        @{ Name = "MemoryTotalGB"; Expression = { [math]::Round($_.MemoryTotalGB, 1) } } |
        Export-Csv -Path $hostCsv -NoTypeInformation -Encoding UTF8

    Write-Host "Collecte des VMs (CPU, RAM, disques, Tools, snapshots, réseaux)..."
    $snapsByVm = @{}
    Get-Snapshot -VM (Get-VM -Server $vi) -ErrorAction SilentlyContinue | Group-Object -Property { $_.VM.Id } | ForEach-Object {
        $snapsByVm[$_.Name] = $_.Count
    }

    Get-VM -Server $vi | Select-Object `
        Name,
        PowerState,
        NumCpu,
        @{ Name = "MemoryGB"; Expression = { [math]::Round($_.MemoryGB, 2) } },
        @{ Name = "ProvisionedGB"; Expression = { [math]::Round($_.ProvisionedSpaceGB, 2) } },
        @{ Name = "UsedGB"; Expression = { [math]::Round($_.UsedSpaceGB, 2) } },
        @{ Name = "OS"; Expression = { $_.Guest.OSFullName } },
        @{ Name = "ToolsStatus"; Expression = { $_.ExtensionData.Guest.ToolsStatus } },
        @{ Name = "Snapshots"; Expression = { if ($snapsByVm.ContainsKey($_.Id)) { $snapsByVm[$_.Id] } else { 0 } } },
        @{ Name = "HardwareVersion"; Expression = { $_.HardwareVersion } },
        @{ Name = "Host"; Expression = { $_.VMHost.Name } },
        @{ Name = "Datastore"; Expression = { (Get-Datastore -VM $_ -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ";" } },
        @{ Name = "Portgroups"; Expression = { (Get-NetworkAdapter -VM $_ -ErrorAction SilentlyContinue | Select-Object -ExpandProperty NetworkName) -join ";" } } |
        Export-Csv -Path $vmCsv -NoTypeInformation -Encoding UTF8

    Write-Host "Exports terminés :" -ForegroundColor Green
    Write-Host "  Hôtes : $hostCsv"
    Write-Host "  VMs   : $vmCsv"
} finally {
    Disconnect-VIServer -Server $vi -Confirm:$false -ErrorAction SilentlyContinue
}
