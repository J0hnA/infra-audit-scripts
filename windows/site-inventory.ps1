<#
.SYNOPSIS
    Inventorie en lecture seule un serveur Windows de site avant convergence, migration ou déménagement IT/OT.
.DESCRIPTION
    Collecte sans aucune modification et sans module tiers obligatoire :
      - Identité OS, domaine et interfaces réseau (IP, masque, passerelle, DNS, MAC)
      - Partages SMB et chemins locaux
      - Espaces de noms / dossiers DFS (si module DFSN présent)
      - Imprimantes et ports TCP/IP d'impression (si service spooler / cmdlets PrintManagement présents)
      - Zones et redirecteurs DNS (si serveur DNS Windows)
      - Étendues DHCP IPv4 (si serveur DHCP Windows)
    Produit un rapport Markdown horodaté prêt à intégrer au dossier de préparation Tufin / migration.
.EXAMPLE
    .\Get-SiteConvergenceInventory.ps1 -OutputDir .\inventaires
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "."
)

$ErrorActionPreference = "Continue"

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}

$stamp = Get-Date -Format "yyyy-MM-dd_HHmmss"
$outFile = Join-Path $OutputDir ("SiteInventory_{0}_{1}.md" -f $env:COMPUTERNAME, $stamp)

$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$Text = "") { $lines.Add($Text) }

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem

Add-Line ("# Inventaire pré-convergence site : {0}" -f $env:COMPUTERNAME)
Add-Line ""
Add-Line ("- Date : {0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Add-Line ("- OS : {0} ({1})" -f $os.Caption, $os.Version)
Add-Line ("- Domaine / Workgroup : {0}" -f $cs.Domain)
Add-Line ""

Add-Line "## 1. Interfaces réseau"
$nets = Get-NetIPConfiguration -Detailed -ErrorAction SilentlyContinue
if ($nets) {
    foreach ($n in $nets) {
        $ips = ($n.IPv4Address | ForEach-Object { "{0}/{1}" -f $_.IPAddress, $_.PrefixLength }) -join ", "
        $gw = ($n.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ", "
        $dns = ($n.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses -join ", " }) -join ", "
        Add-Line ("- **{0}** | MAC : ``{1}`` | IP : ``{2}`` | GW : ``{3}`` | DNS : ``{4}``" -f $n.InterfaceAlias, $n.NetAdapter.MacAddress, $ips, $gw, $dns)
    }
} else {
    Add-Line "- Cmdlets NetTCPIP indisponibles."
}
Add-Line ""

Add-Line "## 2. Partages SMB locaux"
$shares = Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|[A-Z])\$$' }
if ($shares) {
    Add-Line "| Partage | Chemin local | Description |"
    Add-Line "|---|---|---|"
    foreach ($s in $shares) {
        Add-Line ("| {0} | {1} | {2} |" -f $s.Name, $s.Path, $s.Description)
    }
} else {
    Add-Line "- Aucun partage utilisateur SMB détecté (ou rôle absent)."
}
Add-Line ""

Add-Line "## 3. Espaces de noms DFS (si rôle DFSN présent)"
if (Get-Command Get-DfsnRoot -ErrorAction SilentlyContinue) {
    $roots = Get-DfsnRoot -ErrorAction SilentlyContinue
    if ($roots) {
        foreach ($r in $roots) {
            Add-Line ("- Racine DFS : ``{0}`` (Type : {1}, État : {2})" -f $r.Path, $r.Type, $r.State)
        }
    } else {
        Add-Line "- Aucune racine DFS trouvée depuis cet hôte."
    }
} else {
    Add-Line "- Module DFSN non présent sur cet hôte."
}
Add-Line ""

Add-Line "## 4. Imprimantes et Ports TCP/IP"
if (Get-Command Get-Printer -ErrorAction SilentlyContinue) {
    $printers = Get-Printer -ErrorAction SilentlyContinue
    if ($printers) {
        Add-Line "| Imprimante | Port | Pilote | Partagée |"
        Add-Line "|---|---|---|---|"
        foreach ($p in $printers) {
            Add-Line ("| {0} | {1} | {2} | {3} |" -f $p.Name, $p.PortName, $p.DriverName, $p.Shared)
        }
    } else {
        Add-Line "- Aucune imprimante configurée."
    }
    $ports = Get-PrinterPort -ErrorAction SilentlyContinue | Where-Object { $_.PrinterHostAddress }
    if ($ports) {
        Add-Line ""
        Add-Line "### Ports TCP/IP d'impression"
        foreach ($pt in $ports) {
            Add-Line ("- {0} -> ``{1}`` (Port {2})" -f $pt.Name, $pt.PrinterHostAddress, $pt.PortNumber)
        }
    }
} else {
    Add-Line "- Module PrintManagement non présent."
}
Add-Line ""

Add-Line "## 5. Rôle DNS Server (si présent)"
if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
    $zones = Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsAutoCreated }
    foreach ($z in $zones) {
        Add-Line ("- Zone : ``{0}`` (Type : {1})" -f $z.ZoneName, $z.ZoneType)
    }
    $fwd = Get-DnsServerForwarder -ErrorAction SilentlyContinue
    if ($fwd -and $fwd.IPAddress) {
        Add-Line ("- Redirecteurs DNS : {0}" -f ($fwd.IPAddress -join ", "))
    }
} else {
    Add-Line "- Rôle DNS Server non présent sur cet hôte."
}
Add-Line ""

Add-Line "## 6. Rôle DHCP Server IPv4 (si présent)"
if (Get-Command Get-DhcpServerv4Scope -ErrorAction SilentlyContinue) {
    $scopes = Get-DhcpServerv4Scope -ErrorAction SilentlyContinue
    if ($scopes) {
        Add-Line "| Scope ID | Nom | Plage | Masque | État |"
        Add-Line "|---|---|---|---|---|"
        foreach ($sc in $scopes) {
            Add-Line ("| {0} | {1} | {2} - {3} | {4} | {5} |" -f $sc.ScopeId, $sc.Name, $sc.StartRange, $sc.EndRange, $sc.SubnetMask, $sc.State)
        }
    } else {
        Add-Line "- Aucune étendue DHCPv4 active."
    }
} else {
    Add-Line "- Rôle DHCP Server non présent sur cet hôte."
}

[System.IO.File]::WriteAllText($outFile, ($lines -join "`n"), (New-Object System.Text.UTF8Encoding $false))
Write-Host "Inventaire pré-convergence écrit dans : $outFile" -ForegroundColor Green
