<#
.SYNOPSIS
    Audit rapide en lecture seule d'un domaine Active Directory (sans dépendance externe).
.DESCRIPTION
    Collecte les informations clés d'hygiène et de santé AD :
      - Forêt, domaine, niveaux fonctionnels et âge du compte krbtgt
      - Contrôleurs de domaine et rôles FSMO
      - Résumé de réplication (repadmin /replsummary)
      - Membres des groupes privilégiés (Domain Admins, Enterprise Admins, Schema Admins, Administrators)
      - Comptes utilisateurs actifs inactifs depuis plus de N jours (défaut : 90)
      - Comptes actifs avec PasswordNeverExpires ou mot de passe non requis
      - Comptes utilisateurs avec SPN (exposition Kerberoasting)
      - Résumé des GPOs
    Utilise le module natif RSAT ActiveDirectory si présent, ou bascule sur System.DirectoryServices (.NET).
    Ne modifie strictement rien dans Active Directory.
.EXAMPLE
    .\Invoke-ADQuickAudit.ps1 -InactiveDays 90 -OutputDir .\rapports
#>
[CmdletBinding()]
param(
    [int]$InactiveDays = 90,
    [string]$OutputDir = "."
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}

$timestamp = Get-Date -Format "yyyy-MM-dd_HHmmss"
$hasADModule = $null -ne (Get-Module -ListAvailable -Name ActiveDirectory)

$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$Text = "") { $lines.Add($Text) }

Add-Line "# Rapport d'audit rapide Active Directory"
Add-Line ""
Add-Line "- Date : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line "- Machine d'exécution : $env:COMPUTERNAME"
Add-Line "- Mode collecte : $(if ($hasADModule) { 'Module RSAT ActiveDirectory' } else { 'Fallback .NET System.DirectoryServices' })"
Add-Line ""

$cutoffDate = (Get-Date).AddDays(-$InactiveDays)
$cutoffFileTime = $cutoffDate.ToFileTimeUtc()

if ($hasADModule) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $forest = Get-ADForest
    $domain = Get-ADDomain

    Add-Line "## 1. Contexte Forêt et Domaine"
    Add-Line "- Forêt : $($forest.Name) (Mode : $($forest.ForestMode))"
    Add-Line "- Domaine : $($domain.DNSRoot) / NetBIOS : $($domain.NetBIOSName) (Mode : $($domain.DomainMode))"
    Add-Line "- Schema Master : $($forest.SchemaMaster)"
    Add-Line "- Domain Naming Master : $($forest.DomainNamingMaster)"
    Add-Line "- PDC Emulator : $($domain.PDCEmulator)"
    Add-Line "- RID Master : $($domain.RIDMaster)"
    Add-Line "- Infrastructure Master : $($domain.InfrastructureMaster)"
    Add-Line ""

    Add-Line "## 2. Contrôleurs de Domaine"
    $dcs = Get-ADDomainController -Filter *
    Add-Line "| Nom | Site | IPv4 | OS | Global Catalog |"
    Add-Line "|---|---|---|---|---|"
    foreach ($dc in $dcs) {
        Add-Line "| $($dc.HostName) | $($dc.Site) | $($dc.IPv4Address) | $($dc.OperatingSystem) | $($dc.IsGlobalCatalog) |"
    }
    Add-Line ""

    Add-Line "## 3. Hygiène krbtgt et Groupes Privilégiés"
    $krbtgt = Get-ADUser -Identity "krbtgt" -Properties PasswordLastSet -ErrorAction SilentlyContinue
    if ($krbtgt) {
        $ageDays = if ($krbtgt.PasswordLastSet) { [int]((Get-Date) - $krbtgt.PasswordLastSet).TotalDays } else { -1 }
        Add-Line "- Compte krbtgt : dernier changement mot de passe = $($krbtgt.PasswordLastSet) (âge : $ageDays jours)"
    }
    Add-Line ""
    Add-Line "| Groupe | Nb membres directs | Nb membres récursifs |"
    Add-Line "|---|---|---|"
    foreach ($grpName in @("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")) {
        $grp = Get-ADGroup -Filter "Name -eq '$grpName'" -ErrorAction SilentlyContinue
        if ($grp) {
            $direct = @(Get-ADGroupMember -Identity $grp -ErrorAction SilentlyContinue).Count
            $rec = @(Get-ADGroupMember -Identity $grp -Recursive -ErrorAction SilentlyContinue).Count
            Add-Line "| $grpName | $direct | $rec |"
        }
    }
    Add-Line ""

    Add-Line "## 4. Risques Comptes Utilisateurs"
    $allUsers = Get-ADUser -Filter * -Properties Enabled, LastLogonTimestamp, PasswordNeverExpires, PasswordNotRequired, ServicePrincipalName, AdminCount
    $enabledUsers = $allUsers | Where-Object { $_.Enabled -eq $true }
    $inactiveUsers = $enabledUsers | Where-Object {
        $_.LastLogonTimestamp -and ([DateTime]::FromFileTimeUtc($_.LastLogonTimestamp) -lt $cutoffDate)
    }
    $pwdNeverExp = $enabledUsers | Where-Object { $_.PasswordNeverExpires -eq $true }
    $pwdNotReq = $enabledUsers | Where-Object { $_.PasswordNotRequired -eq $true }
    $spnUsers = $enabledUsers | Where-Object { $_.ServicePrincipalName -and $_.ServicePrincipalName.Count -gt 0 -and $_.SamAccountName -ne "krbtgt" }

    Add-Line "- Total utilisateurs : $($allUsers.Count) (Actifs : $($enabledUsers.Count))"
    Add-Line "- Comptes actifs inactifs > $InactiveDays jours : $($inactiveUsers.Count)"
    Add-Line "- Comptes actifs avec PasswordNeverExpires : $($pwdNeverExp.Count)"
    Add-Line "- Comptes actifs avec PasswordNotRequired : $($pwdNotReq.Count)"
    Add-Line "- Comptes utilisateurs actifs avec SPN (Kerberoasting) : $($spnUsers.Count)"
    Add-Line ""

    if ($spnUsers.Count -gt 0) {
        Add-Line "### Liste des comptes utilisateurs avec SPN"
        foreach ($u in $spnUsers) {
            Add-Line "- $($u.SamAccountName) ($($u.ServicePrincipalName -join ', '))"
        }
        Add-Line ""
    }

    if ($inactiveUsers.Count -gt 0) {
        Add-Line "### Top 25 comptes actifs inactifs (> $InactiveDays jours)"
        foreach ($u in ($inactiveUsers | Select-Object -First 25)) {
            $last = [DateTime]::FromFileTimeUtc($u.LastLogonTimestamp).ToString("yyyy-MM-dd")
            Add-Line "- $($u.SamAccountName) (dernier logon approx : $last)"
        }
        Add-Line ""
    }

    $gpoModule = Get-Module -ListAvailable -Name GroupPolicy
    if ($gpoModule) {
        Import-Module GroupPolicy -ErrorAction SilentlyContinue
        $gpos = @(Get-GPO -All -ErrorAction SilentlyContinue)
        Add-Line "## 5. GPOs"
        Add-Line "- Nombre total de GPOs dans le domaine : $($gpos.Count)"
        Add-Line ""
    }
} else {
    $dom = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    $forest = $dom.Forest

    Add-Line "## 1. Contexte Forêt et Domaine (Mode .NET)"
    Add-Line "- Forêt : $($forest.Name) (Mode : $($forest.ForestMode))"
    Add-Line "- Domaine : $($dom.Name) (Mode : $($dom.DomainMode))"
    Add-Line "- PDC Emulator : $($dom.PdcRoleOwner.Name)"
    Add-Line "- RID Master : $($dom.RidRoleOwner.Name)"
    Add-Line "- Infrastructure Master : $($dom.InfrastructureRoleOwner.Name)"
    Add-Line ""

    Add-Line "## 2. Contrôleurs de Domaine"
    foreach ($dc in $dom.DomainControllers) {
        Add-Line "- $($dc.Name) | Site : $($dc.SiteName) | IP : $($dc.IPAddress)"
    }
    Add-Line ""

    $searcher = New-Object System.DirectoryServices.DirectorySearcher
    $searcher.SearchRoot = [ADSI]"LDAP://$($dom.Name)"
    $searcher.PageSize = 1000
    $searcher.Filter = "(&(objectCategory=person)(objectClass=user))"
    [void]$searcher.PropertiesToLoad.Add("samaccountname")
    [void]$searcher.PropertiesToLoad.Add("useraccountcontrol")
    [void]$searcher.PropertiesToLoad.Add("lastlogontimestamp")
    [void]$searcher.PropertiesToLoad.Add("serviceprincipalname")
    $results = $searcher.FindAll()

    $total = 0; $enabled = 0; $inactive = 0; $neverExp = 0; $spnCount = 0
    foreach ($r in $results) {
        $total++
        $uac = [int]$r.Properties["useraccountcontrol"][0]
        $isDisabled = ($uac -band 2) -ne 0
        if (-not $isDisabled) {
            $enabled++
            if (($uac -band 65536) -ne 0) { $neverExp++ }
            if ($r.Properties["lastlogontimestamp"].Count -gt 0) {
                $ll = [int64]$r.Properties["lastlogontimestamp"][0]
                if ($ll -gt 0 -and $ll -lt $cutoffFileTime) { $inactive++ }
            }
            $sam = $r.Properties["samaccountname"][0]
            if ($r.Properties["serviceprincipalname"].Count -gt 0 -and $sam -ne "krbtgt") { $spnCount++ }
        }
    }

    Add-Line "## 3. Synthèse Comptes Utilisateurs (Mode .NET)"
    Add-Line "- Total utilisateurs : $total (Actifs : $enabled)"
    Add-Line "- Actifs inactifs > $InactiveDays jours : $inactive"
    Add-Line "- Actifs PasswordNeverExpires : $neverExp"
    Add-Line "- Actifs avec SPN (hors krbtgt) : $spnCount"
    Add-Line ""
}

Add-Line "## 6. État de réplication AD (repadmin /replsummary)"
if (Get-Command repadmin.exe -ErrorAction SilentlyContinue) {
    $rep = (& repadmin.exe /replsummary 2>&1) -join "`n"
    Add-Line '```text'
    Add-Line $rep
    Add-Line '```'
} else {
    Add-Line "- `repadmin.exe` non disponible sur cette machine."
}

$outFile = Join-Path $OutputDir "AD-QuickAudit_${timestamp}.md"
[System.IO.File]::WriteAllText($outFile, ($lines -join "`n"), (New-Object System.Text.UTF8Encoding $false))
Write-Host "Audit AD terminé (lecture seule). Rapport écrit dans : $outFile" -ForegroundColor Green
