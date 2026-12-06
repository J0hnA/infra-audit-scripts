<#
.SYNOPSIS
    Vérifie en lecture seule la posture DNS e-mail (MX, SPF, DMARC, DKIM, CAA) et les certificats TLS d'un domaine.
.DESCRIPTION
    Utilise uniquement Resolve-DnsName (natif Windows) et .NET SslStream (aucun module tiers requis).
    Contrôle notamment :
      - Enregistrements MX
      - Enregistrement SPF unique et comptage des lookups DNS (limite RFC : 10)
      - Enregistrement _dmarc et politique active (none / quarantine / reject)
      - Sélecteurs DKIM courants (ou personnalisés via -DkimSelectors)
      - Enregistrements CAA
      - Date d'expiration du certificat TLS pour chaque hôte indiqué dans -TlsHosts
.EXAMPLE
    .\Check-DomainEmailSecurity.ps1 -Domain "exemple.fr" -TlsHosts "exemple.fr","mail.exemple.fr"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Domain,
    [string[]]$DkimSelectors = @("selector1", "selector2", "default", "google", "mail", "dkim", "k1"),
    [string[]]$TlsHosts = @(),
    [string]$DnsServer = "1.1.1.1"
)

$ErrorActionPreference = "Stop"

function Get-TxtStrings([string]$QueryName) {
    try {
        $res = Resolve-DnsName -Name $QueryName -Type TXT -Server $DnsServer -ErrorAction Stop
        return @($res | Where-Object { $_.Type -eq 'TXT' } | ForEach-Object { ($_.Strings -join '') })
    } catch {
        return @()
    }
}

Write-Host "=== Audit DNS E-mail & TLS : $Domain (DNS : $DnsServer) ===" -ForegroundColor Cyan

# 1. MX
Write-Host "`n[MX]" -ForegroundColor Yellow
try {
    $mx = Resolve-DnsName -Name $Domain -Type MX -Server $DnsServer -ErrorAction Stop | Where-Object { $_.Type -eq 'MX' } | Sort-Object Preference
    if ($mx) {
        foreach ($m in $mx) { Write-Host "  Pref $($m.Preference) : $($m.NameExchange)" }
    } else {
        Write-Host "  Aucun enregistrement MX trouvé." -ForegroundColor Red
    }
} catch {
    Write-Host "  Erreur ou absence de MX : $($_.Exception.Message)" -ForegroundColor Red
}

# 2. SPF
Write-Host "`n[SPF]" -ForegroundColor Yellow
$txts = Get-TxtStrings -QueryName $Domain
$spfs = @($txts | Where-Object { $_ -match '^v=spf1(\s|$)' })
if ($spfs.Count -eq 0) {
    Write-Host "  CRITIQUE : Aucun enregistrement SPF trouvé." -ForegroundColor Red
} elseif ($spfs.Count -gt 1) {
    Write-Host "  CRITIQUE : Plusieurs enregistrements SPF détectés ($($spfs.Count)), ce qui invalide SPF !" -ForegroundColor Red
    $spfs | ForEach-Object { Write-Host "    $_" }
} else {
    $spf = $spfs[0]
    Write-Host "  SPF : $spf"
    $lookupMatches = [regex]::Matches($spf, '(?i)(?:^|\s)(?:\+|\-|\~|\?)?(?:include:|a(?::|\/|\s|$)|mx(?::|\/|\s|$)|ptr(?::|\s|$)|exists:|redirect=)')
    $lookupCount = $lookupMatches.Count
    $color = if ($lookupCount -gt 10) { "Red" } elseif ($lookupCount -ge 8) { "Yellow" } else { "Green" }
    Write-Host "  Lookups directs détectés : $lookupCount / 10 (hors includes récursifs)" -ForegroundColor $color
    if ($spf -match '\+all') {
        Write-Host "  CRITIQUE : +all autorise n'importe quel serveur à usurper le domaine !" -ForegroundColor Red
    } elseif ($spf -match '\~all') {
        Write-Host "  INFO : ~all (SoftFail) actif ; envisager -all une fois tous les expéditeurs validés." -ForegroundColor Yellow
    } elseif ($spf -match '\-all') {
        Write-Host "  OK : -all (HardFail) actif." -ForegroundColor Green
    }
}

# 3. DMARC
Write-Host "`n[DMARC]" -ForegroundColor Yellow
$dmarcTxts = Get-TxtStrings -QueryName "_dmarc.$Domain"
$dmarcs = @($dmarcTxts | Where-Object { $_ -match '^v=DMARC1' })
if ($dmarcs.Count -eq 0) {
    Write-Host "  ALERTE : Aucun enregistrement _dmarc.$Domain trouvé." -ForegroundColor Red
} else {
    foreach ($d in $dmarcs) {
        Write-Host "  DMARC : $d"
        if ($d -match 'p=reject') {
            Write-Host "  OK : Politique p=reject active." -ForegroundColor Green
        } elseif ($d -match 'p=quarantine') {
            Write-Host "  BON : Politique p=quarantine active." -ForegroundColor Green
        } elseif ($d -match 'p=none') {
            Write-Host "  ATTENTION : Politique p=none (observation uniquement, pas de blocage)." -ForegroundColor Yellow
        }
    }
}

# 4. DKIM (sélecteurs testés)
Write-Host "`n[DKIM - sélecteurs testés]" -ForegroundColor Yellow
$dkimFound = $false
foreach ($sel in $DkimSelectors) {
    $q = "${sel}._domainkey.${Domain}"
    try {
        $rec = Resolve-DnsName -Name $q -Type ANY -Server $DnsServer -ErrorAction Stop
        $cname = $rec | Where-Object { $_.Type -eq 'CNAME' } | Select-Object -First 1
        $txt = $rec | Where-Object { $_.Type -eq 'TXT' } | Select-Object -First 1
        if ($cname) {
            Write-Host "  TROUVE ($sel) : CNAME -> $($cname.NameHost)" -ForegroundColor Green
            $dkimFound = $true
        } elseif ($txt) {
            Write-Host "  TROUVE ($sel) : TXT présent" -ForegroundColor Green
            $dkimFound = $true
        }
    } catch {
        # Sélecteur absent
    }
}
if (-not $dkimFound) {
    Write-Host "  Aucun des sélecteurs standards testés ($($DkimSelectors -join ', ')) n'a répondu." -ForegroundColor Yellow
}

# 5. CAA
Write-Host "`n[CAA]" -ForegroundColor Yellow
try {
    $caa = Resolve-DnsName -Name $Domain -Type CAA -Server $DnsServer -ErrorAction Stop | Where-Object { $_.Type -eq 'CAA' }
    if ($caa) {
        $caa | ForEach-Object { Write-Host "  CAA trouvé sur $Domain" }
    } else {
        Write-Host "  Aucun enregistrement CAA (n'importe quelle autorité peut émettre un certificat)." -ForegroundColor Yellow
    }
} catch {
    Write-Host "  Aucun enregistrement CAA trouvé." -ForegroundColor Yellow
}

# 6. TLS
if ($TlsHosts.Count -gt 0) {
    Write-Host "`n[Certificats TLS (Port 443)]" -ForegroundColor Yellow
    foreach ($h in $TlsHosts) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.Connect($h, 443)
            $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
            $ssl.AuthenticateAsClient($h)
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
            $daysLeft = [int]($cert.NotAfter - (Get-Date)).TotalDays
            $cColor = if ($daysLeft -lt 15) { "Red" } elseif ($daysLeft -lt 30) { "Yellow" } else { "Green" }
            Write-Host "  $h : Expiration $($cert.NotAfter.ToString('yyyy-MM-dd')) ($daysLeft jours restants) | Issuer : $($cert.Issuer)" -ForegroundColor $cColor
            $ssl.Dispose()
            $tcp.Dispose()
        } catch {
            Write-Host "  $h : Erreur connexion TLS : $($_.Exception.Message)" -ForegroundColor Red
        }
    }
}
