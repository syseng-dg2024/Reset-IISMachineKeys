## This script was written in part by AI. Please verify and test before running in production. ##

# Rotate EXPLICIT machineKeys only (auto-generated and missing keys are left alone).
# Windows PowerShell 5.1+. Run elevated.
# Steps: 1) run with $DryRun = $true  2) read the log  3) set $DryRun = $false and $RestartIIS = $true and run again.

# ================= SETTINGS =================
$DryRun       = $true
$ExcludePaths = @()          # e.g. @('C:\inetpub\wwwroot\portal') to skip an app already rotated
# Web farm: paste the SAME keys on every server (leave $null on a single server to generate new ones)
$validationKey = $null       # 128 hex chars
$decryptionKey = $null       # 64 hex chars
# ================= ADVANCED =================
$SearchRoots      = @('C:\inetpub\wwwroot')   # IIS site paths are added automatically
$BackupRoot       = 'C:\Temp'
$IncludeDotNetCfg = $true    # machine.config and root web.config
$IncludeAppHost   = $true    # applicationHost.config
$RestartIIS       = $false
$ForceAlgorithms  = $false

$ErrorActionPreference = 'Stop'
$ts         = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupBase = Join-Path $BackupRoot 'MachineKeyBackups'
$backupDir  = Join-Path $backupBase "backup-$ts"
$logFile    = Join-Path $backupDir 'rotation.log'
$keyFile    = Join-Path $backupDir 'NEW-KEYS.txt'
$manifest   = Join-Path $backupDir 'manifest.csv'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
icacls $backupBase /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
Import-Module WebAdministration -ErrorAction SilentlyContinue

function Write-Log($msg) {
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Write-Host $line; Add-Content -Path $logFile -Value $line
}
function New-HexKey([int]$bytes) {
    $b = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b); $rng.Dispose()
    -join ($b | ForEach-Object { $_.ToString('X2') })
}
function Load-Xml([string]$path) {
    $d = New-Object System.Xml.XmlDocument
    $d.PreserveWhitespace = $true
    $d.Load($path); return $d
}
function Select-ExplicitNodes($x) {
    $all = @($x.SelectNodes('//*[local-name()="machineKey"]'))
    @($all | Where-Object {
        $v = $_.GetAttribute('validationKey')
        $v -and $v -notlike 'AutoGenerate*'
    })
}
function Test-NodeSupported($n) { -not ($n.GetAttribute('decryption') -match '^(DES|3DES)$') }
function Get-BackupPath($path) {
    if ($path -match '^\\\\') { $rel = 'UNC\' + $path.TrimStart('\') }
    else { $rel = $path -replace '^([A-Za-z]):', '$1' }
    Join-Path $backupDir $rel
}
function Test-Excluded([string]$p) {
    foreach ($e in $ExcludePaths) {
        if (-not $e) { continue }
        $e = $e.TrimEnd('\')
        if ($p -eq $e -or $p.StartsWith($e + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $false
}

Write-Log "Mode: $(if ($DryRun) {'DRY RUN'} else {'REAL RUN'})"

# 1. Roots
$roots = @() + $SearchRoots
try {
    $roots += @(Get-Website | ForEach-Object { $_.PhysicalPath })
    $roots += @(Get-WebApplication | ForEach-Object { $_.PhysicalPath })
    $roots += @(Get-WebVirtualDirectory | ForEach-Object { $_.PhysicalPath })
} catch { Write-Log "IIS site lookup failed: $($_.Exception.Message)" }
$roots = @($roots | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } |
    Sort-Object -Unique | Where-Object { -not (Test-Excluded $_) })

# 2. Files
$files = @{}
foreach ($root in $roots) {
    if (-not (Test-Path -LiteralPath $root)) { Write-Log "Missing root, skipped: $root"; continue }
    Get-ChildItem -LiteralPath $root -Filter *.config -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { -not (Test-Excluded $_.FullName) -and $_.FullName -notlike "$backupBase*" } |
        ForEach-Object { $files[$_.FullName] = $true }
}
if ($IncludeDotNetCfg) {
    foreach ($v in 'v2.0.50727','v4.0.30319') { foreach ($d in 'Framework','Framework64') { foreach ($n in 'machine.config','web.config') {
        $m = Join-Path $env:WINDIR "Microsoft.NET\$d\$v\Config\$n"
        if (Test-Path -LiteralPath $m) { $files[$m] = $true } } } }
}
$appHost = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
if ($IncludeAppHost -and (Test-Path -LiteralPath $appHost)) { $files[$appHost] = $true }

# 3. configSource references
foreach ($p in @($files.Keys)) {
    try { $x = Load-Xml $p } catch { continue }
    foreach ($n in @($x.SelectNodes('//*[@configSource]'))) {
        $cs = [Environment]::ExpandEnvironmentVariables($n.GetAttribute('configSource'))
        $full = if ([IO.Path]::IsPathRooted($cs)) { $cs } else { Join-Path (Split-Path $p) $cs }
        if (Test-Path -LiteralPath $full) {
            $rp = (Resolve-Path -LiteralPath $full).ProviderPath
            if (-not (Test-Excluded $rp)) { $files[$rp] = $true }
        }
    }
}
Write-Log "Scanning $($files.Count) config file(s)."

# 4. Classify
$targets = @()
foreach ($p in @($files.Keys)) {
    try { $x = Load-Xml $p } catch { Write-Log "Not XML, skipped: $p"; continue }
    $all = @($x.SelectNodes('//*[local-name()="machineKey"]'))
    if ($all.Count -eq 0) { continue }
    $exp = @(Select-ExplicitNodes $x)
    $auto = $all.Count - $exp.Count
    if ($auto -gt 0) { Write-Log "AUTO-GENERATED left alone ($auto node(s)): $p" }
    $sup = @($exp | Where-Object { Test-NodeSupported $_ })
    if ($sup.Count -ne $exp.Count) { Write-Log "WARNING: DES/3DES nodes skipped, review manually: $p" }
    if ($sup.Count -gt 0) {
        $targets += [pscustomobject]@{ Path = $p; Count = $sup.Count }
        Write-Log "EXPLICIT, WILL ROTATE ($($sup.Count) node(s)): $p"
    }
}
if ($targets.Count -eq 0) { Write-Log 'No explicit machineKeys found. Nothing to change.' }

# 5. Back up and verify
$rows = @()
foreach ($t in $targets) {
    $dest = Get-BackupPath $t.Path
    New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
    Copy-Item -LiteralPath $t.Path -Destination $dest -Force
    $h1 = (Get-FileHash -LiteralPath $t.Path -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
    if ($h1 -ne $h2) { throw "Backup hash mismatch for $($t.Path). Nothing was changed." }
    try { [void](Load-Xml $dest) } catch { throw "Backup of $($t.Path) is not valid XML. Nothing was changed." }
    $rows += [pscustomobject]@{ Source = $t.Path; Backup = $dest; SHA256 = $h1 }
    Write-Log "Backed up and verified: $($t.Path)"
}
if ($rows.Count -gt 0) { $rows | Export-Csv -Path $manifest -NoTypeInformation }
Write-Log "Backups are in: $backupDir"

# 6. Keys
if (-not $validationKey) { $validationKey = New-HexKey 64 }
if (-not $decryptionKey) { $decryptionKey = New-HexKey 32 }
if ($validationKey -notmatch '^[0-9A-Fa-f]{128}$' -or $decryptionKey -notmatch '^[0-9A-Fa-f]{64}$') {
    throw 'validationKey must be 128 hex chars and decryptionKey 64 hex chars.'
}

# 7. Apply
if (-not $DryRun -and $targets.Count -gt 0) {
    foreach ($r in $rows) {
        if ((Get-FileHash -LiteralPath $r.Source -Algorithm SHA256).Hash -ne $r.SHA256) {
            throw "File changed since backup: $($r.Source). Nothing was changed. Run again."
        }
    }
    Set-Content -Path $keyFile -Value @('Move to your vault, then delete this file.', "validationKey=$validationKey", "decryptionKey=$decryptionKey")
    Write-Log 'Keys saved to NEW-KEYS.txt in the locked backup folder. Move them to your vault and delete it.'
    try {
        foreach ($t in $targets) {
            $x = Load-Xml $t.Path
            foreach ($n in @(Select-ExplicitNodes $x)) {
                if (-not (Test-NodeSupported $n)) { continue }
                $n.SetAttribute('validationKey', $validationKey)
                $n.SetAttribute('decryptionKey', $decryptionKey)
                if ($ForceAlgorithms) { $n.SetAttribute('validation','HMACSHA256'); $n.SetAttribute('decryption','AES') }
            }
            $x.Save($t.Path)
            Write-Log "Rotated: $($t.Path)"
        }
        foreach ($t in $targets) {
            $x = Load-Xml $t.Path
            $bad = @(Select-ExplicitNodes $x | Where-Object { (Test-NodeSupported $_) -and
                ($_.GetAttribute('validationKey') -ne $validationKey -or $_.GetAttribute('decryptionKey') -ne $decryptionKey) })
            if ($bad.Count -gt 0) { throw "Verification failed: $($t.Path)" }
            Write-Log "Verified: $($t.Path)"
        }
    } catch {
        Write-Log "ERROR: $($_.Exception.Message). Restoring all backups."
        foreach ($r in $rows) {
            try { Copy-Item -LiteralPath $r.Backup -Destination $r.Source -Force; Write-Log "Restored: $($r.Source)" }
            catch { Write-Log "RESTORE FAILED, restore manually from $($r.Backup)" }
        }
        if (Test-Path -LiteralPath $keyFile) { Remove-Item -LiteralPath $keyFile -Force }
        throw
    }
} else {
    $targets | ForEach-Object { Write-Log "[DRY RUN] Would rotate: $($_.Path)" }
}

# 8. Restart
if (-not $DryRun) {
    if ($RestartIIS) { Write-Log 'Running iisreset.'; iisreset | Out-Null }
    else { Write-Log 'Run iisreset (needed if machine.config, root web.config or applicationHost.config changed).' }
}
Write-Log "Done. Test sign-in and a form postback in each app."
Write-Log "To undo: Import-Csv '$manifest' | ForEach-Object { Copy-Item -LiteralPath `$_.Backup -Destination `$_.Source -Force }"