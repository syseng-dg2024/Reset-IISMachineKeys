# Rotate machineKey across IIS and .NET config, with backups first.
# Run in an elevated PowerShell window on each server. Start with $DryRun = $true.

# ---- Settings ----
$SearchRoots      = @('C:\inetpub\wwwroot')  # extra roots are added automatically from IIS
$BackupRoot       = 'C:\Temp'
$DryRun           = $true      # set to $false after reviewing the dry-run log
$IncludeIISSites  = $true      # sites, applications and virtual directories
$IncludeDotNetCfg = $true      # machine.config and root web.config, .NET 2.0 and 4.x, 32 and 64 bit
$IncludeAppHost   = $true      # applicationHost.config
$RestartIIS       = $false     # $true runs iisreset after a real run
$ForceAlgorithms  = $false     # $false keeps each node's existing validation/decryption settings
# For a web farm: paste the same keys on every server (leave $null to generate new ones)
$validationKey = $null         # 128 hex chars
$decryptionKey = $null         # 64 hex chars (AES-256)

$ErrorActionPreference = 'Stop'
$ts         = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupBase = Join-Path $BackupRoot 'MachineKeyBackups'
$backupDir  = Join-Path $backupBase "backup-$ts"
$logFile    = Join-Path $backupDir 'rotation.log'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

# Lock the backup folder to Administrators and SYSTEM (backups contain secrets)
icacls $backupBase /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null

Import-Module WebAdministration -ErrorAction SilentlyContinue

function Write-Log($msg) {
    $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
    Write-Host $line
    Add-Content -Path $logFile -Value $line
}

function New-HexKey([int]$bytes) {
    $b = New-Object byte[] $bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    -join ($b | ForEach-Object { $_.ToString('X2') })
}

function Select-MkNodes([xml]$x, [bool]$explicitOnly) {
    $nodes = @($x.SelectNodes('//*[local-name()="machineKey"]'))
    if ($explicitOnly) {
        $nodes = @($nodes | Where-Object { $_.GetAttribute('validationKey') -notlike 'AutoGenerate*' })
    }
    return ,$nodes
}

# Handles drive paths (C:\x -> C\x) and UNC paths (\\srv\share\x -> UNC\srv\share\x)
function Get-BackupPath($path) {
    if ($path -match '^\\\\') { $rel = 'UNC\' + $path.TrimStart('\') }
    else { $rel = $path -replace '^([A-Za-z]):', '$1' }
    Join-Path $backupDir $rel
}

# Returns $true if a node can be rotated safely with the given key lengths
function Test-NodeSupported($n) {
    $dec = $n.GetAttribute('decryption')
    if ($dec -match '^(DES|3DES)$') { return $false }  # needs different key lengths
    return $true
}

# 1. Collect search roots from IIS
$roots = @() + $SearchRoots
if ($IncludeIISSites) {
    try {
        $roots += @(Get-Website | ForEach-Object { $_.PhysicalPath })
        $roots += @(Get-WebApplication | ForEach-Object { $_.PhysicalPath })
        $roots += @(Get-WebVirtualDirectory | ForEach-Object { $_.PhysicalPath })
    } catch { Write-Log "IIS site lookup failed: $($_.Exception.Message)" }
}
$roots = @($roots | Where-Object { $_ } |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique)
Write-Log "Search roots: $($roots -join '; ')"

# 2. Collect candidate files. Value $true = explicit machineKey only (machine-level files)
$files = @{}
foreach ($root in $roots) {
    if (-not (Test-Path -LiteralPath $root)) { Write-Log "Missing root, skipped: $root"; continue }
    Get-ChildItem -LiteralPath $root -Filter *.config -Recurse -File -ErrorAction SilentlyContinue |
        ForEach-Object { $files[$_.FullName] = $false }
}
if ($IncludeDotNetCfg) {
    foreach ($v in 'v2.0.50727', 'v4.0.30319') {
        foreach ($dir in 'Framework', 'Framework64') {
            foreach ($name in 'machine.config', 'web.config') {
                $m = Join-Path $env:WINDIR "Microsoft.NET\$dir\$v\Config\$name"
                if (Test-Path -LiteralPath $m) { $files[$m] = $true }
            }
        }
    }
}
$appHost = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
if ($IncludeAppHost -and (Test-Path -LiteralPath $appHost)) { $files[$appHost] = $true }

# 3. Follow configSource references (external config files)
foreach ($p in @($files.Keys)) {
    if ($files[$p]) { continue }
    try { [xml]$x = Get-Content -LiteralPath $p -Raw } catch { continue }
    foreach ($n in $x.SelectNodes('//*[@configSource]')) {
        $cs = [Environment]::ExpandEnvironmentVariables($n.GetAttribute('configSource'))
        $full = if ([IO.Path]::IsPathRooted($cs)) { $cs } else { Join-Path (Split-Path $p) $cs }
        if (Test-Path -LiteralPath $full) { $files[(Resolve-Path -LiteralPath $full).ProviderPath] = $false }
    }
}
Write-Log "Scanning $($files.Count) config file(s)."

# 4. Find files that contain machineKey
$targets = @()
foreach ($p in @($files.Keys)) {
    try { [xml]$x = Get-Content -LiteralPath $p -Raw }
    catch { Write-Log "Could not parse, skipped: $p - $($_.Exception.Message)"; continue }
    $explicit = [bool]$files[$p]
    $all   = @($x.SelectNodes('//*[local-name()="machineKey"]')).Count
    $nodes = @(Select-MkNodes $x $explicit)
    if ($explicit -and $all -ne $nodes.Count) {
        Write-Log "Left unchanged (AutoGenerate, review manually): $p"
    }
    $supported = @($nodes | Where-Object { Test-NodeSupported $_ })
    if ($supported.Count -ne $nodes.Count) {
        Write-Log "WARNING: DES/3DES decryption found, those nodes are skipped. Review manually: $p"
    }
    if ($supported.Count -gt 0) {
        $targets += [pscustomobject]@{ Path = $p; ExplicitOnly = $explicit; Count = $supported.Count }
    }
}
Write-Log "$($targets.Count) file(s) contain machineKey to rotate."
$targets | ForEach-Object { Write-Log "  $($_.Path) ($($_.Count) node(s))" }

# 5. Back up every target BEFORE any change
foreach ($t in $targets) {
    $dest = Get-BackupPath $t.Path
    New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
    Copy-Item -LiteralPath $t.Path -Destination $dest -Force
    if ((Get-FileHash -LiteralPath $t.Path).Hash -ne (Get-FileHash -LiteralPath $dest).Hash) {
        throw "Backup verification failed for $($t.Path). Nothing was changed."
    }
    Write-Log "Backed up: $($t.Path)"
}
Write-Log "Backups are in: $backupDir"

# 6. Generate keys if not supplied
if (-not $validationKey) { $validationKey = New-HexKey 64 }
if (-not $decryptionKey) { $decryptionKey = New-HexKey 32 }
if ($validationKey.Length -ne 128 -or $decryptionKey.Length -ne 64) {
    throw 'Key length is wrong: validationKey must be 128 hex chars and decryptionKey 64 hex chars.'
}
if (-not $DryRun -and $targets.Count -gt 0) {
    Set-Content -Path (Join-Path $backupDir 'NEW-KEYS.txt') -Value "validationKey=$validationKey`r`ndecryptionKey=$decryptionKey"
    Write-Log 'New keys saved to NEW-KEYS.txt in the locked backup folder. Move them to your vault and delete that file.'
}

# 7. Update machineKey, restoring all backups if anything fails
if (-not $DryRun) {
    try {
        foreach ($t in $targets) {
            [xml]$x = Get-Content -LiteralPath $t.Path -Raw
            foreach ($n in (Select-MkNodes $x $t.ExplicitOnly)) {
                if (-not (Test-NodeSupported $n)) { continue }
                $n.SetAttribute('validationKey', $validationKey)
                $n.SetAttribute('decryptionKey', $decryptionKey)
                if ($ForceAlgorithms) {
                    $n.SetAttribute('validation', 'HMACSHA256')
                    $n.SetAttribute('decryption', 'AES')
                }
            }
            $x.Save($t.Path)
            Write-Log "Updated: $($t.Path)"
        }
        foreach ($t in $targets) {
            [xml]$x = Get-Content -LiteralPath $t.Path -Raw
            $bad = @(Select-MkNodes $x $t.ExplicitOnly | Where-Object {
                (Test-NodeSupported $_) -and
                ($_.GetAttribute('validationKey') -ne $validationKey -or
                 $_.GetAttribute('decryptionKey') -ne $decryptionKey) })
            if ($bad.Count -gt 0) { throw "Verification failed: $($t.Path)" }
            Write-Log "Verified: $($t.Path)"
        }
    } catch {
        Write-Log "ERROR: $($_.Exception.Message). Restoring backups."
        foreach ($t in $targets) {
            Copy-Item -LiteralPath (Get-BackupPath $t.Path) -Destination $t.Path -Force
            Write-Log "Restored: $($t.Path)"
        }
        throw
    }
} else {
    $targets | ForEach-Object { Write-Log "[DRY RUN] Would update: $($_.Path)" }
}

# 8. Restart handling and IIS state (real run only)
$machineLevelChanged = @($targets | Where-Object { $_.ExplicitOnly }).Count -gt 0
if (-not $DryRun) {
    if ($machineLevelChanged -and -not $RestartIIS) {
        Write-Log 'WARNING: machine.config, root web.config or applicationHost.config changed. Run iisreset for it to take effect.'
    }
    if ($RestartIIS) {
        Write-Log 'Running iisreset.'
        iisreset | Out-Null
        Start-Sleep -Seconds 10
    }
    try {
        Get-ChildItem IIS:\AppPools | ForEach-Object { Write-Log "AppPool $($_.Name): $($_.State)" }
        Get-Website | ForEach-Object { Write-Log "Site $($_.Name): $($_.State)" }
    } catch { Write-Log "Could not read IIS state: $($_.Exception.Message)" }
}

# 9. Files that still need manual secret rotation (narrower pattern, backups excluded)
$secretPattern = '(password|pwd)\s*=|apikey|api_key|client_?secret|accesskey|token'
$secretFiles = @($files.Keys) | Where-Object {
    $_ -notlike "$backupBase*" -and
    (Select-String -LiteralPath $_ -Pattern $secretPattern -Quiet -ErrorAction SilentlyContinue)
}
Write-Log 'Review and rotate the passwords and API keys in these files manually:'
$secretFiles | ForEach-Object { Write-Log "  $_" }
Write-Log 'Next: test sign-in and a form postback, and check logs for ViewState or forms-auth errors. To restore, copy files back from the backup folder.'