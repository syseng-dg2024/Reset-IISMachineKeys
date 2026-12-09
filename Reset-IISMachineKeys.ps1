# Rotate machineKey in web.config files, with backups first.
# Run in an elevated PowerShell window on each server. Start with $DryRun = $true.

# ---- Settings ----
$SearchRoots = @('C:\inetpub\wwwroot')   # add other roots here, e.g. 'D:\Sites'
$BackupRoot  = 'C:\Temp'                 # backup root
$DryRun      = $true                     # set to $false after reviewing the dry-run log
# For a web farm: paste the same keys here on every server (leave $null to generate new ones)
$validationKey = $null                   # 128 hex chars
$decryptionKey = $null                   # 64 hex chars

$ErrorActionPreference = 'Stop'
$ts        = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupDir = Join-Path $BackupRoot "MachineKeyBackups\backup-$ts"
$logFile   = Join-Path $backupDir 'rotation.log'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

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

# 1. Find web.config files
$files = @()
foreach ($root in $SearchRoots) {
    if (-not (Test-Path $root)) { Write-Log "Missing root, skipped: $root"; continue }
    $files += Get-ChildItem -Path $root -Filter web.config -Recurse -File -ErrorAction SilentlyContinue
}
$files = $files | Sort-Object FullName -Unique
Write-Log "Found $($files.Count) web.config file(s)."

# 2. Find the ones that contain machineKey
$targets = @()
foreach ($f in $files) {
    try {
        [xml]$x = Get-Content -LiteralPath $f.FullName -Raw
        $count = $x.SelectNodes('//*[local-name()="machineKey"]').Count
        if ($count -gt 0) {
            $targets += [pscustomobject]@{ Path = $f.FullName; Count = $count }
        }
    } catch {
        Write-Log "Could not parse, skipped: $($f.FullName) - $($_.Exception.Message)"
    }
}
Write-Log "$($targets.Count) file(s) contain machineKey."

# 3. Back up every target BEFORE any change (keeps the folder structure)
foreach ($t in $targets) {
    $rel  = $t.Path -replace '^([A-Za-z]):', '$1'
    $dest = Join-Path $backupDir $rel
    New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
    Copy-Item -LiteralPath $t.Path -Destination $dest -Force
    $h1 = (Get-FileHash -LiteralPath $t.Path).Hash
    $h2 = (Get-FileHash -LiteralPath $dest).Hash
    if ($h1 -ne $h2) { throw "Backup verification failed for $($t.Path). Nothing was changed." }
    Write-Log "Backed up: $($t.Path)"
}
Write-Log "Backups are in: $backupDir"

# 4. Generate keys if not supplied
if (-not $validationKey) { $validationKey = New-HexKey 64 }
if (-not $decryptionKey) { $decryptionKey = New-HexKey 32 }
if (-not $DryRun) {
    Set-Content -Path (Join-Path $backupDir 'NEW-KEYS.txt') -Value "validationKey=$validationKey`r`ndecryptionKey=$decryptionKey"
    Write-Log 'New keys saved to NEW-KEYS.txt in the backup folder. Move them to your vault and delete that file.'
}

# 5. Update machineKey
foreach ($t in $targets) {
    if ($DryRun) { Write-Log "[DRY RUN] Would update: $($t.Path)"; continue }
    [xml]$x = Get-Content -LiteralPath $t.Path -Raw
    foreach ($n in $x.SelectNodes('//*[local-name()="machineKey"]')) {
        $n.SetAttribute('validationKey', $validationKey)
        $n.SetAttribute('decryptionKey', $decryptionKey)
        $n.SetAttribute('validation', 'HMACSHA256')
        $n.SetAttribute('decryption', 'AES')
    }
    $x.Save($t.Path)
    Write-Log "Updated: $($t.Path)"
}

# 6. List files that still need manual secret rotation (passwords and connection strings)
$dbFiles = $files | Where-Object { Select-String -LiteralPath $_.FullName -Pattern 'connectionString|password' -Quiet }
Write-Log "Rotate the passwords in these files manually:"
$dbFiles | ForEach-Object { Write-Log "  $($_.FullName)" }
Write-Log 'Next: recycle app pools or run iisreset. To restore, copy files back from the backup folder.'