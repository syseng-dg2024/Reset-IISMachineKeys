## Written in part by AI. Verify and test before production use. ##
# Fully prompt driven. Shows OS, .NET Framework and patch status, then asks what to do.
# Patch: picks the KB for CVE-2026-142748 from the MSRC table, downloads it from the Microsoft Update Catalog,
#        verifies the signature, installs it, confirms, offers a reboot.
# Keys : backs up and verifies, waits for your manual check, then writes ONE new explicit machineKey in the
#        .NET root web.config files and removes app-level machineKey nodes so every app inherits it.
# Workflow: run, choose P (dry run, then real) -> reboot -> run, choose K (dry run, then real). Run elevated.
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$base = 'C:\Temp\MachineKeyBackups'
$dir  = Join-Path $base ('backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $dir -Force | Out-Null
icacls $base /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
$log = Join-Path $dir 'rotation.log'; $keyFile = Join-Path $dir 'NEW-KEYS.txt'; $manifest = Join-Path $dir 'manifest.csv'
function Log($m) { $l = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m; Write-Host $l; Add-Content $log $l }
function Ask-YN($q, [bool]$default) {
    $d = if ($default) { 'Y' } else { 'N' }
    $a = (Read-Host "$q (Y/N, Enter = $d)").Trim().ToUpper()
    if (-not $a) { return $default }
    return ($a -eq 'Y')
}
Log "Computer=$env:COMPUTERNAME"

# ---------------- STATUS REPORT ----------------
$os = Get-CimInstance Win32_OperatingSystem
$build = [string]$os.BuildNumber
Log "OS: $($os.Caption) build $build"
$ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
$found = @()
if ((Get-ItemProperty "$ndp\v2.0.50727" -ErrorAction SilentlyContinue).Install -eq 1) { $found += '2.0' }
if ((Get-ItemProperty "$ndp\v3.5" -ErrorAction SilentlyContinue).Install -eq 1) { $found += '3.5' }
$rel = [int](Get-ItemProperty "$ndp\v4\Full" -ErrorAction SilentlyContinue).Release
if ($rel) {
    $map = @(@(533320,'4.8.1'),@(528040,'4.8'),@(461808,'4.7.2'),@(461308,'4.7.1'),@(460798,'4.7'),@(394802,'4.6.2'),@(394254,'4.6.1'),@(393295,'4.6'),@(379893,'4.5.2'),@(378675,'4.5.1'),@(378389,'4.5'))
    $found += "$(($map | Where-Object { $rel -ge $_[0] } | Select-Object -First 1)[1]) (release $rel)"
}
Log ".NET Framework installed: $(if ($found) { $found -join ', ' } else { 'none detected' })"

# KB table from the MSRC page for CVE-2026-142748 (keys: OS build, then .NET: 481, 48, or old = 4.6.2-4.7.2)
$kbTable = @{
    '14393' = @{ '48' = 'KB5137295'; 'old' = 'KB5134786' }   # Server 2016 / Win 10 1607
    '17763' = @{ '48' = 'KB5137289'; 'old' = 'KB5137290' }   # Server 2019 / Win 10 1809
    '19044' = @{ '481' = 'KB5137285'; '48' = 'KB5137288' }   # Win 10 21H2
    '19045' = @{ '481' = 'KB5137285'; '48' = 'KB5137288' }   # Win 10 22H2
    '20348' = @{ '481' = 'KB5137284'; '48' = 'KB5137287' }   # Server 2022
    '22631' = @{ '481' = 'KB5137286' }                       # Win 11 23H2
    '26100' = @{ '481' = 'KB5137282' }                       # Server 2025 / Win 11 24H2
    '26200' = @{ '481' = 'KB5137282' }                       # Win 11 25H2
    '26300' = @{ '481' = 'KB5137299' }                       # Win 11 26H2
}
$osTag = if ($os.Caption -match 'Server (\d{4})') { "Server $($Matches[1])" } else { 'Windows' }
$fx = if ($rel -ge 533320) { '481' } elseif ($rel -ge 528040) { '48' } else { 'old' }
$kb = $null
if ($kbTable.ContainsKey($build) -and $kbTable[$build].ContainsKey($fx)) { $kb = $kbTable[$build][$fx] }
if ($kb) { Log "Required update for this OS and .NET version: $kb" }
else { Log "No KB in the script's table for build $build with .NET '$fx'. Check the MSRC page and patch manually." }

$patchInstalled = $false
if ($kb) {
    $hf = @(Get-HotFix -Id $kb -ErrorAction SilentlyContinue)
    $hist = @()
    try {
        $us = New-Object -ComObject Microsoft.Update.Session; $se = $us.CreateUpdateSearcher()
        $hist = @($se.QueryHistory(0, $se.GetTotalHistoryCount()) | Where-Object { $_.Title -match $kb -and $_.ResultCode -eq 2 })
    } catch {}
    $patchInstalled = ($hf.Count -gt 0 -or $hist.Count -gt 0)
    if ($patchInstalled) { Log "PATCH STATUS: $kb is installed." }
    else { Log "PATCH STATUS: $kb not found. (Not proof it is missing; confirm with Get-HotFix.)" }
}
Write-Host ''

# ---------------- PROMPTS ----------------
do { $choice = (Read-Host 'Type P for Patch or K for Keys').Trim().ToUpper() } until ($choice -in 'P','K')
$DryRun = Ask-YN 'Dry run (no changes made)?' $true
Log "Choice=$choice Mode=$(if ($DryRun) {'DRY RUN'} else {'REAL RUN'})"

# ---------------- PATCH ----------------
if ($choice -eq 'P') {
    if (-not $kb) { Log 'No matching KB. Stopping.'; return }
    if ($patchInstalled -and -not (Ask-YN "$kb is already installed. Continue anyway?" $false)) { Log 'Stopped by user.'; return }

    Log "Searching the Microsoft Update Catalog for $kb..."
    $html = (Invoke-WebRequest -UseBasicParsing -Uri "https://www.catalog.update.microsoft.com/Search.aspx?q=$kb").Content
    $rx = [regex]"<a[^>]*id=['""]([0-9a-fA-F-]{36})_link['""][^>]*>\s*([^<]+?)\s*</a>"
    $cands = @($rx.Matches($html) | ForEach-Object { [pscustomobject]@{ Id = $_.Groups[1].Value; Title = $_.Groups[2].Value.Trim() } } |
        Where-Object { $_.Title -match 'x64' -and $_.Title -notmatch 'Preview' })
    if ($cands.Count -eq 0) { throw "No x64 catalog result for $kb. Download it manually from the catalog." }
    $pick = @($cands | Where-Object { $_.Title -match $osTag })
    if ($pick.Count -eq 0) { $pick = $cands }
    $cands | ForEach-Object { Log "Catalog result: $($_.Title)" }
    $sel = $pick[0]
    Log "Selected: $($sel.Title)"
    if ($DryRun) { Log '[DRY RUN] Would download, verify and install the selected update.'; return }

    $body = '[{"size":0,"languages":"","uidInfo":"' + $sel.Id + '","updateID":"' + $sel.Id + '"}]'
    $dl = (Invoke-WebRequest -UseBasicParsing -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body @{ updateIDs = $body }).Content
    $url = ([regex]::Matches($dl, "https?://[^'""\s]+\.(?:msu|cab)") | Select-Object -First 1).Value
    if (-not $url) { throw 'Could not get a download link from the catalog. Download manually.' }
    $file = Join-Path $dir ([IO.Path]::GetFileName($url))
    Log "Downloading $url"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $file
    $sig = Get-AuthenticodeSignature -FilePath $file
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { throw "Signature check failed ($($sig.Status)). Not installing." }
    Log "Downloaded and signature verified: $file"

    Log 'Installing...'
    $p = Start-Process wusa.exe -ArgumentList "`"$file`" /quiet /norestart" -Wait -PassThru
    Log "wusa exit code $($p.ExitCode) (0 = ok, 3010 = ok, reboot needed, 2359302 = already installed)"
    if ($p.ExitCode -notin 0, 3010, 2359302) { throw 'Install failed. Review the exit code and the Windows Update log.' }
    if (@(Get-HotFix -Id $kb -ErrorAction SilentlyContinue).Count -gt 0) { Log "Confirmed: $kb is installed." }
    else { Log "$kb is not listed yet. It may show after a reboot; confirm with Get-HotFix -Id $kb." }
    if (Ask-YN 'Reboot now?' $false) { Log 'Rebooting.'; Restart-Computer -Force }
    else { Log 'Reboot skipped. Reboot before running the Keys step.' }
    return
}

# ---------------- KEYS ----------------
$ex = (Read-Host 'Folders to EXCLUDE, comma-separated (Enter for none)').Trim()
$ExcludePaths = @(); if ($ex) { $ExcludePaths = @($ex -split ',' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ }) }
$sec = Read-Host 'Farm secret, 32+ chars, SAME on every server (Enter = single server, random key)' -AsSecureString
$FarmSecret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
if ($FarmSecret -and $FarmSecret.Length -lt 32) { throw 'Farm secret must be at least 32 characters.' }
$RestartIIS = Ask-YN 'Run iisreset after a real run?' $true
Log "Excluded: $(if ($ExcludePaths) { $ExcludePaths -join '; ' } else { 'none' }); keys: $(if ($FarmSecret) { 'FARM (derived)' } else { 'SINGLE SERVER (random)' }); iisreset: $RestartIIS"

Import-Module WebAdministration -ErrorAction SilentlyContinue
function Hex([byte[]]$b) { -join ($b | ForEach-Object { $_.ToString('X2') }) }
if ($FarmSecret) {
    $k  = [Text.Encoding]::UTF8.GetBytes($FarmSecret)
    $vk = Hex ((New-Object Security.Cryptography.HMACSHA512 (,$k)).ComputeHash([Text.Encoding]::UTF8.GetBytes('validation')))
    $dk = Hex ((New-Object Security.Cryptography.HMACSHA256 (,$k)).ComputeHash([Text.Encoding]::UTF8.GetBytes('decryption')))
} else {
    $g = [Security.Cryptography.RandomNumberGenerator]::Create()
    $a = New-Object byte[] 64; $b = New-Object byte[] 32; $g.GetBytes($a); $g.GetBytes($b)
    $vk = Hex $a; $dk = Hex $b
}
function LoadX($p) { $x = New-Object Xml.XmlDocument; $x.PreserveWhitespace = $true; $x.Load($p); $x }
function MkAll($x) { @($x.SelectNodes('//*[local-name()="machineKey"]')) }
function Explicit($n) { $v = $n.GetAttribute('validationKey'); [bool]($v -and $v -notlike 'AutoGenerate*') }
function Excluded($p) { foreach ($e in $ExcludePaths) { if ($e -and ($p -ieq $e.TrimEnd('\') -or $p.StartsWith($e.TrimEnd('\') + '\', 'OrdinalIgnoreCase'))) { return $true } }; $false }

# Actions: Root = set the key | Rotate = replace explicit keys only | Remove = delete so the app inherits
$targets = @()
foreach ($v in 'v2.0.50727','v4.0.30319') { foreach ($f in 'Framework','Framework64') {
    $p = "$env:WINDIR\Microsoft.NET\$f\$v\Config\web.config"
    if (Test-Path -LiteralPath $p) { $targets += [pscustomobject]@{ Path = $p; Action = 'Root'; V2 = ($v -like 'v2*') } }
    $m = "$env:WINDIR\Microsoft.NET\$f\$v\Config\machine.config"
    if (Test-Path -LiteralPath $m) { $targets += [pscustomobject]@{ Path = $m; Action = 'Rotate'; V2 = ($v -like 'v2*') } }
} }
$ah = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
if (Test-Path -LiteralPath $ah) { $targets += [pscustomobject]@{ Path = $ah; Action = 'Rotate'; V2 = $false } }
$targets = @($targets | Where-Object { $_.Action -eq 'Root' -or @(MkAll (LoadX $_.Path) | Where-Object { Explicit $_ }).Count -gt 0 })

$roots = @('C:\inetpub\wwwroot') + @(Get-Website | ForEach-Object { $_.PhysicalPath }) +
         @(Get-WebApplication | ForEach-Object { $_.PhysicalPath }) + @(Get-WebVirtualDirectory | ForEach-Object { $_.PhysicalPath })
$roots = @($roots | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Sort-Object -Unique)
$seen = @{}
foreach ($r in $roots) {
    if (-not (Test-Path -LiteralPath $r) -or (Excluded $r)) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $r -Filter *.config -Recurse -File -ErrorAction SilentlyContinue)) {
        if ($seen[$f.FullName.ToLower()] -or (Excluded $f.FullName)) { continue }; $seen[$f.FullName.ToLower()] = $true
        try { $x = LoadX $f.FullName } catch { Log "Not XML, skipped: $($f.FullName)"; continue }
        if ((MkAll $x).Count -gt 0) { $targets += [pscustomobject]@{ Path = $f.FullName; Action = 'Remove'; V2 = $false } }
    }
}
foreach ($t in $targets) { Log "$($t.Action.ToUpper()): $($t.Path)" }
if (-not $targets.Count) { Log 'Nothing to change.'; return }

# Back up and verify before any change
$rows = @()
foreach ($t in $targets) {
    $rl = if ($t.Path -match '^\\\\') { 'UNC\' + $t.Path.TrimStart('\') } else { $t.Path -replace '^([A-Za-z]):', '$1' }
    $dest = Join-Path $dir $rl
    New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
    Copy-Item -LiteralPath $t.Path -Destination $dest -Force
    $h = (Get-FileHash -LiteralPath $t.Path -Algorithm SHA256).Hash
    if ($h -ne (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash) { throw "Backup hash mismatch: $($t.Path). Nothing changed." }
    try { [void](LoadX $dest) } catch { throw "Backup not valid XML: $($t.Path). Nothing changed." }
    $rows += [pscustomobject]@{ Source = $t.Path; Backup = $dest; SHA256 = $h }
    Log "Backed up and verified: $($t.Path)"
}
$rows | Export-Csv $manifest -NoTypeInformation
Log "Backups are in: $dir"
if ($DryRun) { Log '[DRY RUN] No changes made.'; return }

# Manual backup check
Write-Host "`nBackups: $dir`nManifest: $manifest`nOpen the folder and check the backed-up files."
if ((Read-Host 'Type PROCEED to rotate the keys, anything else to stop').Trim() -cne 'PROCEED') { Log 'Stopped by user. Nothing was changed.'; return }

# Apply (no automatic restore)
foreach ($r in $rows) { if ((Get-FileHash -LiteralPath $r.Source -Algorithm SHA256).Hash -ne $r.SHA256) { throw "Changed since backup: $($r.Source). Run again." } }
Set-Content $keyFile @('Move to your vault, then delete this file.', "validationKey=$vk", "decryptionKey=$dk")
try {
    foreach ($t in $targets) {
        $x = LoadX $t.Path
        $val = if ($t.V2) { 'SHA1' } else { 'HMACSHA256' }
        switch ($t.Action) {
            'Remove' { foreach ($n in (MkAll $x)) { [void]$n.ParentNode.RemoveChild($n) } }
            'Rotate' { foreach ($n in (MkAll $x | Where-Object { Explicit $_ })) { $n.SetAttribute('validationKey', $vk); $n.SetAttribute('decryptionKey', $dk) } }
            'Root'   {
                $nodes = @(MkAll $x)
                if ($nodes.Count -eq 0) {
                    $ns = $x.DocumentElement.NamespaceURI
                    $sw = $x.DocumentElement.SelectSingleNode('*[local-name()="system.web"]')
                    if (-not $sw) { $sw = $x.CreateElement('system.web', $ns); [void]$x.DocumentElement.AppendChild($sw) }
                    $mk = $x.CreateElement('machineKey', $ns); [void]$sw.AppendChild($mk); $nodes = @($mk)
                }
                foreach ($n in $nodes) {
                    $n.SetAttribute('validationKey', $vk); $n.SetAttribute('decryptionKey', $dk)
                    $n.SetAttribute('validation', $val); $n.SetAttribute('decryption', 'AES')
                }
            }
        }
        $x.Save($t.Path); Log "$($t.Action): $($t.Path)"
    }
    foreach ($t in $targets) {
        $n = @(MkAll (LoadX $t.Path))
        $ok = switch ($t.Action) {
            'Remove' { $n.Count -eq 0 }
            'Root'   { $n.Count -gt 0 -and @($n | Where-Object { $_.GetAttribute('validationKey') -ne $vk -or $_.GetAttribute('decryptionKey') -ne $dk }).Count -eq 0 }
            'Rotate' { @($n | Where-Object { (Explicit $_) -and $_.GetAttribute('validationKey') -ne $vk }).Count -eq 0 }
        }
        if (-not $ok) { throw "Verification failed: $($t.Path)" }
        Log "Verified: $($t.Path)"
    }
} catch {
    Log "ERROR: $($_.Exception.Message). Nothing was restored. Some files may already be changed."
    Log "To restore manually: Import-Csv '$manifest' | ForEach-Object { Copy-Item -LiteralPath `$_.Backup -Destination `$_.Source -Force }"
    throw
}
Log 'Key saved to NEW-KEYS.txt in the locked backup folder. Move it to your vault and delete it.'
if ($RestartIIS) { Log 'Running iisreset.'; iisreset | Out-Null } else { Log 'Run iisreset to load the new key.' }
Log 'Done. Test sign-in and a form postback in each app.'
Log "To undo: Import-Csv '$manifest' | ForEach-Object { Copy-Item -LiteralPath `$_.Backup -Destination `$_.Source -Force }"