## Written in part by AI. Verify and test before production use. Windows PowerShell 5.1. ##
# Patch: MSRC API -> KBs for this OS/.NET -> skip if file versions already fixed -> install via Windows Update
#        Agent, catalog fallback -> verify file versions.
# Keys : (only for machineKey-theft CVEs) backs up, waits for manual check, writes ONE new explicit machineKey
#        in the .NET root web.config files and removes app-level machineKey nodes.
# Workflow: run P (dry run, then real) -> reboot -> run P again to verify -> run K if needed. Run elevated.
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'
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

# ---------------- STATUS ----------------
$os = Get-CimInstance Win32_OperatingSystem
Log "OS: $($os.Caption) build $($os.BuildNumber)"
$ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
$has20 = ((Get-ItemProperty "$ndp\v2.0.50727" -ErrorAction SilentlyContinue).Install -eq 1)
$has35 = ((Get-ItemProperty "$ndp\v3.5" -ErrorAction SilentlyContinue).Install -eq 1)
$rel = [int](Get-ItemProperty "$ndp\v4\Full" -ErrorAction SilentlyContinue).Release
$v4name = $null
if ($rel) {
    $map = @(@(533320,'4.8.1'),@(528040,'4.8'),@(461808,'4.7.2'),@(461308,'4.7.1'),@(460798,'4.7'),@(394802,'4.6.2'),@(394254,'4.6.1'),@(393295,'4.6'),@(379893,'4.5.2'),@(378675,'4.5.1'),@(378389,'4.5'))
    $v4name = ($map | Where-Object { $rel -ge $_[0] } | Select-Object -First 1)[1]
}
$inst = @(); if ($has20) { $inst += '2.0' }; if ($has35) { $inst += '3.5' }; if ($v4name) { $inst += "$v4name (release $rel)" }
Log ".NET Framework installed: $(if ($inst) { $inst -join ', ' } else { 'none detected' })"
$fw = "$env:WINDIR\Microsoft.NET\Framework64"
function Get-FileVer($p) { if (Test-Path -LiteralPath $p) { [string](Get-Item -LiteralPath $p).VersionInfo.FileVersionRaw } else { $null } }
function Show-FileVers {
    $a = Get-FileVer "$fw\v2.0.50727\mscorlib.dll"; $b = Get-FileVer "$fw\v4.0.30319\mscorlib.dll"
    Log "File versions: 2.0/3.5 mscorlib = $(if ($a) {$a} else {'not found'}); 4.x mscorlib = $(if ($b) {$b} else {'not found'})"
}
Show-FileVers
$defK = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$defCur = Get-ItemProperty $defK -ErrorAction SilentlyContinue
if ($defCur -and $defCur.DeferQualityUpdates -eq 1) { Log "WARNING: quality updates are deferred $($defCur.DeferQualityUpdatesPeriodInDays) day(s) by policy. This can block updates, including a manual install." }
if ($defCur -and $defCur.WUServer) { Log "Update source policy: WSUS $($defCur.WUServer)" }
Write-Host ''

# ---------------- PROMPTS ----------------
do { $choice = (Read-Host 'Type P for Patch or K for Keys (Keys is only for machineKey-theft CVEs)').Trim().ToUpper() } until ($choice -in 'P','K')
$DryRun = Ask-YN 'Dry run (no changes made)?' $true
Log "Choice=$choice Mode=$(if ($DryRun) {'DRY RUN'} else {'REAL RUN'})"

# ---------------- PATCH ----------------
if ($choice -eq 'P') {
    $in = (Read-Host 'CVE IDs, comma-separated (Enter = CVE-2026-142748)').Trim()
    if (-not $in) { $in = 'CVE-2026-142748' }
    $cves = @($in -split '[,;\s]+' | ForEach-Object { $_.Trim().ToUpper() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($c in $cves) { if ($c -notmatch '^CVE-\d{4}-\d{4,}$') { throw "Not a valid CVE ID: $c" } }
    Log "CVEs: $($cves -join ', ')"

    $hdr = @{ Accept = 'application/json' }
    $docs = @{}; $kbCves = @{}; $kbFixed = @{}
    $osRx = if ($os.Caption -match 'Server (\d{4})') { "Windows Server $($Matches[1])(?! R2)" }
            elseif ($os.Caption -match 'Windows (10|11)') { "Windows $($Matches[1])" }
            else { [regex]::Escape(($os.Caption -replace 'Microsoft ', '').Trim()) }
    $osTag = if ($os.Caption -match 'Server (\d{4})') { "Windows Server $($Matches[1])" } elseif ($os.Caption -match 'Windows (10|11)') { "Windows $($Matches[1])" } else { 'Windows' }
    $netParts = @(); if ($v4name) { $netParts += [regex]::Escape($v4name) + '(?![\d])' }; if ($has35) { $netParts += '3\.5' }
    $netRx = if ($netParts) { '\.NET Framework.*(' + ($netParts -join '|') + ')' } else { '\.NET Framework' }

    foreach ($cve in $cves) {
        Log "--- $cve ---"
        $docId = $null
        try {
            $ur = (Invoke-WebRequest -UseBasicParsing -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/updates/$cve" -Headers $hdr -TimeoutSec 60).Content | ConvertFrom-Json
            $docId = @($ur.value)[0].ID
        } catch { Log "MSRC updates lookup failed: $($_.Exception.Message)" }
        if (-not $docId) { $docId = (Read-Host "Enter the MSRC release ID for $cve (for example 2026-Dec, Enter = skip)").Trim() }
        if (-not $docId) { Log "Skipped $cve."; continue }
        if (-not $docs.ContainsKey($docId)) {
            $raw = (Invoke-WebRequest -UseBasicParsing -Uri "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$docId" -Headers $hdr -TimeoutSec 180).Content
            $d = $raw | ConvertFrom-Json
            $nm = @{}; foreach ($p in @($d.ProductTree.FullProductName)) { $nm[[string]$p.ProductID] = [string]$p.Value }
            $docs[$docId] = @{ Doc = $d; Names = $nm }
        }
        $names = $docs[$docId].Names
        $vuln = @($docs[$docId].Doc.Vulnerability | Where-Object { $_.CVE -eq $cve })
        if ($vuln.Count -eq 0) { Log "$cve not found in MSRC document $docId. Skipped."; continue }
        $rows = @()
        foreach ($r in @($vuln[0].Remediations | Where-Object { $_.Type -eq 2 })) {
            $num = ("$($r.Description.Value)" -replace '\D', ''); if ($num.Length -lt 6) { continue }
            foreach ($id in @($r.ProductID)) { $rows += [pscustomobject]@{ KB = "KB$num"; Product = $names[[string]$id]; Fixed = [string]$r.FixedBuild } }
        }
        $hits = @($rows | Where-Object { $_.Product -match $osRx })
        $net = @($hits | Where-Object { $_.Product -match '\.NET Framework' })
        if ($net.Count -gt 0) { $nf = @($net | Where-Object { $_.Product -match $netRx }); $hits = if ($nf.Count -gt 0) { $nf } else { $net } }
        $hits | Sort-Object KB, Product -Unique | ForEach-Object { Log "MSRC match: $($_.KB) | $($_.Product) | fixed build $($_.Fixed)" }
        if ($hits.Count -eq 0) { Log "No MSRC remediation matches this OS for $cve."; continue }
        foreach ($h in $hits) {
            if (-not $kbCves.ContainsKey($h.KB)) { $kbCves[$h.KB] = @(); $kbFixed[$h.KB] = @() }
            if ($kbCves[$h.KB] -notcontains $cve) { $kbCves[$h.KB] += $cve }
            foreach ($m in [regex]::Matches($h.Fixed, '\d+(\.\d+){3}')) { $kbFixed[$h.KB] += $m.Value }
        }
    }
    if ($kbCves.Count -eq 0) { Log 'No KBs found. Nothing to install.'; return }

    # File-version gate: a KB is needed unless every parseable fixed build is already met
    function Test-KbNeeded($kb) {
        $fixes = @($kbFixed[$kb] | Select-Object -Unique)
        if ($fixes.Count -eq 0) { return $true }
        $checked = $false
        foreach ($fb in $fixes) {
            $have = if ($fb -like '4.*') { Get-FileVer "$fw\v4.0.30319\mscorlib.dll" } elseif ($fb -like '2.*') { Get-FileVer "$fw\v2.0.50727\mscorlib.dll" } else { $null }
            if ($have) { $checked = $true; if ([version]$have -lt [version]$fb) { return $true } }
        }
        return (-not $checked)
    }
    $need = @()
    Log '--- KB status (file-version check against MSRC fixed builds) ---'
    foreach ($kb in @($kbCves.Keys | Sort-Object)) {
        $n = Test-KbNeeded $kb
        Log "$kb covers $($kbCves[$kb] -join ', '); fixed build(s): $((@($kbFixed[$kb] | Select-Object -Unique)) -join ', '); $(if ($n) { 'NEEDED' } else { 'already satisfied, skipped' })"
        if ($n) { $need += $kb }
    }
    if ($need.Count -eq 0) { Log 'All matched KBs are satisfied by the installed file versions. Nothing to install.'; return }
    $sel = @(); foreach ($kb in $need) { if (Ask-YN "Install $kb ?" $true) { $sel += $kb } }
    if ($sel.Count -eq 0) { Log 'Nothing selected.'; return }
    if ($DryRun) { Log "[DRY RUN] Would install: $($sel -join ', ') (Windows Update Agent first, catalog as fallback)."; return }

    $restoreDefer = $null
    if ($defCur -and $defCur.DeferQualityUpdates -eq 1 -and $defCur.DeferQualityUpdatesPeriodInDays -gt 0) {
        if (Ask-YN "Deferral is $($defCur.DeferQualityUpdatesPeriodInDays) days. Set it to 0 for the install and restore it afterward?" $true) {
            $restoreDefer = $defCur.DeferQualityUpdatesPeriodInDays
            Set-ItemProperty $defK DeferQualityUpdatesPeriodInDays 0
            Log "Deferral set to 0 (will restore to $restoreDefer)."
        }
    }
    $reboot = $false
    try {
        # 1. Windows Update Agent
        $s = New-Object -ComObject Microsoft.Update.Session
        $res = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $col = New-Object -ComObject Microsoft.Update.UpdateColl; $viaCatalog = @()
        foreach ($kb in $sel) {
            $m = @($res.Updates | Where-Object { ($_.KBArticleIDs | ForEach-Object { "KB$_" }) -contains $kb -or $_.Title -match $kb })
            if ($m.Count -gt 0) { foreach ($u in $m) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$col.Add($u); Log "Windows Update offers: $($u.Title)" } }
            else { Log "$kb not offered by the update source; will use the catalog."; $viaCatalog += $kb }
        }
        if ($col.Count -gt 0) {
            Log 'Downloading via Windows Update...'
            $dn = $s.CreateUpdateDownloader(); $dn.Updates = $col
            if ($dn.Download().ResultCode -ne 2) { throw 'Windows Update download failed.' }
            Log 'Installing via Windows Update...'
            $ins = $s.CreateUpdateInstaller(); $ins.Updates = $col; $ins.ForceQuiet = $true; $r = $ins.Install()
            for ($i = 0; $i -lt $col.Count; $i++) { Log ("{0} | result {1} (2=ok)" -f $col.Item($i).Title, $r.GetUpdateResult($i).ResultCode) }
            if ($r.RebootRequired) { $reboot = $true }
        }
        # 2. Catalog fallback
        foreach ($kb in $viaCatalog) {
            Log "Searching the Microsoft Update Catalog for $kb..."
            $html = (Invoke-WebRequest -UseBasicParsing -Uri "https://www.catalog.update.microsoft.com/Search.aspx?q=$kb").Content
            $rx = [regex]"<a[^>]*id=['""]([0-9a-fA-F-]{36})_link['""][^>]*>\s*([^<]+?)\s*</a>"
            $cands = @($rx.Matches($html) | ForEach-Object { [pscustomobject]@{ Id = $_.Groups[1].Value; Title = $_.Groups[2].Value.Trim() } } |
                Where-Object { $_.Title -match 'x64' -and $_.Title -notmatch 'Preview' } | Sort-Object Id -Unique)
            if ($cands.Count -eq 0) { Log "No x64 catalog result for $kb. Download it manually."; continue }
            $pref = @($cands | Where-Object { $_.Title -match $osTag })
            if ($pref.Count -gt 0) { $cands = @($pref) + @($cands | Where-Object { $_ -notin $pref }) }
            for ($i = 0; $i -lt $cands.Count; $i++) { Write-Host ("  [{0}] {1}" -f ($i + 1), $cands[$i].Title) }
            $n = (Read-Host "$kb : pick the update for this server (1-$($cands.Count), Enter = 1)").Trim()
            $pick = $cands[$(if ($n -match '^\d+$' -and [int]$n -ge 1 -and [int]$n -le $cands.Count) { [int]$n - 1 } else { 0 })]
            Log "$kb selected: $($pick.Title)"
            $body = '[{"size":0,"languages":"","uidInfo":"' + $pick.Id + '","updateID":"' + $pick.Id + '"}]'
            $dl = (Invoke-WebRequest -UseBasicParsing -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body @{ updateIDs = $body }).Content
            $urls = @([regex]::Matches($dl, "https?://[^'""\s]+\.(?:msu|cab)") | ForEach-Object { $_.Value } | Select-Object -Unique)
            $urls | ForEach-Object { Log "Catalog link: $_" }
            $url = $urls | Where-Object { $_ -match $kb.ToLower() } | Select-Object -First 1
            if (-not $url) { Log "No download link contains $kb. Download it manually."; continue }
            $file = Join-Path $dir ([IO.Path]::GetFileName($url))
            Log "Downloading $url"
            try { Start-BitsTransfer -Source $url -Destination $file }
            catch { Log "BITS failed ($($_.Exception.Message)), using WebClient."; (New-Object Net.WebClient).DownloadFile($url, $file) }
            Log ("Downloaded {0:N1} MB" -f ((Get-Item $file).Length / 1MB))
            $sig = Get-AuthenticodeSignature -FilePath $file
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') { Log "Signature check failed for $kb ($($sig.Status)). Not installing."; continue }
            $p = Start-Process wusa.exe -ArgumentList "`"$file`" /quiet /norestart" -Wait -PassThru
            Log "$kb wusa exit code $($p.ExitCode) (0 = ok, 3010 = ok reboot needed, 2359302 = already installed, 2149842967 = not applicable)"
            if ($p.ExitCode -eq 3010) { $reboot = $true }
            elseif ($p.ExitCode -notin 0, 2359302) { Log "WARNING: $kb did not install cleanly. Check C:\Windows\Logs\CBS\CBS.log." }
        }
    } finally {
        if ($restoreDefer) { Set-ItemProperty $defK DeferQualityUpdatesPeriodInDays $restoreDefer; Log "Deferral restored to $restoreDefer." }
    }

    Show-FileVers
    foreach ($kb in $sel) { Log "$kb : $(if (Test-KbNeeded $kb) { 'file versions still below the MSRC fixed build (reboot, then run P again to recheck)' } else { 'file versions now meet the MSRC fixed build' })" }
    if (Ask-YN 'Reboot now?' $reboot) { Log 'Rebooting.'; Restart-Computer -Force }
    else { Log 'Reboot skipped. Reboot, then run P again to verify before the Keys step.' }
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