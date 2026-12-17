# SENTINEL AI - Windows endpoint collector setup (H3.2). Run in an ADMINISTRATOR PowerShell.
# Built for this network by tools/ops/ingest_gateway_setup.py; do not edit (its SHA-256 is checked before it runs).
#
# Stage "install" (default):
#   1. checks; 2. collector files + CA certificate into C:\ProgramData\SentinelAI (SYSTEM + Administrators only)
#   3. Python 3.13 from python.org (signature checked: Python Software Foundation)
#   4. private Python environment with the "cryptography" package
#   5. Sysmon from Microsoft Sysinternals (signature checked: Microsoft) with the SENTINEL configuration
#   6. Windows audit policy: logons, account lockout, account and group changes, scheduled tasks; bigger Security log
#   7. collector key made HERE (the private key never leaves this computer); prints the command for Ubuntu
# Stage "finish" (-KeyId wlk_...): 8. connection test; 9. background task (SYSTEM, at startup); 10. live test.
# Undo: Unregister-ScheduledTask "SENTINEL AI Windows collector"; Sysmon64 -u; remove C:\ProgramData\SentinelAI;
#       uninstall Python from Settings > Apps; auditpol /restore is not needed (only extra auditing was enabled).
param([ValidateSet("install", "finish")][string]$Stage = "install", [string]$KeyId = "")
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Api = "__SENTINEL_API__"
$Tenant = "tenant_default"
$Root = "C:\ProgramData\SentinelAI"
$Code = "$Root\collector"
$Py = "$Root\venv\Scripts\python.exe"
$Key = "$Root\windows-collector.key"
$Pub = "$Root\windows-collector.pub"
$Ca = "$Code\sentinel-ca.pem"
$Log = "$Root\collector.log"
$TaskName = "SENTINEL AI Windows collector"
$Files = @{
__SENTINEL_FILES__
}

function Pass($m) { Write-Host "PASS: $m" -ForegroundColor Green }
function Fail($m) { Write-Host "FAIL: $m" -ForegroundColor Red; Write-Host "Paste everything above."; exit 1 }
function Step($m) { Write-Host ""; Write-Host "== $m" }
function Signed($path, $who) {
    $sig = Get-AuthenticodeSignature $path
    return ($sig.Status -eq "Valid" -and $sig.SignerCertificate.Subject -match [regex]::Escape($who))
}

Step "1. checks"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Fail "open PowerShell with 'Run as administrator' and run this again" }
if (-not [Environment]::Is64BitOperatingSystem) { Fail "64-bit Windows is required" }
Pass "administrator, 64-bit $((Get-CimInstance Win32_OperatingSystem).Caption)"

if ($Stage -eq "install") {
    Step "2. collector files"
    New-Item -ItemType Directory -Force -Path $Code | Out-Null
    icacls $Root /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    foreach ($name in $Files.Keys) {
        [IO.File]::WriteAllBytes("$Code\$name", [Convert]::FromBase64String($Files[$name]))
    }
    Copy-Item -Force $PSCommandPath "$Root\sentinel-windows-setup.ps1"
    Pass "$($Files.Count) files in $Code (readable by SYSTEM and Administrators only)"

    Step "3. Python"
    $python = "C:\Program Files\Python313\python.exe"
    if (Test-Path $python) {
        Pass "already installed: $(& $python --version)"
    } else {
        $links = (Invoke-WebRequest "https://www.python.org/ftp/python/" -UseBasicParsing).Links.href |
            Where-Object { $_ -match '^3\.13\.(\d+)/$' } |
            Sort-Object { [int]($_ -replace '^3\.13\.(\d+)/$', '$1') } -Descending
        $installer = "$env:TEMP\python-sentinel.exe"; $got = $null
        foreach ($l in $links) {
            $v = $l.TrimEnd('/')
            try { Invoke-WebRequest "https://www.python.org/ftp/python/$v/python-$v-amd64.exe" -OutFile $installer -UseBasicParsing; $got = $v; break } catch { }
        }
        if (-not $got) { Fail "could not download Python 3.13 from python.org" }
        if (-not (Signed $installer "Python Software Foundation")) { Remove-Item $installer; Fail "Python installer signature is not valid - not installed" }
        Pass "downloaded Python $got (signature: Python Software Foundation)"
        $p = Start-Process $installer -Wait -PassThru -ArgumentList "/quiet", "InstallAllUsers=1", "PrependPath=0",
            "Include_test=0", "Include_doc=0", "Include_tcltk=0", "Include_launcher=0", "Shortcuts=0", '"TargetDir=C:\Program Files\Python313"'
        Remove-Item $installer
        if ($p.ExitCode -ne 0 -or -not (Test-Path $python)) { Fail "Python installer exited $($p.ExitCode)" }
        Pass "installed $(& $python --version)"
    }

    Step "4. collector environment"
    if (-not (Test-Path $Py)) { & $python -m venv "$Root\venv"; if ($LASTEXITCODE) { Fail "could not create the Python environment" } }
    & $Py -m pip install --disable-pip-version-check --quiet "cryptography>=44"
    if ($LASTEXITCODE) { Fail "could not install the cryptography package" }
    & $Py -c "import cryptography, sys; print('cryptography', cryptography.__version__)"
    Pass "environment ready"

    Step "5. Sysmon"
    $sysmonSvc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
    if ($sysmonSvc) {
        & "$env:windir\Sysmon64.exe" -c "$Code\sysmon-config.xml" | Out-Null
        if ($LASTEXITCODE) { Fail "Sysmon rejected the configuration (exit $LASTEXITCODE)" }
        Pass "Sysmon already installed: configuration updated"
    } else {
        $zip = "$env:TEMP\Sysmon.zip"; $dir = "$env:TEMP\SysmonSentinel"
        Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
        Expand-Archive $zip -DestinationPath $dir -Force
        if (-not (Signed "$dir\Sysmon64.exe" "Microsoft Corporation")) { Fail "Sysmon signature is not valid - not installed" }
        & "$dir\Sysmon64.exe" -accepteula -i "$Code\sysmon-config.xml" | Out-Null
        Remove-Item -Recurse -Force $zip, $dir
    }
    Start-Sleep 3
    if ((Get-Service Sysmon64 -ErrorAction SilentlyContinue).Status -ne "Running") { Fail "Sysmon service is not running" }
    wevtutil gl "Microsoft-Windows-Sysmon/Operational" | Out-Null
    if ($LASTEXITCODE) { Fail "Sysmon event log not found" }
    Pass "Sysmon running (signature: Microsoft), log Microsoft-Windows-Sysmon/Operational"

    Step "6. audit policy"
    # GUIDs work on every Windows language: Logon, Account Lockout, User Account Management,
    # Security Group Management, Other Object Access Events (scheduled tasks, 4698)
    $sub = @{ "Logon" = "{0CCE9215-69AE-11D9-BED3-505054503030}"; "Account Lockout" = "{0CCE9217-69AE-11D9-BED3-505054503030}";
              "User Account Management" = "{0CCE9235-69AE-11D9-BED3-505054503030}"; "Security Group Management" = "{0CCE9237-69AE-11D9-BED3-505054503030}";
              "Other Object Access Events" = "{0CCE9227-69AE-11D9-BED3-505054503030}" }
    foreach ($n in $sub.Keys) {
        auditpol /set /subcategory:"$($sub[$n])" /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE) { Fail "auditpol could not enable $n" }
        $line = (auditpol /get /subcategory:"$($sub[$n])" /r | ConvertFrom-Csv | Select-Object -First 1)
        if ($line.'Inclusion Setting' -notmatch "Success and Failure") { Fail "$n is '$($line.'Inclusion Setting')'" }
    }
    wevtutil sl Security /ms:134217728
    Pass "auditing on: $($sub.Keys -join ', '); Security log 128 MB"

    Step "7. collector key (made here; the private key never leaves this computer)"
    if (-not (Test-Path $Key)) {
        & $Py "$Code\make_collector_key.py" --private-key-file $Key --public-key-file $Pub | Out-Null
        if ($LASTEXITCODE) { Fail "key was not created" }
    }
    $acl = (icacls $Key) -join " "
    if ($acl -match "Users|Everyone|Authenticated") { Fail "private key is readable by normal users: $acl" }
    Pass "private key $Key (SYSTEM and Administrators only)"
    if (Test-Path "$Root\key-id.txt") {
        $known = (Get-Content "$Root\key-id.txt" -Raw).Trim()
        Write-Host ""
        Write-Host "This key is already registered as $known. NEXT, in this window:" -ForegroundColor Yellow
        Write-Host "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Root\sentinel-windows-setup.ps1 -Stage finish -KeyId $known"
        exit 0
    }
    Write-Host ""
    Write-Host "NEXT: on the UBUNTU VM, paste these lines (the public key is not secret):" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "cat > ~/windows-collector.pub <<'PUB'"
    Get-Content $Pub | ForEach-Object { Write-Host $_ }
    Write-Host "PUB"
    Write-Host "bash ~/h3w-register.sh"
    exit 0
}

# ---- finish -----------------------------------------------------------------------------------
if ($KeyId -notmatch '^wlk_[0-9a-f]{32}$') { Fail "-KeyId must be wlk_ followed by 32 hex characters" }
if (-not (Test-Path $Py) -or -not (Test-Path $Key)) { Fail "run the install stage first" }

Step "8. connection to SENTINEL"
$test = @"
import ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile=sys.argv[2])
print(urllib.request.urlopen(sys.argv[1] + '/health/ready', context=ctx, timeout=10).status)
"@
try { $status = & $Py -c $test $Api $Ca 2>&1 } catch { $status = "$_" }
if ("$status" -ne "200") { Fail "cannot reach $Api over verified TLS: $status" }
Pass "$Api answers over TLS (certificate checked against the SENTINEL CA)"

Step "9. background task"
Set-Content -Path "$Root\key-id.txt" -Value $KeyId -Encoding ascii
$arguments = "`"$Code\windows_collector.py`" --api $Api --ca-file `"$Ca`" --tenant $Tenant --key-id $KeyId " +
             "--private-key-file `"$Key`" --log-file `"$Log`" --start-at-end --follow"
$action = New-ScheduledTaskAction -Execute $Py -Argument $arguments -WorkingDirectory $Code
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName $TaskName
$started = $false
for ($i = 0; $i -lt 12; $i++) {
    Start-Sleep 5
    if ((Test-Path $Log) -and (Select-String -Path $Log -Pattern "Windows collector started" -Quiet)) { $started = $true; break }
}
if (-not $started) { if (Test-Path $Log) { Get-Content $Log -Tail 10 }; Fail "collector did not start" }
if ((Get-ScheduledTask -TaskName $TaskName).State -ne "Running") { Get-Content $Log -Tail 10; Fail "task is not running" }
Pass "task '$TaskName' running as SYSTEM, starts with Windows; log $Log"

Step "10. live test (a harmless encoded PowerShell command and one wrong password)"
Start-Sleep 8
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'SENTINEL H3.2 live check'"))
powershell.exe -NoProfile -EncodedCommand $encoded | Out-Null
cmd.exe /c "net use \\localhost\IPC$ /user:sentinel_probe Not-The-Password-1 >nul 2>&1"
$okProcess = $false; $okLogon = $false
for ($i = 0; $i -lt 18; $i++) {
    Start-Sleep 5
    $okProcess = Select-String -Path $Log -Pattern "accepted .*-EncodedCommand $([regex]::Escape($encoded))" -Quiet
    $okLogon = Select-String -Path $Log -Pattern "accepted .*Failed logon .*sentinel_probe" -Quiet
    if ($okProcess -and $okLogon) { break }
}
Get-Content $Log -Tail 300 | Select-String -Pattern "sentinel_probe|SENTINEL H3.2|$([regex]::Escape($encoded.Substring(0,20)))" | Select-Object -Last 3 | ForEach-Object { "   " + $_.Line }
if (-not $okProcess) { Fail "the Sysmon process event was not sent (see $Log)" }
if (-not $okLogon) { Fail "the failed logon (Security log) was not sent (see $Log)" }
Pass "Sysmon and Security events reach SENTINEL"
Write-Host ""
Write-Host "ALL STEPS PASSED: Windows endpoint telemetry is live." -ForegroundColor Green
Write-Host "On the dashboard: Threat Detection -> 'Encoded PowerShell command' -> Key facts -> Program."
