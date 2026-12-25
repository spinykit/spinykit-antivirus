# Installs, upgrades and uninstalls dist\SpinykitSetup.exe for real, starts the app, and checks what is there and
# what is left. It wipes Spinykit's data folder, so it only runs on a GitHub runner.
if (-not $env:GITHUB_ACTIONS) { throw 'Only for GitHub runners: this removes the Spinykit installed for this user' }
$ErrorActionPreference = 'Stop'
$env:SPINY_NO_UPDATE = '1' # a test build's throwaway key can't open the published signatures

$root = Split-Path $PSScriptRoot
$new = "$root\dist\SpinykitSetup.exe"
$app = "$env:LOCALAPPDATA\Programs\Spinykit"
$exe = "$app\spinykit.exe"
$data = "$env:LOCALAPPDATA\Spinykit"
$downloads = "$HOME\Downloads"
$decoys = "$([Environment]::GetFolderPath('MyDocuments'))\!spinykit-guard.docx", "$([Environment]::GetFolderPath('Desktop'))\!spinykit-guard.docx"
$startMenu = "$([Environment]::GetFolderPath('Programs'))\Spinykit\Spinykit Antivirus.lnk"
$desktopIcon = "$([Environment]::GetFolderPath('Desktop'))\Spinykit Antivirus.lnk"
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$menus = 'HKCU:\Software\Classes\*\shell\Spinykit', 'HKCU:\Software\Classes\Directory\shell\Spinykit'
$appId = 'HKCU:\Software\Classes\AppUserModelId\Spinykit.Antivirus'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B0F3D52-8E1C-4C1B-9B7A-5A1D2E7C9F31}_is1'
$version = (Select-String "$root\rust\Cargo.toml" -Pattern '^version = "(.+)"')[0].Matches[0].Groups[1].Value
$failed = 0

function Check($what, $ok) {
    if ($ok) { Write-Host "  ok    $what" } else { Write-Host "::error::$what"; $script:failed++ }
}
function Wait-For([scriptblock]$cond, $seconds = 60) {
    for ($i = 0; $i -lt $seconds * 2 -and -not (& $cond); $i++) { Start-Sleep -Milliseconds 500 }
    [bool](& $cond)
}
# Freezes a setup or uninstall file for good just before it closes the app, as when the app is ended while it checks that
# file. Not sooner: the unpacked program talks to it while starting, and an app that still runs would let it go on
Add-Type -Namespace Test -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h);'
function Freeze($p, $name, $when, $wait = 0) {
    $h = $p.Handle
    $until = (Get-Date).AddSeconds(30)
    while (-not ($child = Get-Process $when -ErrorAction Ignore) -and (Get-Date) -lt $until) { }
    Start-Sleep -Milliseconds $wait
    Check "$name`: its first program is frozen" ($child -and [Test.Nt]::NtSuspendProcess($h) -eq 0)
}
function Autostart { (Get-ItemProperty $run).Spinykit }
# run from Downloads with the mark of the web, as a user would, while the app (if running) watches that folder
function Install($setup, $name, [switch]$frozen) {
    $copy = "$downloads\SpinykitSetup.exe"
    # Windows may still be reading the copy from the last install
    if (-not (Wait-For { try { Copy-Item $setup $copy -Force; $true } catch { $false } })) { throw "$copy stays in use" }
    Set-Content $copy -Stream Zone.Identifier "[ZoneTransfer]`r`nZoneId=3"
    Start-Sleep 5
    # -NoNewWindow starts it directly: through the shell, the mark opens a prompt that nobody here can click
    $p = Start-Process $copy -PassThru -NoNewWindow -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$env:RUNNER_TEMP\setup-$name.log`""
    if ($frozen) { Freeze $p $name SpinykitSetup.tmp 500 }
    $done = $p.WaitForExit(300000)
    Check "$name`: setup finishes with code 0" ($done -and $p.ExitCode -eq 0)
}
function Uninstall($name) {
    $p = Start-Process "$app\unins000.exe" -PassThru -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$env:RUNNER_TEMP\setup-$name.log`""
    Freeze $p $name taskkill
    # the unpacked program goes on deleting for a moment after the first one ends
    Check "$name`: finishes" ($p.WaitForExit(120000) -and (Wait-For { -not (Get-Process _unins*, _iu* -ErrorAction Ignore) }))
    Check "$name`: app stopped" (Wait-For { -not (Get-Process spinykit -ErrorAction Ignore) } 10)
    Check "$name`: program folder gone" (Wait-For { -not (Test-Path $app) } 10)
    Check "$name`: Start menu entry gone" (-not (Test-Path (Split-Path $startMenu)))
    Check "$name`: autostart gone" (-not (Autostart))
    foreach ($k in $menus + $appId + $uninstallKey) { Check "$name`: $k gone" (-not (Test-Path -LiteralPath $k)) }
    Check "$name`: ransomware decoys gone" (-not (Test-Path $decoys[0]) -and -not (Test-Path $decoys[1]))
}
function Start-App($name) {
    Remove-Item $decoys -Force -ErrorAction Ignore
    $p = Start-Process $exe '--minimized' -PassThru
    Check "$name`: protection starts (decoys placed)" (Wait-For { (Test-Path $decoys[0]) -and (Test-Path $decoys[1]) })
    Start-Sleep 20
    Check "$name`: app still running after 20 s" (-not $p.HasExited)
    Check "$name`: window has its page (WebView2 started)" (Test-Path "$data\webview\EBWebView")
    $p
}
function Check-Installed($name) {
    Check "$name`: the new program is in place" ((Get-FileHash $exe).Hash -eq (Get-FileHash "$root\rust\target\release\spinykit.exe").Hash)
    Check "$name`: WebView2Loader.dll and icon" ((Test-Path "$app\WebView2Loader.dll") -and (Test-Path "$app\icon.ico"))
    Check "$name`: Start menu entry opens the app" ((Test-Path $startMenu) -and (New-Object -ComObject WScript.Shell).CreateShortcut($startMenu).TargetPath -eq $exe)
    Check "$name`: no desktop icon unless asked" (-not (Test-Path $desktopIcon))
    Check "$name`: listed in Windows as $version" ((Get-ItemProperty $uninstallKey).DisplayVersion -eq $version)
    foreach ($k in $menus) {
        Check "$name`: $k" ((Get-Item -LiteralPath $k).GetValue('') -eq 'Scan with Spinykit' -and
            (Get-Item -LiteralPath "$k\command").GetValue('') -eq "`"$exe`" --scan `"%1`"")
    }
}
function Quarantine-Hashes { (Get-ChildItem "$data\quarantine" -File | Sort-Object Name | Get-FileHash).Hash -join ',' }
function Settings { Get-Content "$data\settings.json" -Raw | ConvertFrom-Json }

if ((Test-Path $app) -or (Test-Path $data)) { throw 'Spinykit is already here' }
New-Item -ItemType Directory $downloads, $data -Force | Out-Null

Write-Host "== Fresh install of $version"
Install $new 'install'
Check-Installed 'install'
Check 'install: starts with Windows' ((Autostart) -eq "`"$exe`" --minimized")

# "1": as a download. Any unsigned download is "suspicious", so for the installer only a threat is a failure
"1$new", "0$exe" | Set-Content "$env:RUNNER_TEMP\check.txt"
cmd /c "`"$exe`" --check < `"$env:RUNNER_TEMP\check.txt`" > `"$env:RUNNER_TEMP\found.json`""
$found = Get-Content "$env:RUNNER_TEMP\found.json"
Write-Host ($found -join "`n")
# a finished file is a line [its number in check.txt, sha256, findings]; no sha256 if it could not be read. Any order
$rows = @($found -like '[[]*' | ForEach-Object { ConvertFrom-Json $_ -NoEnumerate })
$setupRow = $rows.Where({ $_[0] -eq 0 })[0]
$exeRow = $rows.Where({ $_[0] -eq 1 })[0]
Check 'Spinykit sees no threat in its own installer' ($setupRow -and $setupRow[1] -and -not ($setupRow[2] | Where-Object { $_[0] -eq 'threat' }))
Check 'Spinykit finds nothing in its own program' ($exeRow -and $exeRow[1] -and $exeRow[2].Count -eq 0)

'{"on_threat":"quarantine","keep_days":90,"daily":false,"welcomed":true}' | Set-Content "$data\settings.json"
$p = Start-App 'install'
# EICAR, the harmless antivirus test file; in two parts so this script is not flagged itself
[IO.File]::WriteAllText("$downloads\test.com", 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE!$H+H*')
Check 'a test virus in Downloads is quarantined' (Wait-For { (Test-Path "$data\quarantine\*.json") -and -not (Test-Path "$downloads\test.com") })
$menu = (Get-Item -LiteralPath "$($menus[0])\command").GetValue('').Replace('%1', "$root\README.md")
cmd /c "start `"`" /wait $menu"
Check 'right-click scan is handed to the running app' ((Get-Process spinykit).Id -contains $p.Id -and (Wait-For { -not (Test-Path "$data\open\request") } 10))

Write-Host "== The same installer again, over the running app, with start-with-Windows turned off"
Stop-Process $p -Force; $p.WaitForExit()
Remove-ItemProperty $run Spinykit
$s = Settings; $s | Add-Member autostart $false -Force; $s | ConvertTo-Json | Set-Content "$data\settings.json"
$p = Start-App 'before upgrade'
$q = Quarantine-Hashes
Check 'before upgrade: start-with-Windows is off' (-not (Autostart))
Install $new 'upgrade' -frozen
Check 'upgrade: the running app was closed' $p.HasExited
Check-Installed 'upgrade'
Check 'upgrade: start-with-Windows stays off' (-not (Autostart))
Check 'upgrade: settings kept' ((Settings).on_threat -eq 'quarantine' -and (Settings).keep_days -eq 90)
Check 'upgrade: quarantine kept' ($q -and (Quarantine-Hashes) -eq $q)
$p = Start-App 'after upgrade'

Write-Host '== Silent uninstall while the app runs and quarantine holds a file'
Uninstall 'uninstall'
Check 'uninstall: quarantined file kept' ((Quarantine-Hashes) -eq $q)
$left = (Get-ChildItem $data -Force).Name
Check "uninstall: nothing else left in the data folder (left: $left)" ("$left" -eq 'quarantine')

Write-Host '== Upgrade from the published 0.5.0'
Remove-Item $data -Recurse -Force
New-Item -ItemType Directory "$data\quarantine" -Force | Out-Null
$old = "$env:RUNNER_TEMP\SpinykitSetup-0.5.0.exe"
Invoke-WebRequest https://github.com/spinykit/spinykit-antivirus/releases/download/v0.5.0/SpinykitSetup.exe -OutFile $old
Install $old '0.5.0'
Check '0.5.0 is installed' ((Get-ItemProperty $uninstallKey).DisplayVersion -eq '0.5.0')
'{"daily":false,"usb":false,"welcomed":true,"autostart":true}' | Set-Content "$data\settings.json"
Set-ItemProperty $run Spinykit "`"$exe`" --minimized"
'scrambled' | Set-Content "$data\quarantine\1-abc.bin"
'{"path":"C:\\x.exe","reason":"test","time":1,"size":9,"sha256":"00"}' | Set-Content "$data\quarantine\1-abc.json"
$q = Quarantine-Hashes
$p = Start-App '0.5.0'
Install $new 'from-0.5.0'
Check 'from 0.5.0: the running app was closed' $p.HasExited
Check-Installed 'from 0.5.0'
Check 'from 0.5.0: still starts with Windows' ((Autostart) -eq "`"$exe`" --minimized")
Check 'from 0.5.0: settings kept' ((Settings).usb -eq $false -and (Settings).autostart -eq $true)
Check 'from 0.5.0: quarantine kept' ((Quarantine-Hashes) -eq $q)
$p = Start-App 'from 0.5.0'

Write-Host '== Uninstall with an empty quarantine'
Remove-Item "$data\quarantine\*"
Uninstall 'uninstall-empty'
Check "uninstall-empty: data folder gone (left: $((Get-ChildItem $data -Force -Recurse -ErrorAction Ignore | Select-Object -First 5).FullName))" (-not (Test-Path $data))
Write-Host 'Registry values that still mention Spinykit:'
reg query HKCU\Software /s /f spinykit | Select-Object -First 40 | Write-Host

if ($failed) { Write-Host "::error::$failed checks failed"; exit 1 }
Write-Host 'All checks passed'
exit 0
