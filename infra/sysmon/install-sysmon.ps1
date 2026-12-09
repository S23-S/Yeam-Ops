<#
  Installs (or updates) Microsoft Sysinternals Sysmon with the Yeam Ops configuration.
  Run in an elevated PowerShell (Run as administrator) on each Windows machine:

      powershell -ExecutionPolicy Bypass -File install-sysmon.ps1

  The Wazuh agent already collects the Sysmon log: Yeam's baseline adds
  "Microsoft-Windows-Sysmon/Operational" to every Windows machine's agent config.
  Uninstall:  & "$env:ProgramData\YeamSysmon\Sysmon64.exe" -u
#>
$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script in an elevated PowerShell (Run as administrator)."
}
$dir = Join-Path $env:ProgramData "YeamSysmon"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$config = Join-Path $dir "yeam-sysmon.xml"
Copy-Item -Force (Join-Path $PSScriptRoot "yeam-sysmon.xml") $config

$exe = Join-Path $dir "Sysmon64.exe"
if (-not (Test-Path $exe)) {
    $zip = Join-Path $dir "Sysmon.zip"
    Write-Host "Downloading Sysmon from Microsoft Sysinternals..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip
    Expand-Archive -Force -Path $zip -DestinationPath $dir
    Remove-Item $zip
    $sig = Get-AuthenticodeSignature $exe
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Microsoft Corporation") {
        Remove-Item $exe
        throw "Sysmon64.exe signature check failed ($($sig.Status)). Not installing."
    }
}
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    Write-Host "Sysmon already installed: updating the configuration."
    & $exe -c $config
} else {
    Write-Host "Installing Sysmon..."
    & $exe -accepteula -i $config
}
Get-Service Sysmon64 | Format-Table Name, Status -AutoSize
Write-Host "Done. Sysmon events will appear in Yeam Ops within a minute (Hunt: search a process name)."
