<#
.SYNOPSIS
    Non-destructive Windows DFIR live triage collector with SHA-256 integrity hash.
.DESCRIPTION
    Captures volatile process, network, persistence, and recent Security event
    artifacts into a timestamped ZIP bundle for Blue-Team incident analysis.
.EXAMPLE
    .\Collect-WindowsTriage.ps1 -CaseId "IR-2026-001"
#>
[CmdletBinding()]
param(
    [string]$CaseId = ('IR-' + (Get-Date -Format 'yyyyMMdd-HHmmss')),
    [string]$OutputRoot = (Join-Path $env:TEMP 'DFIR_Triage')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

$workDir = Join-Path $OutputRoot "$($env:COMPUTERNAME)_$CaseId"
New-Item -Path $workDir -ItemType Directory -Force | Out-Null

Write-Host "[DFIR] Collecting triage artifacts into $workDir ..." -ForegroundColor Cyan

# 1. Running processes with command lines
Get-CimInstance Win32_Process |
    Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine |
    Export-Csv (Join-Path $workDir 'processes.csv') -NoTypeInformation -Encoding UTF8

# 2. Active TCP connections
Get-NetTCPConnection |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess |
    Export-Csv (Join-Path $workDir 'tcp_connections.csv') -NoTypeInformation -Encoding UTF8

# 3. Non-Microsoft Scheduled Tasks
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
    Select-Object TaskName, TaskPath, State, Author |
    Export-Csv (Join-Path $workDir 'scheduled_tasks.csv') -NoTypeInformation -Encoding UTF8

# 4. Run keys persistence snapshot
$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
)
$runOut = foreach ($k in $runKeys) {
    if (Test-Path $k) {
        $props = (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }
        foreach ($p in $props) { [PSCustomObject]@{ Key = $k; Name = $p.Name; Value = $p.Value } }
    }
}
$runOut | Export-Csv (Join-Path $workDir 'registry_run_keys.csv') -NoTypeInformation -Encoding UTF8

# 5. Recent Security Events (4624, 4625, 4720, 4732)
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4720, 4732; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 500 |
    Select-Object TimeCreated, Id, LevelDisplayName, Message |
    Export-Csv (Join-Path $workDir 'security_events.csv') -NoTypeInformation -Encoding UTF8

# 6. Zip & SHA-256 Chain of Custody
$zipPath = "$workDir.zip"
Compress-Archive -Path "$workDir\*" -DestinationPath $zipPath -Force
$hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash
"$hash  $(Split-Path $zipPath -Leaf)" | Out-File -FilePath "$zipPath.sha256" -Encoding ASCII

Write-Host "[DFIR] Bundle created: $zipPath" -ForegroundColor Green
Write-Host "[DFIR] SHA-256       : $hash" -ForegroundColor Green
