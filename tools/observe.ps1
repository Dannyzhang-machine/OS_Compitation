param(
    [ValidateSet('doctor','build','run','capture')][string]$Action = 'run',
    [string]$Project = 'code_all',
    [ValidateRange(0,5)][int]$Stage = 5,
    [ValidateSet('general','targeted','processes','overview','instructions')][string]$Mode = 'general',
    [string]$Program = '',
    [int]$TargetPid = -1,
    [string]$SendText = '',
    [int]$Seconds = -1,
    [string]$Output = '',
    [string]$Distro = 'Ubuntu-24.04'
)
$root = Split-Path -Parent $PSScriptRoot
$portableRoot = $root.Replace('\', '/')
$convertedRoot = & wsl.exe -d $Distro --exec wslpath -a $portableRoot
if ($LASTEXITCODE -ne 0 -or -not $convertedRoot) { throw 'WSL path conversion failed' }
$linuxRoot = ($convertedRoot -join "`n").Trim()
$observeArgs = @('tools/observe.py', $Action, '--project', $Project, '--mode', $Mode)
if ($Project -eq 'code_all') { $observeArgs += @('--stage', $Stage) }
if ($Program) { $observeArgs += @('--program', $Program) }
if ($TargetPid -ge 0) { $observeArgs += @('--pid', $TargetPid) }
if ($SendText) { $observeArgs += @('--send-text', $SendText) }
if ($Seconds -ge 0) { $observeArgs += @('--seconds', $Seconds) }
if ($Output) { $observeArgs += @('--output', $Output) }
& wsl.exe -d $Distro --cd $linuxRoot --exec python3 @observeArgs
exit $LASTEXITCODE
