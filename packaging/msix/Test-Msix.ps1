param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Upgrade,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Evidence,
    [switch]$RequireStandardUser,
    [switch]$RequireBrowser
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($PSVersionTable.PSEdition -eq 'Core') {
    Import-Module Appx -UseWindowsPowerShell -WarningAction SilentlyContinue
}
$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($RequireStandardUser -and $elevated) { throw 'Run this test from a standard user session.' }
$scope = 'CipherGreyLabs.SCOPE.Test'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$pythonPath = (Resolve-Path -LiteralPath $Python).Path
$packagePath = (Resolve-Path -LiteralPath $Package).Path
$upgradePath = (Resolve-Path -LiteralPath $Upgrade).Path
$evidencePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Evidence)
$installedCli = Join-Path $env:LOCALAPPDATA 'Microsoft/WindowsApps/scope-msix-cli.exe'
if (Get-AppxPackage -Name $scope) { throw 'The test package must be absent before testing.' }
if (Get-Item -LiteralPath $installedCli -Force -ErrorAction SilentlyContinue) {
    throw 'The SCOPE MSIX console alias must be absent before testing.'
}

Push-Location -LiteralPath $repo
try {
    Add-AppxPackage -Path $packagePath
    $initial = Get-AppxPackage -Name $scope
    if (-not $initial) { throw 'Package registration missing after install.' }
    & $pythonPath packaging/smoke_exe.py $installedCli
    $native = & $pythonPath -m koaf --audit --json --redact | ConvertFrom-Json
    $packaged = & $installedCli --audit --json --redact | ConvertFrom-Json
    foreach ($control in @('NET-001','DNS-001','WIN-001','WIN-004')) {
        $left = $native.findings | Where-Object control_id -eq $control
        $right = $packaged.findings | Where-Object control_id -eq $control
        if ($left.outcome -eq 'UNKNOWN' -or $right.outcome -ne $left.outcome -or
            $right.execution -ne $left.execution) {
            throw "Collector parity failed for $control"
        }
    }
    $browserOption = if ($RequireBrowser) { @('--require-browser') } else { @() }
    $activation = & $pythonPath packaging/smoke_msix.py $initial.PackageFamilyName $initial.PackageFullName @browserOption | ConvertFrom-Json
    if ($activation.activated_app_elevated -isnot [bool] -or
        ($RequireStandardUser -and $activation.activated_app_elevated)) {
        throw 'Package activation did not prove the expected user privilege.'
    }
    Write-Output 'Installed package activation, identity and dashboard shutdown passed.'

    Add-AppxPackage -Path $upgradePath
    $upgraded = Get-AppxPackage -Name $scope
    if (-not $upgraded -or ([version]$upgraded.Version -le [version]$initial.Version) -or
        $upgraded.PackageFamilyName -ne $initial.PackageFamilyName) {
        throw 'Package did not upgrade under the same identity.'
    }
    $version = & $pythonPath -m koaf --version
    if ((& $installedCli --version) -ne $version) { throw 'The upgraded CLI did not start.' }
}
finally {
    try {
        Get-AppxPackage -Name $scope | Remove-AppxPackage
    }
    finally {
        Pop-Location
    }
}
if (Get-AppxPackage -Name $scope) { throw 'Package registration remains after uninstall.' }
if (Get-Item -LiteralPath $installedCli -Force -ErrorAction SilentlyContinue) {
    throw 'The SCOPE MSIX console alias remains after uninstall.'
}
[void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $evidencePath))
[ordered]@{
    commit = (git -C $repo rev-parse HEAD)
    msix_sha256 = (Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash.ToLowerInvariant()
    upgrade_sha256 = (Get-FileHash -LiteralPath $upgradePath -Algorithm SHA256).Hash.ToLowerInvariant()
    test_identity = $scope
    elevated = $elevated
    activated_app_elevated = $activation.activated_app_elevated
    install = 'PASS'
    collector_parity = 'PASS'
    native_activation_and_loopback_cleanup = 'PASS'
    default_browser_page = if ($RequireBrowser) { 'PASS' } else { 'NOT_REQUIRED' }
    upgrade = 'PASS'
    uninstall = 'PASS'
} | ConvertTo-Json | Set-Content -LiteralPath $evidencePath -Encoding utf8
