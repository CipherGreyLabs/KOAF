param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Version
)

$ErrorActionPreference = 'Stop'
Write-Output 'SCOPE_STAGE_START'
$PSNativeCommandUseErrorActionPreference = $true
if ($PSVersionTable.PSEdition -eq 'Core') {
    Import-Module Appx -UseWindowsPowerShell -WarningAction SilentlyContinue
}
$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The packaged collector test requires a standard user.'
}
$identity = 'CipherGreyLabs.SCOPE.Test'
Write-Output 'SCOPE_STAGE_TOKEN'
try {
    Write-Output 'SCOPE_STAGE_INSTALL'
    Add-AppxPackage -Path $Package
    if (-not (Get-AppxPackage -Name $identity)) { throw 'Registration was not found.' }
    Write-Output 'SCOPE_STAGE_VERSION'
    $local = [Environment]::GetFolderPath('LocalApplicationData', 'Create')
    if (-not $local) {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $profile = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -Name ProfileImagePath).ProfileImagePath
        $local = Join-Path ([Environment]::ExpandEnvironmentVariables($profile)) 'AppData/Local'
    }
    $alias = Join-Path $local 'Microsoft/WindowsApps/scope-msix-cli.exe'
    $installedVersion = & $alias --version
    if ($LASTEXITCODE -ne 0 -or $installedVersion -ne $Version) { throw 'Installed version mismatch.' }
    Write-Output 'SCOPE_STAGE_AUDIT'
    $json = & $alias --audit --json --redact
    if ($LASTEXITCODE -ne 0) { throw 'Installed audit failed.' }
    $report = ($json -join "`n") | ConvertFrom-Json
    if ($report.redacted -ne $true -or $report.scope.external_enabled -ne $false) {
        throw 'Unexpected report scope or redaction.'
    }
    foreach ($id in @('NET-001','DNS-001','WIN-004')) {
        $rows = @($report.findings | Where-Object control_id -eq $id)
        if ($rows.Count -ne 1 -or $rows[0].execution -ne 'COMPLETED' -or
            $rows[0].outcome -eq 'UNKNOWN') {
            throw "SCOPE_CONTROL_$id"
        }
    }
}
finally {
    Write-Output 'SCOPE_STAGE_REMOVE'
    Get-AppxPackage -Name $identity | Remove-AppxPackage
}
if (Get-AppxPackage -Name $identity) { throw 'Registration remained after removal.' }
Write-Output 'STANDARD_USER_PASS'
