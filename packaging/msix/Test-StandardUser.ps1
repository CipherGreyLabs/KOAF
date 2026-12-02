param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Version
)

$ErrorActionPreference = 'Stop'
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
$alias = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Microsoft/WindowsApps/scope-msix-cli.exe'
try {
    Write-Output 'SCOPE_STAGE_INSTALL'
    Add-AppxPackage -Path $Package
    if (-not (Get-AppxPackage -Name $identity)) { throw 'Registration was not found.' }
    Write-Output 'SCOPE_STAGE_VERSION'
    if ((& $alias --version) -ne $Version) { throw 'Installed version mismatch.' }
    Write-Output 'SCOPE_STAGE_AUDIT'
    $report = & $alias --audit --json --redact | ConvertFrom-Json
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
