param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$Evidence
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This account fixture only runs on a disposable GitHub-hosted runner.'
}
$packagePath = (Resolve-Path -LiteralPath $Package).Path
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$version = python (Join-Path $repo 'packaging/verify_release.py') --version
$work = New-Item -ItemType Directory -Path (Join-Path $env:PUBLIC "scope-standard-$([guid]::NewGuid())")
$account = $null
try {
    $fixturePackage = Join-Path $work.FullName 'scope.msix'
    $script = Join-Path $work.FullName 'Test-StandardUser.ps1'
    Copy-Item -LiteralPath $packagePath -Destination $fixturePackage
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Test-StandardUser.ps1') -Destination $script
    $name = 'scope-' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $password = ConvertTo-SecureString ('Aa9!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $name -Password $password -Description 'Disposable SCOPE MSIX test'
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (-not (Get-LocalGroupMember -SID $users | Where-Object SID -eq $account.SID)) {
        Add-LocalGroupMember -SID $users -Member $account
    }
    & icacls.exe $work.FullName /grant ("*$($account.SID.Value):(OI)(CI)RX") | Out-Null
    $credentials = [pscredential]::new(".\$name", $password)
    $stdout = Join-Path $work.FullName 'stdout.txt'
    $stderr = Join-Path $work.FullName 'stderr.txt'
    $parameters = @{
        FilePath = (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell/v1.0/powershell.exe')
        Credential = $credentials
        LoadUserProfile = $true
        WindowStyle = 'Hidden'
        PassThru = $true
        WorkingDirectory = $work.FullName
        ArgumentList = ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -Package "{1}" -Version {2}' -f $script, $fixturePackage, $version)
        RedirectStandardOutput = $stdout
        RedirectStandardError = $stderr
    }
    $run = Start-Process @parameters
    if (-not $run.WaitForExit(300000)) {
        $run.Kill($true)
        throw 'The standard-user MSIX test reached its time limit.'
    }
    $stages = @(Get-Content -LiteralPath $stdout | Where-Object { $_ -match '^SCOPE_STAGE_(START|TOKEN|INSTALL|VERSION|AUDIT|REMOVE)$' })
    if ($run.ExitCode -ne 0 -or 'STANDARD_USER_PASS' -notin (Get-Content -LiteralPath $stdout)) {
        $failure = (Get-Content -LiteralPath $stderr -Raw | Select-String -Pattern '0x[0-9A-Fa-f]{8}|SCOPE_CONTROL_(NET-001|DNS-001|WIN-004)' -AllMatches).Matches.Value | Sort-Object -Unique
        throw "The standard-user MSIX test did not pass (exit $($run.ExitCode), stages $stages, codes $failure)."
    }
    [ordered]@{
        commit = (git -C $repo rev-parse HEAD)
        msix_sha256 = (Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash.ToLowerInvariant()
        standard_user = 'PASS'
        install = 'PASS'
        powershell_collectors = 'PASS'
        uninstall = 'PASS'
    } | ConvertTo-Json | Set-Content -LiteralPath $Evidence -Encoding utf8
}
finally {
    if ($account) { Remove-LocalUser -SID $account.SID }
    $resolved = (Resolve-Path -LiteralPath $work.FullName).Path
    $prefix = (Resolve-Path -LiteralPath $env:PUBLIC).Path.TrimEnd('\') + '\scope-standard-'
    if ($resolved.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
