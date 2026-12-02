[CmdletBinding(DefaultParameterSetName='Store')]
param(
    [Parameter(Mandatory, ParameterSetName='Store')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$')]
    [string]$IdentityName,
    [Parameter(Mandatory, ParameterSetName='Store')]
    [ValidateNotNullOrEmpty()]
    [string]$Publisher,
    [Parameter(Mandatory, ParameterSetName='Test')]
    [switch]$TestIdentity,
    [Parameter(ParameterSetName='Test')]
    [switch]$UpgradeFixture,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$SdkBin
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$pythonPath = (Resolve-Path -LiteralPath $Python).Path
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($destination) -ne '.msix' -or (Test-Path -LiteralPath $destination)) {
    throw 'Choose a new output file with the .msix extension.'
}
if (-not $SdkBin) {
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
    $SdkBin = Get-ChildItem -LiteralPath $kits -Directory |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64' } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'makeappx.exe') } |
        Select-Object -First 1
}
if (-not $SdkBin) { throw 'Windows SDK MakeAppx.exe is required.' }
$makeappx = Join-Path (Resolve-Path -LiteralPath $SdkBin) 'makeappx.exe'
if ($TestIdentity) {
    $IdentityName = 'CipherGreyLabs.SCOPE.Test'
    $Publisher = 'CN=SCOPE MSIX Test'
}

$work = New-Item -ItemType Directory -Path (
    Join-Path ([IO.Path]::GetTempPath()) "scope-msix-build-$([guid]::NewGuid())"
)
Push-Location -LiteralPath $repo
try {
    $version = & $pythonPath -c 'from koaf import __version__; print(__version__)'
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Expected a three-part SCOPE version.' }
    $sourceVersion = & $pythonPath -c 'import runpy; print(runpy.run_path("src/koaf/__init__.py")["__version__"])'
    if ($sourceVersion -ne $version) { throw 'Build environment version differs from the checkout.' }
    $stage = New-Item -ItemType Directory -Path (Join-Path $work.FullName 'package')
    $assets = New-Item -ItemType Directory -Path (Join-Path $stage.FullName 'Assets')
    foreach ($target in @(
        @{ Name='scope-windows-x64'; Directory='GUI'; Mode='--windowed'; Entry='windows_gui_entry.py' },
        @{ Name='scope-cli-x64'; Directory='CLI'; Mode='--console'; Entry='entry.py' }
    )) {
        $resource = Join-Path $work.FullName "$($target.Name)-version.txt"
        & $pythonPath packaging/windows_version.py $resource "$($target.Name).exe" 'SCOPE assessment'
        $options = @(
            '--clean', '--noconfirm', '--onedir', $target.Mode, '--noupx', '--name', $target.Name,
            '--version-file', $resource, '--icon', (Join-Path $repo 'packaging/scope.ico'),
            '--paths', (Join-Path $repo 'src'), '--collect-data', 'koaf',
            '--workpath', (Join-Path $work.FullName 'build'),
            '--specpath', $work.FullName, '--distpath', $work.FullName,
            (Join-Path $repo "packaging/$($target.Entry)")
        )
        & $pythonPath -m PyInstaller @options
        Move-Item -LiteralPath (Join-Path $work.FullName $target.Name) -Destination (Join-Path $stage.FullName $target.Directory)
    }
    Copy-Item -LiteralPath 'LICENSE' -Destination (Join-Path $stage.FullName 'LICENSE.txt')
    & (Join-Path $PSScriptRoot 'New-LogoAssets.ps1') -Source 'src/koaf/assets/scope-icon.png' -Destination $assets.FullName
    [xml]$manifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'AppxManifest.xml') -Raw
    $manifest.Package.Identity.Name = $IdentityName
    $manifest.Package.Identity.Publisher = $Publisher
    $manifest.Package.Identity.Version = if ($UpgradeFixture) { "$version.1" } else { "$version.0" }
    $manifest.Save((Join-Path $stage.FullName 'AppxManifest.xml'))
    $candidate = Join-Path $work.FullName 'SCOPE.msix'
    & $makeappx pack /d $stage.FullName /p $candidate /h SHA256
    & $makeappx unpack /p $candidate /d (Join-Path $work.FullName 'validation') | Select-Object -Last 2
    [void](New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination))
    Move-Item -LiteralPath $candidate -Destination $destination
    Write-Output ("MSIX SHA-256 " + (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash)
}
finally {
    Pop-Location
    $targetPath = (Resolve-Path -LiteralPath $work.FullName).Path
    $tempPath = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if ($targetPath.StartsWith($tempPath + 'scope-msix-build-', [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $targetPath -Recurse -Force
    }
}
