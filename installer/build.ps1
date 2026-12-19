[CmdletBinding()]
param(
    [switch]$SkipBuildEnvironment
)

$ErrorActionPreference = 'Stop'
$InstallerDir = $PSScriptRoot
$ProjectRoot = Split-Path -Parent $InstallerDir
$BuildVenv = Join-Path $InstallerDir '.venv-build'
$BuildPython = Join-Path $BuildVenv 'Scripts\python.exe'
$AppExe = Join-Path $ProjectRoot 'dist\SentinelXAgent.exe'
$SetupExe = Join-Path $ProjectRoot 'dist\SENTINEL-X-Setup.exe'
$SpecDir = Join-Path $InstallerDir 'build'

function Find-InnoCompiler {
    $onPath = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $candidates = @(
        (Join-Path $env:ProgramFiles 'Inno Setup 7\ISCC.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 7\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 7\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    )
    return $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}

$IsccPath = Find-InnoCompiler
if (-not $IsccPath) {
    throw 'Inno Setup ISCC.exe was not found. Install Inno Setup 7 or 6, then rerun this script.'
}

if (-not $SkipBuildEnvironment) {
    $SystemPython = Get-Command python.exe -ErrorAction SilentlyContinue
    if (-not $SystemPython) { throw 'Python 3.12 or newer is required on PATH.' }
    if (-not (Test-Path -LiteralPath $BuildPython)) {
        & $SystemPython.Source -m venv $BuildVenv
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the isolated packaging environment.' }
    }
    & $BuildPython -m pip install --disable-pip-version-check -r (Join-Path $InstallerDir 'requirements-build.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Could not install the pinned packaging dependency.' }
} elseif (-not (Test-Path -LiteralPath $BuildPython)) {
    throw "Build environment not found at $BuildPython. Run without -SkipBuildEnvironment first."
}

& $BuildPython (Join-Path $InstallerDir 'create_icon.py')
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the SENTINEL X application icon.' }

$PythonVersionOutput = & $BuildPython --version
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the build Python version.' }
$PythonVersion = ($PythonVersionOutput -split '\s+')[-1]
$VersionParts = $PythonVersion.Split('.') | ForEach-Object { [int]$_ }
if (($VersionParts[0] -lt 3) -or (($VersionParts[0] -eq 3) -and ($VersionParts[1] -lt 12))) {
    throw "Python 3.12 or newer is required; found $PythonVersion."
}

New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot 'dist'), $SpecDir | Out-Null
if (Test-Path -LiteralPath $AppExe) { Remove-Item -LiteralPath $AppExe -Force }
& $BuildPython -m PyInstaller --noconfirm --clean --onefile --console `
    --name SentinelXAgent `
    --icon (Join-Path $InstallerDir 'assets\sentinel_x.ico') `
    --paths (Join-Path $ProjectRoot 'windows-agent') `
    --hidden-import sentinel_agent.ui `
    --hidden-import sentinel_agent.service `
    --hidden-import sentinel_agent.rpc `
    --hidden-import servicemanager `
    --hidden-import win32service `
    --hidden-import win32serviceutil `
    --hidden-import win32event `
    --hidden-import win32api `
    --hidden-import win32con `
    --hidden-import win32timezone `
    --collect-all mss --collect-all PIL `
    --distpath (Join-Path $ProjectRoot 'dist') `
    --workpath $SpecDir --specpath $InstallerDir `
    (Join-Path $ProjectRoot 'windows-agent\sentinel_agent\__main__.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed to package the Agent.' }
if (-not (Test-Path -LiteralPath $AppExe)) { throw 'PyInstaller finished without producing SentinelXAgent.exe.' }

if (Test-Path -LiteralPath $SetupExe) { Remove-Item -LiteralPath $SetupExe -Force }
& $IsccPath (Join-Path $InstallerDir 'SENTINEL-X.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed to compile the installer.' }
if (-not (Test-Path -LiteralPath $SetupExe)) { throw 'Inno Setup finished without producing SENTINEL-X-Setup.exe.' }

$AppInfo = Get-Item -LiteralPath $AppExe
$SetupInfo = Get-Item -LiteralPath $SetupExe
$AppHash = (Get-FileHash -LiteralPath $AppExe -Algorithm SHA256).Hash
$SetupHash = (Get-FileHash -LiteralPath $SetupExe -Algorithm SHA256).Hash
Write-Host "Build succeeded (Python $PythonVersion)."
Write-Host ('Agent:     {0:N2} MiB  SHA256 {1}' -f ($AppInfo.Length / 1MB), $AppHash)
Write-Host ('Installer: {0:N2} MiB  SHA256 {1}' -f ($SetupInfo.Length / 1MB), $SetupHash)
