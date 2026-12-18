param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$AppArgs
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    } catch { }
}

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AppFile = Join-Path $RootDir 'Py source finder.py'
$ReqFile = Join-Path $RootDir 'requirements.txt'
$VenvDir = Join-Path $RootDir '.venv'
$VenvPython = Join-Path $VenvDir 'Scripts\python.exe'
$PortableDir = Join-Path $RootDir '.python'
$PortablePython = Join-Path $PortableDir 'python.exe'

if (-not (Test-Path -LiteralPath $AppFile)) {
    Write-Host "[ERRO] Nao encontrei 'Py source finder.py' na pasta: $RootDir" -ForegroundColor Red
    exit 2
}

function Write-Info([string]$Msg) {
    Write-Host "[Utility Hub] $Msg" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg) {
    Write-Host "[OK] $Msg" -ForegroundColor Green
}

function Write-Warn([string]$Msg) {
    Write-Host "[AVISO] $Msg" -ForegroundColor Yellow
}

function Test-ValidPython([string]$ExePath) {
    if ([string]::IsNullOrWhiteSpace($ExePath)) { return $null }
    if ($ExePath -match '\\Microsoft\\WindowsApps\\') { return $null }
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $null }

    try {
        $verOut = & $ExePath -c "import sys, tkinter; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')" 2>$null
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($verOut)) {
            return $null
        }
        $verText = ($verOut | Select-Object -First 1).Trim()
        $ver = [version]$verText
        if ($ver.Major -eq 3 -and $ver.Minor -ge 11) {
            return [PSCustomObject]@{
                Path    = $ExePath
                Version = $ver
            }
        }
    } catch {
        return $null
    }
    return $null
}

function Find-SystemPython {
    $candidates = New-Object System.Collections.Generic.List[string]

    # 1. Prefer Python 3.14 standard locations
    $candidates.Add('C:\Python314\python.exe')
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA 'Programs\Python\Python314\python.exe'))
    }
    if ($env:ProgramFiles) {
        $candidates.Add((Join-Path $env:ProgramFiles 'Python314\python.exe'))
    }

    # 2. Check py launcher for 3.14 first, then generic -3
    $pyLauncher = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        foreach ($flag in @('-3.14', '-3')) {
            try {
                $resolved = & $pyLauncher.Source $flag -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($resolved)) {
                    $candidates.Add(($resolved | Select-Object -First 1).Trim())
                }
            } catch { }
        }
    }

    # 3. Other Python 3.1x folders
    $searchRoots = @('C:\Python3*')
    if ($env:LOCALAPPDATA) { $searchRoots += (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python3*') }
    if ($env:ProgramFiles) { $searchRoots += (Join-Path $env:ProgramFiles 'Python3*') }

    Get-ChildItem -Path $searchRoots -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        ForEach-Object {
            $candidates.Add((Join-Path $_.FullName 'python.exe'))
        }

    # 4. PATH python.exe (excluding WindowsApps alias)
    Get-Command 'python.exe' -All -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Source) { $candidates.Add($_.Source) }
    }

    $seen = @{}
    $valid = @()
    foreach ($cand in $candidates) {
        if ([string]::IsNullOrWhiteSpace($cand)) { continue }
        $norm = $cand.ToLowerInvariant()
        if ($seen.ContainsKey($norm)) { continue }
        $seen[$norm] = $true

        $info = Test-ValidPython $cand
        if ($info) {
            if ($info.Version.Minor -eq 14) {
                return $info.Path
            }
            $valid += $info
        }
    }

    if ($valid.Count -gt 0) {
        $best = $valid | Sort-Object Version -Descending | Select-Object -First 1
        return $best.Path
    }
    return $null
}

function Download-FileFast([string]$Url, [string]$OutPath) {
    $curl = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if ($curl) {
        & $curl.Source -fsSL --retry 2 --connect-timeout 20 --max-time 240 -A 'UtilityHub/1.0' -o $OutPath $Url
        if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $OutPath)) {
            return
        }
    }

    try {
        $wc = New-Object System.Net.WebClient
        $wc.Headers.Add('User-Agent', 'UtilityHub/1.0')
        $wc.DownloadFile($Url, $OutPath)
        $wc.Dispose()
    } catch {
        Invoke-WebRequest -Uri $Url -OutFile $OutPath -UseBasicParsing -TimeoutSec 240
    }
}

function Install-PortablePython314 {
    Write-Info "Baixando Python 3.14 portatil (~23 MB, rapido e sem Windows Installer)..."
    $archName = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
    $portableUrl = "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.14.11%2B20261215-$archName-install_only_stripped.tar.gz"

    $uniqueId = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $archivePath = Join-Path $env:TEMP "python-3.14-portable-$uniqueId.tar.gz"
    $stageDir = Join-Path $RootDir ".python_stage_$uniqueId"

    try {
        try {
            Download-FileFast $portableUrl $archivePath
        } catch {
            $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest' -Headers @{ 'User-Agent' = 'UtilityHub/1.0' } -TimeoutSec 15
            $asset = $rel.assets | Where-Object { $_.name -like "cpython-3.14*$archName-install_only_stripped.tar.gz" } | Select-Object -First 1
            if (-not $asset) {
                $asset = $rel.assets | Where-Object { $_.name -like "cpython-3.14*$archName-install_only.tar.gz" } | Select-Object -First 1
            }
            if (-not $asset) { throw "Nenhum pacote portatil encontrado." }
            Download-FileFast $asset.browser_download_url $archivePath
        }

        if (-not (Test-Path -LiteralPath $archivePath) -or (Get-Item -LiteralPath $archivePath).Length -lt 5000000) {
            throw "Pacote portatil baixado invalido ou incompleto."
        }

        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
        Write-Info "Extraindo Python 3.14..."
        & tar.exe -xzf $archivePath -C $stageDir
        if ($LASTEXITCODE -ne 0) {
            throw "tar.exe retornou codigo $LASTEXITCODE."
        }

        $extractedPython = Join-Path $stageDir 'python'
        if (-not (Test-Path -LiteralPath (Join-Path $extractedPython 'python.exe'))) {
            throw "Estrutura extraida nao contem python.exe."
        }

        if (Test-Path -LiteralPath $PortableDir) {
            Remove-Item -LiteralPath $PortableDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $extractedPython -Destination $PortableDir -Force

        if (Test-ValidPython $PortablePython) {
            Write-Ok "Python 3.14 portatil pronto."
            return $PortablePython
        }
        throw "Python portatil extraido falhou na verificacao do tkinter."
    } catch {
        Write-Warn "Falha no Python 3.14 portatil: $_"
        return $null
    } finally {
        Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Install-OfficialPython314Fallback {
    $winget = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Info "Tentando instalar Python 3.14 via winget..."
        & $winget.Source install --id Python.Python.3.14 -e --silent --accept-package-agreements --accept-source-agreements --scope user
        if ($LASTEXITCODE -eq 0) {
            $installed = Find-SystemPython
            if ($installed) { return $installed }
        }
    }

    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
    $installerUrl = "https://www.python.org/ftp/python/3.14.11/python-3.14.11-$arch.exe"
    try {
        $page = Invoke-WebRequest -Uri 'https://www.python.org/downloads/windows/' -UseBasicParsing -TimeoutSec 15
        $match = [regex]::Match($page.Content, "https://www\.python\.org/ftp/python/3\.14\.\d+/python-3\.14\.\d+-$arch\.exe")
        if ($match.Success) { $installerUrl = $match.Value }
    } catch { }

    $uniqueId = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $installerPath = Join-Path $env:TEMP "python-3.14-installer-$arch-$uniqueId.exe"
    try {
        Write-Info "Baixando instalador oficial: $installerUrl"
        Download-FileFast $installerUrl $installerPath
        Unblock-File -LiteralPath $installerPath -ErrorAction SilentlyContinue

        Write-Info "Executando instalador oficial (timeout de 120s)..."
        $proc = Start-Process -FilePath $installerPath -ArgumentList @(
            '/quiet',
            'InstallAllUsers=0',
            'PrependPath=1',
            'Include_pip=1',
            'Include_tcltk=1',
            'Include_launcher=1',
            'Include_test=0'
        ) -PassThru

        if (-not $proc.WaitForExit(120000)) {
            try { $proc.Kill() } catch { }
            throw "Instalador oficial excedeu o tempo limite de 120s."
        }
        if ($proc.ExitCode -ne 0) {
            throw "Instalador retornou codigo $($proc.ExitCode)."
        }
        return (Find-SystemPython)
    } catch {
        Write-Warn "Falha no instalador oficial: $_"
        return $null
    } finally {
        Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
    }
}

function Ensure-Pip([string]$PyExe) {
    & $PyExe -m pip --version >$null 2>&1
    if ($LASTEXITCODE -eq 0) { return $true }

    Write-Info "Inicializando pip no ambiente Python..."
    & $PyExe -m ensurepip --upgrade
    if ($LASTEXITCODE -eq 0) { return $true }
    return $false
}

function Ensure-Dependencies([string]$PyExe) {
    & $PyExe -c "import tkinter, customtkinter, psutil" >$null 2>&1
    if ($LASTEXITCODE -eq 0) {
        return $true
    }

    if (-not (Ensure-Pip $PyExe)) {
        Write-Host "[ERRO] Nao foi possivel inicializar o pip." -ForegroundColor Red
        return $false
    }

    Write-Info "Instalando dependencias necessarias (CustomTkinter, psutil)..."
    if (Test-Path -LiteralPath $ReqFile) {
        & $PyExe -m pip install --upgrade --prefer-binary --progress-bar off --disable-pip-version-check --no-input --no-warn-script-location -r $ReqFile
    } else {
        & $PyExe -m pip install --upgrade --prefer-binary --progress-bar off --disable-pip-version-check --no-input --no-warn-script-location "customtkinter==6.0.0" "psutil==7.2.2"
    }

    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERRO] Falha ao instalar dependencias via pip." -ForegroundColor Red
        return $false
    }

    & $PyExe -c "import tkinter, customtkinter, psutil" >$null 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[ERRO] As dependencias foram instaladas, mas a verificacao de importacao falhou." -ForegroundColor Red
        return $false
    }

    Write-Ok "Dependencias verificadas."
    return $true
}

# 1. Resolve Python environment (fast path: .venv or .python already ready)
$TargetPython = $null
if (Test-ValidPython $VenvPython) {
    $TargetPython = $VenvPython
} elseif (Test-ValidPython $PortablePython) {
    $TargetPython = $PortablePython
} else {
    $BasePython = Find-SystemPython
    if ($BasePython) {
        Write-Ok "Python encontrado: $BasePython"
        if (Test-Path -LiteralPath $VenvDir) {
            Remove-Item -LiteralPath $VenvDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        Write-Info "Preparando ambiente virtual (.venv)..."
        & $BasePython -m venv $VenvDir 2>$null
        if ($LASTEXITCODE -eq 0 -and (Test-ValidPython $VenvPython)) {
            $TargetPython = $VenvPython
        } else {
            Write-Warn "Nao foi possivel criar .venv; usando o Python do sistema."
            $TargetPython = $BasePython
        }
    } else {
        Write-Info "Python compativel nao encontrado. Preparando Python 3.14 automaticamente..."
        $TargetPython = Install-PortablePython314
        if (-not $TargetPython) {
            $TargetPython = Install-OfficialPython314Fallback
        }
    }

    if (-not $TargetPython) {
        Write-Host "[ERRO] Nao foi possivel baixar ou configurar o Python 3.14." -ForegroundColor Red
        Write-Host "Verifique sua conexao com a internet e tente novamente." -ForegroundColor Yellow
        exit 9009
    }
}

# 2. Ensure dependencies are installed and importable
if (-not (Ensure-Dependencies $TargetPython)) {
    exit 1
}

# 3. Launch the application
Set-Location -LiteralPath $RootDir
& $TargetPython $AppFile @AppArgs
exit $LASTEXITCODE
