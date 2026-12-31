# Installs the `veribom` command on Windows:
#   irm https://raw.githubusercontent.com/DeltaCodec/AIBOM-CLI/main/install.ps1 | iex
# It needs neither Python nor an administrator. It installs uv (https://docs.astral.sh/uv) if it is not there, and
# then veribom in a place of its own. To remove it: uv tool uninstall veribom
# Plain ASCII and Windows PowerShell 5.1 on purpose. Everything is in a function, so a cut download runs nothing.

function Install-Veribom {
    $ErrorActionPreference = 'Stop'
    $pt = (Get-Culture).Name -like 'pt*'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    function Find-Uv {
        $found = Get-Command uv -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { return $found.Source }
        $usual = Join-Path $HOME '.local\bin\uv.exe'
        if (Test-Path $usual) { return $usual }
    }

    $uv = Find-Uv
    if (-not $uv) {
        if ($pt) { Write-Host 'Instalando o uv...' } else { Write-Host 'Installing uv...' }
        # In another process: the installer of uv asks for an execution policy that Windows does not have by default
        & powershell -NoProfile -ExecutionPolicy ByPass -Command 'irm https://astral.sh/uv/install.ps1 | iex'
        if ($LASTEXITCODE -ne 0) { throw 'uv could not be installed. See https://docs.astral.sh/uv' }
        $uv = Find-Uv
        if (-not $uv) { throw 'uv was installed, but not found. Close this window, open another one and try again' }
    }

    if ($pt) { Write-Host 'Instalando o veribom...' } else { Write-Host 'Installing veribom...' }
    $from = if ($env:VERIBOM_FROM) { $env:VERIBOM_FROM } else { 'veribom' }      # a folder or an address, to test a version
    & $uv tool install --force --upgrade $from
    if ($LASTEXITCODE -ne 0) { throw 'veribom could not be installed' }

    # For the next windows, and for this one
    & $uv tool update-shell
    $bin = (& $uv tool dir --bin | Select-Object -First 1).Trim()
    if (($env:Path -split ';') -notcontains $bin) { $env:Path = "$bin;$env:Path" }

    Write-Host ''
    if ($pt) { Write-Host 'Pronto. Para abrir, digite: veribom' } else { Write-Host 'Done. To open it, type: veribom' }
}

Install-Veribom
