# install-agent.ps1 — install clanker-guard-agent on Windows with hash verification.
#
#   iwr <base-url>/install-agent.ps1 -UseBasicParsing | iex
#   # or, with parameters:
#   .\install-agent.ps1 -Version 0.1.0 -BaseUrl https://github.com/derekzacharias/clanker-guard-agent/releases/download
#
# Security properties:
#   * The artifact is verified against its published SHA-256 before it is used.
#   * With -Server the agent enrolls, reports only to that server, and installs a
#     background task so the dashboard can ask it for scans (-NoService opts out).
#   * Updating an already-enrolled endpoint with no -Server refreshes and restarts
#     the background service on the new binary immediately (no reboot needed).
#   * Installation does not wait for an assessment by default. -Scan explicitly
#     requests a foreground assessment after service setup. -NoScan wins if both are set.
#   * With -AutoUpdate the agent checks the signed release origin about once a
#     day and replaces itself when a newer verified version exists.
#   * With -PullIntel the agent replaces its intelligence cache with the
#     enrolled server's verified snapshot when the local dataset is missing or
#     older than a week.
#   * The bin directory is added to the user PATH so `clanker-guard-agent ...`
#     works in new shells (-NoPath opts out).
#   * Uninstall with: clanker-guard-agent uninstall --yes

[CmdletBinding()]
param(
    [string]$Version = $env:CLANKER_GUARD_VERSION,
    [string]$BaseUrl = $(if ($env:CLANKER_GUARD_BASE_URL) { $env:CLANKER_GUARD_BASE_URL } else { "https://github.com/derekzacharias/clanker-guard-agent/releases/download" }),
    [string]$BinDir = $(if ($env:CLANKER_GUARD_BIN_DIR) { $env:CLANKER_GUARD_BIN_DIR } else { Join-Path $env:LOCALAPPDATA "clanker-guard\bin" }),
    [string]$Server = $env:CLANKER_GUARD_SERVER,
    [string]$EnrollToken = $env:CLANKER_GUARD_ENROLL_TOKEN,
    [switch]$AutoUpdate,
    [switch]$PullIntel,
    [switch]$Scan,
    [switch]$NoScan,
    [switch]$Watch,
    [switch]$NoService,
    [switch]$NoPath
)

$ErrorActionPreference = "Stop"

if (-not $Version) {
    throw "A release version is required: -Version 0.1.0 (or set CLANKER_GUARD_VERSION)"
}

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    default { throw "Unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)" }
}
$artifact = "clanker-guard-agent_windows_${arch}.exe"

# --- progress helpers -------------------------------------------------------
# Count only the operations selected for this install. PowerShell 5.1-safe.
$script:Stage = 0
# Pinned release key and SSHSIG metadata. The same Ed25519 key is pinned in
# install-agent.sh; Windows verifies SHA256SUMS.sshsig via the built-in OpenSSH
# ssh-keygen before trusting any artifact checksum.
$SigningPubKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHXWpN5vI8O6o81KXsjq6IFqxT+jcbheTB7+w4+en6sf'
$SigningPrincipal = 'clanker-guard-release'
$SigningNamespace = 'clanker-guard'
$runScan = $Scan -and -not $NoScan
$installService = $Server -and -not $Watch -and -not $NoService
$script:StageTotal = 4  # download, verify, install, done
if ($Server) { $script:StageTotal++ }
if ($runScan) { $script:StageTotal++ }
if ($installService) { $script:StageTotal++ }
function Write-Stage {
    param([string]$Text)
    $script:Stage++
    Write-Host ("[{0}/{1}] {2}" -f $script:Stage, $script:StageTotal, $Text) -ForegroundColor Cyan
}

function Write-NextSteps {
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  cgagent scan --local --format json --output findings.json"
    Write-Host "  cgagent feeds update --with-osv"
    Write-Host "  cgagent status"
    Write-Host "  cgagent uninstall --yes"
}

function Complete-AgentInstall {
    $report = $false
    if ($Server) {
        if (-not $EnrollToken) {
            throw "-Server needs -EnrollToken (Settings -> Agents shows both)"
        }
        Write-Host ""
        Write-Stage "enrolling with $Server"
        Write-Host "  findings and status will be sent to that server only; nothing to a third party"
        $enrollArgs = @("--server", $Server, "--enroll-token", $EnrollToken)
        if ($AutoUpdate) { $enrollArgs += "--auto-update" }
        if ($PullIntel) { $enrollArgs += "--pull-intel" }
        & $dest enroll @enrollArgs
        if ($LASTEXITCODE -ne 0) {
            throw "enrollment failed; the agent is installed but not reporting"
        }
        $report = $true
    }

    if ($Watch -and -not $report) {
        throw "-Watch needs -Server and -EnrollToken (the agent must be enrolled to receive scans)"
    }

    if ($installService) {
        Write-Host ""
        Write-Stage "installing the background service"
        & $dest service install
        if ($LASTEXITCODE -ne 0) {
            throw "the agent is enrolled but the background service could not be installed"
        }
    } elseif ($report -and -not $Watch) {
        Write-Host ""
        Write-Warning "no service installed (-NoService); this endpoint is reachable only while you run: $dest watch"
    }

    # Upgrading an already-enrolled endpoint with the installer (no -Server) must
    # refresh the service registration AND restart it on the new binary. Without
    # this, the old watcher keeps running the previous build until the next logon
    # (or a scheduled task created by an older installer launches the console
    # binary directly, bringing back the visible terminal window).
    $refreshedService = $false
    if (-not $Server -and -not $NoService -and -not $Watch) {
        $existingConfig = Join-Path $env:APPDATA "clanker-guard\agent.json"
        if (Test-Path $existingConfig) {
            $svcInfo = $null
            try {
                $svcRaw = & $dest service status --json 2>$null
                if ($LASTEXITCODE -eq 0 -and $svcRaw) {
                    $svcInfo = ($svcRaw -join "`n") | ConvertFrom-Json
                }
            } catch {
                $svcInfo = $null
            }
            Write-Host ""
            if ($svcInfo -and $svcInfo.installed) {
                Write-Host "refreshing and restarting the background service"
            } else {
                Write-Host "installing the background service for the updated agent"
            }
            & $dest service install
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "the agent was updated but the background service could not be restarted"
            } else {
                $refreshedService = $true
            }
        }
    }

    if ($runScan) {
        Write-Host ""
        Write-Stage "running the requested local scan"
        Write-Host "  Keep this window open. The scan may take several minutes without console output."
        & $dest scan --local
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "The requested scan exited with code $LASTEXITCODE."
        }
    }

    Write-Host ""
    Write-Stage "installation complete"
    if ($installService -or $Watch -or $refreshedService) {
        Write-Host "  Check the first heartbeat with: cgagent health"
    }
    Write-NextSteps

    if ($Watch) {
        Write-Host ""
        Write-Host "staying available: clanker-guard-agent watch (foreground)"
        & $dest watch
    }
}

function Test-ManifestSignature {
    param([string]$ManifestPath, [string]$SignaturePath)
    $keygen = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe'
    if (-not (Test-Path $keygen)) {
        $found = Get-Command ssh-keygen -ErrorAction SilentlyContinue
        if (-not $found) {
            throw 'release manifest signature requires Windows OpenSSH ssh-keygen; cannot verify SHA256SUMS.sshsig'
        }
        $keygen = $found.Source
    }
    $allowed = Join-Path ([System.IO.Path]::GetTempPath()) ('clanker-allowed-' + [guid]::NewGuid().ToString('N'))
    try {
        Set-Content -Path $allowed -Value ("$SigningPrincipal " + $SigningPubKey) -Encoding ascii
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $keygen
        $psi.Arguments = '-Y verify -f "' + $allowed + '" -I "' + $SigningPrincipal + '" -n "' + $SigningNamespace + '" -s "' + $SignaturePath + '"'
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $bytes = [System.IO.File]::ReadAllBytes($ManifestPath)
        $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $proc.StandardInput.Close()
        $out = $proc.StandardOutput.ReadToEnd()
        $errText = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        if ($proc.ExitCode -ne 0) {
            $script:SignatureVerifyDetail = "keygen=$keygen exit=$($proc.ExitCode) " + (($out + " " + $errText).Trim())
            Write-Verbose ("signature verification output: " + $script:SignatureVerifyDetail)
            return $false
        }
        $script:SignatureVerifyDetail = ""
        return $true
    } finally {
        Remove-Item -Path $allowed -Force -ErrorAction SilentlyContinue
    }
}

function Download-File {
    param([string]$Uri, [string]$OutFile, [string]$Label)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $req = [System.Net.HttpWebRequest]::Create($Uri)
    $req.Timeout = 120000
    $resp = $req.GetResponse()
    $total = $resp.ContentLength
    $in = $resp.GetResponseStream()
    $out = [System.IO.File]::Create($OutFile)
    $buf = New-Object byte[] 65536
    $done = 0
    try {
        while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
            $out.Write($buf, 0, $n)
            $done += $n
            if ($total -gt 0) {
                $pct = [int](100 * $done / $total)
                $status = "{0:N1} MB of {1:N1} MB" -f ($done / 1MB), ($total / 1MB)
                Write-Progress -Activity $Label -Status $status -PercentComplete $pct
            }
        }
    } finally {
        $out.Close()
        $in.Close()
        Write-Progress -Activity $Label -Completed
    }
}

if ($BaseUrl -like "https://github.com/*/releases/download") {
    $urlBase = "$BaseUrl/v$Version"
} else {
    $urlBase = $BaseUrl
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("clanker-guard-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
    $artifactPath = Join-Path $work $artifact
    $shaPath = "$artifactPath.sha256"

    Write-Host "clanker-guard-agent $Version (windows/$arch)"
    Write-Stage "downloading the agent ($urlBase/$artifact)"
    Download-File -Uri "$urlBase/$artifact" -OutFile $artifactPath -Label "Downloading clanker-guard-agent $Version"
    Write-Stage "verifying the release checksum"
    # Trust order: the signed aggregate manifest is the only source of truth.
    # A per-artifact checksum beside an unsigned manifest could be swapped together
    # with the artifact, so the signed manifest is required and verified first.
    $sumsPath = Join-Path $work "SHA256SUMS"
    $sshSigPath = Join-Path $work "SHA256SUMS.sshsig"
    try {
        Invoke-WebRequest -Uri "$urlBase/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing
        Invoke-WebRequest -Uri "$urlBase/SHA256SUMS.sshsig" -OutFile $sshSigPath -UseBasicParsing
    } catch {
        throw "Release signature files are missing for $urlBase; refusing to install an unverified release."
    }
    if (-not (Test-ManifestSignature -ManifestPath $sumsPath -SignaturePath $sshSigPath)) {
        throw "Release manifest signature verification failed for $urlBase/SHA256SUMS.sshsig (pinned key mismatch or tampered manifest): $script:SignatureVerifyDetail; refusing to install."
    }
    Write-Host "  verified release signature (Ed25519 SSHSIG)"
    $shaPath = $sumsPath

    $lines = Get-Content $shaPath
    $expected = $null
    foreach ($line in $lines) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[1].Trim() -eq $artifact) { $expected = $parts[0]; break }
    }
    if (-not $expected) { $expected = ($lines | Select-Object -First 1).Split(' ')[0] }
    if (-not $expected) { throw "No SHA-256 checksum published for $artifact; refusing to install." }

    $actual = (Get-FileHash -Path $artifactPath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected.ToLower()) {
        throw "SHA-256 mismatch for $artifact (expected $expected, got $actual). Refusing to install."
    }
    Write-Host "  verified SHA-256 $actual"

    Write-Stage "installing to $BinDir"
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $dest = Join-Path $BinDir "clanker-guard-agent.exe"
    # Windows locks a running executable, so an upgrade over an installed
    # agent must stop the running processes first. The service install at
    # the end of this script starts everything again, so an upgrade reads
    # as one operation: stop, replace, restart.
    if (Test-Path $dest) {
        try {
            Copy-Item -Path $artifactPath -Destination $dest -Force -ErrorAction Stop
        } catch {
            Write-Host "the running agent locks $dest; stopping it to complete the upgrade"
            Get-Process -Name clanker-guard-agent -ErrorAction SilentlyContinue |
                Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 700
            Copy-Item -Path $artifactPath -Destination $dest -Force
        }
    } else {
        Copy-Item -Path $artifactPath -Destination $dest -Force
    }

    Write-Host "installed: $dest"
    # Short command: cgagent <args> works in cmd and PowerShell once the bin
    # directory is on PATH. A .cmd shim forwards every argument untouched.
    $cgagentShim = Join-Path $BinDir "cgagent.cmd"
    $shimContent = '@"%~dp0clanker-guard-agent.exe" %*'
    Set-Content -Path $cgagentShim -Value $shimContent -Encoding ascii
    Write-Host "shortcut: cgagent (same as clanker-guard-agent)"
    & $dest version

    if (-not $NoPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if ($userPath -notlike "*$BinDir*") {
            [Environment]::SetEnvironmentVariable("Path", "$userPath;$BinDir", "User")
            Write-Host ""
        Write-Host "added $BinDir to the user PATH."
        Write-Host "  NEW windows find clanker-guard-agent automatically."
        Write-Host "  THIS window can use it right away with:"
        Write-Host "    & `"$dest`" status"
        }
    } else {
        Write-Host "note: $BinDir is not on your PATH (-NoPath); use the full path or add it yourself"
    }

    Complete-AgentInstall
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
