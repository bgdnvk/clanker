# Offline PowerShell regression test. Run with pwsh -File scripts/install-agent.test.ps1
# Load just the setup functions, never the download or executable replacement.
$ErrorActionPreference = 'Stop'
# Keep the setup tests independent of any agent installed on the test machine:
# the upgrade path inspects %APPDATA% for an existing enrollment and service.
$testAppData = Join-Path ([System.IO.Path]::GetTempPath()) ('clanker-test-appdata-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $testAppData | Out-Null
$env:APPDATA = $testAppData
$source = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'install-agent.ps1'))
$start = $source.IndexOf('$script:Stage = 0')
$end = $source.IndexOf('function Download-File')
if ($start -lt 0 -or $end -le $start) { throw 'Installer helper block missing' }
$helpers = [scriptblock]::Create($source.Substring($start, $end - $start))

function Write-Host {
    param($Object, $ForegroundColor)
    if ($Object -match '^\[(\d+)/(\d+)\]') {
        if ([int]$Matches[1] -ne $script:Stage -or [int]$Matches[2] -ne $script:StageTotal) {
            throw "Unexpected stage label $Object"
        }
    }
}
function Write-Warning { param($Text) $script:warning = $Text }
function Invoke-TestAgent {
    $script:calls += $args[0]
    $script:LASTEXITCODE = 0
    if ($args[0] -eq 'service' -and $args[1] -ne 'install') { throw 'Unexpected service command' }
    if ($args[0] -eq 'scan' -and $args[1] -ne '--local') { throw 'Unexpected scan command' }
    if ($args[0] -eq $failAt) { $script:LASTEXITCODE = 4 }
}

function Test-Setup {
    param([string]$Expected, [string]$Server, [switch]$Scan, [switch]$NoScan,
          [switch]$NoService, [switch]$Watch, [string]$FailAt)
    $dest = 'Invoke-TestAgent'
    $EnrollToken = 'test'
    $script:calls = @()
    $script:warning = ''
    . $helpers
    $script:Stage = 3
    $failed = $false
    try { Complete-AgentInstall } catch {
        if ($FailAt -ne 'service' -or "$_" -notmatch 'could not be installed') { throw }
        $failed = $true
    }
    if ($failed -ne ($FailAt -eq 'service')) { throw 'Incorrect service failure status' }
    if (($script:calls -join ' ') -ne $Expected) { throw "Expected [$Expected], got [$script:calls]" }
    if (-not $failed -and $script:Stage -ne $script:StageTotal) { throw 'Incorrect stage count' }
    if ($FailAt -eq 'scan' -and $script:warning -notmatch 'code 4') { throw 'Missing scan warning' }
}

Test-Setup 'enroll service' -Server fixture
Test-Setup 'enroll service' -Server fixture -NoScan
Test-Setup 'enroll service scan' -Server fixture -Scan
Test-Setup 'enroll service' -Server fixture -Scan -NoScan
Test-Setup 'enroll' -Server fixture -NoService
Test-Setup 'enroll watch' -Server fixture -Watch
Test-Setup 'enroll service' -Server fixture -Scan -FailAt service
Test-Setup 'enroll service scan' -Server fixture -Scan -FailAt scan
Test-Setup 'scan' -Scan
Test-Setup ''

# Signed release manifest verification (SSHSIG with the pinned Ed25519 key).
. $helpers
$manifest = Join-Path $PSScriptRoot 'testdata/manifest.txt'
$signature = Join-Path $PSScriptRoot 'testdata/manifest.txt.sshsig'
if (-not (Test-ManifestSignature -ManifestPath $manifest -SignaturePath $signature)) {
    throw ('Valid release manifest signature was rejected: ' + $script:SignatureVerifyDetail)
}
$tampered = Join-Path ([System.IO.Path]::GetTempPath()) ('clanker-tampered-' + [guid]::NewGuid().ToString('N'))
try {
    $bytes = [System.IO.File]::ReadAllBytes($manifest)
    $bytes[0] = $bytes[0] -bxor 1
    [System.IO.File]::WriteAllBytes($tampered, $bytes)
    if (Test-ManifestSignature -ManifestPath $tampered -SignaturePath $signature) {
        throw 'Tampered manifest was accepted'
    }
} finally {
    Remove-Item -Path $tampered -Force -ErrorAction SilentlyContinue
}
'12 Windows installer checks passed'
