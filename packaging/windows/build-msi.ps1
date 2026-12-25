# B8-PKG: builds target\packaging\BesideDesk-<version>-x64.msi (docs/packaging.md).
#   powershell -ExecutionPolicy Bypass -File packaging\windows\build-msi.ps1 [-NoNotices] [-H264] [-TestFeed]
# -TestFeed = test packages only: BESIDEDESK_UPDATE_URL replaces the update feed.
# Needs: Rust (MSVC), .NET SDK 6+ for the WiX tool, cargo-about for the notices (-NoNotices = test
# build, "not for distribution"). -H264 = also H.264 (OpenH264 + Media Foundation hardware
# encoder): PRIVATE USE ONLY, H.264 is patent-pooled (docs/packaging.md); NASM on PATH for it.
# Signing (optional): set BESIDEDESK_SIGN_THUMBPRINT to the SHA-1 thumbprint of a code-signing
# certificate in the CurrentUser\My or LocalMachine\My store (a hardware token's certificate shows
# up there too). Unset = unsigned. BESIDEDESK_TIMESTAMP_URL overrides the RFC 3161 timestamp server.
param([switch]$NoNotices, [switch]$H264, [switch]$TestFeed)
$Feats = @(if ($H264) { 'h264' }) + @(if ($TestFeed) { 'test-feed' })
$Features = if ($Feats) { @('--features', ($Feats -join ',')) } else { @() }
$ErrorActionPreference = 'Stop'

$WixVersion = '4.0.6' # pinned: the .wxs is v4 syntax; check the EULA before moving to a newer major
$Root = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $Root
$Version = (Select-String -Path Cargo.toml -Pattern '^version = "(.*)"$' | Select-Object -First 1).Matches[0].Groups[1].Value
$Out = Join-Path $Root 'target\packaging'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

function Invoke-Checked {
    & $args[0] @($args | Select-Object -Skip 1)
    if ($LASTEXITCODE -ne 0) { throw "failed ($LASTEXITCODE): $($args -join ' ')" }
}

function Sign-File([string]$Path) {
    $thumb = $env:BESIDEDESK_SIGN_THUMBPRINT
    if (-not $thumb) { Write-Host "unsigned (BESIDEDESK_SIGN_THUMBPRINT not set): $Path"; return }
    $ts = if ($env:BESIDEDESK_TIMESTAMP_URL) { $env:BESIDEDESK_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName | Select-Object -Last 1
    if (-not $signtool) { throw 'signtool.exe not found: install the Windows SDK' }
    Invoke-Checked $signtool.FullName sign /sha1 $thumb /fd SHA256 /tr $ts /td SHA256 /d BesideDesk $Path
    Invoke-Checked $signtool.FullName verify /pa /v $Path
}

# 1. the exe, signed before it goes into the MSI (the service install copies this same file)
$Executables = @(
    & cargo build --release --locked -p rc --bin besidedesk --message-format=json-render-diagnostics @Features |
        ForEach-Object {
            $message = $_ | ConvertFrom-Json
            if ($message.reason -eq 'compiler-artifact' -and $message.target.name -ceq 'besidedesk' -and
                $message.target.kind -contains 'bin' -and $message.executable) {
                $message.executable
            }
        }
)
if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
if ($Executables.Count -ne 1 -or -not (Test-Path -LiteralPath $Executables[0] -PathType Leaf)) {
    throw 'Cargo did not report exactly one BesideDesk executable'
}
$Exe = $Executables[0]
Sign-File $Exe

# 2. third-party notices
$Notices = Join-Path $Out 'THIRD-PARTY-NOTICES.html'
if ($NoNotices) {
    Set-Content -Path $Notices -Value '<p>NOT FOR DISTRIBUTION: built with -NoNotices, third-party notices missing.</p>'
} else {
    Invoke-Checked cargo about generate --manifest-path apps\rc\Cargo.toml @Features `
        -c packaging\licenses\about.toml -o $Notices packaging\licenses\about.hbs
}

# 3. B9-AUTO: the virtual display driver (VirtualDrivers/Virtual-Display-Driver, MIT), pinned by
#    release and SHA-256 (the winget manifest's); only its signed x64 package goes into the MSI,
#    and only if the catalog's signature is valid and from SignPath Foundation (docs/packaging.md)
$VddVersion = '25.7.23'
$VddSha256 = 'A701F2272E9FCF382849B24F913C6DD07597B3B1116525F2E90182F019609154'
$VddSigner = 'CN=SignPath Foundation, O=SignPath Foundation, L=Lewes, S=Delaware, C=US'
$VddThumbprint = '3CF8CF26D8BA266C3A483AB7D26D4A818E317D76' # rc_platform::policy::VDD_SIGNER_SHA1
$VddZip = Join-Path $Out "VDD.Control.$VddVersion.zip"
if (-not (Test-Path $VddZip)) {
    $url = "https://github.com/VirtualDrivers/Virtual-Display-Driver/releases/download/$VddVersion/VDD.Control.$VddVersion.zip"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile "$VddZip.part"
    Move-Item -Force "$VddZip.part" $VddZip
}
$hash = (Get-FileHash -Algorithm SHA256 $VddZip).Hash
if ($hash -ne $VddSha256) {
    Remove-Item $VddZip
    throw "VDD zip: SHA-256 $hash, expected $VddSha256"
}
$Vdd = Join-Path $Out 'vdd'
if (Test-Path $Vdd) { Remove-Item -Recurse -Force $Vdd }
New-Item -ItemType Directory -Force -Path $Vdd | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($VddZip)
try {
    foreach ($name in 'MttVDD.inf', 'mttvdd.cat', 'MttVDD.dll', 'vdd_settings.xml') {
        # the folder is named x86, but its INF installs on NTamd64 (x64)
        $e = $zip.GetEntry("SignedDrivers/x86/VDD/$name")
        if (-not $e) { throw "VDD zip: SignedDrivers/x86/VDD/$name is missing" }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, (Join-Path $Vdd $name))
    }
} finally {
    $zip.Dispose()
}
# owner request 2026-11-22: the virtual monitor starts at 1920x1080, so no mode above it (Windows
# picks the largest). The catalog does not cover vdd_settings.xml, so editing it keeps the signature.
$VddSettings = Join-Path $Vdd 'vdd_settings.xml'
$xml = [xml](Get-Content -Raw $VddSettings)
foreach ($r in @($xml.vdd_settings.resolutions.resolution)) {
    if ([int]$r.width -gt 1920 -or [int]$r.height -gt 1080) { [void]$r.ParentNode.RemoveChild($r) }
}
if (-not ($xml.vdd_settings.resolutions.resolution | Where-Object { $_.width -eq '1920' -and $_.height -eq '1080' })) {
    throw "VDD settings: no 1920x1080 mode"
}
$w = [System.Xml.XmlWriter]::Create($VddSettings, (New-Object System.Xml.XmlWriterSettings -Property @{ Indent = $true; Encoding = (New-Object System.Text.UTF8Encoding $false) }))
try { $xml.Save($w) } finally { $w.Dispose() }
$sig = Get-AuthenticodeSignature (Join-Path $Vdd 'mttvdd.cat')
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -ne $VddSigner -or
    $sig.SignerCertificate.Thumbprint -ne $VddThumbprint) {
    throw "VDD catalog signature: $($sig.Status), $($sig.SignerCertificate.Subject), $($sig.SignerCertificate.Thumbprint)"
}

# 4. WiX v4, as a dotnet tool in target\packaging (nothing installed machine-wide); run from there
#    so `wix extension add` keeps its .wix\ cache out of the source tree
$Tools = Join-Path $Out 'wix-tool'
$Wix = Join-Path $Tools 'wix.exe'
if (-not (Test-Path $Wix)) {
    Invoke-Checked dotnet tool install wix --version $WixVersion --tool-path $Tools
}
Set-Location $Out
Invoke-Checked $Wix extension add "WixToolset.Util.wixext/$WixVersion"
$Msi = Join-Path $Out "BesideDesk-$Version-x64.msi"
Invoke-Checked $Wix build -arch x64 -ext "WixToolset.Util.wixext/$WixVersion" `
    -d "Version=$Version" -d "ExePath=$Exe" `
    -d "IconPath=$Root\packaging\icons\besidedesk.ico" `
    -d "LicensePath=$Root\LICENSE" -d "NoticesPath=$Notices" `
    -d "FontLicensePath=$Root\crates\rc-ui\assets\fonts\Pretendard-LICENSE.txt" `
    -d "VddDir=$Vdd" -d "VddLicensePath=$Root\packaging\licenses\VirtualDisplayDriver-LICENSE.txt" `
    -o $Msi "$Root\packaging\windows\besidedesk.wxs"
Sign-File $Msi
Write-Host $Msi
