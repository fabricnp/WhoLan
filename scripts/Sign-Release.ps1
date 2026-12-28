#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$KeyDirectory = (Join-Path $env:LOCALAPPDATA 'WhoLan/signing/upload-v1'),
    [string]$Output = (Join-Path $PSScriptRoot '../releases/v0.1.0'),
    [string]$Bundletool = (Join-Path $PSScriptRoot '../.qa/bundletool.jar')
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'The upload key is protected by Windows DPAPI.' }
if (!$env:ANDROID_HOME) { $env:ANDROID_HOME = Join-Path $env:LOCALAPPDATA 'Android/Sdk' }
$tools = Join-Path $env:ANDROID_HOME 'build-tools/36.0.0'
$store = Join-Path $KeyDirectory 'wholan-upload.p12'
$secretFile = Join-Path $KeyDirectory 'password.dpapi'
$build = Join-Path $PSScriptRoot '../offline/android/app/build/outputs'
if (Test-Path -LiteralPath $Output) { throw 'Choose a fresh output directory to preserve existing signed artifacts.' }
& python (Join-Path $PSScriptRoot 'verify_release.py') --bundletool $Bundletool
if ($LASTEXITCODE) { throw 'Unsigned release validation failed.' }
$dir = (New-Item -ItemType Directory -Path $Output).FullName
$secret = Get-Content -LiteralPath $secretFile -Raw | ConvertTo-SecureString
try {
    $env:WHOLAN_LOCAL_STOREPASS = [Net.NetworkCredential]::new('', $secret).Password
    foreach ($abi in 'arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86') {
        $unsigned = Join-Path $build "apk/release/app-$abi-release-unsigned.apk"
        $signed = Join-Path $dir "WhoLan-0.1.0-$abi.apk"
        & java -jar "$tools/lib/apksigner.jar" sign --ks $store --ks-key-alias wholan-upload --ks-pass env:WHOLAN_LOCAL_STOREPASS --v4-signing-enabled false --out $signed $unsigned
        if ($LASTEXITCODE) { throw "Signing failed for $abi" }
    }
    & jarsigner -keystore $store -storetype PKCS12 -storepass:env WHOLAN_LOCAL_STOREPASS -signedjar "$dir/WhoLan-0.1.0.aab" "$build/bundle/release/app-release.aab" wholan-upload
    if ($LASTEXITCODE) { throw 'Bundle signing failed.' }
} finally {
    Remove-Item -LiteralPath Env:WHOLAN_LOCAL_STOREPASS -ErrorAction SilentlyContinue
    $secret.Dispose()
}
& python (Join-Path $PSScriptRoot 'verify_release.py') --bundletool $Bundletool --signed $dir
if ($LASTEXITCODE) { throw 'Signed release validation failed.' }
Get-ChildItem -LiteralPath $dir -File | Sort-Object Name | ForEach-Object {
    (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $_.Name
} | Set-Content -LiteralPath "$dir/SHA256SUMS" -Encoding ascii
Write-Output $dir
