#requires -Version 7.0
# Run once as the Windows user who will create private builds. No secrets in argv or stdout.
[CmdletBinding()]
param([string]$KeyDirectory = (Join-Path $env:LOCALAPPDATA 'WhoLan/signing/upload-v1'))
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'This script uses Windows DPAPI.' }
if (Test-Path -LiteralPath $KeyDirectory) { throw 'This directory already exists. No signing files were changed.' }
$dir = New-Item -Path $KeyDirectory -ItemType Directory
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = Get-Acl -LiteralPath $dir.FullName
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
Set-Acl -LiteralPath $dir.FullName -AclObject $acl
$store = Join-Path $dir.FullName 'wholan-upload.p12'
$cert = Join-Path $dir.FullName 'wholan-upload.pem'
$secretFile = Join-Path $dir.FullName 'password.dpapi'
try {
    $env:WHOLAN_LOCAL_STOREPASS = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(36))
    $secure = ConvertTo-SecureString $env:WHOLAN_LOCAL_STOREPASS -AsPlainText -Force
    ConvertFrom-SecureString $secure | Set-Content -LiteralPath $secretFile -Encoding ascii -NoNewline
    $secure.Dispose()
    & keytool -genkeypair -alias wholan-upload -dname 'CN=WhoLan Upload, O=WhoLan' -keyalg RSA -keysize 4096 -sigalg SHA256withRSA -validity 12000 -storetype PKCS12 -keystore $store -storepass:env WHOLAN_LOCAL_STOREPASS -noprompt
    if ($LASTEXITCODE) { throw 'Key generation failed.' }
    & keytool -exportcert -rfc -alias wholan-upload -keystore $store -storepass:env WHOLAN_LOCAL_STOREPASS -file $cert
    if ($LASTEXITCODE) { throw 'Certificate export failed.' }
    & keytool -printcert -file $cert | Select-String 'SHA256:|Valid from:'
    Write-Output ('Signing directory  ' + $dir.FullName)
} finally {
    Remove-Item -LiteralPath Env:WHOLAN_LOCAL_STOREPASS -ErrorAction SilentlyContinue
}
