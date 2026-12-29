# Google Play Console Submission & Data Safety Guide

Package ID: `app.wholan.android`
Version: `0.1.0` (`versionCode = 1`)
`minSdk = 26`, `targetSdk = 36`, `compileSdk = 37`

## 1. Data Safety form answers

- Does your app collect or share any of the required user data types? **No**
- Is all of the user data collected by your app encrypted in transit? **Not applicable** (no data is collected or transmitted off the local network)
- Do you provide a way for users to request that their data is deleted? **Not applicable** (all data stays on the device; users can clear it in the Privacy tab or uninstall the app)
- Privacy Policy URL: `https://github.com/fabricnp/WhoLan/blob/master/PRIVACY_POLICY.md`

Verification notes:
- Zero third-party analytics, crash-reporting, ad, or cloud SDKs are in `android/app/build.gradle.kts` or `android/inventory/build.gradle.kts`.
- `dependenciesInfo { includeInApk = false; includeInBundle = false }` is set in `android/app/build.gradle.kts`.
- `android:allowBackup="false"`, `android:fullBackupContent="false"`, and `android:usesCleartextTraffic="false"` are set in `AndroidManifest.xml`.
- All sockets in `rust/wholan-core/src/guard.rs` reject public internet destinations.

## 2. Permissions and manifest declarations

- `INTERNET`: Needed by Android for local LAN TCP, UDP, and ICMP sockets. Public internet destinations are blocked in Rust.
- `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`: Used to read the active Wi-Fi interface, IPv4 prefix, and gateway.
- `CHANGE_WIFI_MULTICAST_STATE`: Used for mDNS, SSDP, and WS-Discovery multicast discovery on the local Wi-Fi subnet.
- `NEARBY_WIFI_DEVICES` (`usesPermissionFlags="neverForLocation"`): Used on Android 13+ without requesting location access.
- `POST_NOTIFICATIONS`: Optional on Android 13+, requested only when the user enables scheduled background monitoring alerts.
- `ShizukuProvider`: Optional binder provider for users who opt in to Shizuku `ip neigh show` neighbor MAC lookup on Android 11+.
- Not requested: `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`, `ACCESS_LOCAL_NETWORK`.

## 3. Content rating and app access

- App access: All core functionality is available without sign-in or special credentials. No test account is needed for Play review.
- Ads: No.
- Government apps: No.
- Target audience: General audience (13+ / not designed for children).
- Category: Tools.

## 4. Building a signed Play Store App Bundle (.aab)

`android/app/build.gradle.kts` reads a PKCS12 keystore from environment variables when present:

- `WHOLAN_KEYSTORE`: Absolute path to your PKCS12 keystore file containing key alias `wholan-release`.
- `WHOLAN_PASS`: Keystore and key password.

PowerShell build command (Windows):

```powershell
$env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-gnu'
$env:PATH = "$env:TEMP\WhoLan-build\mingw64\bin;$env:PATH"
$env:WHOLAN_KEYSTORE = 'C:\path\to\wholan-release.p12'
$env:WHOLAN_PASS = '<your-keystore-password>'
.\android\gradlew.bat -p d:\WhoLan\android bundleRelease --console=plain
```

Output bundle: `android/app/build/outputs/bundle/release/app-release.aab`

Native libraries (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) are compiled with NDK `29.0.14206865` and verified for 16 KB ELF page alignment on `arm64-v8a`.

## 5. Remaining manual steps in Play Console

These items are not stored in the repository and must be supplied in Google Play Console before publishing:

1. Upload key / Play App Signing enrollment (generate or import your `wholan-release` PKCS12 keystore and keep it backed up outside the repo).
2. High-res app icon PNG (512 x 512 px, 32-bit PNG, no alpha required by Play).
3. Feature graphic PNG or JPEG (1024 x 500 px).
4. Phone screenshots (minimum 2; capture Radar scan, Device details/port scan, Camera audit, and Privacy/socket guard screens).
5. Complete the IARC content rating questionnaire and target audience form in Play Console.
6. Upload the signed `app-release.aab` to Internal Testing first, verify on a physical device, then promote to Closed/Production testing.
