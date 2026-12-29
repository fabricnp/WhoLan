<p align="center">
  <img src="docs/banner.jpg" alt="WhoLan banner" width="100%" />
</p>

# WhoLan

WhoLan is an offline local network scanner for Android written in Rust and Kotlin. It finds devices on your Wi-Fi subnet, identifies hardware locally, and checks for Wi-Fi cameras without sending packets to the internet.

**~3.7 MB (`arm64-v8a` APK) · ~5s `/24` scan · Android 8.0+ (API 26) · 0 trackers / 0 Play Services · GPL-3.0**

## Download

- **GitHub Releases**: Download the latest APK (`WhoLan-v0.1.0-arm64-v8a.apk` for most phones) from [Releases](https://github.com/fabricnp/WhoLan/releases).
- **Obtainium**: Add `https://github.com/fabricnp/WhoLan` to track GitHub Releases automatically.
- **Google Play**: Closed testing in progress.
- **APK signing certificate (SHA-256)**: `89:1C:73:53:C3:E8:C9:64:6B:2E:DF:63:B8:22:53:C2:7B:CE:7F:35:E1:E7:16:92:7F:2A:87:A7:C6:81:74:F7`

## Screenshots

| Radar scan | Device tools & ports | Camera audit | Privacy & socket guard |
| :---: | :---: | :---: | :---: |
| ![Radar](docs/screenshots/radar.png) | ![Device](docs/screenshots/device.png) | ![Camera](docs/screenshots/camera.png) | ![Privacy](docs/screenshots/privacy.png) |

*(IP addresses and device identifiers in the screenshots above are masked with RFC 5737 documentation addresses.)*

## Why does an offline app need the `INTERNET` permission?

Android requires `android.permission.INTERNET` to open any TCP, UDP, or ICMP socket, even when every packet stays on your local Wi-Fi. In WhoLan, every socket in the Rust engine passes through [`rust/wholan-core/src/guard.rs`](rust/wholan-core/src/guard.rs), which rejects anything outside RFC 1918 / ULA private ranges, link-local addresses, and local LAN multicast. You can audit recent socket checks and blocked external attempts live in the Privacy tab.

## Coming from Fing?

If you already use Fing, WhoLan covers the daily LAN tools you expect with no account, no cloud sync, and no daily scan limits. You get multi-network history, `NEW`/`KNOWN`/`GONE` diffs, live ping and jitter graphs, quick (`1-1024`) and full (`1-65535`) TCP port scans, Wake-on-LAN, Wi-Fi camera checks, and JSON/CSV/Markdown exports.

Because WhoLan stays on your device and runs on stock Android, a few Fing features are intentionally left out:

| Area | WhoLan | Why |
| --- | --- | --- |
| Device recognition | Local Rust probes + offline OUI SQLite | No cloud database; optional Shizuku adds Android 11+ MACs |
| Background monitoring | Optional `JobScheduler` alerts | Subject to Android OEM battery limits |
| Camera detection | Wi-Fi LAN only (RTSP, ONVIF, MJPEG) | Cannot detect wired-only, cellular, or off-network cameras |
| Internet speed test & ISP ratings | Not included | Zero external packets by design |
| Block / pause devices | Router web admin shortcut | Stock Android apps cannot block other hosts at the router |
| Cloud sync & shared workspaces | Not included | Single-device offline app |

## What it runs under the hood

- **Rust core (`rust/wholan-core`)**: LAN-only socket guard, CIDR sweep up to `/22`, paced ICMP wakeup + adaptive TCP sweep, mDNS, local DNS PTR, SSDP XML, WS-Discovery/ONVIF, NetBIOS, SNMPv2c (`public`), and 13-port banner grabbing (HTTP, TLS leaf cert, SSH, RTSP, SMB2, Chromecast, Samsung, Roku).
- **Manual per-host tools**: Full `1-65535` TCP port scans, live ping/jitter streams, and Wake-on-LAN only run when you trigger them on a specific host, never in the background. Only scan networks you own or have permission to test.
- **Android app (`android/app`, `android/inventory`)**: Jetpack Compose UI, Room 3 local history per subnet, saved filter presets, custom notes and icons, Storage Access Framework import/export, and an optional read-only Shizuku `ip neigh show` bridge.
- **Privacy posture**: Targets Android 16 (API 36) without location-gated scanning (`ACCESS_FINE_LOCATION` is not requested; `NEARBY_WIFI_DEVICES` uses `neverForLocation`), bundles no Play Services or Firebase, and sets `android:allowBackup="false"`.

## Troubleshooting

- **Scan returns 0 devices on Xiaomi (HyperOS), OPPO (ColorOS), Vivo, or Huawei**: Check the phone's per-app local network permission toggle in system app settings, which these OEMs enforce separately from standard Android permissions.
- **MAC addresses show as unavailable on Android 11+**: Android blocks regular apps from reading the system ARP/neighbor table. Turn on the optional Shizuku bridge in the Privacy tab to read neighbor MACs via `ip neigh show` without root.
- **Background alerts are delayed**: Android OEM battery optimizers throttle `JobScheduler`. Exempt WhoLan from battery restrictions if you use scheduled monitoring.

## Build and test

You need JDK 21, Android SDK with NDK `29.0.14206865`, Rust with Android targets, and `cargo-ndk`. Gradle's `preBuild` task invokes `cargo-ndk` and UniFFI binding generation automatically, so you do not need to run a separate Cargo build before Gradle.

```bash
# Rust checks and tests (--test-threads=1 keeps the global socket-guard counter deterministic)
cargo fmt --manifest-path rust/Cargo.toml -- --check
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml -- --test-threads=1

# Android unit tests and debug APK
./android/gradlew -p android testDebugUnitTest assembleDebug

# Play Store App Bundle (.aab)
./android/gradlew -p android bundleRelease
```

## Contributing

Contributions are welcome, especially new device fingerprints (`fusion.rs`), protocol probe fixes (`probes/`), and Compose UI polish. See [CONTRIBUTING.md](CONTRIBUTING.md) for the short setup guide and good first areas.

## Privacy and license

- Privacy policy: [PRIVACY_POLICY.md](PRIVACY_POLICY.md)
- Play Store data safety notes: [fastlane/metadata/android/en-US/DATA_SAFETY.md](fastlane/metadata/android/en-US/DATA_SAFETY.md)
- License: [LICENSE](LICENSE) (GPL-3.0-only)
