# Contributing to WhoLan

Thanks for helping improve WhoLan. Keep pull requests small, focused, and easy to test.

## Repo layout

- `rust/wholan-core`: LAN discovery, socket guard (`guard.rs`), protocol probes (`probes/`), fusion rules (`fusion.rs`), Wi-Fi camera audit (`camera_audit.rs`), and host tools (`tools.rs`).
- `rust/wholan-bindgen`: UniFFI Kotlin binding generator.
- `android/app`: Jetpack Compose UI, ViewModel, Shizuku `UserService`, and `JobScheduler` background monitor.
- `android/inventory`: Room 3 database, DAOs, schemas, and JSON/CSV/Markdown export formatting.

## The one hard rule

Every network socket in Rust must go through `rust/wholan-core/src/guard.rs` (`validate_lan_addr` and the guarded TCP/UDP/ICMP helpers). Pull requests that bypass the guard, contact public internet hosts, or add analytics, ads, or cloud SDKs will not be merged.

## Good first areas

- **Device fingerprints**: Add or refine vendor rules, OS hints, and HTTP/TLS/mDNS signatures in `rust/wholan-core/src/fusion.rs` with unit tests.
- **Protocol probes**: Improve parsing or edge-case handling in `rust/wholan-core/src/probes/` (`mdns.rs`, `ssdp.rs`, `wsd.rs`, `netbios.rs`, `snmp.rs`, `banner.rs`).
- **Android UI**: Accessibility labels, layout fixes on small screens, and Compose tests in `android/app`.

## Before opening a pull request

Run the Rust and Android checks locally:

```bash
cargo fmt --manifest-path rust/Cargo.toml -- --check
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml -- --test-threads=1
./android/gradlew -p android testDebugUnitTest
```

Gradle invokes `cargo-ndk` and UniFFI binding generation during `preBuild`, so you do not need to run a manual Cargo cross-compile first.

## License

All contributions are licensed under GPL-3.0-only (see [LICENSE](LICENSE)).
