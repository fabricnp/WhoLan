# WhoLan Privacy Policy

Effective date: December 29, 2026
Package ID: `app.wholan.android`
License: GPL-3.0-only

WhoLan is an offline local network scanner for Android. It does not collect, sell, share, or upload your data.

## Data collection and third-party SDKs

WhoLan has no user accounts, no cloud sync, no ads, no analytics, and no crash-reporting SDKs. It does not bundle Google Play Services, Firebase, or third-party tracking libraries. Nothing you scan, label, or save leaves your phone unless you export a file yourself.

## Local network traffic only

Every network socket opened by the Rust scanning engine (`rust/wholan-core/src/guard.rs`) checks its destination address before connecting or sending. The guard only permits private IPv4 and IPv6 ranges (RFC 1918 and ULA), link-local addresses, and local multicast addresses used for LAN discovery (mDNS, SSDP, and WS-Discovery). Any attempt to reach a public internet address is rejected in code.

You can inspect recent socket checks and any blocked external attempts at any time from the Privacy tab inside the app.

## What stays on your device

WhoLan stores the following data locally on your phone:

- Saved network lists and scan snapshots, stored in a local Room 3 database keyed by gateway and subnet.
- Presence history (when devices join, leave, or change IP addresses on a saved subnet).
- Your custom device notes, custom icons, and saved search filter templates.
- App preferences such as theme mode, background monitoring interval, and Shizuku opt-in state.

Android cloud backup is disabled in the app manifest (`android:allowBackup="false"` and `android:fullBackupContent="false"`), so Android Auto Backup does not upload your local network history to Google Drive.

## Android permissions

WhoLan requests only the permissions needed to inspect the Wi-Fi network you are connected to:

- `INTERNET`: Required by Android to open any TCP, UDP, or ICMP socket, including local LAN sockets. WhoLan restricts all sockets to local addresses via its socket guard.
- `ACCESS_NETWORK_STATE` and `ACCESS_WIFI_STATE`: Used to detect the active Wi-Fi interface, local IP address, subnet mask, and gateway.
- `CHANGE_WIFI_MULTICAST_STATE`: Used to receive multicast discovery replies for mDNS (UDP 5353), SSDP (UDP 1900), and WS-Discovery/ONVIF (UDP 3702).
- `NEARBY_WIFI_DEVICES` (declared with `neverForLocation` on Android 13+): Used to read local Wi-Fi link details without requesting GPS or location permissions.
- `POST_NOTIFICATIONS` (optional, Android 13+): Requested only if you turn on scheduled background monitoring and want local alerts when devices join or leave.

WhoLan does not request `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`, or `ACCESS_LOCAL_NETWORK`.

## Optional Shizuku neighbor lookup

Starting with Android 11, Android restricts apps from reading the system ARP/neighbor table directly. WhoLan includes an optional Shizuku integration that is turned off by default. If you install Shizuku and explicitly turn this option on in the Privacy tab, WhoLan runs a single read-only `ip neigh show` command through a Shizuku `UserService` to read neighbor MAC addresses for OUI vendor lookup. No other shell commands are executed, and the output stays on your device.

## Exports and deleting your data

When you export a report (JSON, CSV, or Markdown), Android's Storage Access Framework lets you choose the destination folder or app. WhoLan writes only to the file URI you select.

You can delete all saved networks, versions, events, and notes from the Privacy tab at any time, or remove all local data by uninstalling WhoLan.

## Source code and contact

WhoLan is open-source software released under the GPL-3.0-only license. You can review the full source code or report privacy questions and issues at:

https://github.com/fabricnp/WhoLan
