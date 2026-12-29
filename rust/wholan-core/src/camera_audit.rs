use crate::fusion::{DeviceCategory, FusedHost, HostSignals};

/// Risk classification emitted by the Wi-Fi Camera & streaming IoT audit ruleset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum CameraRiskFlag {
    None,
    PossibleIoT,
    LikelyCamera,
}

/// Camera Audit verdict with human-readable evidence explanations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraAuditResult {
    pub risk: CameraRiskFlag,
    pub evidence: Vec<String>,
}

const LIKELY_CAMERA_PATTERNS: [(&str, &str); 14] = [
    ("hikvision", "Hikvision"),
    ("app-webs", "Hikvision App-webs HTTP banner"),
    ("dnvrs-webs", "Hikvision DNVRS-Webs HTTP banner"),
    ("ds-2cd", "Hikvision DS-2CD camera model"),
    ("dahua", "Dahua"),
    ("dh-ipc", "Dahua IP camera"),
    ("reolink", "Reolink"),
    ("wyze", "Wyze"),
    ("axis communications", "Axis Communications"),
    ("vapix", "Axis VAPIX camera API"),
    ("foscam", "Foscam"),
    ("amcrest", "Amcrest"),
    ("esp32-cam", "ESP32-CAM firmware"),
    ("ip camera", "IP Camera banner/title"),
];

const STREAMING_INDICATORS: [(&str, &str); 5] = [
    ("onvif", "ONVIF service or device type"),
    ("mjpeg", "MJPEG stream signature"),
    ("multipart/x-mixed-replace", "MJPEG multipart HTTP header"),
    ("mjpg-streamer", "MJPG-streamer HTTP server"),
    ("videostream.cgi", "IP camera videostream.cgi endpoint"),
];

const POSSIBLE_IOT_PATTERNS: [(&str, &str); 8] = [
    ("espressif", "Espressif Wi-Fi SoC"),
    ("esp32", "ESP32 microcontroller"),
    ("esp8266", "ESP8266 microcontroller"),
    ("esphome", "ESPHome IoT node"),
    ("tasmota", "Tasmota smart device"),
    ("tapo", "TP-Link Tapo smart device"),
    ("tuya", "Tuya smart device"),
    ("_hap._tcp", "HomeKit IoT accessory (HAP)"),
];

/// Audits a fused LAN host and its raw signals for exposed RTSP/ONVIF/MJPEG
/// endpoints and known camera or streaming IoT device signatures.
pub fn audit_host(fused: &FusedHost, signals: &HostSignals) -> CameraAuditResult {
    let mut evidence = Vec::new();
    let mut likely_camera = false;
    let mut possible_iot = false;

    if fused.open_ports.contains(&554) {
        likely_camera = true;
        evidence.push("Open RTSP streaming port 554".to_string());
    }
    if fused.open_ports.contains(&8554) {
        likely_camera = true;
        evidence.push("Open alternate RTSP streaming port 8554".to_string());
    }

    // Check ONVIF WS-Discovery announcements directly
    if let Some(wsd) = &signals.wsd {
        if wsd
            .types
            .iter()
            .any(|t| t.to_ascii_lowercase().contains("networkvideotransmitter"))
        {
            likely_camera = true;
            push_unique(
                &mut evidence,
                "WS-Discovery ONVIF NetworkVideoTransmitter detected".to_string(),
            );
        }
    }

    // Check active RTSP banner responses
    if signals.banners.iter().any(|b| {
        matches!(b.port, 554 | 8554) && (b.server_header.is_some() || b.html_title.is_some())
    }) {
        likely_camera = true;
        push_unique(&mut evidence, "RTSP service banner detected".to_string());
    }

    let corpus = collect_lowercase_corpus(fused, signals);

    for (needle, label) in STREAMING_INDICATORS {
        if corpus.contains(needle) {
            likely_camera = true;
            push_unique(&mut evidence, format!("{label} detected"));
        }
    }

    for (needle, label) in LIKELY_CAMERA_PATTERNS {
        if corpus.contains(needle) {
            likely_camera = true;
            push_unique(&mut evidence, format!("Camera signature matched: {label}"));
        }
    }

    // Check TP-Link Tapo camera model strings specifically (e.g. Tapo C100/C200/C310)
    if corpus.contains("tapo")
        && (corpus.contains("camera")
            || corpus.contains("c100")
            || corpus.contains("c200")
            || corpus.contains("c210")
            || corpus.contains("c310")
            || corpus.contains("c320"))
    {
        likely_camera = true;
        push_unique(
            &mut evidence,
            "Camera signature matched: TP-Link Tapo camera".to_string(),
        );
    }

    if !likely_camera {
        for (needle, label) in POSSIBLE_IOT_PATTERNS {
            if corpus.contains(needle) {
                possible_iot = true;
                push_unique(&mut evidence, format!("IoT indicator matched: {label}"));
            }
        }
        if fused.category == DeviceCategory::CameraIot && evidence.is_empty() {
            possible_iot = true;
            evidence.push("Classified as Camera / IoT from LAN device signals".to_string());
        }
    }

    let risk = if likely_camera {
        CameraRiskFlag::LikelyCamera
    } else if possible_iot {
        CameraRiskFlag::PossibleIoT
    } else {
        CameraRiskFlag::None
    };

    CameraAuditResult { risk, evidence }
}

fn collect_lowercase_corpus(fused: &FusedHost, signals: &HostSignals) -> String {
    let mut parts = Vec::new();
    parts.push(fused.display_name.to_ascii_lowercase());
    if let Some(brand) = &fused.brand {
        parts.push(brand.to_ascii_lowercase());
    }
    for h in &fused.hostnames {
        parts.push(h.to_ascii_lowercase());
    }
    for val in [
        fused.ssdp_location.as_deref(),
        fused.ssdp_device_type.as_deref(),
        fused.http_server.as_deref(),
        fused.http_title.as_deref(),
        fused.tls_cn.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        parts.push(val.to_ascii_lowercase());
    }
    if let Some(ssdp) = &signals.ssdp {
        for val in [
            ssdp.manufacturer.as_deref(),
            ssdp.model_name.as_deref(),
            ssdp.server.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            parts.push(val.to_ascii_lowercase());
        }
    }
    if let Some(mdns) = &signals.mdns {
        for p in &mdns.ptr_targets {
            parts.push(p.to_ascii_lowercase());
        }
        for t in &mdns.txt_entries {
            parts.push(t.key.to_ascii_lowercase());
            if let Some(v) = &t.value {
                parts.push(v.to_ascii_lowercase());
            }
        }
    }
    if let Some(mac) = &signals.mac_hint {
        if let Some(v) = &mac.oui_vendor {
            parts.push(v.to_ascii_lowercase());
        }
    }
    if let Some(wsd) = &signals.wsd {
        for val in wsd
            .types
            .iter()
            .chain(wsd.scopes.iter())
            .chain(wsd.xaddrs.iter())
        {
            parts.push(val.to_ascii_lowercase());
        }
        for opt in [wsd.friendly_name.as_deref(), wsd.hardware_model.as_deref()]
            .into_iter()
            .flatten()
        {
            parts.push(opt.to_ascii_lowercase());
        }
    }
    parts.join(" | ")
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fusion::{fuse_host, MacOuiHint};
    use crate::probes::banner::PortBanner;
    use crate::probes::mdns::MdnsHostFinding;
    use crate::probes::netbios::NetbiosInfo;
    use crate::probes::ssdp::SsdpDeviceInfo;
    use crate::probes::sweep::HostSweepResult;

    #[test]
    fn audits_eight_device_profiles_for_camera_and_iot_risk() {
        let profiles = [
            // 1. iPhone -> None
            (
                HostSignals {
                    ip: "192.168.1.20".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.20".into(),
                        alive: true,
                        rtt_ms: Some(10),
                        open_ports: vec![62078],
                        refused_ports_count: 15,
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
            // 2. Samsung TV -> None
            (
                HostSignals {
                    ip: "192.168.1.30".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.30".into(),
                        alive: true,
                        rtt_ms: Some(4),
                        open_ports: vec![8001],
                        refused_ports_count: 15,
                    }),
                    ssdp: Some(SsdpDeviceInfo {
                        source_ip: "192.168.1.30".into(),
                        location: "http://192.168.1.30:9197/dmr".into(),
                        manufacturer: Some("Samsung Electronics".into()),
                        friendly_name: Some("[TV] Samsung QN90C".into()),
                        ..SsdpDeviceInfo::default()
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
            // 3. Chromecast -> None
            (
                HostSignals {
                    ip: "192.168.1.35".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.35".into(),
                        alive: true,
                        rtt_ms: Some(4),
                        open_ports: vec![8008],
                        refused_ports_count: 15,
                    }),
                    mdns: Some(MdnsHostFinding {
                        source_ip: "192.168.1.35".into(),
                        hostnames: vec!["Chromecast.local".into()],
                        ipv4_addrs: vec![],
                        ptr_targets: vec!["Living._googlecast._tcp.local".into()],
                        srv_ports: vec![8009],
                        txt_entries: vec![],
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
            // 4. Brother Printer -> None
            (
                HostSignals {
                    ip: "192.168.1.40".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.40".into(),
                        alive: true,
                        rtt_ms: Some(2),
                        open_ports: vec![80, 631, 9100],
                        refused_ports_count: 13,
                    }),
                    mdns: Some(MdnsHostFinding {
                        source_ip: "192.168.1.40".into(),
                        hostnames: vec!["BRN001122.local".into()],
                        ipv4_addrs: vec![],
                        ptr_targets: vec!["Brother HL-L2350DW._ipp._tcp.local".into()],
                        srv_ports: vec![631],
                        txt_entries: vec![],
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
            // 5. Windows PC -> None
            (
                HostSignals {
                    ip: "192.168.1.50".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.50".into(),
                        alive: true,
                        rtt_ms: Some(2),
                        open_ports: vec![139, 445],
                        refused_ports_count: 14,
                    }),
                    netbios: Some(NetbiosInfo {
                        ip: "192.168.1.50".into(),
                        machine_name: Some("WIN-PC".into()),
                        workgroup: Some("WORKGROUP".into()),
                        unit_mac: None,
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
            // 6. TP-Link Router -> None
            (
                HostSignals {
                    ip: "192.168.1.1".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.1".into(),
                        alive: true,
                        rtt_ms: Some(1),
                        open_ports: vec![53, 80, 443],
                        refused_ports_count: 13,
                    }),
                    ssdp: Some(SsdpDeviceInfo {
                        source_ip: "192.168.1.1".into(),
                        location: "http://192.168.1.1:1900/igd.xml".into(),
                        manufacturer: Some("TP-Link".into()),
                        friendly_name: Some("Archer AX55".into()),
                        device_type: Some(
                            "urn:schemas-upnp-org:device:InternetGatewayDevice:1".into(),
                        ),
                        ..SsdpDeviceInfo::default()
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
            // 7. Hikvision RTSP Camera -> LikelyCamera
            (
                HostSignals {
                    ip: "192.168.1.88".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.88".into(),
                        alive: true,
                        rtt_ms: Some(3),
                        open_ports: vec![80, 554],
                        refused_ports_count: 14,
                    }),
                    banners: vec![PortBanner {
                        ip: "192.168.1.88".into(),
                        port: 80,
                        is_tls: false,
                        server_header: Some("App-webs/".into()),
                        html_title: Some("Hikvision Network Camera".into()),
                        tls_cn: None,
                    }],
                    ..HostSignals::default()
                },
                CameraRiskFlag::LikelyCamera,
            ),
            // 8. Unknown silent host -> None
            (
                HostSignals {
                    ip: "192.168.1.222".into(),
                    sweep: Some(HostSweepResult {
                        ip: "192.168.1.222".into(),
                        alive: true,
                        rtt_ms: Some(7),
                        open_ports: vec![],
                        refused_ports_count: 16,
                    }),
                    ..HostSignals::default()
                },
                CameraRiskFlag::None,
            ),
        ];

        for (signals, expected_risk) in profiles {
            let fused = fuse_host(&signals);
            let audit = audit_host(&fused, &signals);
            assert_eq!(audit.risk, expected_risk, "host {}", signals.ip);
            if expected_risk == CameraRiskFlag::None {
                assert!(audit.evidence.is_empty(), "host {}", signals.ip);
            } else {
                assert!(!audit.evidence.is_empty(), "host {}", signals.ip);
            }
        }
    }

    #[test]
    fn distinguishes_espressif_iot_from_esp32_cam_and_onvif_mjpeg_cameras() {
        let generic_esp = HostSignals {
            ip: "192.168.1.90".into(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.90".into(),
                alive: true,
                rtt_ms: Some(8),
                open_ports: vec![80],
                refused_ports_count: 15,
            }),
            mac_hint: Some(MacOuiHint {
                mac: "24:6F:28:11:22:33".into(),
                oui_vendor: Some("Espressif Inc.".into()),
                is_randomized: false,
            }),
            ..HostSignals::default()
        };
        let esp_fused = fuse_host(&generic_esp);
        let esp_audit = audit_host(&esp_fused, &generic_esp);
        assert_eq!(esp_audit.risk, CameraRiskFlag::PossibleIoT);
        assert!(esp_audit.evidence.iter().any(|e| e.contains("Espressif")));

        let esp_cam = HostSignals {
            ip: "192.168.1.91".into(),
            banners: vec![PortBanner {
                ip: "192.168.1.91".into(),
                port: 80,
                is_tls: false,
                server_header: Some("mjpg-streamer".into()),
                html_title: Some("ESP32-CAM".into()),
                tls_cn: None,
            }],
            ssdp: Some(SsdpDeviceInfo {
                source_ip: "192.168.1.91".into(),
                location: "http://192.168.1.91/onvif/device_service".into(),
                device_type: Some("urn:schemas-onvif-org:device:NetworkVideoTransmitter:1".into()),
                ..SsdpDeviceInfo::default()
            }),
            ..HostSignals::default()
        };
        let cam_fused = fuse_host(&esp_cam);
        let cam_audit = audit_host(&cam_fused, &esp_cam);
        assert_eq!(cam_audit.risk, CameraRiskFlag::LikelyCamera);
        assert!(cam_audit.evidence.iter().any(|e| e.contains("ONVIF")));
        assert!(cam_audit.evidence.iter().any(|e| e.contains("ESP32-CAM")));

        let wsd_cam = HostSignals {
            ip: "192.168.1.93".into(),
            wsd: Some(crate::probes::wsd::WsdDeviceInfo {
                source_ip: "192.168.1.93".into(),
                types: vec!["dn:NetworkVideoTransmitter".into()],
                scopes: vec!["onvif://www.onvif.org/hardware/Reolink".into()],
                xaddrs: vec!["http://192.168.1.93:8000/onvif/device_service".into()],
                friendly_name: Some("Driveway Cam".into()),
                hardware_model: Some("Reolink".into()),
            }),
            ..HostSignals::default()
        };
        let wsd_fused = fuse_host(&wsd_cam);
        let wsd_audit = audit_host(&wsd_fused, &wsd_cam);
        assert_eq!(wsd_audit.risk, CameraRiskFlag::LikelyCamera);
        assert!(wsd_audit
            .evidence
            .iter()
            .any(|e| e.contains("WS-Discovery ONVIF")));
    }
}
