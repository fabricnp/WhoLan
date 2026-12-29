use std::collections::BTreeSet;

use crate::probes::banner::PortBanner;
use crate::probes::mdns::MdnsHostFinding;
use crate::probes::netbios::NetbiosInfo;
use crate::probes::snmp::SnmpInfo;
use crate::probes::ssdp::SsdpDeviceInfo;
use crate::probes::sweep::HostSweepResult;
use crate::probes::wsd::WsdDeviceInfo;

/// Coarse hardware/role classification inferred deterministically from LAN signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceCategory {
    Router,
    Phone,
    Computer,
    TvMedia,
    Printer,
    CameraIot,
    NasServer,
    Unknown,
}

impl DeviceCategory {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Phone => "Phone",
            Self::Computer => "Computer",
            Self::TvMedia => "TV / Media",
            Self::Printer => "Printer",
            Self::CameraIot => "Camera / IoT",
            Self::NasServer => "NAS / Server",
            Self::Unknown => "Device",
        }
    }
}

/// Optional MAC and OUI vendor metadata supplied by the Kotlin shell.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MacOuiHint {
    pub mac: String,
    pub oui_vendor: Option<String>,
    pub is_randomized: bool,
}

/// All raw LAN probe observations aggregated for a single host IP.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostSignals {
    pub ip: String,
    pub sweep: Option<HostSweepResult>,
    pub mdns: Option<MdnsHostFinding>,
    pub ssdp: Option<SsdpDeviceInfo>,
    pub wsd: Option<WsdDeviceInfo>,
    pub netbios: Option<NetbiosInfo>,
    pub snmp: Option<SnmpInfo>,
    pub banners: Vec<PortBanner>,
    pub mac_hint: Option<MacOuiHint>,
    pub mdns_ptr_hostname: Option<String>,
    pub ptr_hostname: Option<String>,
    pub is_gateway: bool,
}

/// Deterministic fused identity produced from 6 signal families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FusedHost {
    pub ip: String,
    pub mac: Option<String>,
    pub is_randomized_mac: bool,
    pub rtt_ms: Option<u32>,
    pub open_ports: Vec<u16>,
    pub display_name: String,
    pub brand: Option<String>,
    pub category: DeviceCategory,
    pub os_hint: Option<String>,
    pub confidence_tags: Vec<String>,
    pub hostnames: Vec<String>,
    pub ssdp_location: Option<String>,
    pub ssdp_device_type: Option<String>,
    pub http_server: Option<String>,
    pub http_title: Option<String>,
    pub tls_cn: Option<String>,
}

/// Deterministically merges raw sweep, mDNS, SSDP, NetBIOS, HTTP/TLS banner, and
/// Kotlin OUI/MAC signals into a single fused host profile.
pub fn fuse_host(signals: &HostSignals) -> FusedHost {
    let open_ports = collect_open_ports(signals);
    let rtt_ms = signals.sweep.as_ref().and_then(|s| s.rtt_ms);

    let (mac, is_randomized_mac) = resolve_mac(signals);
    let hostnames = collect_hostnames(signals);
    let mdns_friendly = extract_mdns_friendly_name(signals);
    let ssdp_friendly = clean_opt(
        signals
            .ssdp
            .as_ref()
            .and_then(|s| s.friendly_name.as_deref()),
    );
    let wsd_friendly = clean_opt(
        signals
            .wsd
            .as_ref()
            .and_then(|w| w.friendly_name.as_deref().or(w.hardware_model.as_deref())),
    );
    let netbios_name = clean_opt(
        signals
            .netbios
            .as_ref()
            .and_then(|n| n.machine_name.as_deref()),
    );
    let snmp_name = clean_opt(signals.snmp.as_ref().and_then(|s| s.sys_name.as_deref()));
    let mdns_ptr_name = clean_opt(signals.mdns_ptr_hostname.as_deref());
    let ptr_name = clean_opt(signals.ptr_hostname.as_deref());

    let http_server = signals
        .banners
        .iter()
        .find_map(|b| clean_opt(b.server_header.as_deref()));
    let http_title = signals
        .banners
        .iter()
        .find_map(|b| clean_opt(b.html_title.as_deref()));
    let tls_cn = signals
        .banners
        .iter()
        .find_map(|b| clean_opt(b.tls_cn.as_deref()));

    let corpus = SignalCorpus::from_signals(signals, &open_ports);
    let brand = infer_brand(signals, &corpus, &open_ports);
    let category = infer_category(signals, &corpus, &open_ports, brand.as_deref());
    let os_hint = infer_os_hint(signals, &corpus, &open_ports, brand.as_deref(), category);

    let vendor_for_name = brand.as_deref().or_else(|| {
        signals
            .mac_hint
            .as_ref()
            .and_then(|m| m.oui_vendor.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    // Priority: SSDP friendlyName -> WSD name -> mDNS hostname -> mDNS reverse-PTR -> SNMP sysName -> NetBIOS -> Local DNS PTR -> Vendor + Category -> IP
    let display_name = ssdp_friendly
        .or(wsd_friendly)
        .or_else(|| hostnames.first().cloned())
        .or(mdns_friendly)
        .or(mdns_ptr_name)
        .or(snmp_name)
        .or(netbios_name)
        .or(ptr_name)
        .or_else(|| {
            vendor_for_name.map(|v| {
                if category == DeviceCategory::Unknown {
                    format!("{v} Device")
                } else {
                    format!("{v} {}", category.label())
                }
            })
        })
        .unwrap_or_else(|| signals.ip.clone());

    let confidence_tags = build_confidence_tags(signals, &open_ports);

    FusedHost {
        ip: signals.ip.clone(),
        mac,
        is_randomized_mac,
        rtt_ms,
        open_ports,
        display_name,
        brand,
        category,
        os_hint,
        confidence_tags,
        hostnames,
        ssdp_location: signals.ssdp.as_ref().map(|s| s.location.clone()),
        ssdp_device_type: signals.ssdp.as_ref().and_then(|s| s.device_type.clone()),
        http_server,
        http_title,
        tls_cn,
    }
}

struct SignalCorpus {
    all_lower: String,
    ssdp_type_lower: String,
    mdns_ptrs_lower: String,
}

impl SignalCorpus {
    fn from_signals(signals: &HostSignals, _open_ports: &[u16]) -> Self {
        let mut parts: Vec<String> = Vec::new();
        let mut ssdp_type_lower = String::new();
        let mut mdns_ptrs_lower = String::new();

        if let Some(ssdp) = &signals.ssdp {
            for val in [
                ssdp.manufacturer.as_deref(),
                ssdp.model_name.as_deref(),
                ssdp.friendly_name.as_deref(),
                ssdp.device_type.as_deref(),
                ssdp.server.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                parts.push(val.to_ascii_lowercase());
            }
            if let Some(dt) = &ssdp.device_type {
                ssdp_type_lower = dt.to_ascii_lowercase();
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

        if let Some(mdns) = &signals.mdns {
            for h in &mdns.hostnames {
                parts.push(h.to_ascii_lowercase());
            }
            for p in &mdns.ptr_targets {
                let lower = p.to_ascii_lowercase();
                if !mdns_ptrs_lower.is_empty() {
                    mdns_ptrs_lower.push(' ');
                }
                mdns_ptrs_lower.push_str(&lower);
                parts.push(lower);
            }
            for t in &mdns.txt_entries {
                parts.push(t.key.to_ascii_lowercase());
                if let Some(v) = &t.value {
                    parts.push(v.to_ascii_lowercase());
                }
            }
        }

        if let Some(nb) = &signals.netbios {
            if let Some(m) = &nb.machine_name {
                parts.push(m.to_ascii_lowercase());
            }
            if let Some(w) = &nb.workgroup {
                parts.push(w.to_ascii_lowercase());
            }
        }

        for b in &signals.banners {
            for val in [
                b.server_header.as_deref(),
                b.html_title.as_deref(),
                b.tls_cn.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                parts.push(val.to_ascii_lowercase());
            }
        }

        if let Some(snmp) = &signals.snmp {
            for val in [snmp.sys_name.as_deref(), snmp.sys_descr.as_deref()]
                .into_iter()
                .flatten()
            {
                parts.push(val.to_ascii_lowercase());
            }
        }

        if let Some(mac) = &signals.mac_hint {
            if let Some(v) = &mac.oui_vendor {
                parts.push(v.to_ascii_lowercase());
            }
        }

        if let Some(mptr) = &signals.mdns_ptr_hostname {
            parts.push(mptr.to_ascii_lowercase());
        }

        if let Some(ptr) = &signals.ptr_hostname {
            parts.push(ptr.to_ascii_lowercase());
        }

        Self {
            all_lower: parts.join(" | "),
            ssdp_type_lower,
            mdns_ptrs_lower,
        }
    }

    fn contains_any(&self, needles: &[&str]) -> bool {
        needles.iter().any(|n| self.all_lower.contains(n))
    }
}

fn clean_opt(input: Option<&str>) -> Option<String> {
    input
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn collect_open_ports(signals: &HostSignals) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    if let Some(sweep) = &signals.sweep {
        ports.extend(sweep.open_ports.iter().copied());
    }
    if let Some(mdns) = &signals.mdns {
        ports.extend(mdns.srv_ports.iter().copied());
    }
    for banner in &signals.banners {
        ports.insert(banner.port);
    }
    ports.into_iter().collect()
}

fn resolve_mac(signals: &HostSignals) -> (Option<String>, bool) {
    if let Some(hint) = &signals.mac_hint {
        let mac = clean_opt(Some(&hint.mac));
        let randomized = hint.is_randomized
            || mac
                .as_deref()
                .is_some_and(is_locally_administered_mac_string);
        if mac.is_some() {
            return (mac, randomized);
        }
    }
    if let Some(nb) = &signals.netbios {
        if let Some(mac) = clean_opt(nb.unit_mac.as_deref()) {
            let randomized = is_locally_administered_mac_string(&mac);
            return (Some(mac), randomized);
        }
    }
    (None, false)
}

fn is_locally_administered_mac_string(mac: &str) -> bool {
    let second = mac.trim().as_bytes().get(1).copied();
    matches!(second, Some(b'2' | b'6' | b'A' | b'E' | b'a' | b'e'))
}

fn collect_hostnames(signals: &HostSignals) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(mdns) = &signals.mdns {
        for raw in &mdns.hostnames {
            let cleaned = raw.trim().trim_end_matches('.');
            if !cleaned.is_empty() && !names.iter().any(|n| n == cleaned) {
                names.push(cleaned.to_string());
            }
        }
    }
    if let Some(mptr) = clean_opt(signals.mdns_ptr_hostname.as_deref()) {
        if !names.iter().any(|n| n == &mptr) {
            names.push(mptr);
        }
    }
    if let Some(ptr) = clean_opt(signals.ptr_hostname.as_deref()) {
        if !names.iter().any(|n| n == &ptr) {
            names.push(ptr);
        }
    }
    names
}

fn extract_mdns_friendly_name(signals: &HostSignals) -> Option<String> {
    let mdns = signals.mdns.as_ref()?;
    for entry in &mdns.txt_entries {
        if entry.key.eq_ignore_ascii_case("fn") {
            if let Some(val) = clean_opt(entry.value.as_deref()) {
                return Some(val);
            }
        }
    }
    for ptr in &mdns.ptr_targets {
        if let Some((instance, _)) = ptr.split_once("._") {
            let trimmed = instance.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn infer_brand(signals: &HostSignals, corpus: &SignalCorpus, open_ports: &[u16]) -> Option<String> {
    let rules: [(&str, &[&str]); 50] = [
        (
            "Hikvision",
            &[
                "hikvision",
                "ds-2cd",
                "app-webs",
                "dnvrs-webs",
                "ivms",
                "hik-connect",
                "/doc/page/login.asp",
            ],
        ),
        ("Dahua", &["dahua", "dh-ipc", "dh-sd"]),
        ("Reolink", &["reolink"]),
        ("Wyze", &["wyze"]),
        ("Foscam", &["foscam"]),
        ("Amcrest", &["amcrest"]),
        ("Axis", &["axis communications", "axis-", "vapix"]),
        (
            "Synology",
            &["synology", "diskstation", "rackstation", "/webman/"],
        ),
        ("QNAP", &["qnap"]),
        ("Brother", &["brother"]),
        (
            "HP",
            &[
                "hewlett-packard",
                "hewlett packard",
                "laserjet",
                "officejet",
                "deskjet",
            ],
        ),
        ("Epson", &["epson"]),
        ("Canon", &["canon"]),
        (
            "TP-Link",
            &[
                "tp-link",
                "tplink",
                "archer",
                "deco",
                "omada",
                "tapo",
                "kasa",
                "/webpages/login",
            ],
        ),
        ("Ubiquiti", &["ubiquiti", "unifi", "ubnt", "edgerouter"]),
        ("ASUS", &["asus", "asuswrt"]),
        ("Netgear", &["netgear", "orbi", "nighthawk"]),
        ("MikroTik", &["mikrotik", "routeros", "ssh-2.0-rosssh"]),
        ("Google", &["google", "chromecast", "_googlecast"]),
        ("Samsung", &["samsung", "tizen"]),
        (
            "Xiaomi",
            &[
                "xiaomi",
                "redmi",
                "poco",
                "miwifi",
                "_mi-connect",
                "mi-connect",
                "/cgi-bin/luci/web",
            ],
        ),
        ("OnePlus", &["oneplus"]),
        ("OPPO", &["oppo"]),
        ("vivo", &["vivo"]),
        ("realme", &["realme"]),
        ("Motorola", &["motorola", "moto"]),
        ("Huawei", &["huawei", "honor"]),
        ("Nothing", &["nothing"]),
        ("LG", &["lg electronics", "webos", "lg-tv"]),
        ("Sony", &["sony", "bravia", "playstation"]),
        ("Roku", &["roku"]),
        ("Amazon", &["amazon", "firetv", "fire tv", "echo-"]),
        ("Sonos", &["sonos"]),
        ("Philips Hue", &["philips hue", "hue-bridge"]),
        ("Shelly", &["shelly"]),
        ("Tuya", &["tuya"]),
        ("Aqara", &["aqara"]),
        ("Eufy", &["eufy"]),
        ("Arlo", &["arlo"]),
        ("Ring", &["ring camera", "ring-doorbell"]),
        ("D-Link", &["d-link", "dlink"]),
        ("Linksys", &["linksys"]),
        ("Tenda", &["tenda"]),
        ("Mercusys", &["mercusys"]),
        ("ZTE", &["zte"]),
        ("Dell", &["dell"]),
        ("Lenovo", &["lenovo", "thinkpad", "ideapad"]),
        ("Raspberry Pi", &["raspberrypi", "raspberry pi", "raspbian"]),
        (
            "Apple",
            &[
                "apple",
                "iphone",
                "ipad",
                "macbook",
                "imac",
                "appletv",
                "apple tv",
                "_companion-link",
            ],
        ),
        ("Espressif", &["espressif", "esp32", "esp8266", "esp-cam"]),
    ];

    for (canonical, patterns) in rules {
        if corpus.contains_any(patterns) {
            return Some(canonical.to_string());
        }
    }

    if open_ports.contains(&62078) {
        return Some("Apple".to_string());
    }

    if let Some(ssdp) = &signals.ssdp {
        if let Some(mfr) = clean_opt(ssdp.manufacturer.as_deref()) {
            return Some(mfr);
        }
    }

    if let Some(mac) = &signals.mac_hint {
        if let Some(vendor) = clean_opt(mac.oui_vendor.as_deref()) {
            return Some(vendor);
        }
    }

    None
}

fn infer_category(
    signals: &HostSignals,
    corpus: &SignalCorpus,
    open_ports: &[u16],
    brand: Option<&str>,
) -> DeviceCategory {
    let has_port = |p: u16| open_ports.contains(&p);

    // 1. Printers (IPP 631, JetDirect 9100, mDNS _ipp/_printer, SSDP printer)
    if has_port(631)
        || has_port(9100)
        || corpus.mdns_ptrs_lower.contains("_ipp._tcp")
        || corpus.mdns_ptrs_lower.contains("_printer._tcp")
        || corpus.ssdp_type_lower.contains("printer")
        || matches!(brand, Some("Brother" | "Epson" | "Canon"))
        || corpus.contains_any(&["laserjet", "officejet", "deskjet", "printer"])
    {
        return DeviceCategory::Printer;
    }

    // 2. Cameras / Streaming IoT (RTSP 554/8554, camera signatures, Espressif/Tapo/HAP)
    if has_port(554)
        || has_port(8554)
        || matches!(
            brand,
            Some(
                "Hikvision"
                    | "Dahua"
                    | "Reolink"
                    | "Wyze"
                    | "Axis"
                    | "Foscam"
                    | "Amcrest"
                    | "Espressif"
            )
        )
        || corpus.contains_any(&[
            "onvif",
            "networkvideotransmitter",
            "rtsp",
            "mjpeg",
            "ipcam",
            "ip camera",
            "network camera",
            "esp32-cam",
            "tapo",
            "tasmota",
            "esphome",
            "_hap._tcp",
        ])
    {
        return DeviceCategory::CameraIot;
    }

    // 3. Routers / Gateways
    if signals.is_gateway
        || corpus.ssdp_type_lower.contains("internetgatewaydevice")
        || corpus.ssdp_type_lower.contains("wandevice")
        || corpus.contains_any(&[
            "router",
            "gateway",
            "openwrt",
            "routeros",
            "archer",
            "edgerouter",
            "unifi",
            "asuswrt",
            "fritz!box",
            "dd-wrt",
        ])
        || (has_port(53)
            && (has_port(80) || has_port(443))
            && matches!(
                brand,
                Some(
                    "TP-Link"
                        | "ASUS"
                        | "Netgear"
                        | "Ubiquiti"
                        | "MikroTik"
                        | "Xiaomi"
                        | "D-Link"
                        | "Linksys"
                        | "Tenda"
                        | "Mercusys"
                        | "ZTE"
                )
            ))
    {
        return DeviceCategory::Router;
    }

    // 4. TV / Media
    if has_port(8001)
        || has_port(8008)
        || has_port(8009)
        || has_port(8060)
        || corpus.mdns_ptrs_lower.contains("_googlecast._tcp")
        || corpus.ssdp_type_lower.contains("mediarenderer")
        || corpus.ssdp_type_lower.contains("mediaserver")
        || corpus.contains_any(&[
            "chromecast",
            "smarttv",
            "smart tv",
            "tizen",
            "webos",
            "roku",
            "bravia",
            "appletv",
            "apple tv",
            "sonos",
            "[tv]",
        ])
        || (corpus.mdns_ptrs_lower.contains("_airplay._tcp")
            && !corpus.contains_any(&["iphone", "ipad", "macbook", "imac"]))
    {
        return DeviceCategory::TvMedia;
    }

    // 5. NAS / Server
    if matches!(brand, Some("Synology" | "QNAP"))
        || corpus.contains_any(&["diskstation", "rackstation", "truenas", "freenas", "unraid"])
        || (has_port(5000) && (has_port(445) || has_port(22) || corpus.contains_any(&["nas"])))
    {
        return DeviceCategory::NasServer;
    }

    // 6. Phone / Tablet
    if has_port(62078)
        || has_port(5555)
        || corpus.contains_any(&[
            "iphone",
            "ipad",
            "android",
            "pixel",
            "galaxy",
            "redmi",
            "poco",
            "oneplus",
            "oppo",
            "vivo",
            "realme",
            "huawei",
            "honor",
            "motorola",
            "nothing",
            "_mi-connect",
            "mi-connect",
        ])
        || (corpus.mdns_ptrs_lower.contains("_companion-link._tcp")
            && !corpus.contains_any(&["macbook", "imac", "mac mini", "appletv", "apple tv"]))
    {
        return DeviceCategory::Phone;
    }

    // 7. Computer
    if has_port(445)
        || has_port(139)
        || has_port(22)
        || has_port(548)
        || has_port(3000)
        || has_port(3389)
        || has_port(5357)
        || corpus.mdns_ptrs_lower.contains("_smb._tcp")
        || corpus.mdns_ptrs_lower.contains("_ssh._tcp")
        || corpus.contains_any(&[
            "macbook",
            "imac",
            "mac mini",
            "workstation",
            "desktop",
            "laptop",
            "win-",
        ])
    {
        return DeviceCategory::Computer;
    }

    if has_port(1883) {
        return DeviceCategory::CameraIot;
    }

    DeviceCategory::Unknown
}

fn infer_os_hint(
    signals: &HostSignals,
    corpus: &SignalCorpus,
    open_ports: &[u16],
    brand: Option<&str>,
    category: DeviceCategory,
) -> Option<String> {
    if open_ports.contains(&62078)
        || (category == DeviceCategory::Phone
            && (brand == Some("Apple") || corpus.mdns_ptrs_lower.contains("_companion-link")))
        || corpus.contains_any(&["iphone", "ipad"])
    {
        return Some("iOS / iPadOS".to_string());
    }

    if corpus.contains_any(&["appletv", "apple tv"]) {
        return Some("tvOS".to_string());
    }

    if open_ports.contains(&548) || (brand == Some("Apple") && category == DeviceCategory::Computer)
    {
        return Some("macOS".to_string());
    }

    if open_ports.contains(&8060) || brand == Some("Roku") {
        return Some("Roku OS".to_string());
    }

    if open_ports.contains(&8001) || corpus.contains_any(&["tizen"]) {
        return Some("Tizen".to_string());
    }

    if corpus.mdns_ptrs_lower.contains("_googlecast._tcp")
        || (open_ports.contains(&8008) && brand == Some("Google"))
        || corpus.contains_any(&["chromecast"])
    {
        return Some("CastOS / Android TV".to_string());
    }

    if corpus.contains_any(&["webos"]) {
        return Some("webOS".to_string());
    }

    if brand == Some("Synology") || corpus.contains_any(&["diskstation", "rackstation"]) {
        return Some("Synology DSM (Linux)".to_string());
    }

    if corpus.contains_any(&["/cgi-bin/luci/web", "miwifi"]) {
        return Some("MiWiFi (OpenWrt)".to_string());
    }

    if corpus.contains_any(&["openwrt", "ssh-2.0-dropbear"]) {
        return Some("OpenWrt (Linux)".to_string());
    }

    if corpus.contains_any(&["routeros", "mikrotik"]) {
        return Some("RouterOS".to_string());
    }

    if corpus.contains_any(&["freebsd", "truenas", "freenas", "pfsense", "opnsense"]) {
        return Some("FreeBSD".to_string());
    }

    if open_ports.contains(&5555)
        || (category == DeviceCategory::Phone
            && (matches!(
                brand,
                Some(
                    "Xiaomi"
                        | "Google"
                        | "Samsung"
                        | "OnePlus"
                        | "OPPO"
                        | "vivo"
                        | "realme"
                        | "Motorola"
                        | "Huawei"
                        | "Nothing"
                )
            ) || corpus.contains_any(&[
                "android",
                "pixel",
                "redmi",
                "poco",
                "_mi-connect",
                "mi-connect",
            ])))
    {
        return Some("Android".to_string());
    }

    if brand == Some("Espressif") || corpus.contains_any(&["esp32", "esp8266", "esphome"]) {
        return Some("FreeRTOS / ESP-IDF".to_string());
    }

    if open_ports.contains(&3389)
        || open_ports.contains(&5357)
        || ((open_ports.contains(&445) || open_ports.contains(&139)) && signals.netbios.is_some())
        || (category == DeviceCategory::Computer
            && brand != Some("Apple")
            && corpus.contains_any(&["smb 3.1.1", "smb 3.0", "smb 2.1", "smb 2.0.2"]))
        || corpus.contains_any(&["microsoft-iis", "microsoft-httpapi", "windows"])
    {
        return Some("Windows".to_string());
    }

    if corpus.contains_any(&["linux", "ubuntu", "debian", "raspbian", "miniupnpd"])
        || (open_ports.contains(&22) && category == DeviceCategory::Computer)
    {
        return Some("Linux".to_string());
    }

    if category == DeviceCategory::CameraIot || category == DeviceCategory::Router {
        return Some("Embedded Linux / RTOS".to_string());
    }

    None
}

fn build_confidence_tags(signals: &HostSignals, open_ports: &[u16]) -> Vec<String> {
    let mut tags = Vec::new();
    if signals.ssdp.is_some() {
        tags.push("SSDP".to_string());
    }
    if signals.wsd.is_some() {
        tags.push("WS-Discovery".to_string());
    }
    if signals.mdns.is_some() {
        tags.push("mDNS".to_string());
    }
    if signals.netbios.is_some() {
        tags.push("NetBIOS".to_string());
    }
    if signals.snmp.is_some() {
        tags.push("SNMP".to_string());
    }
    if signals.mdns_ptr_hostname.is_some() {
        tags.push("mDNS PTR".to_string());
    }
    if signals.ptr_hostname.is_some() {
        tags.push("Local DNS".to_string());
    }
    if signals
        .banners
        .iter()
        .any(|b| b.port == 22 && b.server_header.is_some())
    {
        tags.push("SSH".to_string());
    }
    if signals.banners.iter().any(|b| {
        matches!(b.port, 554 | 8554) && (b.server_header.is_some() || b.html_title.is_some())
    }) {
        tags.push("RTSP".to_string());
    }
    if signals
        .banners
        .iter()
        .any(|b| b.port == 445 && b.server_header.is_some())
    {
        tags.push("SMB".to_string());
    }
    if open_ports.contains(&3389) {
        tags.push("RDP".to_string());
    }
    if open_ports.contains(&5357) {
        tags.push("WSDAPI".to_string());
    }
    if open_ports.contains(&5555) {
        tags.push("ADB".to_string());
    }
    if open_ports.contains(&8060) {
        tags.push("Roku ECP".to_string());
    }
    if open_ports.contains(&548) {
        tags.push("AFP".to_string());
    }
    if signals
        .banners
        .iter()
        .any(|b| b.server_header.is_some() || b.html_title.is_some())
    {
        tags.push("HTTP Banner".to_string());
    }
    if signals.banners.iter().any(|b| b.tls_cn.is_some()) {
        tags.push("TLS Cert".to_string());
    }
    if signals
        .mac_hint
        .as_ref()
        .is_some_and(|m| clean_opt(m.oui_vendor.as_deref()).is_some())
    {
        tags.push("OUI".to_string());
    }
    for &port in open_ports {
        tags.push(format!("Port {port}"));
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probes::mdns::MdnsTxtEntry;

    #[test]
    fn fuses_all_eight_realistic_lan_device_profiles() {
        // 1. iPhone
        let iphone = fuse_host(&HostSignals {
            ip: "192.168.1.20".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.20".to_string(),
                alive: true,
                rtt_ms: Some(12),
                open_ports: vec![62078],
                refused_ports_count: 15,
            }),
            mdns: Some(MdnsHostFinding {
                source_ip: "192.168.1.20".to_string(),
                hostnames: vec!["Alexs-iPhone.local".to_string()],
                ipv4_addrs: vec!["192.168.1.20".to_string()],
                ptr_targets: vec!["Alex._companion-link._tcp.local".to_string()],
                srv_ports: vec![],
                txt_entries: vec![],
            }),
            mac_hint: Some(MacOuiHint {
                mac: "F2:11:22:33:44:55".to_string(),
                oui_vendor: None,
                is_randomized: true,
            }),
            ..HostSignals::default()
        });
        assert_eq!(iphone.display_name, "Alexs-iPhone.local");
        assert_eq!(iphone.brand.as_deref(), Some("Apple"));
        assert_eq!(iphone.category, DeviceCategory::Phone);
        assert_eq!(iphone.os_hint.as_deref(), Some("iOS / iPadOS"));
        assert!(iphone.is_randomized_mac);
        assert!(iphone.confidence_tags.contains(&"mDNS".to_string()));
        assert!(iphone.confidence_tags.contains(&"Port 62078".to_string()));

        // 2. Samsung TV
        let samsung_tv = fuse_host(&HostSignals {
            ip: "192.168.1.30".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.30".to_string(),
                alive: true,
                rtt_ms: Some(5),
                open_ports: vec![8001],
                refused_ports_count: 15,
            }),
            ssdp: Some(SsdpDeviceInfo {
                source_ip: "192.168.1.30".to_string(),
                location: "http://192.168.1.30:9197/dmr".to_string(),
                manufacturer: Some("Samsung Electronics".to_string()),
                model_name: Some("QN55QN90C".to_string()),
                friendly_name: Some("[TV] Samsung QN90C".to_string()),
                device_type: Some("urn:schemas-upnp-org:device:MediaRenderer:1".to_string()),
                ..SsdpDeviceInfo::default()
            }),
            ..HostSignals::default()
        });
        assert_eq!(samsung_tv.display_name, "[TV] Samsung QN90C");
        assert_eq!(samsung_tv.brand.as_deref(), Some("Samsung"));
        assert_eq!(samsung_tv.category, DeviceCategory::TvMedia);
        assert_eq!(samsung_tv.os_hint.as_deref(), Some("Tizen"));
        assert!(samsung_tv.confidence_tags.contains(&"SSDP".to_string()));
        assert!(samsung_tv
            .confidence_tags
            .contains(&"Port 8001".to_string()));

        // 3. Chromecast
        let chromecast = fuse_host(&HostSignals {
            ip: "192.168.1.35".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.35".to_string(),
                alive: true,
                rtt_ms: Some(4),
                open_ports: vec![8008],
                refused_ports_count: 15,
            }),
            mdns: Some(MdnsHostFinding {
                source_ip: "192.168.1.35".to_string(),
                hostnames: vec!["Chromecast-HD.local".to_string()],
                ipv4_addrs: vec!["192.168.1.35".to_string()],
                ptr_targets: vec!["Living-Room._googlecast._tcp.local".to_string()],
                srv_ports: vec![8009],
                txt_entries: vec![MdnsTxtEntry {
                    key: "md".to_string(),
                    value: Some("Chromecast HD".to_string()),
                }],
            }),
            ..HostSignals::default()
        });
        assert_eq!(chromecast.display_name, "Chromecast-HD.local");
        assert_eq!(chromecast.brand.as_deref(), Some("Google"));
        assert_eq!(chromecast.category, DeviceCategory::TvMedia);
        assert_eq!(chromecast.os_hint.as_deref(), Some("CastOS / Android TV"));

        // 4. Brother Printer
        let printer = fuse_host(&HostSignals {
            ip: "192.168.1.40".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.40".to_string(),
                alive: true,
                rtt_ms: Some(3),
                open_ports: vec![80, 631, 9100],
                refused_ports_count: 13,
            }),
            mdns: Some(MdnsHostFinding {
                source_ip: "192.168.1.40".to_string(),
                hostnames: vec!["BRN3C2AF4001122.local".to_string()],
                ipv4_addrs: vec!["192.168.1.40".to_string()],
                ptr_targets: vec!["Brother HL-L2350DW._ipp._tcp.local".to_string()],
                srv_ports: vec![631],
                txt_entries: vec![MdnsTxtEntry {
                    key: "ty".to_string(),
                    value: Some("Brother HL-L2350DW series".to_string()),
                }],
            }),
            ..HostSignals::default()
        });
        assert_eq!(printer.display_name, "BRN3C2AF4001122.local");
        assert_eq!(printer.brand.as_deref(), Some("Brother"));
        assert_eq!(printer.category, DeviceCategory::Printer);

        // 5. Windows PC
        let win_pc = fuse_host(&HostSignals {
            ip: "192.168.1.50".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.50".to_string(),
                alive: true,
                rtt_ms: Some(2),
                open_ports: vec![139, 445],
                refused_ports_count: 14,
            }),
            netbios: Some(NetbiosInfo {
                ip: "192.168.1.50".to_string(),
                machine_name: Some("DEV-DESKTOP".to_string()),
                workgroup: Some("WORKGROUP".to_string()),
                unit_mac: Some("00:15:5D:01:02:03".to_string()),
            }),
            ..HostSignals::default()
        });
        assert_eq!(win_pc.display_name, "DEV-DESKTOP");
        assert_eq!(win_pc.category, DeviceCategory::Computer);
        assert_eq!(win_pc.os_hint.as_deref(), Some("Windows"));
        assert_eq!(win_pc.mac.as_deref(), Some("00:15:5D:01:02:03"));

        // 6. TP-Link Router
        let router = fuse_host(&HostSignals {
            ip: "192.168.1.1".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.1".to_string(),
                alive: true,
                rtt_ms: Some(1),
                open_ports: vec![53, 80, 443],
                refused_ports_count: 13,
            }),
            ssdp: Some(SsdpDeviceInfo {
                source_ip: "192.168.1.1".to_string(),
                location: "http://192.168.1.1:1900/igd.xml".to_string(),
                manufacturer: Some("TP-Link".to_string()),
                model_name: Some("Archer AX55".to_string()),
                friendly_name: Some("Archer AX55".to_string()),
                device_type: Some(
                    "urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_string(),
                ),
                ..SsdpDeviceInfo::default()
            }),
            ..HostSignals::default()
        });
        assert_eq!(router.display_name, "Archer AX55");
        assert_eq!(router.brand.as_deref(), Some("TP-Link"));
        assert_eq!(router.category, DeviceCategory::Router);

        // 7. Hikvision RTSP Camera
        let camera = fuse_host(&HostSignals {
            ip: "192.168.1.88".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.88".to_string(),
                alive: true,
                rtt_ms: Some(3),
                open_ports: vec![80, 554],
                refused_ports_count: 14,
            }),
            banners: vec![PortBanner {
                ip: "192.168.1.88".to_string(),
                port: 80,
                is_tls: false,
                server_header: Some("App-webs/".to_string()),
                html_title: Some("Hikvision Network Camera".to_string()),
                tls_cn: None,
            }],
            mac_hint: Some(MacOuiHint {
                mac: "C0:56:E3:11:22:33".to_string(),
                oui_vendor: Some("Hangzhou Hikvision Digital Technology".to_string()),
                is_randomized: false,
            }),
            ..HostSignals::default()
        });
        assert_eq!(camera.brand.as_deref(), Some("Hikvision"));
        assert_eq!(camera.category, DeviceCategory::CameraIot);
        assert_eq!(camera.display_name, "Hikvision Camera / IoT");

        // 8. Unknown silent host
        let silent = fuse_host(&HostSignals {
            ip: "192.168.1.222".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.222".to_string(),
                alive: true,
                rtt_ms: Some(6),
                open_ports: vec![],
                refused_ports_count: 16,
            }),
            ..HostSignals::default()
        });
        assert_eq!(silent.display_name, "192.168.1.222");
        assert_eq!(silent.brand, None);
        assert_eq!(silent.category, DeviceCategory::Unknown);
        assert_eq!(silent.os_hint, None);
        assert!(silent.confidence_tags.is_empty());
    }

    #[test]
    fn fuses_ws_discovery_onvif_and_ssh_banner_profiles() {
        let reolink = fuse_host(&HostSignals {
            ip: "192.168.1.92".to_string(),
            wsd: Some(WsdDeviceInfo {
                source_ip: "192.168.1.92".to_string(),
                types: vec!["dn:NetworkVideoTransmitter".to_string()],
                scopes: vec!["onvif://www.onvif.org/hardware/Reolink%20RLC-810A".to_string()],
                xaddrs: vec!["http://192.168.1.92:8000/onvif/device_service".to_string()],
                friendly_name: Some("Backyard Reolink".to_string()),
                hardware_model: Some("Reolink RLC-810A".to_string()),
            }),
            banners: vec![PortBanner {
                ip: "192.168.1.92".to_string(),
                port: 554,
                is_tls: false,
                server_header: Some("RTSP Reolink/1.0".to_string()),
                html_title: None,
                tls_cn: None,
            }],
            ..HostSignals::default()
        });
        assert_eq!(reolink.display_name, "Backyard Reolink");
        assert_eq!(reolink.brand.as_deref(), Some("Reolink"));
        assert_eq!(reolink.category, DeviceCategory::CameraIot);
        assert!(reolink
            .confidence_tags
            .contains(&"WS-Discovery".to_string()));
        assert!(reolink.confidence_tags.contains(&"RTSP".to_string()));

        let openwrt = fuse_host(&HostSignals {
            ip: "192.168.1.2".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.2".to_string(),
                alive: true,
                rtt_ms: Some(1),
                open_ports: vec![22, 80],
                refused_ports_count: 14,
            }),
            banners: vec![PortBanner {
                ip: "192.168.1.2".to_string(),
                port: 22,
                is_tls: false,
                server_header: Some("SSH-2.0-dropbear_2022.83".to_string()),
                html_title: None,
                tls_cn: None,
            }],
            ..HostSignals::default()
        });
        assert_eq!(openwrt.os_hint.as_deref(), Some("OpenWrt (Linux)"));
        assert!(openwrt.confidence_tags.contains(&"SSH".to_string()));
    }

    #[test]
    fn fuses_snmp_gateway_fallback_and_mdns_reverse_ptr_android_profiles() {
        // SNMP printer
        let printer = fuse_host(&HostSignals {
            ip: "192.168.1.40".to_string(),
            snmp: Some(SnmpInfo {
                ip: "192.168.1.40".to_string(),
                sys_descr: Some("Brother NC-8700h, Firmware Ver.1.12 Laser Printer".to_string()),
                sys_name: Some("Office-Brother".to_string()),
            }),
            ..HostSignals::default()
        });
        assert_eq!(printer.display_name, "Office-Brother");
        assert_eq!(printer.brand.as_deref(), Some("Brother"));
        assert_eq!(printer.category, DeviceCategory::Printer);
        assert!(printer.confidence_tags.contains(&"SNMP".to_string()));

        // Silent gateway IP still classified as Router
        let silent_gw = fuse_host(&HostSignals {
            ip: "192.168.31.1".to_string(),
            is_gateway: true,
            ..HostSignals::default()
        });
        assert_eq!(silent_gw.category, DeviceCategory::Router);

        // Silent Android phone named via mDNS reverse PTR
        let phone = fuse_host(&HostSignals {
            ip: "192.168.31.77".to_string(),
            mdns_ptr_hostname: Some("Redmi-Note-13.local".to_string()),
            ..HostSignals::default()
        });
        assert_eq!(phone.display_name, "Redmi-Note-13.local");
        assert_eq!(phone.brand.as_deref(), Some("Xiaomi"));
        assert_eq!(phone.category, DeviceCategory::Phone);
        assert_eq!(phone.os_hint.as_deref(), Some("Android"));
        assert!(phone.confidence_tags.contains(&"mDNS PTR".to_string()));
    }

    #[test]
    fn fuses_smb2_windows_adb_android_roku_ecp_and_miwifi_redirect() {
        let win_pc = fuse_host(&HostSignals {
            ip: "192.168.1.25".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.25".to_string(),
                alive: true,
                rtt_ms: Some(2),
                open_ports: vec![445, 3389],
                refused_ports_count: 10,
            }),
            banners: vec![PortBanner {
                ip: "192.168.1.25".to_string(),
                port: 445,
                is_tls: false,
                server_header: Some("SMB 3.1.1".to_string()),
                html_title: None,
                tls_cn: None,
            }],
            ..HostSignals::default()
        });
        assert_eq!(win_pc.category, DeviceCategory::Computer);
        assert_eq!(win_pc.os_hint.as_deref(), Some("Windows"));
        assert!(win_pc.confidence_tags.contains(&"SMB".to_string()));
        assert!(win_pc.confidence_tags.contains(&"RDP".to_string()));

        let adb_phone = fuse_host(&HostSignals {
            ip: "192.168.1.33".to_string(),
            sweep: Some(HostSweepResult {
                ip: "192.168.1.33".to_string(),
                alive: true,
                rtt_ms: Some(4),
                open_ports: vec![5555],
                refused_ports_count: 12,
            }),
            ..HostSignals::default()
        });
        assert_eq!(adb_phone.category, DeviceCategory::Phone);
        assert_eq!(adb_phone.os_hint.as_deref(), Some("Android"));
        assert!(adb_phone.confidence_tags.contains(&"ADB".to_string()));

        let roku = fuse_host(&HostSignals {
            ip: "192.168.1.60".to_string(),
            banners: vec![PortBanner {
                ip: "192.168.1.60".to_string(),
                port: 8060,
                is_tls: false,
                server_header: Some("Roku Ultra".to_string()),
                html_title: Some("Living Room Roku".to_string()),
                tls_cn: None,
            }],
            ..HostSignals::default()
        });
        assert_eq!(roku.category, DeviceCategory::TvMedia);
        assert_eq!(roku.brand.as_deref(), Some("Roku"));
        assert_eq!(roku.os_hint.as_deref(), Some("Roku OS"));
        assert!(roku.confidence_tags.contains(&"Roku ECP".to_string()));

        let miwifi = fuse_host(&HostSignals {
            ip: "192.168.31.1".to_string(),
            is_gateway: true,
            banners: vec![PortBanner {
                ip: "192.168.31.1".to_string(),
                port: 80,
                is_tls: false,
                server_header: Some("nginx".to_string()),
                html_title: Some("http://192.168.31.1/cgi-bin/luci/web".to_string()),
                tls_cn: None,
            }],
            ..HostSignals::default()
        });
        assert_eq!(miwifi.category, DeviceCategory::Router);
        assert_eq!(miwifi.brand.as_deref(), Some("Xiaomi"));
        assert_eq!(miwifi.os_hint.as_deref(), Some("MiWiFi (OpenWrt)"));
    }
}
