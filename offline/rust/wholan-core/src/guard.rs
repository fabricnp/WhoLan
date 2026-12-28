use std::net::IpAddr;

pub fn normalize_record(input: &str) -> Option<String> {
    let address = input.trim().parse::<IpAddr>().ok()?;
    let allowed = match address {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    };
    allowed.then(|| address.to_string())
}

#[cfg(test)]
mod tests {
    use super::normalize_record;

    #[test]
    fn accepts_local_records() {
        for address in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "169.254.1.2",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "febf::1",
        ] {
            assert_eq!(normalize_record(address).as_deref(), Some(address));
        }
    }

    #[test]
    fn rejects_other_addresses_and_hostnames() {
        for address in [
            "",
            "example.com",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.0",
            "192.169.0.1",
            "169.255.0.1",
            "127.0.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "::1",
            "::ffff:8.8.8.8",
            "2001:db8::1",
            "fec0::1",
            "ff02::1",
            "10.1.2.3:80",
        ] {
            assert_eq!(normalize_record(address), None, "{address}");
        }
    }

    #[test]
    fn canonicalizes_equivalent_records() {
        assert_eq!(
            normalize_record(" FD00:0::0001 ").as_deref(),
            Some("fd00::1")
        );
    }
}
