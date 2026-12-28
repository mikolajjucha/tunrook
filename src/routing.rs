use super::*;
use std::net::{IpAddr, Ipv4Addr};

// Only rewrite directives outside certificate blocks. Preserve advanced routing
// and multiple resolver groups until the user explicitly chooses to replace them.
pub(super) fn configure(source: &str, fields: &Fields) -> Result<Zeroizing<String>, String> {
    let mode = fields.get("routing");
    let dns = fields.get("resolver");
    let routes = fields.get("networks");
    if !matches!(mode, "" | "0" | "1" | "2" | "3") || !matches!(dns, "" | "0" | "1" | "2") {
        return Err("Choose a routing and DNS policy.".into());
    }
    let mut out = Zeroizing::new(String::with_capacity(ovpn_config::LIMIT));
    let mut block = false;
    for line in source.lines() {
        if line.starts_with('<') {
            block = !line.starts_with("</");
        }
        if !block {
            let key = line.split_whitespace().next().unwrap_or("");
            if matches!(mode, "1" | "2" | "3")
                && matches!(
                    key,
                    "redirect-gateway" | "route" | "route-ipv6" | "route-nopull"
                )
            {
                continue;
            }
            if matches!(dns, "1" | "2") && matches!(key, "dns" | "dhcp-option") {
                continue;
            }
        }
        writeln!(out, "{line}").unwrap();
    }
    // Normalize implicit certificate verification before the generated rules so
    // reopening a freshly created profile yields the same field values.
    out = ovpn_config::parse(&out)?;
    if mode == "2" {
        out.push_str("redirect-gateway def1\n");
    }
    if mode == "3" {
        if routes.is_empty() {
            return Err("Enter at least one network, for example 10.0.0.0/24.".into());
        }
        out.push_str("route-nopull\n");
    }
    if !routes.is_empty() {
        if mode != "3" {
            return Err("Select ‘Selected networks’ or clear the network list.".into());
        }
        let mut seen = std::collections::HashSet::new();
        for entry in routes.split(',').map(str::trim) {
            let err = "Use network addresses with a CIDR prefix, separated by commas.";
            let (ip, prefix) = entry.split_once('/').ok_or(err)?;
            let ip = ip.parse::<IpAddr>().map_err(|_| err)?;
            let n = prefix.parse::<u32>().map_err(|_| err)?;
            if n == 0 || !seen.insert((ip, n)) || seen.len() > 64 {
                return Err("Use up to 64 distinct networks with nonzero prefixes.".into());
            }
            match ip {
                IpAddr::V4(v) if n <= 32 => {
                    let mask = u32::MAX << (32 - n);
                    if u32::from(v) & !mask != 0 {
                        return Err(format!(
                            "Use {}/{n} for this network.",
                            Ipv4Addr::from(u32::from(v) & mask)
                        ));
                    }
                    writeln!(out, "route {v} {}", Ipv4Addr::from(mask)).unwrap();
                }
                IpAddr::V6(v) if n <= 128 && u128::from(v) & !(u128::MAX << (128 - n)) == 0 => {
                    writeln!(out, "route-ipv6 {v}/{n}").unwrap()
                }
                _ => return Err(err.into()),
            }
        }
    }
    if dns == "2" {
        if fields.get("dns").is_empty() {
            return Err("Add a DNS server address.".into());
        }
        fields.append_dns(&mut out)?;
    } else if !fields.get("dns").is_empty() || !fields.get("domains").is_empty() {
        return Err("Choose custom DNS to apply these servers.".into());
    }
    ovpn_config::parse(&out)
}
// Expose simple policies only when our editor can reproduce the exact profile.
// Unusual gateways, metrics and resolver groups stay in the original rows.
pub(super) fn prefill(source: &str) -> HashMap<String, String> {
    let mut list = Vec::new();
    let mut mode = "1";
    let mut fields = HashMap::new();
    let mut block = false;
    for line in source.lines() {
        if line.starts_with('<') {
            block = !line.starts_with("</");
            continue;
        }
        if block {
            continue;
        }
        match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
            ["route-nopull"] => mode = "3",
            ["redirect-gateway", "def1"] => mode = "2",
            ["route", address, mask] => {
                if let Ok(mask) = mask.parse::<Ipv4Addr>() {
                    list.push(format!("{address}/{}", u32::from(mask).leading_ones()));
                }
            }
            ["route-ipv6", cidr] => list.push(cidr.to_string()),
            ["dns", "server", "1", "address", ips @ ..] => {
                fields.insert("dns".into(), ips.join(", "));
            }
            ["dns", "server", "1", "resolve-domains", suffixes @ ..] => {
                fields.insert("domains".into(), suffixes.join(", "));
            }
            _ => {}
        }
    }
    let resolver = if fields.contains_key("dns") { "2" } else { "1" };
    fields.insert("resolver".into(), resolver.into());
    fields.insert("routing".into(), mode.into());
    fields.insert("networks".into(), list.join(", "));
    if configure(source, &Fields(fields.clone())).is_ok_and(|s| s.as_str() == source) {
        fields
    } else {
        HashMap::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replace_only_network_options() {
        let src = format!(
            "{}redirect-gateway def1\ndhcp-option DNS 10.1.1.1\n",
            ovpn_config::tests::SAMPLE
        );
        let mut f=Fields(serde_json::from_str(r#"{"routing":"3","networks":"10.8.0.0/16,fd00::/64","resolver":"2","dns":"10.8.0.53","domains":"corp.test"}"#).unwrap());
        let next = configure(&src, &f).unwrap();
        assert_eq!(prefill(&next)["networks"], "10.8.0.0/16, fd00::/64");
        assert!(prefill(&src).is_empty());
        assert!(next.contains("route-nopull\nroute 10.8.0.0 255.255.0.0\nroute-ipv6 fd00::/64"));
        assert!(
            !next.contains("redirect-gateway")
                && !next.contains("dhcp-option")
                && next.contains("resolve-domains corp.test")
        );
        for bad in [
            "10.0.0.1/24",
            "10.0.0.0/33",
            "::/0",
            "::/129",
            "10.0.0.0/8\nup bad",
        ] {
            f.0.insert("networks".into(), bad.into());
            assert!(configure(&src, &f).is_err());
        }
    }
}
