// SPDX-License-Identifier: Apache-2.0

//! A configuration of a single file as the project of one machine it is
//! (Q-271): the tests' configurations are written whole, as the schema's
//! [`variants`](crate::variants) make them, and a command reads a machine of
//! a project alone. What is the project's -- the name, the domain, the clock
//! and the country, what is each network's own, a tunnel -- goes into the
//! project's file; the rest stays the machine's.
//!
//! On the text, as the tests write it: two spaces an indent, a block's key
//! at the start of its line. A provider's address that is its range's first
//! host is the range's; one that is not is written, without its prefix,
//! which is the range's.

/// The project's file and the machine's for a configuration of a single
/// file, `single`: its `name` the machine's -- or its host name, where it
/// writes one -- and the project's.
///
/// # Panics
///
/// A configuration with no `name`.
#[must_use]
pub fn split(single: &str) -> (String, String) {
    use std::fmt::Write as _;
    let blocks = blocks(single);
    let mut name = None;
    let mut domain = None;
    let (mut hostname, mut timezone, mut country) = (None, None, None);
    let mut system = Vec::new();
    let mut networks = Vec::new();
    let mut tunnels = Vec::new();
    let mut machine = String::new();
    for block in blocks {
        let first = block.lines().next().unwrap_or_default();
        match first
            .split_once(':')
            .map(|(key, value)| (key, value.trim()))
        {
            Some(("name", value)) => name = Some(value.to_owned()),
            Some(("domain", value)) => domain = Some(value.to_owned()),
            Some(("system", _)) => {
                for line in block.lines().skip(1) {
                    match line.trim().split_once(':') {
                        Some(("hostname", value)) => hostname = Some(value.trim().to_owned()),
                        Some(("timezone", value)) => timezone = Some(value.trim().to_owned()),
                        Some(("country", value)) => country = Some(value.trim().to_owned()),
                        _ => system.push(line.to_owned()),
                    }
                }
            }
            Some(("networks", _)) => networks = items(&block),
            Some(("wireguard", _)) => tunnels = items(&block),
            _ => machine.push_str(&block),
        }
    }
    let name = hostname
        .or(name)
        .expect("a configuration names what it builds");

    let mut project = format!("name: {name}\n");
    if let Some(domain) = &domain {
        let _ = writeln!(project, "domain: {domain}");
    }
    let _ = writeln!(
        project,
        "sites:\n  - name: here\n    timezone: {}",
        timezone.as_deref().unwrap_or("UTC")
    );
    if let Some(country) = &country {
        let _ = writeln!(project, "    country: {country}");
    }
    let mut attached = String::new();
    if !networks.is_empty() {
        project.push_str("networks:\n");
        attached.push_str("networks:\n");
    }
    for network in &networks {
        let (declared, attachment) = halves(network, &tunnels);
        project.push_str(&declared);
        attached.push_str(&attachment);
    }
    let _ = writeln!(project, "machines:\n  - name: {name}\n    instances: one");

    let mut file = String::new();
    if !system.is_empty() {
        file.push_str("system:\n");
        for line in &system {
            file.push_str(line);
            file.push('\n');
        }
    }
    file.push_str(&attached);
    file.push_str(&machine);
    (project, file)
}

/// The top-level blocks of `text`, each with its lines below it -- comments
/// and blank lines left out, as no block of the tests' needs them.
fn blocks(text: &str) -> Vec<String> {
    let mut blocks: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('-') {
            if let Some(last) = blocks.last_mut() {
                last.push_str(line);
                last.push('\n');
            }
        } else {
            blocks.push(format!("{line}\n"));
        }
    }
    blocks
}

/// The items of a list block, each its lines, the first starting `  - `.
fn items(block: &str) -> Vec<Vec<String>> {
    let mut items: Vec<Vec<String>> = Vec::new();
    for line in block.lines().skip(1) {
        if line.starts_with("  - ") {
            items.push(vec![line.to_owned()]);
        } else if let Some(item) = items.last_mut() {
            item.push(line.to_owned());
        }
    }
    items
}

/// One network's item, split: what is the network's, for the project, and
/// what is the machine's on it -- and, where a tunnel names the network, the
/// tunnel, which is the network's.
fn halves(network: &[String], tunnels: &[Vec<String>]) -> (String, String) {
    use std::fmt::Write as _;
    // Each field with the lines nested below it.
    let mut fields: Vec<(String, Vec<String>)> = Vec::new();
    let first = network[0].trim_start_matches("  - ").to_owned();
    fields.push((first, Vec::new()));
    for line in &network[1..] {
        if line.starts_with("    ") && !line.starts_with("     ") {
            fields.push((line.trim().to_owned(), Vec::new()));
        } else if let Some((_, nested)) = fields.last_mut() {
            nested.push(line.clone());
        }
    }
    let value = |key: &str| {
        fields
            .iter()
            .find_map(|(field, _)| field.strip_prefix(&format!("{key}:")))
            .map(|value| value.trim().to_owned())
    };
    let name = value("name").expect("a network has a name");
    let provider = value("role").as_deref() == Some("provider");
    let address = value("address");

    let mut declared = format!("  - name: {name}\n");
    let mut attachment = format!("  - network: {name}\n");
    let fixed = address
        .as_deref()
        .and_then(|address| address.split_once('/'))
        .and_then(|(host, prefix)| Some((host.parse::<std::net::Ipv4Addr>().ok()?, prefix)))
        .and_then(|(host, prefix)| Some((host, prefix.parse::<u32>().ok()?)));
    for (field, nested) in &fields {
        let key = field.split(':').next().unwrap_or_default();
        match key {
            "name" => {}
            "vlan" | "internet" | "range" | "subdomain" | "clients" => {
                let _ = writeln!(declared, "    {field}");
            }
            "wlan" => {
                let _ = writeln!(declared, "    {field}");
                for line in nested {
                    declared.push_str(line);
                    declared.push('\n');
                }
            }
            // `dhcp:` with its `range:` below it, which the project writes
            // as the run alone.
            "dhcp" => {
                if let Some(range) = nested
                    .iter()
                    .find_map(|line| line.trim().strip_prefix("range:"))
                {
                    let _ = writeln!(declared, "    dhcp: {}", range.trim());
                }
            }
            "address" if provider => {
                if let Some((host, prefix)) = fixed {
                    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                    let network = u32::from(host) & mask;
                    let _ = writeln!(
                        declared,
                        "    range: {}/{prefix}",
                        std::net::Ipv4Addr::from(network)
                    );
                    if u32::from(host) != network + 1 {
                        let _ = writeln!(attachment, "    address: {host}");
                    }
                }
            }
            _ => {
                let _ = writeln!(attachment, "    {field}");
                for line in nested {
                    attachment.push_str(line);
                    attachment.push('\n');
                }
            }
        }
    }
    // A tunnel that names the network is the network's: its port and its
    // peers, an indent further in.
    if let Some(tunnel) = tunnels.iter().find(|tunnel| {
        tunnel
            .first()
            .and_then(|line| line.trim_start_matches("  - ").strip_prefix("network:"))
            .is_some_and(|network| network.trim() == name)
    }) {
        declared.push_str("    wireguard:\n");
        for line in &tunnel[1..] {
            declared.push_str("  ");
            declared.push_str(line);
            declared.push('\n');
        }
    }
    (declared, attachment)
}

#[cfg(test)]
mod tests {
    use super::{items, split};

    #[test]
    fn a_list_s_items_are_its_dashed_lines_and_what_is_below_them() {
        assert_eq!(
            items("networks:\n  # before any item\n  - name: lan\n    kind: lan\n  - name: wan\n"),
            [
                vec!["  - name: lan".to_owned(), "    kind: lan".to_owned()],
                vec!["  - name: wan".to_owned()],
            ]
        );
    }

    #[test]
    fn the_project_s_lines_go_to_its_file_and_the_machine_s_stay() {
        let (project, machine) = split(
            "name: gw\ndomain: office.example.com\nsystem:\n  timezone: Europe/Berlin\n  \
             keyboard: de\nnetworks:\n  - name: wan\n    role: consumer\n    address: dhcp\n    \
             internet: exposed\n  - name: lan\n    role: provider\n    vlan: 10\n    address: \
             192.168.10.1/24\n    dhcp:\n      range: 192.168.10.100-192.168.10.200\n  - name: \
             dmz\n    role: provider\n    address: 172.16.20.5/24\n    vlan: 20\npackages: [vim]\n",
        );
        assert_eq!(
            project,
            "name: gw\ndomain: office.example.com\nsites:\n  - name: here\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
             vlan: 10\n    range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n  \
             - name: dmz\n    range: 172.16.20.0/24\n    vlan: 20\nmachines:\n  - name: gw\n    \
             instances: one\n"
        );
        assert_eq!(
            machine,
            "system:\n  keyboard: de\nnetworks:\n  - network: wan\n    role: consumer\n    \
             address: dhcp\n  - network: lan\n    role: provider\n  - network: dmz\n    role: \
             provider\n    address: 172.16.20.5\npackages: [vim]\n"
        );
    }

    #[test]
    fn a_country_goes_to_the_site_and_comments_and_a_stray_line_go_nowhere() {
        let (project, machine) = split(
            "# a comment\n  stray: before any block\n\nname: gw\nsystem:\n  timezone: UTC\n  \
             country: DE\n",
        );
        assert_eq!(
            project,
            "name: gw\nsites:\n  - name: here\n    timezone: UTC\n    country: DE\nmachines:\n  \
             - name: gw\n    instances: one\n"
        );
        // The system block's lines all went to the site: nothing stays.
        assert_eq!(machine, "");
    }

    #[test]
    fn a_host_name_names_the_machine_and_a_tunnel_joins_its_network() {
        let (project, machine) = split(
            "name: office-gateway\nsystem:\n  hostname: gw01\nnetworks:\n  - name: vpn\n    \
             role: provider\n    address: 10.99.0.1/24\nwireguard:\n  - network: vpn\n    \
             port: 51821\n    peers:\n      - name: sensor\n        address: 10.99.0.2\n        \
             key: generate\n",
        );
        assert!(project.starts_with("name: gw01\n"), "{project}");
        assert!(
            project.contains(
                "  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      port: 51821\n      \
                 peers:\n        - name: sensor\n          address: 10.99.0.2\n          key: \
                 generate\n"
            ),
            "{project}"
        );
        assert!(project.contains("timezone: UTC\n"), "{project}");
        assert!(
            project.ends_with("  - name: gw01\n    instances: one\n"),
            "{project}"
        );
        assert_eq!(machine, "networks:\n  - network: vpn\n    role: provider\n");
    }
}
