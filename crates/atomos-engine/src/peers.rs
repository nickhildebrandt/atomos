// SPDX-License-Identifier: Apache-2.0

//! The configuration a foreign `WireGuard` device joins with (Q-158): what
//! the device needs to join its network, in `wg-quick`'s format, which every
//! client reads -- shown once by `atomos vpn add` where it made the device's
//! pair, as text and as a QR code, and written nowhere: it holds the
//! device's private half and its preshared key, which no build and no file
//! of atomos's keeps (D-20261229-2152-19, Q-487, Q-489).
//!
//! **Where it reaches the machine** is the instance's `domain`, which `dyndns`
//! keeps pointing here, else the exposed network's fixed address; a
//! configuration with neither is refused before anything is built.
//!
//! **Split**: the network the device joins goes through the tunnel, and every
//! network the configuration routes it to but the internet -- what the
//! device reaches through the machine -- and nothing else: a sensor that
//! sends its readings home is not a device whose every connection has to
//! cross the office. **Whole**, where the peer
//! says `tunnel: full` (Q-197): everything, the machine its way out, and the
//! names it asks asked of the machine, whose resolver answers on the network.
//!
//! **Kept open**: a keepalive every 25 seconds, so that a device behind
//! somebody else's NAT is still reachable from the network when it has said
//! nothing for a while.

use atomos_config::schema::Config;
use atomos_config::schema::wireguard::{Peer, WireGuard};

/// How often a device says it is there, in seconds: `WireGuard`'s own
/// suggestion for a peer behind NAT.
const KEEPALIVE: u16 = 25;

/// What the prober's line of a device says where the device has no
/// preshared key: a field no key is.
pub const NO_PRESHARED_KEY: &str = "-";

/// The configuration of `peer` of `access`, holding the device's private
/// half and the preshared key its pair of peers mixes into every handshake
/// (decision 0066), for the server whose public half is `server`: secret
/// text, which prints nothing of itself. None where the configuration says
/// neither where the machine is reached nor the network.
#[must_use]
pub fn file(
    config: &Config,
    access: &WireGuard,
    peer: &Peer,
    (private, preshared): (&str, &str),
    server: &str,
) -> Option<atomos_secret::SecretString> {
    let endpoint = config.reached_at()?;
    let network = config
        .networks
        .iter()
        .find(|network| network.name.value == access.network.value)?;
    let fixed = network.address.value.fixed()?;
    let joined = fixed.subnet();
    let machine = &config.name.value;
    let (through, names) = if peer.whole_tunnel() {
        let resolver = fixed.host();
        (
            "# Everything goes through the tunnel (Q-197).\nAllowedIPs = 0.0.0.0/0\n".to_owned(),
            format!("DNS = {resolver}\n"),
        )
    } else {
        (
            format!(
                "# What the network reaches through the machine goes through the tunnel.\n\
                 AllowedIPs = {}\n",
                reached(config, &access.network.value, joined).join(", ")
            ),
            String::new(),
        )
    };
    Some(atomos_secret::SecretString::from(format!(
        "# Written by atomos for the device {device} on the network {name} of\n\
         # {machine} (Q-158): its WireGuard configuration, as wg-quick and every\n\
         # client that reads one take it. It holds the device's private key and\n\
         # its preshared key: keep it on the device, and nowhere else.\n\
         \n\
         [Interface]\n\
         PrivateKey = {private}\n\
         Address = {address}/32\n\
         {names}\
         \n\
         [Peer]\n\
         # {machine}, where it is reached from the internet.\n\
         PublicKey = {server}\n\
         # Mixed into every handshake, so that a tunnel recorded today stays\n\
         # unread by a quantum computer (decision 0066).\n\
         PresharedKey = {preshared}\n\
         Endpoint = {endpoint}:{port}\n\
         {through}\
         # Said every {KEEPALIVE} seconds, so that the device is reached behind a NAT.\n\
         PersistentKeepalive = {KEEPALIVE}\n",
        device = peer.name.value,
        name = access.network.value,
        private = private.trim(),
        preshared = preshared.trim(),
        address = peer.address.value,
        server = server.trim(),
        port = access.port_or_default(),
    )))
}

/// What goes through a split tunnel from `network`, whose addresses are
/// `joined`: those, and every network a route takes it to but the one the
/// internet reaches into.
fn reached(config: &Config, network: &str, joined: String) -> Vec<String> {
    let public = config
        .exposed_network()
        .map(|public| public.name.value.as_str());
    let mut out = vec![joined];
    for route in config
        .firewall
        .routes
        .iter()
        .filter(|route| route.from.value == network && Some(route.to.value.as_str()) != public)
    {
        if let Some(to) = config
            .networks
            .iter()
            .find(|declared| declared.name.value == route.to.value)
            .and_then(|declared| declared.address.value.fixed())
            .map(atomos_config::schema::networks::Fixed::subnet)
            .filter(|to| !out.contains(to))
        {
            out.push(to);
        }
    }
    out
}

/// What a device's file says it joins with, read back (Q-159): what the
/// prober needs to stand where the device does, as the device would.
#[derive(Debug, Clone)]
pub struct Joining {
    /// The device's private half, wiped when it goes and never printed.
    pub private: atomos_secret::SecretString,
    /// Its address on the network, without a prefix.
    pub address: String,
    /// The machine's public half.
    pub server: String,
    /// The port the machine is reached on.
    pub port: u16,
    /// What goes through the tunnel: the network, or everything.
    pub allowed: String,
    /// The preshared key its pair of peers mixes into every handshake
    /// (decision 0066), wiped when it goes and never printed; none where
    /// the file holds none.
    pub preshared: Option<atomos_secret::SecretString>,
}

impl Joining {
    /// Its address, private half, the machine's public half, the port, what
    /// goes through and its preshared key -- `-` where it has none --,
    /// tab-separated: the fields of the line the prober is handed for a
    /// device (Q-159), made to their length.
    #[must_use]
    pub fn handed(&self) -> atomos_secret::SecretString {
        let port = self.port.to_string();
        atomos_secret::SecretString::from(
            [
                self.address.as_str(),
                self.private.expose_secret(),
                &self.server,
                &port,
                &self.allowed,
                self.preshared
                    .as_ref()
                    .map_or(NO_PRESHARED_KEY, |preshared| preshared.expose_secret()),
            ]
            .join("\t"),
        )
    }
}

/// What a device's file lacks of what joining takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A field is not there.
    #[error("no {key} in its {section}")]
    Missing {
        /// The section it belongs in, `[Peer]`.
        section: &'static str,
        /// The field, `Endpoint`.
        key: &'static str,
    },
    /// The endpoint ends in no port.
    #[error("an endpoint without a port")]
    Portless,
}

/// A device's file read back: its `[Interface]`'s key and address, and its
/// `[Peer]`'s key, port, what goes through and its preshared key where it
/// has one.
///
/// # Errors
///
/// [`Error`] where any is missing, as in a file somebody else wrote.
pub fn read(file: &str) -> Result<Joining, Error> {
    let mut section = "";
    let mut fields = std::collections::BTreeMap::new();
    for line in file.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if let Some((key, value)) = line.split_once('=') {
            fields.insert((section, key.trim()), value.trim());
        }
    }
    let field = |section: &'static str, key: &'static str| {
        fields
            .get(&(section, key))
            .copied()
            .ok_or(Error::Missing { section, key })
    };
    // `host:port`, an IPv6 address in brackets, read by atomos-uri's one
    // reader of an authority.
    let port = atomos_uri::Authority::read(field("[Peer]", "Endpoint")?)
        .ok()
        .and_then(|endpoint| endpoint.port())
        .ok_or(Error::Portless)?;
    let address = field("[Interface]", "Address")?;
    Ok(Joining {
        private: field("[Interface]", "PrivateKey")?.into(),
        address: address
            .split_once('/')
            .map_or(address, |(address, _)| address)
            .to_owned(),
        server: field("[Peer]", "PublicKey")?.to_owned(),
        port,
        allowed: field("[Peer]", "AllowedIPs")?.to_owned(),
        preshared: field("[Peer]", "PresharedKey").ok().map(Into::into),
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Joining, file, read};

    /// The project of a gateway whose VPN is a network of its own, reached
    /// at its domain.
    const PROJECT: &str = "domain: office.example.com\nnetworks:\n  - name: external\n    \
                           internet: exposed\n  - name: vpn\n    range: 10.99.0.0/24\n    \
                           vpn:\n      port: 51821\n      peers:\n        - name: \
                           sensor-hall\n          address: 10.99.0.2\n          key: \
                           xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n";

    /// The gateway's own file.
    const SOURCE: &str = "networks:\n  - network: external\n  - network: vpn\n    role: \
                          provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                          unlock: passphrase\n";

    /// The machine `gw` whose file is `source`, in the project whose file
    /// is `blocks` followed by its name and its one machine.
    fn on(blocks: &str, source: &str) -> atomos_config::schema::Config {
        atomos_config::recommended::on(blocks, source).expect("the machine assembles")
    }

    /// [`SOURCE`] at a fixed address on the exposed network.
    fn fixed() -> String {
        SOURCE.replace(
            "  - network: external\n",
            "  - network: external\n    address: 203.0.113.7/24\n    gateway: 203.0.113.1\n",
        )
    }

    /// The configuration of the first peer of `config`'s first access, as
    /// text: the device's key `a`, its preshared key `p`, the server's `b`.
    fn first_device_s_configuration(config: &atomos_config::schema::Config) -> String {
        let access = &config.wireguard[0];
        file(config, access, &access.peers.value[0], ("a", "p"), "b")
            .expect("a file")
            .expose_secret()
            .to_owned()
    }

    #[test]
    fn a_device_is_pointed_at_the_fixed_address_past_a_domain_for_inside() {
        // A domain set aside for inside, which nothing on the internet
        // answers: at the exposed network's fixed address instead.
        let inside = on(
            &PROJECT.replace("domain: office.example.com\n", "domain: home.arpa\n"),
            &fixed(),
        );
        let written = first_device_s_configuration(&inside);
        assert!(
            written.contains("Endpoint = 203.0.113.7:51821\n"),
            "{written}"
        );
        // A public domain beside the same fixed address: at the domain.
        let written = first_device_s_configuration(&on(PROJECT, &fixed()));
        assert!(
            written.contains("Endpoint = office.example.com:51821\n"),
            "{written}"
        );
    }

    /// Verifies: Q-158 (what a device joins with), decision 0066 (its
    /// preshared key in its configuration). Technique: scenario -- a split
    /// tunnel, one routed further, a whole one. Oracle: wg-quick(8)'s
    /// format, and what the configuration says of the network.
    #[test]
    fn a_device_is_handed_its_keys_the_server_s_and_where_it_is_reached() {
        let made = the_sensor_s();
        let written = made.expose_secret();
        for line in [
            "[Interface]\nPrivateKey = cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\nAddress = \
             10.99.0.2/32\n",
            "PublicKey = c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\n",
            "PresharedKey = cHJlc2hhcmVkLCAzMiBieXRlcywgdGhlIHBhaXIncyE=\n",
            "Endpoint = office.example.com:51821\n",
            "AllowedIPs = 10.99.0.0/24\n",
            "PersistentKeepalive = 25\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
        assert!(written.starts_with("# Written by atomos for the device sensor-hall"));
        // Decision 0156: the text is secret, and prints nothing of itself.
        assert!(!format!("{made:?}").contains("cGVlcidz"));
        // And what its network is routed to, but the internet.
        let routed = on(
            &format!("{PROJECT}  - name: lab\n    vlan: 20\n    range: 192.168.20.0/24\n"),
            &SOURCE
                .replace("dns:\n", "  - network: lab\n    role: provider\ndns:\n")
                .replace(
                    "vault:\n",
                    "firewall:\n  routes:\n    - from: vpn\n      to: lab\n    - from: vpn\n      \
                     to: external\nvault:\n",
                ),
        );
        let through = first_device_s_configuration(&routed);
        assert!(
            through.contains("AllowedIPs = 10.99.0.0/24, 192.168.20.0/24\n"),
            "{through}"
        );
        // Partition: a route to a network the machine is handed its address
        // on, which says no subnet of its own. Oracle: what the file can
        // name is a subnet the configuration fixes, so the device is handed
        // its own network alone.
        let leased = on(
            &format!("{PROJECT}  - name: lab\n    internet: none\n"),
            &SOURCE
                .replace("dns:\n", "  - network: lab\ndns:\n")
                .replace(
                    "vault:\n",
                    "firewall:\n  routes:\n    - from: vpn\n      to: lab\nvault:\n",
                ),
        );
        let access = &leased.wireguard[0];
        let alone = file(&leased, access, &access.peers.value[0], "a", "b").expect("a file");
        assert!(alone.contains("AllowedIPs = 10.99.0.0/24\n"), "{alone}");
        // Read back as it was written.
        let Joining {
            private,
            address,
            server,
            port,
            allowed,
        } = read(&written).expect("read back");
        assert_eq!(
            private.expose_secret(),
            "cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE="
        );
        assert_eq!(
            (address.as_str(), server.as_str(), port, allowed.as_str()),
            (
                "10.99.0.2",
                "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
                51821,
                "10.99.0.0/24"
            )
        );
        // Handed to the prober as one line of its fields.
        assert_eq!(
            read(&written).expect("read back").handed().expose_secret(),
            "10.99.0.2\tcGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\t\
             c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\t51821\t10.99.0.0/24"
        );
        // Decision 0074: the private half is never printed with the rest.
        let printed = format!("{:?}", read(&written).expect("read back"));
        assert!(printed.contains("10.99.0.2"), "{printed}");
        assert!(!printed.contains("cGVlcidz"), "{printed}");
        // A whole tunnel: everything, and names asked of the machine.
        let whole = on(
            &PROJECT.replace(
                "          address: 10.99.0.2\n",
                "          address: 10.99.0.2\n          tunnel: full\n",
            ),
            &SOURCE.replace(
                "vault:\n",
                "firewall:\n  routes:\n    - from: vpn\n      to: external\nvault:\n",
            ),
        );
        let written = first_device_s_configuration(&whole);
        for line in [
            "Address = 10.99.0.2/32\nDNS = 10.99.0.1\n",
            "AllowedIPs = 0.0.0.0/0\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
        assert!(!written.contains("10.99.0.0/24"), "{written}");
        assert_eq!(
            read(&written).map(|joining| joining.allowed).as_deref(),
            Ok("0.0.0.0/0")
        );
    }

    /// The sensor's configuration, on the project's split tunnel, with
    /// keys of the test's own.
    fn the_sensor_s() -> atomos_secret::SecretString {
        let config = on(PROJECT, SOURCE);
        let access = &config.wireguard[0];
        file(
            &config,
            access,
            &access.peers.value[0],
            (
                "cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\n",
                "cHJlc2hhcmVkLCAzMiBieXRlcywgdGhlIHBhaXIncyE=\n",
            ),
            "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
        )
        .expect("a file")
    }

    /// Verifies: Q-159 (the prober joins as the device, as its
    /// configuration says), decision 0066. Technique: round trip.
    /// Oracle: what was written.
    #[test]
    fn a_device_s_configuration_reads_back_as_written_and_is_handed_as_one_line() {
        let made = the_sensor_s();
        let written = made.expose_secret();
        let Joining {
            private,
            address,
            server,
            port,
            allowed,
            preshared,
        } = read(written).expect("read back");
        assert_eq!(
            private.expose_secret(),
            "cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE="
        );
        assert_eq!(
            preshared
                .as_ref()
                .map(atomos_secret::SecretBox::expose_secret),
            Some("cHJlc2hhcmVkLCAzMiBieXRlcywgdGhlIHBhaXIncyE=")
        );
        assert_eq!(
            (address.as_str(), server.as_str(), port, allowed.as_str()),
            (
                "10.99.0.2",
                "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
                51821,
                "10.99.0.0/24"
            )
        );
        // Handed to the prober as one line of its fields, its preshared key
        // last -- `-` where a file holds none.
        assert_eq!(
            read(written).expect("read back").handed().expose_secret(),
            "10.99.0.2\tcGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\t\
             c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\t51821\t10.99.0.0/24\t\
             cHJlc2hhcmVkLCAzMiBieXRlcywgdGhlIHBhaXIncyE="
        );
        let unshared = written.replace(
            "PresharedKey = cHJlc2hhcmVkLCAzMiBieXRlcywgdGhlIHBhaXIncyE=\n",
            "",
        );
        assert!(
            read(&unshared)
                .expect("read back")
                .handed()
                .expose_secret()
                .ends_with("\t10.99.0.0/24\t-")
        );
        // Decision 0074: the private half is never printed with the rest.
        let printed = format!("{:?}", read(written).expect("read back"));
        assert!(printed.contains("10.99.0.2"), "{printed}");
        assert!(!printed.contains("cGVlcidz"), "{printed}");
        assert!(!printed.contains("cHJlc2hh"), "{printed}");
    }

    #[test]
    fn a_file_without_what_joining_takes_says_what_it_lacks() {
        const JOINS: &str = "[Interface]\nPrivateKey = a\nAddress = 10.99.0.2\n\n[Peer]\n\
                             PublicKey = b\nEndpoint = office.example.com:51821\n\
                             AllowedIPs = 10.99.0.0/24\n";
        assert_eq!(
            read(JOINS).map(|joining| joining.address).as_deref(),
            Ok("10.99.0.2")
        );
        let refused = read(&JOINS.replace("Endpoint", "Nowhere")).err();
        assert_eq!(
            refused,
            Some(Error::Missing {
                section: "[Peer]",
                key: "Endpoint"
            })
        );
        assert_eq!(
            refused.map(|error| error.to_string()),
            Some("no Endpoint in its [Peer]".to_owned())
        );
        assert_eq!(
            read(&JOINS.replace(":51821", "")).err(),
            Some(Error::Portless)
        );
        assert_eq!(
            read(&JOINS.replace(":51821", ":port")).err(),
            Some(Error::Portless)
        );
        // An IPv6 literal, read as one: its port after its brackets alone.
        assert_eq!(
            read(&JOINS.replace("office.example.com", "[2001:db8::1]")).map(|joining| joining.port),
            Ok(51821)
        );
        for endpoint in ["[2001:db8::1]", "2001:db8::1", "[2001:db8::1:51821"] {
            assert_eq!(
                read(&JOINS.replace("office.example.com:51821", endpoint)).err(),
                Some(Error::Portless),
                "{endpoint}"
            );
        }
        assert_eq!(Error::Portless.to_string(), "an endpoint without a port");
    }
}
