// SPDX-License-Identifier: Apache-2.0

//! The file a `WireGuard` peer whose key is `generate` is handed (Q-158):
//! what the device needs to join its network, in `wg-quick`'s format, which
//! every client reads -- written into the keys directory as
//! `wireguard/<peer>/<network>.conf`, again at every build, as where the
//! machine is reached may have changed while the key has not.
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
use atomos_secret::SecretString;

/// How often a device says it is there, in seconds: `WireGuard`'s own
/// suggestion for a peer behind NAT.
const KEEPALIVE: u16 = 25;

/// Why a device's file cannot be written: what the configuration does not
/// say, each a cause of its own -- which its check refuses before a build.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unhanded {
    /// Nowhere the device reaches the machine from the internet.
    #[error(
        "the configuration says nowhere the machine is reached from the internet: a domain, or \
         an exposed network's fixed address"
    )]
    Unreached,
    /// The machine is not on the network the device joins.
    #[error("the machine is on no network {0}")]
    NotOn(String),
    /// The machine's address on the network the device joins is not fixed.
    #[error("the machine's address on the network {0} is not fixed")]
    Unfixed(String),
}

/// The file for `peer` of `access`, holding the device's private half
/// `private`, for the server whose public half is `server`.
///
/// # Errors
///
/// [`Unhanded`]: the configuration says neither where the machine is
/// reached nor its fixed address on the network.
pub fn file(
    config: &Config,
    access: &WireGuard,
    peer: &Peer,
    private: &str,
    server: &str,
) -> Result<HandedFile, Unhanded> {
    let endpoint = config.reached_at().ok_or(Unhanded::Unreached)?;
    let network = config
        .networks
        .iter()
        .find(|network| network.name.value == access.network.value)
        .ok_or_else(|| Unhanded::NotOn(access.network.value.clone()))?;
    let fixed = network
        .address
        .value
        .fixed()
        .ok_or_else(|| Unhanded::Unfixed(access.network.value.clone()))?;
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
    // The text before the key and after it, which hold nothing secret,
    // and the key between them in a buffer of the file's size: one the
    // file's text is never moved out of, wiped when it goes.
    let before = format!(
        "# Written by atomos for the device {device} on the network {name} of\n\
         # {machine} (Q-158): its WireGuard configuration, as wg-quick and every\n\
         # client that reads one take it. It holds the device's private key: keep\n\
         # it on the device, and nowhere else.\n\
         \n\
         [Interface]\n\
         PrivateKey = ",
        device = peer.name.value,
        name = access.network.value,
    );
    let after = format!(
        "\n\
         Address = {address}/32\n\
         {names}\
         \n\
         [Peer]\n\
         # {machine}, where it is reached from the internet.\n\
         PublicKey = {server}\n\
         Endpoint = {endpoint}:{port}\n\
         {through}\
         # Said every {KEEPALIVE} seconds, so that the device is reached behind a NAT.\n\
         PersistentKeepalive = {KEEPALIVE}\n",
        address = peer.address.value,
        server = server.trim(),
        port = access.port_or_default(),
    );
    let private = private.trim();
    let mut text = String::with_capacity(before.len() + private.len() + after.len());
    text.push_str(&before);
    text.push_str(private);
    text.push_str(&after);
    Ok(HandedFile {
        text: SecretString::from(text),
    })
}

/// The file a device is handed, which holds its private key: its text in a
/// buffer of its own size, wiped when it goes, with no `Debug` -- nothing
/// formats it into a log or a panic -- and read by the one writer of it.
///
/// ```compile_fail
/// fn said<T: std::fmt::Debug>() {}
/// said::<atomos_engine::peers::HandedFile>();
/// ```
#[expect(
    missing_debug_implementations,
    reason = "it holds a device's private key: nothing is to format it (15-clisecrets)"
)]
pub struct HandedFile {
    /// The file's text.
    text: SecretString,
}

impl HandedFile {
    /// The file's text, for the one writer that puts it on the disk.
    #[must_use]
    pub fn exposed(&self) -> &str {
        self.text.expose_secret()
    }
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
}

impl Joining {
    /// Its address, private half, the machine's public half, the port and
    /// what goes through, tab-separated: the fields of the line the prober
    /// is handed for a device (Q-159), made to their length.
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
/// `[Peer]`'s key, port and what goes through.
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
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Joining, Unhanded, file, read};

    /// The project of a gateway whose VPN is a network of its own, reached
    /// at its domain.
    const PROJECT: &str = "domain: office.example.com\nnetworks:\n  - name: external\n    \
                           internet: exposed\n  - name: vpn\n    range: 10.99.0.0/24\n    \
                           wireguard:\n      port: 51821\n      peers:\n        - name: \
                           sensor-hall\n          address: 10.99.0.2\n          key: generate\n";

    /// The gateway's own file.
    const SOURCE: &str = "networks:\n  - network: external\n  - network: vpn\n    role: \
                          provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                          unlock: passphrase\n";

    /// Verifies: REQ-VAULT-361. Technique: differential. Oracle: reference.
    /// The file a device is handed has no `Debug` (addendum r40), and its
    /// `compile_fail` example fails for that reason alone: the example held to
    /// its twin, the same text for what a device's file says it joins with,
    /// which has one; the twin compiles, and equals the example.
    #[test]
    fn a_handed_file_s_example_fails_for_its_missing_debug_alone() {
        // twin: begin
        fn said<T: std::fmt::Debug>() {}
        said::<crate::peers::Joining>();
        // twin: end
        atomos_testkit::twin::held(
            include_str!("peers.rs"),
            "atomos_engine::peers::HandedFile",
            "crate::peers::Joining",
        );
    }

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

    /// Verifies: REQ-VAULT-361. Technique: fault-injection. Oracle: specification.
    /// Each cause a device's file cannot be written for is its own (addendum
    /// r40): one breaker per cause; the cause answered.
    #[test]
    fn each_cause_a_device_s_file_is_not_written_for_is_its_own() {
        // No domain, and no fixed address -- which the check refuses before
        // a build: nowhere.
        let mut unreached = on(PROJECT, SOURCE);
        unreached.domain = None;
        let access = &unreached.wireguard[0];
        assert_eq!(
            file(&unreached, access, &access.peers.value[0], "a", "b").err(),
            Some(Unhanded::Unreached)
        );
        // Not on the network the device joins.
        let mut off = on(PROJECT, SOURCE);
        off.networks.retain(|network| network.name.value != "vpn");
        let access = &off.wireguard[0];
        assert_eq!(
            file(&off, access, &access.peers.value[0], "a", "b").err(),
            Some(Unhanded::NotOn("vpn".to_owned()))
        );
        // On it, at an address nothing here fixes.
        let mut unfixed = on(PROJECT, SOURCE);
        for network in &mut unfixed.networks {
            if network.name.value == "vpn" {
                network.address.value = atomos_config::schema::networks::Addressing::Dhcp;
            }
        }
        let access = &unfixed.wireguard[0];
        assert_eq!(
            file(&unfixed, access, &access.peers.value[0], "a", "b").err(),
            Some(Unhanded::Unfixed("vpn".to_owned()))
        );
    }

    #[test]
    fn a_device_is_pointed_at_the_fixed_address_past_a_domain_for_inside() {
        // A domain set aside for inside, which nothing on the internet
        // answers: at the exposed network's fixed address instead.
        let inside = on(
            &PROJECT.replace("domain: office.example.com\n", "domain: home.arpa\n"),
            &fixed(),
        );
        let access = &inside.wireguard[0];
        let written = file(&inside, access, &access.peers.value[0], "a", "b")
            .expect("a file")
            .exposed()
            .to_owned();
        assert!(
            written.contains("Endpoint = 203.0.113.7:51821\n"),
            "{written}"
        );
        // A public domain beside the same fixed address: at the domain.
        let public = on(PROJECT, &fixed());
        let access = &public.wireguard[0];
        let written = file(&public, access, &access.peers.value[0], "a", "b")
            .expect("a file")
            .exposed()
            .to_owned();
        assert!(
            written.contains("Endpoint = office.example.com:51821\n"),
            "{written}"
        );
    }

    #[test]
    fn a_device_is_handed_its_key_the_server_s_and_where_it_is_reached() {
        let config = on(PROJECT, SOURCE);
        let access = &config.wireguard[0];
        let written = file(
            &config,
            access,
            &access.peers.value[0],
            "cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\n",
            "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
        )
        .expect("a file")
        .exposed()
        .to_owned();
        for line in [
            "[Interface]\nPrivateKey = cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\nAddress = \
             10.99.0.2/32\n",
            "PublicKey = c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\n",
            "Endpoint = office.example.com:51821\n",
            "AllowedIPs = 10.99.0.0/24\n",
            "PersistentKeepalive = 25\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
        assert!(written.starts_with("# Written by atomos for the device sensor-hall"));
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
                "          key: generate\n",
                "          key: generate\n          tunnel: full\n",
            ),
            &SOURCE.replace(
                "vault:\n",
                "firewall:\n  routes:\n    - from: vpn\n      to: external\nvault:\n",
            ),
        );
        let access = &whole.wireguard[0];
        let written = file(&whole, access, &access.peers.value[0], "a", "b")
            .expect("a file")
            .exposed()
            .to_owned();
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

    /// Technique: partition -- a route to a network of a subnet its own,
    /// and one to a network the machine is handed its address on. Oracle:
    /// the device is handed what its network is routed to, but the
    /// internet, each a subnet the configuration fixes.
    #[test]
    fn a_device_is_handed_the_networks_its_tunnel_is_routed_to() {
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
        let access = &routed.wireguard[0];
        let through = file(&routed, access, &access.peers.value[0], "a", "b")
            .expect("a file")
            .exposed()
            .to_owned();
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
        let alone = alone.exposed();
        assert!(alone.contains("AllowedIPs = 10.99.0.0/24\n"), "{alone}");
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
