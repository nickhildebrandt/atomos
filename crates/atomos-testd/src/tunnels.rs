// SPDX-License-Identifier: Apache-2.0

//! The devices of the test's own in the machine's tunnels (Q-251): a device
//! the prober stands on a network of the machine's own as, where it holds
//! the key of none of the network's devices -- let into the tunnel by this
//! daemon while it runs, and let in again whenever something took it out:
//! NetworkManager, bringing the tunnel's profile up again as a breaker's
//! mending does, sets the peers its profile names and no others.
//!
//! In a test image alone: the build that made it wrote the list, and an
//! image that ships has neither the list nor this daemon.

use std::time::Duration;

use crate::answer::output_within;

/// Where the test's layer lists them: a line each, the network -- its
/// tunnel's interface -- the device's public half and its address.
pub(crate) const DEVICES: &str = "/usr/lib/atomos/test-devices";

/// How often each is looked for in its tunnel.
const EVERY: Duration = Duration::from_secs(2);

/// How long `wg` is given.
const PATIENCE: Duration = Duration::from_secs(10);

/// One device: its tunnel, its public half and its address.
#[derive(Debug, PartialEq, Eq)]
struct Device {
    tunnel: String,
    public: String,
    address: String,
}

/// The devices `text` lists; a line that is not one is passed over, as the
/// build wrote every one.
fn read(text: &str) -> Vec<Device> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let (Some(tunnel), Some(public), Some(address), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            Some(Device {
                tunnel: tunnel.to_owned(),
                public: public.to_owned(),
                address: address.to_owned(),
            })
        })
        .collect()
}

/// Keep the devices the test's layer lists in `list` ([`DEVICES`]) in
/// their tunnels, from a thread of their own, for as long as the daemon
/// runs: whether it keeps any -- none where it lists none.
pub(crate) fn keep(list: &std::path::Path) -> bool {
    let devices = read(&std::fs::read_to_string(list).unwrap_or_default());
    if devices.is_empty() {
        return false;
    }
    std::thread::spawn(move || {
        loop {
            for device in &devices {
                let there = output_within(&["wg", "show", &device.tunnel, "peers"], PATIENCE)
                    .is_ok_and(|ran| ran.worked && listed(&ran.printed, &device.public));
                if !there {
                    let argv = letting_in(device);
                    let _ = output_within(
                        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
                        PATIENCE,
                    );
                }
            }
            std::thread::sleep(EVERY);
        }
    });
    true
}

/// Whether `wg show <tunnel> peers` printed `public`: a peer's public half
/// a line, the device's whole on one of them.
fn listed(printed: &str, public: &str) -> bool {
    printed.lines().any(|peer| peer == public)
}

/// What lets `device` into its tunnel: `wg` setting it as a peer whose
/// tunnel carries its own address alone, as the device's profile on the
/// machine says it.
fn letting_in(device: &Device) -> Vec<String> {
    [
        "wg",
        "set",
        &device.tunnel,
        "peer",
        &device.public,
        "allowed-ips",
        &format!("{}/32", device.address),
    ]
    .map(str::to_owned)
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::{Device, keep, letting_in, listed, read};

    /// Technique: partition -- a list that is not there, and one whose
    /// only line is no device. Oracle: specification -- nothing is kept,
    /// so no thread asks `wg` for a tunnel the machine does not have.
    ///
    /// Where the test's layer lists no device, the daemon keeps none in a
    /// tunnel.
    #[test]
    fn no_device_is_kept_where_the_test_lists_none() {
        assert!(!keep(std::path::Path::new("/nonexistent/test-devices")));
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let list = scratch.path().join("test-devices");
        std::fs::write(&list, "not a device\n").expect("a list");
        assert!(!keep(&list));
    }

    #[test]
    fn the_devices_are_read_as_the_build_lists_them() {
        assert_eq!(
            read("vpn\tAAEC\t10.99.0.254\nnot a device\nlab\tAwQF\t10.98.0.254\textra\n"),
            [Device {
                tunnel: "vpn".to_owned(),
                public: "AAEC".to_owned(),
                address: "10.99.0.254".to_owned(),
            }]
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A device is let in again whenever its tunnel lists it no longer (Q-251).
    ///
    /// The cases: listed whole, not listed, listed as the beginning of another's half, the
    /// listing empty.
    ///
    /// Decided by: `wg show <tunnel> peers` prints one public half a line (wg(8)).
    #[test]
    fn a_device_is_in_its_tunnel_where_wg_lists_its_public_half_whole() {
        assert!(listed("BBBB\nAAEC\n", "AAEC"));
        assert!(!listed("BBBB\n", "AAEC"));
        assert!(!listed("AAECx\n", "AAEC"));
        assert!(!listed("", "AAEC"));
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A device is let into its tunnel as its profile names it (Q-251).
    ///
    /// The cases: the line the build lists.
    ///
    /// Decided by: wg(8)'s `set <interface> peer <public> allowed-ips <address>/32`, the
    /// device's own address and nothing else carried.
    #[test]
    fn a_device_is_let_in_with_its_own_address_alone() {
        let device = Device {
            tunnel: "vpn".to_owned(),
            public: "AAEC".to_owned(),
            address: "10.99.0.254".to_owned(),
        };
        assert_eq!(
            letting_in(&device),
            [
                "wg",
                "set",
                "vpn",
                "peer",
                "AAEC",
                "allowed-ips",
                "10.99.0.254/32"
            ]
        );
    }

    proptest::proptest! {
        /// Technique: property -- any peers `wg` lists, and asked for one
        /// of them, a part of one cut short, a key with more after it, or
        /// another key. Oracle: relation -- listed exactly when the key
        /// asked for is one of the peers, whole.
        ///
        /// A device is in its tunnel only where `wg` lists its public half
        /// whole: a key that merely begins or holds it is another device's.
        #[test]
        fn a_key_is_listed_exactly_when_it_is_a_peer_whole(
            peers in proptest::collection::vec("[A-Za-z0-9+/]{43}=", 0..5),
            other in "[A-Za-z0-9+/]{43}=",
            asked in 0_u8..4,
            pick in proptest::num::usize::ANY,
        ) {
            let one = peers.get(pick % peers.len().max(1)).cloned().unwrap_or_default();
            let public = match asked {
                0 => one,
                1 => one.chars().take(pick % 44).collect(),
                2 => format!("{one}A"),
                _ => other,
            };
            let printed: String = peers.iter().flat_map(|peer| [peer.as_str(), "\n"]).collect();
            proptest::prop_assert_eq!(listed(&printed, &public), peers.contains(&public));
        }
    }
}
