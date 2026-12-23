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
const DEVICES: &str = "/usr/lib/atomos/test-devices";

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

/// Keep the devices the test's layer lists in their tunnels, from a thread
/// of their own, for as long as the daemon runs: nothing where it lists
/// none.
pub(crate) fn keep() {
    let devices = read(&std::fs::read_to_string(DEVICES).unwrap_or_default());
    if devices.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        loop {
            for device in &devices {
                let there = output_within(&["wg", "show", &device.tunnel, "peers"], PATIENCE)
                    .is_ok_and(|ran| {
                        ran.worked && ran.printed.lines().any(|peer| peer == device.public)
                    });
                if !there {
                    let _ = output_within(
                        &[
                            "wg",
                            "set",
                            &device.tunnel,
                            "peer",
                            &device.public,
                            "allowed-ips",
                            &format!("{}/32", device.address),
                        ],
                        PATIENCE,
                    );
                }
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of each tunnel's peers; the event would be NetworkManager's \
                          StateChanged signal of the tunnel's active connection, after which its \
                          peers are set again (WireGuard announces no change of its peers)"
            )]
            std::thread::sleep(EVERY);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{Device, read};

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
}
