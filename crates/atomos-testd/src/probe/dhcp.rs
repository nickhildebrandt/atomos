// SPDX-License-Identifier: Apache-2.0

//! Addresses handed out: the DHCP server the prober runs where the machine joins
//! a network, the lease it takes where the machine runs one, and the claims of
//! what the machine hands out and to whom.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::lookup::reversed;
use super::world::zone;
use super::{ARRIVING, Prober, RUN, Stand, itself, run};
use crate::answer::{Answer, output_within};
use crate::asked::Service;

/// Whether anything on the network in `namespace` offers an address, asked by
/// a client that takes none: on a network the prober stands on as a
/// neighbour, which the machine is to hand no address on.
pub(super) fn offered(namespace: &str) -> bool {
    output_within(
        &[
            "ip",
            "netns",
            "exec",
            namespace,
            "busybox",
            "udhcpc",
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-t",
            "3",
            "-T",
            "2",
            "-s",
            "/bin/true",
        ],
        Duration::from_secs(20),
    )
    .is_ok_and(|ran| ran.worked)
}

/// What the DHCP client runs once it is handed an address: says it, and
/// takes it for nothing -- the namespace keeps the address it has.
const HANDED_TO: &str = "#!/bin/sh\n[ \"$1\" = bound ] && echo \"handed $ip\"\nexit 0\n";

/// Whether an address is within `within`: `any`, or a run of addresses
/// `first-last`, as a test's `dhcp` is read (Q-331) -- none for what is
/// neither.
fn range_of(within: &str) -> Option<Box<dyn Fn(Ipv4Addr) -> bool>> {
    if within == "any" {
        return Some(Box::new(|_| true));
    }
    let (first, last) = within.split_once('-')?;
    let (first, last): (Ipv4Addr, Ipv4Addr) = (first.parse().ok()?, last.parse().ok()?);
    Some(Box::new(move |address| first <= address && address <= last))
}

/// Where the DHCP server the prober runs in `namespace` writes the address
/// once the machine has taken it.
pub(super) fn leases(namespace: &str) -> PathBuf {
    PathBuf::from(RUN).join(format!("{namespace}.leases"))
}

/// What a DHCP client does with the address it is handed: put it on the card,
/// and the router it is told of as the way out.
pub(super) const BOUND: &str = "#!/bin/sh\n\
    case \"$1\" in\n\
    bound|renew)\n\
    \tip addr flush dev \"$interface\"\n\
    \tip addr add \"$ip/$mask\" dev \"$interface\"\n\
    \t[ -n \"$router\" ] && ip route replace default via \"${router%% *}\" dev \"$interface\"\n\
    \t;;\n\
    esac\n\
    exit 0\n";

impl Prober {
    /// The network a machine is handed an address on, served on
    /// `namespace`'s wire: the prober `own` on it, the DHCP server handing
    /// `target` out, of a network of `prefix`, and the resolver the network
    /// says to ask names of.
    pub(super) fn serve(
        &mut self,
        namespace: &str,
        name: String,
        (own, target, prefix): (Ipv4Addr, Ipv4Addr, u8),
    ) -> Result<(), String> {
        run(&[
            "ip",
            "-n",
            namespace,
            "addr",
            "add",
            &format!("{own}/{prefix}"),
            "dev",
            "wire",
        ])?;
        // A client with no address yet hears only what is sent to
        // every address, and that has to go out on the wire.
        run(&[
            "ip",
            "-n",
            namespace,
            "route",
            "add",
            "255.255.255.255/32",
            "dev",
            "wire",
        ])?;
        self.serving(
            Service::Dhcp,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dhcp",
                &own.to_string(),
                &target.to_string(),
                &prefix.to_string(),
                &leases(namespace).to_string_lossy(),
            ],
        )?;
        // And names, which the network says to ask of it: answered
        // as the world answers them.
        self.serving(
            Service::Dns,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dns",
                &own.to_string(),
                &zone(),
            ],
        )?;
        self.own.insert(name.clone(), own);
        self.targets.insert(name, target);
        Ok(())
    }

    /// An address on the wire, from the network's DHCP server, waited for
    /// as the machine that runs the network boots: whether one came, kept
    /// with the address.
    pub(super) fn lease(
        &mut self,
        namespace: &str,
        name: &str,
        bound: &Path,
    ) -> Result<bool, String> {
        let script = bound.to_string_lossy();
        let started = std::time::Instant::now();
        let leased = loop {
            let tried = output_within(
                &[
                    "ip", "netns", "exec", namespace, "busybox", "udhcpc", "-i", "wire", "-n",
                    "-q", "-f", "-t", "5", "-T", "3", "-s", &script,
                ],
                Duration::from_secs(40),
            );
            if tried.is_ok_and(|ran| ran.worked) {
                break true;
            }
            if started.elapsed() > ARRIVING {
                break false;
            }
        };
        self.leased.insert(name.to_owned(), leased);
        if leased {
            let shown = run(&[
                "ip", "-n", namespace, "-4", "-o", "addr", "show", "dev", "wire",
            ])?;
            if let Some(own) = shown
                .split_whitespace()
                .skip_while(|word| *word != "inet")
                .nth(1)
                .and_then(|address| address.split('/').next())
                .and_then(|address| address.parse().ok())
            {
                self.own.insert(name.to_owned(), own);
            }
        }
        Ok(leased)
    }

    /// Whether a client on `network` is handed an address there within
    /// `within` -- `any`, a range or a network -- asked as a client asks,
    /// and whether it should be.
    /// Whether the machine under test and another device of its class on
    /// `network` are answered there as two: the router's name for each
    /// address asked of it, and neither none nor the same.
    pub(super) fn apart(&self, network: &str) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        let (Some(target), Some(other)) = (self.targets.get(network), self.others.get(network))
        else {
            return Answer::Failed(format!(
                "not asked: the two devices were not both found on {network}"
            ));
        };
        let Some(router) = run(&[
            "ip",
            "-n",
            &side.namespace,
            "-4",
            "route",
            "show",
            "default",
        ])
        .ok()
        .and_then(|default| {
            default
                .split_whitespace()
                .skip_while(|word| *word != "via")
                .nth(1)
                .map(str::to_owned)
        }) else {
            return Answer::Failed(format!("not asked: no router on {network}"));
        };
        let named = |address: &Ipv4Addr| {
            output_within(
                &[
                    "ip",
                    "netns",
                    "exec",
                    &side.namespace,
                    "busybox",
                    "nslookup",
                    &address.to_string(),
                    &router,
                ],
                Duration::from_secs(10),
            )
            .ok()
            .and_then(|ran| reversed(&ran.printed))
        };
        match (named(target), named(other)) {
            (Some(one), Some(another)) if one != another => Answer::Ok,
            (Some(one), Some(_)) => Answer::Failed(format!(
                "{router} answers both devices, {target} and {other}, as {one}"
            )),
            (one, another) => Answer::Failed(format!(
                "{router} answers {target} as {} and {other} as {}: a name is one lease's, and \
                 the device that asked for it last took it",
                one.as_deref().unwrap_or("nothing"),
                another.as_deref().unwrap_or("nothing")
            )),
        }
    }

    /// Whether a client on `network` is handed an address `within` a range,
    /// and whether it should be.
    pub(super) fn handed(&self, network: &str, within: &str, should: bool) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        if let Stand::Not(why) = &side.stand {
            return Answer::Failed(format!("not asked: {network}: {why}"));
        }
        let Some(inside) = range_of(within) else {
            return Answer::Failed(format!("not asked: {within:?} is no range"));
        };
        let script = Path::new(RUN).join("handed.sh");
        let written = std::fs::write(&script, HANDED_TO).and_then(|()| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        });
        if let Err(error) = written {
            return Answer::Failed(format!("writing {}: {error}", script.display()));
        }
        let script = script.display().to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &side.namespace,
            "busybox",
            "udhcpc",
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-t",
            "3",
            "-T",
            "2",
            "-s",
            &script,
        ];
        let handed: Option<Ipv4Addr> =
            output_within(&argv, Duration::from_secs(20))
                .ok()
                .and_then(|ran| {
                    ran.printed
                        .lines()
                        .find_map(|line| line.strip_prefix("handed ")?.trim().parse().ok())
                });
        match (handed, should) {
            (Some(address), true) if inside(address) => Answer::Ok,
            (Some(address), false) if !inside(address) => Answer::Ok,
            (None, false) => Answer::Ok,
            (Some(address), _) => Answer::Failed(format!(
                "{network} hands a client {address}, {} {within}",
                if inside(address) {
                    "within"
                } else {
                    "not within"
                }
            )),
            (None, true) => {
                Answer::Failed(format!("nothing hands a client an address on {network}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HANDED_TO, range_of};

    #[test]
    fn an_address_handed_out_is_within_any_or_a_run() {
        let at = |text: &str| text.parse::<std::net::Ipv4Addr>().expect("an address");
        let inside = |within: &str, address: &str| range_of(within).expect("a range")(at(address));
        assert!(inside("any", "10.0.0.1"));
        assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.100"));
        assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.200"));
        assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.99"));
        assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.201"));
        // A network's range is a test's former spelling, read as its run
        // before a claim is made of it: none reaches the prober.
        for none in ["some", "192.168.10.1-", "192.168.10.0/24", "192.168.10.0/x"] {
            assert!(range_of(none).is_none(), "{none}");
        }
    }

    #[test]
    fn the_dhcp_client_s_script_says_the_address_it_was_handed_and_takes_nothing() {
        let ran = |event: &str| {
            let out = std::process::Command::new("sh")
                .args(["-c", HANDED_TO, "sh", event])
                .env("ip", "192.168.10.123")
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "{event}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(ran("bound"), "handed 192.168.10.123\n");
        assert_eq!(ran("deconfig"), "");
    }
}
