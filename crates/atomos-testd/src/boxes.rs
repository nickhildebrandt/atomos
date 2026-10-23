// SPDX-License-Identifier: Apache-2.0

//! The test's own device on each network the machine's containers join: a
//! network namespace on the network's bridge at the address the build set
//! aside there, its way out through the machine as a container's is. What
//! crosses from a container network to the machine's other networks is asked
//! from it; what crosses into one, the prober asks of it -- its listener
//! answers on the crossing port as the prober's own do on theirs.
//!
//! What crosses from it is asked here, of the machine itself: one datagram
//! from the device to an address on the other network, counted in a table of
//! the test's own as it arrives and as it leaves through that network. Left
//! is crossed -- routed, and let through by every rule on the way -- and the
//! world beyond is the prober's, which a datagram to nobody does not need.
//!
//! In a test image alone: the world file lists the container networks, and
//! an image that ships has neither the daemon nor anything that reads it.

use std::time::Duration;

use crate::answer::{Answer, Running, output_within, start};
use crate::claim::unescape;

/// Where the test's layer puts what the configuration expects of the world.
const WORLD: &str = "/usr/lib/atomos/world";

/// The port a crossing is asked on, the prober's own: the echo port, which
/// nothing on the machine serves.
const CROSSING: u16 = 7;

/// How often the devices are looked for, and set up again where something
/// took one away: the bridge is made when the first container on it starts.
const EVERY: Duration = Duration::from_secs(2);

/// How long a command that sets a device up, or counts, is given.
const PATIENCE: Duration = Duration::from_secs(10);

/// The table a crossing is counted in, beside atomos's own.
const COUNTED: &str = "atomos_crossing";

/// A network containers join, as the world lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Boxed {
    network: String,
    /// The machine's address there: the device's way out.
    machine: String,
    prefix: u8,
    /// The device's own.
    aside: String,
}

impl Boxed {
    /// The namespace of the `index`th network's device.
    fn namespace(index: usize) -> String {
        format!("box{index}")
    }

    /// The device's link in its namespace, and its other end on the bridge.
    fn links(index: usize) -> (String, String) {
        (format!("tb{index}"), format!("tb{index}p"))
    }
}

/// The networks `world` lists containers on; a line that is not one is
/// passed over, as the world says other things too.
fn read(world: &str) -> Vec<Boxed> {
    world
        .lines()
        .filter_map(|line| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            let [kind, network, address, aside] = &fields[..] else {
                return None;
            };
            if kind != "container" {
                return None;
            }
            let (machine, prefix) = address.split_once('/')?;
            Some(Boxed {
                network: network.clone(),
                machine: machine.to_owned(),
                prefix: prefix.parse().ok()?,
                aside: aside.clone(),
            })
        })
        .collect()
}

/// The container networks this machine's world lists.
fn listed() -> Vec<Boxed> {
    read(&std::fs::read_to_string(WORLD).unwrap_or_default())
}

/// Run `argv`, and say what went wrong if it did not work.
fn run(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", argv.join(" "), ran.said.trim()))
    }
}

/// Whether the link `name` is in the machine's own namespace.
fn here(name: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{name}")).exists()
}

/// The `index`th device, set up as far as it can be now: its namespace, its
/// link there with its address and its way out, the other end on the
/// network's bridge once there is one. Ready when it is on the bridge.
fn stood(index: usize, boxed: &Boxed) -> Result<bool, String> {
    let namespace = Boxed::namespace(index);
    let (inside, outside) = Boxed::links(index);
    if !std::path::Path::new(&format!("/run/netns/{namespace}")).exists() {
        run(&["ip", "netns", "add", &namespace])?;
        run(&["ip", "-n", &namespace, "link", "set", "lo", "up"])?;
    }
    if !here(&outside) {
        run(&[
            "ip", "link", "add", &inside, "type", "veth", "peer", "name", &outside,
        ])?;
        run(&["ip", "link", "set", &inside, "netns", &namespace])?;
        let address = format!("{}/{}", boxed.aside, boxed.prefix);
        run(&[
            "ip", "-n", &namespace, "addr", "add", &address, "dev", &inside,
        ])?;
        run(&["ip", "-n", &namespace, "link", "set", &inside, "up"])?;
        run(&[
            "ip",
            "-n",
            &namespace,
            "route",
            "add",
            "default",
            "via",
            &boxed.machine,
        ])?;
    }
    // On the bridge, which Podman makes when the first container on the
    // network starts, and makes again when it was taken away.
    if !here(&boxed.network) {
        return Ok(false);
    }
    if !ready(index, boxed) {
        run(&["ip", "link", "set", &outside, "master", &boxed.network])?;
        run(&["ip", "link", "set", &outside, "up"])?;
    }
    Ok(true)
}

/// Whether the `index`th device is on its network's bridge, ready to be
/// asked from: what [`keep`] makes it, and nothing here changes.
fn ready(index: usize, boxed: &Boxed) -> bool {
    let (_, outside) = Boxed::links(index);
    std::fs::read_link(format!("/sys/class/net/{outside}/master"))
        .ok()
        .and_then(|link| {
            link.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .as_deref()
        == Some(boxed.network.as_str())
}

/// Keep the device on every container network the world lists, and its
/// listener on the crossing port, from a thread of their own, for as long as
/// the daemon runs: nothing where it lists none. What went wrong is said
/// once, and again only when it is something else.
pub(crate) fn keep() {
    let boxed = listed();
    if boxed.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let mut listening: Vec<Option<Running>> = boxed.iter().map(|_| None).collect();
        let mut said: Vec<Option<String>> = boxed.iter().map(|_| None).collect();
        let mut say = |index: usize, network: &str, why: String| {
            if said[index].as_ref() != Some(&why) {
                println!("TESTD boxes {network}: {why}");
                said[index] = Some(why);
            }
        };
        loop {
            for (index, network) in boxed.iter().enumerate() {
                match stood(index, network) {
                    Ok(true) if listening[index].is_none() => {
                        let namespace = Boxed::namespace(index);
                        let port = format!("tcp/{CROSSING}");
                        let started = crate::probe::itself().and_then(|itself| {
                            start(&[
                                "ip",
                                "netns",
                                "exec",
                                &namespace,
                                &itself,
                                "listen",
                                &network.aside,
                                &port,
                            ])
                        });
                        match started {
                            Ok(running) => listening[index] = Some(running),
                            Err(why) => say(
                                index,
                                &network.network,
                                format!("the device's listener: {why}"),
                            ),
                        }
                    }
                    Ok(_) => {}
                    Err(why) => say(index, &network.network, why),
                }
            }
            std::thread::sleep(EVERY);
        }
    });
}

/// An address on the network `to` beyond the machine, which a datagram
/// sent there leaves through it for: the device's, on another container
/// network, and otherwise one read off the network's interface.
fn beyond(to: &str, boxed: &[Boxed]) -> Result<String, String> {
    if let Some(other) = boxed.iter().find(|other| other.network == to) {
        return Ok(other.aside.clone());
    }
    beyond_on(to, &run(&["ip", "-4", "-o", "address", "show", "dev", to])?)
}

/// An address beyond the machine on `to`, from what `ip -o address` lists
/// of its interface: the other end of a point-to-point link -- a PPPoE
/// session's, which names it beside the machine's own -- and otherwise the
/// first host address of the network's that is not the machine's.
fn beyond_on(to: &str, listed: &str) -> Result<String, String> {
    let mut words = listed
        .split_whitespace()
        .skip_while(|word| *word != "inet")
        .skip(1);
    let first = words
        .next()
        .ok_or_else(|| format!("the machine has no address on {to}"))?;
    if words.next() == Some("peer")
        && let Some(peer) = words.next()
    {
        return Ok(peer.split('/').next().unwrap_or(peer).to_owned());
    }
    let (address, prefix) = first
        .split_once('/')
        .ok_or_else(|| format!("the machine has no address on {to}"))?;
    let own: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| format!("{address:?} is no address"))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|_| format!("{prefix:?} is no prefix"))?;
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    let base = u32::from(own) & mask;
    [base + 1, base + 2]
        .into_iter()
        .find(|candidate| *candidate != u32::from(own) && *candidate & !mask != !mask)
        .map(|found| std::net::Ipv4Addr::from(found).to_string())
        .ok_or_else(|| format!("{to} has no room beside the machine"))
}

/// The table that counts a datagram from `aside` to `to` as it arrives, and
/// as it leaves the machine having come in from the network `from`.
fn counting(aside: &str, from: &str, to: &str) -> String {
    format!(
        "table inet {COUNTED} {{\n\
         \tchain arrived {{\n\
         \t\ttype filter hook prerouting priority -400; policy accept;\n\
         \t\tip saddr {aside} ip daddr {to} udp dport {CROSSING} counter\n\
         \t}}\n\
         \tchain left {{\n\
         \t\ttype filter hook postrouting priority 400; policy accept;\n\
         \t\tiifname \"{from}\" ip daddr {to} udp dport {CROSSING} counter\n\
         \t}}\n\
         }}\n"
    )
}

/// The packets each counter of `listed` -- `nft list table` -- counted, in
/// the order its chains are.
fn counted(listed: &str) -> Vec<u64> {
    listed
        .lines()
        .filter_map(|line| {
            let mut words = line
                .split_whitespace()
                .skip_while(|word| *word != "packets");
            words.next()?;
            words.next()?.parse().ok()
        })
        .collect()
}

/// Whether a datagram from the device on `from` to `to` leaves the machine
/// there -- and so whether traffic crosses -- answered against `should`.
fn crossed(index: usize, boxed: &[Boxed], to: &str, should: bool) -> Answer {
    let from = &boxed[index];
    let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
    if !ready(index, from) {
        return unasked(format!(
            "the test's device is not on {}'s bridge yet",
            from.network
        ));
    }
    let address = match beyond(to, boxed) {
        Ok(address) => address,
        Err(why) => return unasked(why),
    };
    let file = "/run/atomos-crossing.nft";
    let table = format!("inet {COUNTED}");
    let asked = std::fs::write(file, counting(&from.aside, &from.network, &address))
        .map_err(|error| format!("{file}: {error}"))
        .and_then(|()| run(&["nft", "-f", file]))
        .and_then(|_| crate::probe::itself())
        .and_then(|itself| {
            run(&[
                "ip",
                "netns",
                "exec",
                &Boxed::namespace(index),
                &itself,
                "knock",
                &address,
                &CROSSING.to_string(),
            ])
        })
        .and_then(|_| run(&["nft", "list", "table", "inet", COUNTED]));
    let _ = run(&["nft", "delete", "table", "inet", COUNTED]);
    let listed = match asked {
        Ok(listed) => listed,
        Err(why) => return unasked(format!("{table}: {why}")),
    };
    let sent = format!("a datagram from {} to {address} on {to}", from.network);
    match counted(&listed)[..] {
        [0, _] => unasked(format!("{sent} never left the test's device")),
        [_, left] if (left > 0) == should => Answer::Ok,
        [_, left] => Answer::Failed(format!(
            "{sent} {}",
            if left > 0 {
                "got through"
            } else {
                "did not get through"
            }
        )),
        _ => unasked(format!("{table} counted nothing it could be read for")),
    }
}

/// The answer to a claim of what crosses from a container network, where
/// `kind` and `fields` are one: asked here, from the test's device on it.
/// None for any other claim, which is somebody else's to answer.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let (should, from, to) = match (kind, fields) {
        ("routes", [from, to]) => (true, *from, *to),
        ("no-route", [from, to]) => (false, *from, *to),
        _ => return None,
    };
    let boxed = listed();
    let index = boxed.iter().position(|network| network.network == from)?;
    Some(crossed(index, &boxed, to, should))
}

/// `knock <address> <port>`: three empty datagrams to `address` on UDP
/// `port`, a tenth of a second apart, from wherever this runs. Empty: what
/// crosses a wire is looked through for what is said in the clear, and a
/// test's own knock says nothing.
pub(crate) fn knock(arguments: &[String]) -> Result<(), String> {
    let [address, port] = arguments else {
        return Err("knock <address> <port>".to_owned());
    };
    let to: std::net::SocketAddrV4 = format!("{address}:{port}")
        .parse()
        .map_err(|_| format!("{address}:{port} is no address and port"))?;
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    for _ in 0..3 {
        // A datagram to nobody is refused by nobody: what matters is that it
        // was sent.
        socket
            .send_to(&[], to)
            .map_err(|error| format!("{to}: {error}"))?;
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Boxed, about, beyond_on, counted, counting, read};

    #[test]
    fn beyond_the_machine_is_the_other_end_of_a_session_or_a_host_beside_it() {
        // As `ip -4 -o address show dev wan` lists a network with a wire,
        // and a PPPoE session, which has the network's name.
        assert_eq!(
            beyond_on(
                "wan",
                "2: wan    inet 192.168.1.5/24 brd 192.168.1.255 scope global dynamic \
                 noprefixroute wan\\       valid_lft 86395sec preferred_lft 86395sec\n"
            ),
            Ok("192.168.1.1".to_owned())
        );
        assert_eq!(
            beyond_on(
                "wan",
                "7: wan    inet 100.64.0.2 peer 100.64.0.1/32 scope global noprefixroute \
                 wan\\       valid_lft forever preferred_lft forever\n"
            ),
            Ok("100.64.0.1".to_owned())
        );
        // The machine's own is the first host address: the next is taken.
        assert_eq!(
            beyond_on(
                "lan",
                "3: lan    inet 192.168.10.1/24 brd 192.168.10.255 scope global lan\n"
            ),
            Ok("192.168.10.2".to_owned())
        );
        assert_eq!(
            beyond_on("wan", ""),
            Err("the machine has no address on wan".to_owned())
        );
    }

    #[test]
    fn the_container_networks_are_read_as_the_world_lists_them() {
        assert_eq!(
            read(
                "resolver\t9.9.9.9\ncontainer\tpods\t10.88.0.1/24\t10.88.0.254\n\
                 container\tbroken\t10.89.0.1\t10.89.0.254\n"
            ),
            vec![Boxed {
                network: "pods".to_owned(),
                machine: "10.88.0.1".to_owned(),
                prefix: 24,
                aside: "10.88.0.254".to_owned(),
            }]
        );
    }

    #[test]
    fn a_crossing_is_counted_where_it_arrives_and_where_it_leaves() {
        let table = counting("10.88.0.254", "pods", "192.168.10.1");
        assert!(table.contains("hook prerouting priority -400"), "{table}");
        assert!(
            table.contains("ip saddr 10.88.0.254 ip daddr 192.168.10.1 udp dport 7 counter"),
            "{table}"
        );
        assert!(table.contains("hook postrouting priority 400"), "{table}");
        assert!(
            table.contains("iifname \"pods\" ip daddr 192.168.10.1 udp dport 7 counter"),
            "{table}"
        );
        assert_eq!(
            counted(
                "table inet atomos_crossing {\n\tchain arrived {\n\t\tip saddr 10.88.0.254 \
                 counter packets 3 bytes 102\n\t}\n\tchain left {\n\t\tiifname \"pods\" counter \
                 packets 0 bytes 0\n\t}\n}\n"
            ),
            vec![3, 0]
        );
    }

    #[test]
    fn only_a_crossing_from_a_container_network_is_asked_here() {
        // No world on this machine: a host network's crossing, and any
        // other claim, are somebody else's.
        assert!(about("routes", &["office", "wan"]).is_none());
        assert!(about("port-open", &["office", "tcp/22", "office"]).is_none());
        assert!(about("routes", &["office", "wan", "10.0.0.5"]).is_none());
    }
}
