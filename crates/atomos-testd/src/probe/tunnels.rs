// SPDX-License-Identifier: Apache-2.0

//! The devices the prober joins as (Q-159): the files the keys directory hands
//! it, the tunnel each is joined through, and the claims asked as a device.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use super::ports::Reached;
use super::{Address, Asked, CROSSING, Device, Joined, Network, Prober, RUN, Side, Stand, run};
use crate::answer::{Answer, value};

/// The devices as `atomos test` hands them, a line each -- the network, the
/// name, the address, the private half, the machine's public half, the port,
/// and what goes through the tunnel, comma-separated -- each at the address
/// the machine has on its network. A device on a network the machine has no
/// address of its own on is none the prober can stand where.
///
/// # Errors
///
/// A line that is not one, by its number.
pub(crate) fn devices(
    text: &str,
    networks: &[Network],
    tunnels: &[Network],
) -> Result<Vec<Device>, String> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let wrong = |why: &str| format!("devices, line {}: {why}", index + 1);
        let [network, name, own, private, server, port, allowed] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            return Err(wrong("seven fields, separated by tabs"));
        };
        let Some(Address::Static {
            address: target, ..
        }) = networks
            .iter()
            .chain(tunnels)
            .find(|declared| declared.name == network)
            .map(|declared| declared.address)
        else {
            continue;
        };
        out.push(Device {
            network: network.to_owned(),
            name: name.to_owned(),
            own: own.parse().map_err(|_| wrong("an address that is none"))?,
            target,
            private: private.to_owned(),
            server: server.to_owned(),
            port: port.parse().map_err(|_| wrong("a port that is none"))?,
            allowed: allowed
                .split(',')
                .map(|cidr| cidr.trim().to_owned())
                .collect(),
        });
    }
    Ok(out)
}

impl Prober {
    /// Stand as each device the test was handed the file of (Q-159): its
    /// tunnel's interface made on the side the internet is, where the machine
    /// is reached -- its key, the machine's and what goes through, as the file
    /// says, at the machine's address there rather than the name the file
    /// gives, which only the world's DNS could say -- and moved into a
    /// namespace of the device's own, with its address and its routes, so
    /// that what the device sends leaves through the tunnel as it would.
    pub(super) fn joining(
        &mut self,
        devices: Vec<Device>,
        tunnels: &[Network],
    ) -> Result<(), String> {
        if devices.is_empty() {
            return Ok(());
        }
        let Some((public, at)) = self.way_out() else {
            self.joined = Err(
                "a device joins from the internet, and the prober is not the machine's way to it"
                    .to_owned(),
            );
            return Ok(());
        };
        let mut joined = Vec::new();
        for (index, device) in devices.into_iter().enumerate() {
            let (namespace, interface) = tunnelled(&public, at, index, &device)?;
            joined.push(Joined {
                namespace,
                interface,
                endpoint: format!("{at}:{}", device.port),
                device,
            });
        }
        self.stood_on_tunnels(joined, tunnels);
        Ok(())
    }

    /// Where the prober stands, `joined`, as each device it was handed the
    /// file of, kept -- and on each network of its own `WireGuard` makes
    /// in `tunnels` that no wire is on, a side as a device on it.
    fn stood_on_tunnels(&mut self, joined: Vec<Joined>, tunnels: &[Network]) {
        // A network of its own no wire is on is stood on as a device on it:
        // one whose tunnel is whole where there is one, as what a route
        // takes the network to it reaches -- so that what is asked from the
        // network is asked through the tunnel, as a device there asks it.
        for tunnel in tunnels {
            if self.side(&tunnel.name).is_some() {
                continue;
            }
            let on: Vec<&Joined> = joined
                .iter()
                .filter(|stood| stood.device.network == tunnel.name)
                .collect();
            let Some(stand_in) = on
                .iter()
                .find(|stood| stood.device.allowed.iter().any(|cidr| cidr == "0.0.0.0/0"))
                .or_else(|| on.first())
            else {
                continue;
            };
            self.own.insert(tunnel.name.clone(), stand_in.device.own);
            self.targets
                .insert(tunnel.name.clone(), stand_in.device.target);
            self.sides.push(Side {
                network: tunnel.clone(),
                wire: None,
                namespace: stand_in.namespace.clone(),
                stand: Stand::Peer,
                named: None,
                another: None,
            });
        }
        self.joined = Ok(joined);
    }

    /// Where the prober stands as the device `name` of `network`, or why it
    /// does not.
    fn stood_as(&self, network: &str, name: &str) -> Result<&Joined, String> {
        self.joined
            .as_ref()
            .map_err(Clone::clone)?
            .iter()
            .find(|joined| joined.device.network == network && joined.device.name == name)
            .ok_or_else(|| {
                format!(
                    "the test was handed no file of {name:?} on {network:?}: `atomos test` hands \
                     those the build wrote into the keys directory (Q-159)"
                )
            })
    }

    /// The device `name` of `network`, as the prober stands where it does:
    /// its handshake with the machine made, or, `out`, the world reached
    /// through its tunnel.
    pub(super) fn as_device(&self, network: &str, name: &str, out: bool) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        match self.stood_as(network, name) {
            Ok(joined) if !out => handshaken(joined),
            Ok(joined) => match self.world() {
                Some(world) => through_the_tunnel(
                    world,
                    Self::reachable(&joined.namespace, world, Asked::Port(CROSSING)),
                ),
                None => unasked("the prober is not the world beyond the machine".to_owned()),
            },
            Err(why) => unasked(why),
        }
    }
}

/// The answer to whether the world, at `world`, answers a device through its
/// tunnel: what [`CROSSING`] there `reached`, or why that could not be
/// asked. Where it held, that it answers is its raw answer; a refusal
/// where the asker was turned away, no answer where nothing came back.
fn through_the_tunnel(world: Ipv4Addr, reached: Result<Reached, Answer>) -> Answer {
    match reached {
        Ok(Reached::Answered) => Answer::Ok(value(format!(
            "{} at {world}, the world's, answers through the tunnel",
            CROSSING.written()
        ))),
        Ok(Reached::TurnedAway) => Answer::Refused(format!(
            "{} at {world}, the world's, does not answer through the tunnel: the asker is \
             turned away",
            CROSSING.written()
        )),
        Ok(Reached::Unanswered) => Answer::Silent(format!(
            "{} at {world}, the world's, does not answer through the tunnel",
            CROSSING.written()
        )),
        Err(unasked) => unasked,
    }
}

/// Where a route through a device's tunnel goes, as `ip route add` names
/// it (ip-route(8)): what goes through it as its file says, and everything
/// -- `0.0.0.0/0`, which `ip` reads as no prefix -- as `default`.
fn route_to(through: &str) -> &str {
    if through == "0.0.0.0/0" {
        "default"
    } else {
        through
    }
}

/// The `index`th device's tunnel: its interface made in the namespace
/// `public`, where the machine is reached at `at`, as its file says, and moved
/// into a namespace of the device's own, with its address and its routes --
/// the namespace and the interface, by name.
fn tunnelled(
    public: &str,
    at: Ipv4Addr,
    index: usize,
    device: &Device,
) -> Result<(String, String), String> {
    let namespace = format!("device{index}");
    let interface = format!("join{index}");
    let key = Path::new(RUN).join(format!("{namespace}.key"));
    crate::restricted::file(&key, format!("{}\n", device.private).as_bytes())?;
    run(&["ip", "netns", "add", &namespace])?;
    run(&["ip", "-n", &namespace, "link", "set", "lo", "up"])?;
    run(&[
        "ip",
        "-n",
        public,
        "link",
        "add",
        &interface,
        "type",
        "wireguard",
    ])?;
    run(&[
        "ip",
        "netns",
        "exec",
        public,
        "wg",
        "set",
        &interface,
        "private-key",
        &key.to_string_lossy(),
        "peer",
        &device.server,
        "endpoint",
        &format!("{at}:{}", device.port),
        // Everything, rather than what the file sends: the prober stands for
        // the network, and what reaches the machine is the machine's to let
        // through or not -- the file's own list is held to WireGuard's tools
        // where the build writes it.
        "allowed-ips",
        "0.0.0.0/0",
        "persistent-keepalive",
        "25",
    ])?;
    run(&[
        "ip", "-n", public, "link", "set", &interface, "netns", &namespace,
    ])?;
    let own = format!("{}/32", device.own);
    run(&[
        "ip", "-n", &namespace, "addr", "add", &own, "dev", &interface,
    ])?;
    run(&["ip", "-n", &namespace, "link", "set", &interface, "up"])?;
    for through in &device.allowed {
        let to = route_to(through);
        run(&[
            "ip", "-n", &namespace, "route", "add", to, "dev", &interface,
        ])?;
    }
    Ok((namespace, interface))
}

/// Whether the device's handshake with the machine is made, now: the
/// machine taken off the tunnel's interface and put back, which forgets the
/// handshake there was, something sent through it -- an echo, which the
/// machine's firewall answers no more than any ICMP -- and the time of the
/// last handshake asked of the interface for a few seconds, which is none
/// until the machine took the device's key and the device the machine's.
pub(super) fn handshaken(joined: &Joined) -> Answer {
    handshaken_by(joined, &run, HANDSHAKING)
}

/// How long the device's handshake is waited for: `WireGuard` sends its
/// first at once, and again after five seconds where none came back.
const HANDSHAKING: Duration = Duration::from_secs(10);

/// [`handshaken`], each command run by `run` and the handshake waited for
/// `patience`: none made by then is no answer -- `WireGuard` answers a key it
/// does not take with nothing at all.
fn handshaken_by(
    joined: &Joined,
    run: &dyn Fn(&[&str]) -> Result<String, String>,
    patience: Duration,
) -> Answer {
    let within = |argv: &[&str]| {
        let mut command = vec!["ip", "netns", "exec", &joined.namespace];
        command.extend_from_slice(argv);
        run(&command)
    };
    let interface = joined.interface.as_str();
    let server = joined.device.server.as_str();
    let again = within(&["wg", "set", interface, "peer", server, "remove"]).and_then(|_| {
        within(&[
            "wg",
            "set",
            interface,
            "peer",
            server,
            "endpoint",
            &joined.endpoint,
            "allowed-ips",
            "0.0.0.0/0",
            "persistent-keepalive",
            "25",
        ])
    });
    if let Err(why) = again {
        return Answer::Failed(why);
    }
    let target = joined.device.target.to_string();
    let started = std::time::Instant::now();
    while started.elapsed() < patience {
        let _ = within(&["busybox", "ping", "-c", "1", "-W", "1", &target]);
        if let Ok(shown) = within(&["wg", "show", interface, "latest-handshakes"])
            && let Some(made) = handshake_made(&shown)
        {
            return made;
        }
    }
    Answer::Silent(format!(
        "no handshake is made with the machine, at {target} on the network, within {} seconds",
        patience.as_secs()
    ))
}

/// The answer that a handshake is made, by what `wg show <interface>
/// latest-handshakes` `shown`: a peer's public key and the time of its latest
/// handshake, which alone is the raw answer -- none where it says no time, or
/// a time of 0, none made yet.
fn handshake_made(shown: &str) -> Option<Answer> {
    let when = shown.split_whitespace().nth(1)?;
    (when != "0").then(|| {
        Answer::Ok(value(format!(
            "the latest handshake at {when} seconds since the epoch"
        )))
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::super::ports::Reached;
    use super::super::tests::{standing, standing_nowhere};
    use super::super::{Side, Stand};
    use super::{devices, handshake_made, handshaken_by, route_to, through_the_tunnel};
    use crate::answer::{Answer, value};
    use crate::probe::layout::networks;
    use crate::probe::{Device, Joined};

    /// The sensor of the VPN the machine runs at 10.99.0.1, stood as in
    /// `device0` through `join0`.
    fn the_sensor() -> Joined {
        Joined {
            namespace: "device0".to_owned(),
            interface: "join0".to_owned(),
            endpoint: "203.0.113.1:51820".to_owned(),
            device: Device {
                network: "vpn".to_owned(),
                name: "sensor-hall".to_owned(),
                own: std::net::Ipv4Addr::new(10, 99, 0, 2),
                target: std::net::Ipv4Addr::new(10, 99, 0, 1),
                private: "cHJpdmF0ZQ==".to_owned(),
                server: "c2VydmVy".to_owned(),
                port: 51820,
                allowed: vec!["10.99.0.0/24".to_owned()],
            },
        }
    }

    #[test]
    fn a_handshake_never_made_is_no_answer_and_one_made_holds() {
        // Technique: partition -- the machine's half of the handshake
        // there, and never there within the wait. Oracle: the outcome
        // rules of M3.226 -- WireGuard answers a key it does not
        // take with nothing, which is no answer.
        let joined = the_sensor();
        let asked = Cell::new(0_usize);
        let never = |argv: &[&str]| -> Result<String, String> {
            asked.set(asked.get() + 1);
            Ok(if argv.contains(&"latest-handshakes") {
                "c2VydmVy\t0\n".to_owned()
            } else {
                String::new()
            })
        };
        assert!(matches!(
            handshaken_by(&joined, &never, Duration::from_millis(20)),
            Answer::Silent(why)
                if why.starts_with("no handshake is made with the machine, at 10.99.0.1 on the \
                                    network, within ")
        ));
        assert!(asked.get() > 2, "the handshake was asked for while waited");
        let made = |argv: &[&str]| -> Result<String, String> {
            Ok(if argv.contains(&"latest-handshakes") {
                "c2VydmVy\t1766800000\n".to_owned()
            } else {
                String::new()
            })
        };
        assert_eq!(
            handshaken_by(&joined, &made, Timeout::Answer.duration()),
            Answer::Ok(value(
                "the latest handshake at 1766800000 seconds since the epoch"
            ))
        );
    }

    /// Verifies: M0.268 (a passing claim keeps its evidence), `joined-out`.
    /// Technique: equivalence partitions of the reaching -- answered, not
    /// answered, not asked. Oracle: docs/boot/testd.md ("What it says") --
    /// a held answer carries what answered through the tunnel, at the
    /// world's address; a failed one says it did not, or why it was not
    /// asked.
    #[test]
    fn the_world_reached_through_a_tunnel_is_said_with_its_address() {
        let world = Ipv4Addr::new(203, 0, 113, 1);
        assert_eq!(
            through_the_tunnel(world, Ok(Reached::Answered)),
            Answer::Ok(value(
                "tcp/7 at 203.0.113.1, the world's, answers through the tunnel"
            ))
        );
        assert_eq!(
            through_the_tunnel(world, Ok(Reached::Unanswered)),
            Answer::Silent(
                "tcp/7 at 203.0.113.1, the world's, does not answer through the tunnel".to_owned()
            )
        );
        assert_eq!(
            through_the_tunnel(world, Ok(Reached::TurnedAway)),
            Answer::Refused(
                "tcp/7 at 203.0.113.1, the world's, does not answer through the tunnel: the \
                 asker is turned away"
                    .to_owned()
            )
        );
        assert_eq!(
            through_the_tunnel(
                world,
                Err(Answer::Failed(
                    "ip: Cannot open network namespace".to_owned()
                ))
            ),
            Answer::Failed("ip: Cannot open network namespace".to_owned())
        );
    }

    /// Verifies: M0.268 (a passing claim keeps its evidence), `joined`.
    /// Technique: boundary of the latest handshake's time -- 0, none made,
    /// and 1 -- and partitions of what `wg show` printed: a peer with a time,
    /// one without, nothing. Oracle: wg(8) (`latest-handshakes`: a public
    /// key and seconds since the epoch, 0 where none was made); a made one's
    /// raw answer is its time.
    #[test]
    fn a_handshake_is_made_where_wg_shows_a_time_and_none_where_it_shows_0() {
        assert_eq!(
            handshake_made("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\t1798300800\n"),
            Some(Answer::Ok(value(
                "the latest handshake at 1798300800 seconds since the epoch"
            )))
        );
        assert_eq!(
            handshake_made("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\t1\n"),
            Some(Answer::Ok(value(
                "the latest handshake at 1 seconds since the epoch"
            )))
        );
        assert_eq!(
            handshake_made("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\t0\n"),
            None
        );
        assert_eq!(
            handshake_made("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"),
            None
        );
        assert_eq!(handshake_made(""), None);
    }

    /// The sensor on the VPN the machine runs at 10.99.0.1, as `atomos test`
    /// hands it.
    fn sensor() -> Device {
        let networks = networks(
            "external\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n",
        )
        .expect("networks");
        let tunnels = crate::probe::world::world("tunnel\tvpn\t10.99.0.1/24\t51820\t-\t-\n")
            .expect("the world")
            .tunnels;
        let handed = "vpn\tsensor-hall\t10.99.0.2\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t10.99.0.0/24\n";
        let mut stood = devices(handed, &networks, &tunnels).expect("read");
        stood.pop().expect("the sensor")
    }

    #[test]
    fn a_device_is_joined_only_where_the_prober_is_the_machine_s_way_to_it() {
        // Partition: no device handed, a device and no way out of the
        // prober's to the machine, a device stood as and no world beyond the
        // machine, a device never handed; oracle: what the prober says of
        // each, asking nothing of a network.
        let mut prober = standing_nowhere();
        prober.joining(Vec::new(), &[]).expect("nothing to join");
        assert_eq!(
            prober.joined.as_ref().err().map(String::as_str),
            Some("no device handed")
        );
        prober
            .joining(vec![sensor()], &[])
            .expect("nothing stood up");
        let unreached =
            "a device joins from the internet, and the prober is not the machine's way to it";
        assert_eq!(
            prober.joined.as_ref().err().map(String::as_str),
            Some(unreached)
        );
        assert_eq!(
            prober.as_device("vpn", "sensor-hall", true),
            Answer::Unasked(format!("not asked: {unreached}"))
        );
        prober.joined = Ok(vec![Joined {
            namespace: "device0".to_owned(),
            interface: "join0".to_owned(),
            endpoint: "203.0.113.1:51820".to_owned(),
            device: sensor(),
        }]);
        assert_eq!(
            prober.as_device("vpn", "sensor-hall", true),
            Answer::Unasked("not asked: the prober is not the world beyond the machine".to_owned())
        );
        let Answer::Unasked(why) = prober.as_device("vpn", "camera", false) else {
            panic!("a device never handed is stood as");
        };
        assert!(
            why.starts_with("not asked: the test was handed no file of \"camera\" on \"vpn\""),
            "{why}"
        );
    }

    #[test]
    fn a_device_is_stood_as_at_its_network_s_address_of_the_machine_s() {
        // As `atomos test` hands it: the sensor on the VPN the machine runs
        // at 10.99.0.1, a tunnel of the world's, and a device on a network the
        // machine dials, which the prober cannot stand where.
        let networks = networks(
            "external\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n",
        )
        .expect("networks");
        let tunnels = crate::probe::world::world("tunnel\tvpn\t10.99.0.1/24\t51820\t-\t-\n")
            .expect("the world")
            .tunnels;
        let handed = "vpn\tsensor-hall\t10.99.0.2\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t10.99.0.0/24, \
                      192.168.20.0/24\nexternal\tnobody\t203.0.113.9\tcA==\tcw==\t51820\t0.0.0.0/0\n";
        let stood = devices(handed, &networks, &tunnels).expect("read");
        assert_eq!(stood.len(), 1, "{stood:?}");
        assert_eq!(stood[0].name, "sensor-hall");
        assert_eq!(
            stood[0].target,
            "10.99.0.1"
                .parse::<std::net::Ipv4Addr>()
                .expect("an address")
        );
        assert_eq!(stood[0].allowed, ["10.99.0.0/24", "192.168.20.0/24"]);
        assert_eq!(stood[0].port, 51820);
        let why = devices("vpn\tsensor-hall\n", &networks, &tunnels).expect_err("refused");
        assert!(
            crate::probe::world::world("tunnel\tvpn\tnowhere\t51820\t-\t-\n")
                .expect_err("refused")
                .contains("no address with a prefix")
        );
        assert!(why.contains("line 1"), "{why}");
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// What a device's file sends through its tunnel is routed through it, everything as the
    /// default route (ip-route(8) reads `0.0.0.0/0` as no prefix at all).
    ///
    /// The cases: everything, a network.
    ///
    /// Decided by: iproute2's names.
    #[test]
    fn everything_through_a_tunnel_is_routed_as_the_default() {
        assert_eq!(route_to("0.0.0.0/0"), "default");
        assert_eq!(route_to("10.99.0.0/24"), "10.99.0.0/24");
        assert_eq!(route_to("0.0.0.0/1"), "0.0.0.0/1");
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A network of its own `WireGuard` makes, that no wire is on, is stood on as a device on
    /// it -- one whose tunnel takes everything where there is one, the first otherwise -- at
    /// that device's address, the machine at its own there (Q-159).
    ///
    /// The cases: a network with a device of everything beside another, one with a narrower
    /// device alone, one with no device, one a side stands on already.
    ///
    /// Decided by: the devices' files.
    #[test]
    fn a_tunnel_s_network_is_stood_on_as_the_device_whose_tunnel_takes_everything() {
        let tunnels = crate::probe::world::world(
            "tunnel\tvpn\t10.99.0.1/24\t51820\t-\t-\n\
             tunnel\tlab\t10.98.0.1/24\t51821\t-\t-\n\
             tunnel\tspare\t10.97.0.1/24\t51822\t-\t-\n\
             tunnel\toffice\t10.96.0.1/24\t51823\t-\t-\n",
        )
        .expect("the world")
        .tunnels;
        let handed = "vpn\tsensor-hall\t10.99.0.2\tcA==\tcw==\t51820\t10.99.0.0/24\n\
                      vpn\tlaptop\t10.99.0.3\tcA==\tcw==\t51820\t0.0.0.0/0\n\
                      lab\tprinter\t10.98.0.2\tcA==\tcw==\t51821\t10.98.0.0/24\n\
                      office\tdesk\t10.96.0.2\tcA==\tcw==\t51823\t0.0.0.0/0\n";
        let joined: Vec<Joined> = devices(handed, &[], &tunnels)
            .expect("read")
            .into_iter()
            .enumerate()
            .map(|(index, device)| Joined {
                namespace: format!("device{index}"),
                interface: format!("join{index}"),
                endpoint: "203.0.113.2:51820".to_owned(),
                device,
            })
            .collect();
        let office = tunnels
            .iter()
            .find(|tunnel| tunnel.name == "office")
            .expect("office")
            .clone();
        let mut prober = standing(vec![Side {
            network: office,
            wire: None,
            namespace: "probe3".to_owned(),
            stand: Stand::Peer,
            named: None,
            another: None,
        }]);
        prober.stood_on_tunnels(joined, &tunnels);
        let stood: Vec<(&str, &str, Stand)> = prober
            .sides
            .iter()
            .map(|side| {
                (
                    side.network.name.as_str(),
                    side.namespace.as_str(),
                    side.stand,
                )
            })
            .collect();
        assert_eq!(
            stood,
            [
                ("office", "probe3", Stand::Peer),
                ("vpn", "device1", Stand::Peer),
                ("lab", "device2", Stand::Peer),
            ]
        );
        assert!(prober.sides.iter().all(|side| side.wire.is_none()));
        let at = |text: &str| text.parse::<std::net::Ipv4Addr>().expect("an address");
        assert_eq!(prober.own.get("vpn"), Some(&at("10.99.0.3")));
        assert_eq!(prober.targets.get("vpn"), Some(&at("10.99.0.1")));
        assert_eq!(prober.own.get("lab"), Some(&at("10.98.0.2")));
        assert_eq!(prober.targets.get("lab"), Some(&at("10.98.0.1")));
        assert_eq!(prober.own.get("spare"), None);
        assert_eq!(prober.own.get("office"), None);
        let names: Vec<&str> = prober
            .joined
            .as_ref()
            .expect("stood as each device")
            .iter()
            .map(|joined| joined.device.name.as_str())
            .collect();
        assert_eq!(names, ["sensor-hall", "laptop", "printer", "desk"]);
    }
}
