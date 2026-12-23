// SPDX-License-Identifier: Apache-2.0

//! The devices the prober joins as (Q-159): the files the keys directory hands
//! it, the tunnel each is joined through, and the claims asked as a device.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use super::ports::Reached;
use super::{Address, Asked, CROSSING, Device, Joined, Network, Prober, RUN, Side, Stand};
use crate::answer::{Answer, value};
// What a device's tunnel is made and asked by: a command run, for what it
// printed, and a file kept that only the daemon reads -- the daemon's own on
// the machine it runs in; in the tests, a stand-in that records them.
#[cfg(test)]
use tests::{keep, run};
#[cfg(not(test))]
use {super::run, crate::restricted::file as keep};

/// The devices as `atomos test` hands them, a line each -- the network, the
/// name, the address, the private half, the machine's public half, the port,
/// what goes through the tunnel, comma-separated, and the preshared key, `-`
/// where there is none -- each at the address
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
        let [
            network,
            name,
            own,
            private,
            server,
            port,
            allowed,
            preshared,
        ] = line.split('\t').collect::<Vec<_>>()[..]
        else {
            return Err(wrong("eight fields, separated by tabs"));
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
            preshared: (preshared != "-").then(|| preshared.to_owned()),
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
        Ok(())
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
    keep(&key, format!("{}\n", device.private).as_bytes())?;
    // The preshared key beside it, as `wg` reads one: from a file only the
    // daemon reads, never an argument another process could see.
    let preshared = device
        .preshared
        .as_ref()
        .map(|preshared| {
            let file = preshared_file(&namespace);
            keep(&file, format!("{preshared}\n").as_bytes())
                .map(|()| file.to_string_lossy().into_owned())
        })
        .transpose()?;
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
    let endpoint = format!("{at}:{}", device.port);
    let mut set = vec![
        "ip",
        "netns",
        "exec",
        public,
        "wg",
        "set",
        &interface,
        "private-key",
    ];
    let key = key.to_string_lossy();
    set.extend([
        &*key,
        "peer",
        &device.server,
        "endpoint",
        &endpoint,
        // Everything, rather than what the file sends: the prober stands for
        // the network, and what reaches the machine is the machine's to let
        // through or not -- the file's own list is held to WireGuard's tools
        // where the engine writes it.
        "allowed-ips",
        "0.0.0.0/0",
        "persistent-keepalive",
        "25",
    ]);
    if let Some(preshared) = &preshared {
        set.extend(["preshared-key", preshared.as_str()]);
    }
    run(&set)?;
    run(&[
        "ip", "-n", public, "link", "set", &interface, "netns", &namespace,
    ])?;
    let own = format!("{}/32", device.own);
    run(&[
        "ip", "-n", &namespace, "addr", "add", &own, "dev", &interface,
    ])?;
    run(&["ip", "-n", &namespace, "link", "set", &interface, "up"])?;
    for through in &device.allowed {
        let to = if through == "0.0.0.0/0" {
            "default"
        } else {
            through.as_str()
        };
        run(&[
            "ip", "-n", &namespace, "route", "add", to, "dev", &interface,
        ])?;
    }
    Ok((namespace, interface))
}

/// Where the preshared key of the device in the namespace `namespace` is
/// kept while the prober stands as it: a file of the daemon's run directory,
/// which only the daemon reads.
fn preshared_file(namespace: &str) -> std::path::PathBuf {
    Path::new(RUN).join(format!("{namespace}.psk"))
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
    // Put back as it was set: its preshared key too, from the file
    // [`tunnelled`] wrote, or the handshake is one the machine refuses.
    let preshared = joined.device.preshared.as_ref().map(|_| {
        preshared_file(&joined.namespace)
            .to_string_lossy()
            .into_owned()
    });
    let again = within(&["wg", "set", interface, "peer", server, "remove"]).and_then(|_| {
        let mut set = vec![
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
        ];
        if let Some(preshared) = &preshared {
            set.extend(["preshared-key", preshared.as_str()]);
        }
        within(&set)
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
    use std::cell::{Cell, RefCell};
    use std::net::Ipv4Addr;
    use std::path::Path;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::super::ports::Reached;
    use super::super::tests::standing_nowhere;
    use super::{
        RUN, devices, handshake_made, handshaken, handshaken_by, through_the_tunnel, tunnelled,
    };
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
                preshared: None,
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

    thread_local! {
        /// The commands the stand-in ran, each one's words joined by spaces.
        static RAN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        /// The files the stand-in kept, each with what it holds.
        static KEPT: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    }

    /// The namespace no command of the stand-in's runs in, as one the
    /// kernel would not make.
    const REFUSED: &str = "refused";

    /// The device whose files the stand-in cannot keep, as a run directory
    /// that is full.
    const UNKEPT: &str = "device9";

    /// The preshared key's file the stand-in cannot keep, its device's key
    /// kept before it: a run directory that fills between the two.
    const UNKEPT_PRESHARED: &str = "device8.psk";

    /// The stand-in of the daemon's run of a command: the command kept, and
    /// `wg show`'s latest handshake answered as one made; one in the
    /// namespace [`REFUSED`] refused.
    pub(super) fn run(argv: &[&str]) -> Result<String, String> {
        RAN.with_borrow_mut(|ran| ran.push(argv.join(" ")));
        if argv.contains(&REFUSED) {
            return Err(format!("{}: Cannot open network namespace", argv.join(" ")));
        }
        let shown = argv.contains(&"latest-handshakes");
        Ok(if shown { "c2VydmVy\t1798300800\n" } else { "" }.to_owned())
    }

    /// The stand-in of [`crate::restricted::file`]: the file kept, with
    /// what it holds; one of the device [`UNKEPT`], and the preshared
    /// key [`UNKEPT_PRESHARED`], refused.
    pub(super) fn keep(path: &Path, contents: &[u8]) -> Result<(), String> {
        let named = path.display().to_string();
        if named.contains(UNKEPT) || named.ends_with(UNKEPT_PRESHARED) {
            return Err(format!("{named}: No space left on device"));
        }
        let holds = String::from_utf8_lossy(contents).into_owned();
        KEPT.with_borrow_mut(|kept| kept.push((named, holds)));
        Ok(())
    }

    /// Verifies: decision 0066 (a device's preshared key mixed into its
    /// handshake), Q-159. Technique: equivalence partitions of a device --
    /// with a preshared key, without one -- joined and asked for its
    /// handshake, against a stand-in of the machine. Oracle: wg(8) --
    /// `preshared-key` and `private-key` name files `wg` reads -- and
    /// proc(5): a command's words are every process's to read, so neither
    /// key is among them.
    #[test]
    fn a_device_s_preshared_key_is_handed_to_wg_by_a_file_of_the_daemon_s_alone() {
        let networks = networks(
            "external\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n",
        )
        .expect("networks");
        let tunnels = crate::probe::world::world("tunnel\tvpn\t10.99.0.1/24\t51820\t-\t-\n")
            .expect("the world")
            .tunnels;
        let handed = "vpn\tsensor-hall\t10.99.0.2\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t10.99.0.0/24\t\
                      cHJlc2hhcmVk\nvpn\tatomos-test\t10.99.0.254\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t\
                      0.0.0.0/0\t-\n";
        let at = Ipv4Addr::new(203, 0, 113, 1);
        let stood = devices(handed, &networks, &tunnels).expect("read");
        for (index, device) in stood.into_iter().enumerate() {
            RAN.with_borrow_mut(Vec::clear);
            KEPT.with_borrow_mut(Vec::clear);
            let preshared = device.preshared.is_some();
            let (namespace, interface) = tunnelled("public", at, index, &device).expect("joined");
            let joined = Joined {
                namespace,
                interface,
                endpoint: format!("{at}:51820"),
                device,
            };
            assert_eq!(
                handshaken(&joined),
                Answer::Ok(value(
                    "the latest handshake at 1798300800 seconds since the epoch"
                ))
            );
            let (ran, kept) = (
                RAN.with_borrow(Clone::clone),
                KEPT.with_borrow(Clone::clone),
            );
            let file = format!("{RUN}/device{index}.psk");
            // Set as the device joins, and again as the machine is put back.
            let set: Vec<&String> = ran
                .iter()
                .filter(|command| command.contains(" peer c2VydmVy endpoint 203.0.113.1:51820 "))
                .collect();
            assert_eq!(set.len(), 2, "{ran:#?}");
            let mut expected = vec![(
                format!("{RUN}/device{index}.key"),
                "cHJpdmF0ZQ==\n".to_owned(),
            )];
            if preshared {
                expected.push((file.clone(), "cHJlc2hhcmVk\n".to_owned()));
            }
            assert_eq!(kept, expected);
            for command in set {
                let named = command.ends_with(&format!(" preshared-key {file}"));
                assert_eq!(named, preshared, "{command}");
            }
            for command in &ran {
                assert!(!command.contains("cHJlc2hhcmVk"), "{command}");
                assert!(!command.contains("cHJpdmF0ZQ"), "{command}");
            }
        }
    }

    /// Verifies: Q-159 (a device the prober cannot stand as is said, never
    /// stood for). Technique: fault injection against the stand-in -- a key
    /// the run directory cannot keep, a preshared key's file it cannot keep
    /// once the key is kept, a namespace the kernel will not make a tunnel
    /// in, and one its handshake cannot be asked in. Oracle:
    /// docs/boot/testd.md ("What it says") -- each said with why, and no
    /// command run once a key is not kept.
    #[test]
    fn a_device_whose_key_or_tunnel_cannot_be_made_is_said_with_why() {
        let networks = networks(
            "external\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n",
        )
        .expect("networks");
        let tunnels = crate::probe::world::world("tunnel\tvpn\t10.99.0.1/24\t51820\t-\t-\n")
            .expect("the world")
            .tunnels;
        let handed = "vpn\tsensor-hall\t10.99.0.2\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t10.99.0.0/24\t\
                      cHJlc2hhcmVk\n";
        let device = devices(handed, &networks, &tunnels)
            .expect("read")
            .remove(0);
        let at = Ipv4Addr::new(203, 0, 113, 1);
        RAN.with_borrow_mut(Vec::clear);
        assert_eq!(
            tunnelled("public", at, 9, &device),
            Err(format!("{RUN}/{UNKEPT}.key: No space left on device"))
        );
        assert!(RAN.with_borrow(Vec::is_empty), "a command ran");
        KEPT.with_borrow_mut(Vec::clear);
        assert_eq!(
            tunnelled("public", at, 8, &device),
            Err(format!("{RUN}/{UNKEPT_PRESHARED}: No space left on device"))
        );
        assert!(RAN.with_borrow(Vec::is_empty), "a command ran");
        assert_eq!(
            KEPT.with_borrow(|kept| kept
                .iter()
                .map(|(named, _)| named.clone())
                .collect::<Vec<_>>()),
            [format!("{RUN}/device8.key")],
            "the device's key kept before its preshared key's file"
        );
        let why = tunnelled(REFUSED, at, 0, &device).expect_err("refused");
        assert_eq!(
            why,
            "ip -n refused link add join0 type wireguard: Cannot open network namespace"
        );
        let joined = Joined {
            namespace: REFUSED.to_owned(),
            interface: "join0".to_owned(),
            endpoint: format!("{at}:51820"),
            device,
        };
        assert_eq!(
            handshaken(&joined),
            Answer::Failed(
                "ip netns exec refused wg set join0 peer c2VydmVy remove: Cannot open network \
                 namespace"
                    .to_owned()
            )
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
                      192.168.20.0/24\tcHJlc2hhcmVk\nexternal\tnobody\t203.0.113.9\tcA==\tcw==\t51820\t\
                      0.0.0.0/0\t-\n";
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
        assert_eq!(stood[0].preshared.as_deref(), Some("cHJlc2hhcmVk"));
        // `-`: no preshared key, as the test's own device has none.
        let own = devices(
            "vpn\tatomos-test\t10.99.0.254\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t0.0.0.0/0\t-\n",
            &networks,
            &tunnels,
        )
        .expect("read");
        assert_eq!(own[0].preshared, None);
        let why = devices("vpn\tsensor-hall\n", &networks, &tunnels).expect_err("refused");
        assert!(
            crate::probe::world::world("tunnel\tvpn\tnowhere\t51820\t-\t-\n")
                .expect_err("refused")
                .contains("no address with a prefix")
        );
        assert!(why.contains("line 1"), "{why}");
    }
}
