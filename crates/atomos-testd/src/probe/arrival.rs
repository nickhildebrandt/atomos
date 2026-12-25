// SPDX-License-Identifier: Apache-2.0

//! The machine under test arrived on each wire before anything is asked of
//! it there: the prober's first pass, and the settling window after it,
//! count from a machine that is on the network -- never from the moment the
//! prober itself came up.
//!
//! A machine with a fixed address on a network the prober stands beside it
//! on is there once it answers for that address on the wire, as the kernel
//! of a neighbour finds it: by ARP, which no firewall of the machine's
//! filters. Before, the prober asked as soon as it stood, and on a machine
//! that took 95 s to give its card its address (an encrypted pool and its
//! vault before it) its window closed 150 ms before the address was there:
//! the receiver of pushed versions, listening for three seconds already,
//! was found answering nowhere, and every claim that nothing answers --
//! ports closed, no echo -- held of a machine that was not there at all
//! (M0.58's review, H1, 2026-12-17).
//!
//! Each arrival is waited for on what tells of it, by one deadline for
//! every network: on a network the prober runs, the lease its DHCP server
//! reports on its standard output ([`crate::dhcp::serve`]); beyond a
//! provider, the first frame the wire receives, on a packet socket in the
//! network's namespace (`await-frame`); beside the machine, its answer to
//! ARP, asked again each second by `arping` until the first reply or the
//! deadline -- ARP's own retransmission, as the kernel's neighbour table
//! asks again every `retrans_time_ms` (ip-sysctl, `neigh/default`).
//! Before, each was looked at again every second for up to 180 s, and a
//! leases file between the server and the prober stood for the lease, an
//! unreadable one counted as not yet (archreview-r34, D9-12, 2026-12-23).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll_until};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::{
    self, AddressFamily, RecvFlags, SocketAddrLink, SocketType, Waiting, eth,
};

use super::{PATIENCE, Served, Side, Stand, itself};
use crate::answer::{Heard, Running, failed, output_within};
use crate::asked::Service;

/// What `await-frame` says where a frame came by the card.
const HEARD: &str = "heard";

/// What it says where none came by its deadline.
const UNHEARD: &str = "unheard";

/// Each network whose machine is waited for, by name, and whether it has
/// arrived: `there` waits on what tells of it until one deadline for all
/// of them, `within` from now. What did not arrive, by network, and why --
/// which every claim asked there answers with, rather than with what an
/// absent machine seems to say.
pub(super) fn waited<'a>(
    networks: impl IntoIterator<Item = (&'a str, Option<Ipv4Addr>)>,
    mut there: impl FnMut(&str, Instant) -> Result<bool, String>,
    within: Duration,
) -> BTreeMap<String, String> {
    let until = Instant::now() + within;
    let mut absent = BTreeMap::new();
    for (network, address) in networks {
        let at = address.map_or_else(String::new, |address| format!(" at {address}"));
        let why = match there(network, until) {
            Ok(true) => continue,
            Ok(false) => format!(
                "the machine was not there{at} on {network} within {}s of the prober standing \
                 there",
                within.as_secs()
            ),
            Err(why) => {
                format!("whether the machine was there{at} on {network} could not be told: {why}")
            }
        };
        absent.insert(network.to_owned(), why);
    }
    absent
}

/// Whether the machine has arrived on `network` by `until` wherever the
/// prober stands on it among `sides`, at its address there among
/// `targets`: each side's own DHCP server, of `served`, the one whose
/// lease is waited for ([`arrived`]).
///
/// # Errors
///
/// Why one of them could not be told.
pub(super) fn everywhere(
    sides: &[Side],
    network: &str,
    (targets, served): (&BTreeMap<String, Ipv4Addr>, &mut [Served]),
    until: Instant,
) -> Result<bool, String> {
    let address = targets.get(network).copied();
    for side in sides.iter().filter(|side| side.network.name == network) {
        let entered = ["ip", "netns", "exec", side.namespace.as_str()];
        let leasing = served
            .iter_mut()
            .filter(|served| served.service == Service::Dhcp)
            .filter(|served| served.argv.iter().map(String::as_str).take(4).eq(entered))
            .find_map(|served| served.running.as_mut());
        if !arrived(side, address, leasing, until)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether the machine has arrived by `until` where the prober stands on
/// `side`, at `address` where it is known there: on a network the prober
/// runs, once `server`, its DHCP server, reports the lease ([`leased`]);
/// beyond a provider, once anything of its session arrived -- the provider
/// puts nothing on the world's wire until the session carries something,
/// and a machine asks the world for a name or the time within seconds of
/// being on it ([`heard`]); beside it at its fixed address, once it answers
/// ARP for it ([`arping`]). Anywhere else -- a client the machine or
/// another machine hands an address to, a peer through a tunnel, a network
/// not stood on -- it is there once the prober has its own.
///
/// # Errors
///
/// Why it could not be told: no server there, one that ended, or a wait
/// that could not be had.
pub(super) fn arrived(
    side: &Side,
    address: Option<Ipv4Addr>,
    server: Option<&mut Running>,
    until: Instant,
) -> Result<bool, String> {
    match side.stand {
        Stand::Server { .. } => server.map_or_else(
            || Err("no DHCP server of the prober's runs there".to_owned()),
            |server| leased(server, until),
        ),
        Stand::Beyond { .. } => heard(&["ip", "netns", "exec", &side.namespace, &itself()?], until),
        Stand::Beside { .. } => address.map_or(Ok(true), |address| {
            answered(
                &arping(
                    &side.namespace,
                    address,
                    until.saturating_duration_since(Instant::now()),
                ),
                until,
            )
        }),
        Stand::Client | Stand::Leased | Stand::Peer | Stand::Not(_) => Ok(true),
    }
}

/// Whether `server` reports a lease by `until`: the line it says as the
/// machine takes its address. Nothing more of it is heard after
/// ([`Running::deafened`]): the lease was waited for once.
///
/// # Errors
///
/// That it ended first, and how, or that it could not be read.
fn leased(server: &mut Running, until: Instant) -> Result<bool, String> {
    let heard = server.line_where(until, |_| true);
    server.deafened();
    match heard? {
        Heard::Said(_) => Ok(true),
        Heard::Late(_) => Ok(false),
        Heard::Ended(how) => Err(format!("the DHCP server ended: {how}")),
    }
}

/// Whether the wire of the namespace `entered` runs this daemon in -- the
/// command before it, as `ip netns exec <namespace> <this daemon>` --
/// receives a frame by `until`, as `await-frame` waits for it.
///
/// # Errors
///
/// What `await-frame` said where it could not wait.
fn heard(entered: &[&str], until: Instant) -> Result<bool, String> {
    let left = until.saturating_duration_since(Instant::now());
    let milliseconds = left.as_millis().to_string();
    let argv: Vec<&str> = entered
        .iter()
        .copied()
        .chain(["await-frame", "wire", &milliseconds])
        .collect();
    let ran = output_within(&argv, left + PATIENCE)?;
    match (ran.worked, ran.printed.trim()) {
        (true, HEARD) => Ok(true),
        (true, UNHEARD) => Ok(false),
        _ => Err(format!(
            "await-frame ended with {}: {}",
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        )),
    }
}

/// Whether the ARP asked by `argv` was answered by `until`: `arping` exits
/// 0 on the first reply.
///
/// # Errors
///
/// That it could not be run.
fn answered(argv: &[String], until: Instant) -> Result<bool, String> {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let left = until.saturating_duration_since(Instant::now());
    Ok(output_within(&argv, left + PATIENCE)?.worked)
}

/// How a neighbour asks whether the machine is at `address` on the wire
/// in `namespace`, for `within` (whole seconds, one at least): busybox's
/// `arping`, which asks again each second and quits on the first reply
/// (`-f`), exiting 0, or at its deadline (`-w`), exiting 1.
pub(super) fn arping(namespace: &str, address: Ipv4Addr, within: Duration) -> Vec<String> {
    let seconds = within.as_secs() + u64::from(within.subsec_nanos() > 0);
    [
        "ip", "netns", "exec", namespace, "busybox", "arping", "-q", "-f", "-w",
    ]
    .iter()
    .map(|word| (*word).to_owned())
    .chain([
        seconds.max(1).to_string(),
        "-I".to_owned(),
        "wire".to_owned(),
    ])
    .chain([address.to_string()])
    .collect()
}

/// `await-frame <device> <milliseconds>`: whether the card `device` of the
/// namespace it runs in receives a frame within that long, said `heard` or
/// `unheard` on its standard output ([`first_frame`], on [`frames_of`]'s
/// socket, the kernel's count of what the card received read by
/// [`received_by`]).
pub(crate) fn awaiting(arguments: &[String]) -> ExitCode {
    awaited(arguments, frames_of, received_by)
}

/// [`awaiting`], the socket opened by `open` and the card's count read by
/// `counted`.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn awaited(
    arguments: &[String],
    open: impl FnOnce(&str) -> Result<OwnedFd, String>,
    mut counted: impl FnMut(&str) -> Result<u64, String>,
) -> ExitCode {
    let parsed = match arguments {
        [device, milliseconds] => milliseconds
            .parse()
            .ok()
            .map(|milliseconds| (device.as_str(), Duration::from_millis(milliseconds))),
        _ => None,
    };
    let Some((device, within)) = parsed else {
        eprintln!("await-frame <device> <milliseconds>");
        return ExitCode::FAILURE;
    };
    let until = Instant::now() + within;
    match open(device).and_then(|socket| first_frame(socket, || counted(device), until)) {
        Ok(came) => {
            println!("{}", if came { HEARD } else { UNHEARD });
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("await-frame: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Whether a card received a frame by `until`: at once where `received`,
/// the kernel's count of its frames, says one came before; else as the
/// first wakes `socket`, every frame of the card's -- the count asked
/// again at each, since the socket hears what the card sends too.
///
/// # Errors
///
/// That the count could not be read, or the socket waited on or read.
fn first_frame(
    socket: impl AsFd,
    mut received: impl FnMut() -> Result<u64, String>,
    until: Instant,
) -> Result<bool, String> {
    let mut frame = [0_u8; 1];
    loop {
        if received()? > 0 {
            return Ok(true);
        }
        let ready = poll_until(&mut [PollFd::new(&socket, PollFlags::IN)], Some(until))
            .map_err(failed("the card was not waited on"))?;
        if ready == 0 {
            return Ok(false);
        }
        net::recv(&socket, &mut frame, RecvFlags::DONTWAIT | RecvFlags::TRUNC)
            .map_err(failed("the card's frame was not read"))?;
    }
}

/// A packet socket every frame of the card `device` reaches, both ways
/// (packet(7), `ETH_P_ALL`). Needs `CAP_NET_RAW`.
///
/// # Errors
///
/// No card of that name, or no socket.
fn frames_of(device: &str) -> Result<OwnedFd, String> {
    let asking = net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(failed("no socket to ask a card's index by"))?;
    let index = atomos_syscall_process::netdevice::name_to_index(&asking, device)
        .map_err(failed(format_args!("{device} has no index")))?;
    let everything =
        Filter::new(&[Instruction::accept()]).map_err(failed("no filter taking every frame"))?;
    net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .map_err(failed(format_args!("no packet socket on {device}")))
}

/// How many frames the card `device` received, as the kernel counts them
/// (`statistics/rx_packets` in sysfs, the namespace's own where
/// `ip netns exec` runs it).
///
/// # Errors
///
/// That the count could not be read.
fn received_by(device: &str) -> Result<u64, String> {
    let path = format!("/sys/class/net/{device}/statistics/rx_packets");
    std::fs::read_to_string(&path)
        .map_err(failed(format_args!("{path} was not read")))?
        .trim()
        .parse()
        .map_err(failed(format_args!("{path} holds no count")))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::super::{ARRIVING, Address, Internet, Network, Served, Side, Stand};
    use super::{
        HEARD, UNHEARD, answered, arping, arrived, awaited, everywhere, first_frame, frames_of,
        heard, received_by, waited,
    };
    use crate::answer::start_saying;
    use crate::asked::Service;

    const MACHINE: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 20);

    /// The prober's side of `stand` on the network `name`, in a namespace
    /// that is not there.
    fn side(name: &str, stand: Stand) -> Side {
        Side {
            network: Network {
                name: name.to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: format!("atomos-test-{name}"),
            stand,
            named: None,
            another: None,
        }
    }

    fn server() -> Stand {
        Stand::Server {
            own: Ipv4Addr::new(10, 9, 0, 254),
            target: MACHINE,
            prefix: 24,
        }
    }

    /// `argv` stood in for the DHCP server the prober runs in `namespace`.
    fn served(namespace: &str, argv: &[&str]) -> Served {
        Served {
            service: Service::Dhcp,
            argv: [
                "ip",
                "netns",
                "exec",
                namespace,
                "atomos-testd",
                "serve-dhcp",
            ]
            .map(str::to_owned)
            .to_vec(),
            running: Some(start_saying(argv).expect("started")),
        }
    }

    fn exit(code: ExitCode) -> String {
        format!("{code:?}")
    }

    /// State transition: every network waited for until one deadline,
    /// `within` from the start -- the same for the last as for the first --
    /// and said absent as its wait answered: not there by then, or not to
    /// be told and why.
    #[test]
    fn every_network_is_waited_for_until_one_deadline_and_said_as_it_answered() {
        let began = Instant::now();
        let handed = RefCell::new(Vec::new());
        let absent = waited(
            [("lab", Some(MACHINE)), ("office", None), ("shop", None)],
            |network, until| {
                handed.borrow_mut().push(until);
                match network {
                    "lab" => Ok(false),
                    "office" => Ok(true),
                    _ => Err("its server ended".to_owned()),
                }
            },
            ARRIVING,
        );
        let handed = handed.into_inner();
        assert_eq!(handed.len(), 3);
        assert!(handed.iter().all(|until| *until == handed[0]), "{handed:?}");
        assert!(handed[0] >= began + ARRIVING, "{handed:?}");
        assert_eq!(
            absent,
            BTreeMap::from([
                (
                    "lab".to_owned(),
                    "the machine was not there at 10.9.0.20 on lab within 180s of the prober \
                     standing there"
                        .to_owned()
                ),
                (
                    "shop".to_owned(),
                    "whether the machine was there on shop could not be told: its server ended"
                        .to_owned()
                ),
            ])
        );
    }

    /// State transition, oracle pipe(7): on a network the prober runs, the
    /// machine is there as its DHCP server reports the lease -- the server
    /// of the side's own namespace, of every one the prober runs --, not
    /// there where it reports none by the deadline, and not to be told
    /// where the server ended, said with why, or where none runs.
    #[test]
    fn a_lease_the_network_s_server_reports_is_the_machine_s_arrival_there() {
        let sides = [side("lab", server()), side("lab", Stand::Client)];
        let targets = BTreeMap::from([("lab".to_owned(), MACHINE)]);
        let soon = || Instant::now() + Timeout::Answer.duration();
        let mut running = [
            served("atomos-test-shop", &["sleep", "60"]),
            served(
                "atomos-test-lab",
                &["sh", "-c", "echo 10.9.0.20; exec sleep 60"],
            ),
        ];
        assert_eq!(
            everywhere(&sides, "lab", (&targets, &mut running), soon()),
            Ok(true)
        );
        // Heard once: nothing more of it is read.
        assert_eq!(
            running[1]
                .running
                .as_mut()
                .expect("running")
                .first_line(soon()),
            Err("its standard output is no pipe of the daemon's".to_owned())
        );
        let mut silent = [served("atomos-test-lab", &["sleep", "60"])];
        assert_eq!(
            everywhere(&sides, "lab", (&targets, &mut silent), Instant::now()),
            Ok(false)
        );
        let mut failing = [served(
            "atomos-test-lab",
            &["sh", "-c", "echo 'port 67 on wire: in use' >&2; exit 1"],
        )];
        assert_eq!(
            everywhere(&sides, "lab", (&targets, &mut failing), soon()),
            Err("the DHCP server ended: exit status: 1: port 67 on wire: in use".to_owned())
        );
        assert_eq!(
            everywhere(&sides, "lab", (&targets, &mut []), soon()),
            Err("no DHCP server of the prober's runs there".to_owned())
        );
    }

    /// Boundaries: in a namespace that is not there, nothing beyond a
    /// provider can be waited for, said so, and no answer to ARP comes;
    /// where the prober is a client, a peer or stands on none, or knows no
    /// address of a machine beside it, there is nothing to wait for.
    #[test]
    fn a_machine_nothing_of_is_heard_has_not_arrived_wherever_the_prober_stands() {
        let own = Ipv4Addr::new(10, 9, 0, 254);
        let now = Instant::now();
        let beyond = arrived(
            &side(
                "lab",
                Stand::Beyond {
                    own,
                    target: MACHINE,
                },
            ),
            Some(MACHINE),
            None,
            now,
        );
        assert!(
            beyond
                .as_ref()
                .is_err_and(|why| why.starts_with("await-frame ended with ")),
            "{beyond:?}"
        );
        assert_eq!(
            arrived(
                &side("lab", Stand::Beside { own }),
                Some(MACHINE),
                None,
                now
            ),
            Ok(false)
        );
        for stand in [
            Stand::Beside { own },
            Stand::Client,
            Stand::Leased,
            Stand::Peer,
            Stand::Not("no wire"),
        ] {
            assert_eq!(
                arrived(&side("lab", stand), None, None, now),
                Ok(true),
                "{stand:?}"
            );
        }
    }

    /// What `await-frame` said, read: a frame heard, none by the deadline,
    /// or a failure said with what it complained of; and an ARP answered
    /// or not, as `arping` exits.
    #[test]
    fn the_waits_run_in_a_namespace_are_read_as_they_end() {
        let soon = Instant::now() + Timeout::Answer.duration();
        let said = |word: &str| format!("echo {word}");
        assert_eq!(heard(&["sh", "-c", &said(HEARD), "-"], soon), Ok(true));
        assert_eq!(heard(&["sh", "-c", &said(UNHEARD), "-"], soon), Ok(false));
        assert_eq!(
            heard(&["sh", "-c", "echo 'no card wire' >&2; exit 1", "-"], soon),
            Err("await-frame ended with exit status: 1: no card wire".to_owned())
        );
        assert_eq!(answered(&["true".to_owned()], soon), Ok(true));
        assert_eq!(answered(&["false".to_owned()], soon), Ok(false));
    }

    #[test]
    fn the_machine_is_asked_for_by_arp_on_the_wire_until_the_deadline() {
        assert_eq!(
            arping("lab", MACHINE, ARRIVING).join(" "),
            "ip netns exec lab busybox arping -q -f -w 180 -I wire 10.9.0.20"
        );
        // A part of a second is a second more; none is one, the least
        // `arping` waits.
        assert_eq!(
            arping("lab", MACHINE, ARRIVING + Duration::from_millis(1))[9],
            "181"
        );
        assert_eq!(arping("lab", MACHINE, Duration::ZERO)[9], "1");
    }

    /// State transition, oracle packet(7): a card that received a frame
    /// before is heard at once; one that did not is waited for on the
    /// socket, its count asked again as each frame wakes the wait -- one the
    /// card sent counts nothing -- until one it received, or the deadline.
    #[test]
    fn a_card_is_heard_by_its_count_at_once_or_at_the_frame_that_wakes_the_wait() {
        let (socket, card) = UnixDatagram::pair().expect("a pair");
        assert_eq!(first_frame(&socket, || Ok(3), Instant::now()), Ok(true));
        // Two frames: the first one the card sent, the second one it
        // received, which the count says.
        card.send(b"sent").expect("sent");
        card.send(b"received").expect("sent");
        let counts = RefCell::new(vec![1, 0, 0]);
        let soon = Instant::now() + Timeout::Answer.duration();
        let came = first_frame(&socket, || Ok(counts.borrow_mut().pop().unwrap_or(0)), soon);
        assert_eq!(came, Ok(true));
        assert_eq!(counts.into_inner(), Vec::<u64>::new());
        assert_eq!(first_frame(&socket, || Ok(0), Instant::now()), Ok(false));
        let refused = first_frame(&socket, || Err("no count".to_owned()), Instant::now());
        assert_eq!(refused, Err("no count".to_owned()));
    }

    /// The command: said `heard` or `unheard`, and ended as a success; ended
    /// as a failure where it is called without a card and a time, or the
    /// card cannot be had.
    #[test]
    fn await_frame_says_what_came_and_fails_saying_why() {
        let arguments = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        let pair = || -> Result<OwnedFd, String> {
            let (socket, _) = UnixDatagram::pair().expect("a pair");
            Ok(OwnedFd::from(socket))
        };
        let success = exit(ExitCode::SUCCESS);
        let failure = exit(ExitCode::FAILURE);
        assert_eq!(
            exit(awaited(&arguments(&["wire", "0"]), |_| pair(), |_| Ok(1))),
            success
        );
        assert_eq!(
            exit(awaited(&arguments(&["wire", "0"]), |_| pair(), |_| Ok(0))),
            success
        );
        let none = |_: &str| -> Result<OwnedFd, String> { Err("no card".to_owned()) };
        assert_eq!(
            exit(awaited(&arguments(&["wire", "0"]), none, |_| Ok(0))),
            failure
        );
        assert_eq!(
            exit(awaited(&arguments(&["wire"]), none, |_| Ok(0))),
            failure
        );
        assert_eq!(
            exit(awaited(&arguments(&["wire", "soon"]), none, |_| Ok(0))),
            failure
        );
    }

    /// The card's socket and count, as the kernel has them: a card there
    /// is none of has no index, and so no socket and no count; the
    /// loopback card's count is read, and its socket had where the test
    /// may open one (`CAP_NET_RAW`), refused saying so where not.
    #[test]
    fn a_card_s_frames_and_count_are_had_by_its_name() {
        let why = frames_of("atomos-none0").expect_err("no such card");
        assert!(why.starts_with("atomos-none0 has no index: "), "{why}");
        let loopback = frames_of("lo");
        assert!(
            loopback
                .as_ref()
                .map_or_else(|why| why.starts_with("no packet socket on lo: "), |_| true),
            "{loopback:?}"
        );
        assert!(received_by("lo").is_ok());
        let why = received_by("atomos-none0").expect_err("no such card");
        assert!(
            why.starts_with("/sys/class/net/atomos-none0/statistics/rx_packets was not read: "),
            "{why}"
        );
    }
}
