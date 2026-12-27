// SPDX-License-Identifier: Apache-2.0

//! How long a connection takes (Q-256): the middle of a handful, timed by this
//! daemon again inside the namespace it is asked from.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};

use super::{PATIENCE, Prober, as_argument, itself};
use crate::answer::{Answer, output_within};

impl Prober {
    /// Whether the machine's clock, at its address on `on`, answers a time
    /// request sent from `network` -- this daemon asking it, in the
    /// network's namespace -- and whether it should.
    pub(super) fn timed(&self, network: &str, on: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let program = match itself().and_then(|path| as_argument(&path)) {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let at = address.to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "ask-time",
            &at,
        ];
        let ran = output_within(&argv, PATIENCE).map(|ran| (ran.worked, ran.said));
        clock_answered(ran, should, (address, network))
    }

    /// Whether the machine's clock, at its own address on `network`, serves
    /// a client there over NTS as a client takes it, asked by this daemon in
    /// the network's namespace (`ask-nts`, [`crate::nts`]) for `name`, its
    /// keys agreed on `port`, trusting the roots `roots` writes out: its key
    /// exchange's certificate verified for the name, its answer
    /// authenticated, and that answer judged against the prober's own
    /// clock, which is the true one within [`super::clock::KEPT_WITHIN`]
    /// ([`crate::nts::judged`]). The asking is run by `run`, which says what
    /// it printed or why it failed.
    pub(super) fn served_over_nts(
        &self,
        (network, name, port): (&str, &str, u16),
        roots: &dyn Fn() -> Result<String, String>,
        run: &dyn Fn(&[&str]) -> Result<String, String>,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, network) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let (roots, program) = match roots().and_then(|roots| {
            let program = as_argument(&itself()?)?;
            Ok((roots, program))
        }) {
            Ok(both) => both,
            Err(why) => return unasked(why),
        };
        let (at, port) = (address.to_string(), port.to_string());
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "ask-nts",
            &at,
            name,
            &port,
            &roots,
        ];
        let asked = format!("the clock of {name} at {address} from {network}");
        match run(&argv) {
            Ok(printed) => match crate::nts::Heard::read(printed.trim()) {
                Some(heard) => crate::nts::judged(
                    &heard,
                    i64::try_from(super::clock::KEPT_WITHIN.as_nanos()).unwrap_or(i64::MAX),
                    &asked,
                ),
                None => Answer::Failed(format!("{asked} said {:?}", printed.trim())),
            },
            Err(why) => Answer::Failed(format!("{asked}: {why}")),
        }
    }

    /// Whether a connection to `port` at the machine's address on `on`,
    /// made from `network`, is made `within` milliseconds -- the middle of
    /// five -- and whether it should be (Q-256): timed as this daemon again
    /// inside the namespace. One that is not made at all is neither.
    pub(super) fn waited(
        &self,
        (network, on): (&str, &str),
        port: Port,
        within: u64,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        if port.protocol != Protocol::Tcp {
            return unasked(format!("{} is no TCP port", port.written()));
        }
        let number = port.number.to_string();
        let program = match itself().and_then(|path| as_argument(&path)) {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let at = address.to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "time-connections",
            &at,
            &number,
        ];
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => return Answer::Failed(ran.said.trim().to_owned()),
            Err(why) => return Answer::Failed(why),
        };
        connections_answered(&ran.said, (port, address, network), within, should)
    }
}

/// What the machine's clock at `address` answers a time request from
/// `network` that `ran` -- whether `ask-time` worked, and what it said -- or
/// could not be asked, where it `should` answer or not.
fn clock_answered(
    ran: Result<(bool, String), String>,
    should: bool,
    (address, network): (Ipv4Addr, &str),
) -> Answer {
    match ran {
        Ok((worked, _)) if worked == should => Answer::Ok,
        Ok((_, said)) if should => Answer::Failed(said.trim().to_owned()),
        Ok(_) => Answer::Failed(format!(
            "the clock at {address} answers a time request from {network}"
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// What the time `said` by `time-connections` -- the middle of its
/// connections to `port` at `address` from `network`, in microseconds --
/// answers where it `should` be `within` milliseconds or not, as
/// [`judged`] judges it; a time that is none fails, with what was said.
fn connections_answered(
    said: &str,
    (port, address, network): (Port, Ipv4Addr, &str),
    within: u64,
    should: bool,
) -> Answer {
    let Ok(micros) = said.trim().parse::<u64>() else {
        return Answer::Failed(format!("no time was said: {:?}", said.trim()));
    };
    judged(
        &format!("{} at {address} from {network}", port.written()),
        micros,
        (within, should),
    )
}

/// The answer to whether `what` -- a port, where, from where -- answers
/// `within` milliseconds, as it `should` or should not, its connection
/// made in `micros` microseconds, the middle of five (Q-256). The median
/// found is said whether the claim holds or not: what a bound is measured
/// against is worth seeing either way.
fn judged(what: &str, micros: u64, (within, should): (u64, bool)) -> Answer {
    let found = format!("{}.{:03} ms", micros / 1000, micros % 1000);
    let asked = format!("{what} answers in {found}");
    let inside = micros <= within * 1000;
    let (expected, why) = if should {
        (
            format!("within {within} ms"),
            format!("{asked}, over {within} ms"),
        )
    } else {
        (
            format!("over {within} ms"),
            format!("{asked}, within {within} ms"),
        )
    };
    let holds = should == inside;
    Answer::compared(holds, if holds { asked } else { why }, expected, found)
}

/// How many connections a time is the middle of (Q-256): an odd number,
/// so that one is.
const TIMED: usize = 5;

/// How long one connection may take before it is none: past anything a
/// bound of a test's is.
const CONNECTED_WITHIN: Duration = Duration::from_secs(2);

/// `time-connections <address> <port>`: how long a TCP connection to the
/// address takes, in microseconds, the middle of [`TIMED`] -- said on a line
/// of its own -- or, where one is not made, why.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn time_connections(arguments: &[String]) -> std::process::ExitCode {
    let [address, port] = arguments else {
        eprintln!("time-connections: <address> <port>");
        return std::process::ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("time-connections: {address}:{port} is no address and port");
        return std::process::ExitCode::FAILURE;
    };
    match middle_of(std::net::SocketAddrV4::new(address, port)) {
        Ok(micros) => {
            println!("{micros}");
            std::process::ExitCode::SUCCESS
        }
        Err(why) => {
            println!("{why}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The middle of [`TIMED`] connections to `at`, in microseconds -- each
/// closed before the next -- or why one was not made.
fn middle_of(at: std::net::SocketAddrV4) -> Result<u128, String> {
    let mut times = Vec::with_capacity(TIMED);
    for _ in 0..TIMED {
        let started = std::time::Instant::now();
        let connected = std::net::TcpStream::connect_timeout(&at.into(), CONNECTED_WITHIN)
            .map_err(|error| {
                format!(
                    "no connection is made to {at}: {}",
                    atomos_error::said(&error)
                )
            })?;
        times.push(started.elapsed().as_micros());
        drop(connected);
    }
    times.sort_unstable();
    Ok(times[TIMED / 2])
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::process::ExitCode;

    use atomos_port::Port;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Prober, Side, Stand};
    use super::{clock_answered, connections_answered, time_connections};
    use crate::answer::Answer;

    /// The machine's address on `lan`, where `on_lan` stands.
    const MACHINE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    #[test]
    fn a_time_is_judged_against_its_bound_either_way_with_both_values() {
        // Technique: boundary values around the bound, each way the claim
        // may be meant (Q-256). Oracle: docs/boot/testd.md's latency row --
        // held within it, and both values said either way.
        let what = "tcp/22 at 10.0.0.1 from lan";
        let at = |micros, within, should| super::judged(what, micros, (within, should));
        assert_eq!(
            at(2_000, 2, true),
            Answer::compared(
                true,
                format!("{what} answers in 2.000 ms"),
                "within 2 ms".to_owned(),
                "2.000 ms".to_owned()
            )
        );
        assert_eq!(
            at(2_001, 2, true),
            Answer::compared(
                false,
                format!("{what} answers in 2.001 ms, over 2 ms"),
                "within 2 ms".to_owned(),
                "2.001 ms".to_owned()
            )
        );
        assert_eq!(
            at(2_001, 2, false),
            Answer::compared(
                true,
                format!("{what} answers in 2.001 ms"),
                "over 2 ms".to_owned(),
                "2.001 ms".to_owned()
            )
        );
        assert_eq!(
            at(150, 2, false),
            Answer::compared(
                false,
                format!("{what} answers in 0.150 ms, within 2 ms"),
                "over 2 ms".to_owned(),
                "0.150 ms".to_owned()
            )
        );
    }

    /// A prober that is a client on `lan`, in the namespace `probe0`, where
    /// the machine is at 192.0.2.1.
    fn on_lan() -> Prober {
        let mut prober = standing(vec![Side {
            network: Network {
                name: "lan".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe0".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        }]);
        prober.targets.insert("lan".to_owned(), MACHINE);
        prober
    }

    #[test]
    fn a_clock_served_over_nts_is_asked_in_the_network_s_namespace_and_judged() {
        let prober = on_lan();
        let roots = || Ok("/run/atomos-probe/page-roots.pem".to_owned());
        let ran = RefCell::new(Vec::new());
        let ran = &ran;
        let printing = |printed: &'static str| {
            move |argv: &[&str]| {
                ran.borrow_mut().push(argv.join(" "));
                Ok(printed.to_owned())
            }
        };
        let asked = |run: &dyn Fn(&[&str]) -> Result<String, String>| {
            prober.served_over_nts(("lan", "gw.home.arpa", 4460), &roots, run)
        };
        // Within its bound: measured, and said with what it was held to.
        assert!(matches!(
            asked(&printing(
                "leap 0 stratum 3 offset 120000 delay 400000 root-delay 2000000 \
                 root-dispersion 1000000\n"
            )),
            Answer::Measured(said)
                if said.starts_with("the clock of gw.home.arpa at 192.0.2.1 from lan: LI 0, \
                                     stratum 3, offset 120000 ns, within 12200000 ns")
        ));
        let program = super::super::itself().expect("this test's program");
        let program = program.display();
        assert_eq!(
            ran.borrow().first().map(String::as_str),
            Some(
                format!(
                    "ip netns exec probe0 {program} ask-nts 192.0.2.1 gw.home.arpa 4460 \
                     /run/atomos-probe/page-roots.pem"
                )
                .as_str()
            )
        );
        // The alarm, the stale record's: failed.
        assert!(matches!(
            asked(&printing(
                "leap 3 stratum 0 offset 0 delay 0 root-delay 0 root-dispersion 0"
            )),
            Answer::Failed(said) if said.ends_with("answers with the alarm, LI 3: a clock no client takes")
        ));
        // A line it does not read, and an asking that failed.
        assert_eq!(
            asked(&printing("nothing")),
            Answer::Failed(
                "the clock of gw.home.arpa at 192.0.2.1 from lan said \"nothing\"".to_owned()
            )
        );
        assert_eq!(
            asked(&|_: &[&str]| Err("no connection".to_owned())),
            Answer::Failed(
                "the clock of gw.home.arpa at 192.0.2.1 from lan: no connection".to_owned()
            )
        );
        // No roots to trust, and no wire on the network: not asked.
        assert_eq!(
            prober.served_over_nts(
                ("lan", "gw.home.arpa", 4460),
                &|| Err("no root".to_owned()),
                &printing("")
            ),
            Answer::Failed("not asked: no root".to_owned())
        );
        assert_eq!(
            prober.served_over_nts(("wan", "gw.home.arpa", 4460), &roots, &printing("")),
            Answer::Failed("not asked: no wire is on wan".to_owned())
        );
        assert_eq!(ran.borrow().len(), 3);
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A `clocked` claim holds where the machine's clock answers a time request from the
    /// network exactly where the claim says it should (decision 0132).
    ///
    /// The cases: whether `ask-time` worked, whether it should, and an ask that could not be
    /// made.
    ///
    /// Decided by: the claim's meaning; a failure says what the client said, or that the clock
    /// answered where it should not.
    #[test]
    fn a_time_request_is_judged_by_whether_the_clock_answered_as_it_should() {
        let at = (MACHINE, "lan");
        assert_eq!(
            clock_answered(Ok((true, String::new())), true, at),
            Answer::Ok
        );
        assert_eq!(
            clock_answered(Ok((false, String::new())), false, at),
            Answer::Ok
        );
        assert_eq!(
            clock_answered(
                Ok((false, "no answer from 192.0.2.1\n".to_owned())),
                true,
                at
            ),
            Answer::Failed("no answer from 192.0.2.1".to_owned())
        );
        assert_eq!(
            clock_answered(Ok((true, String::new())), false, at),
            Answer::Failed("the clock at 192.0.2.1 answers a time request from lan".to_owned())
        );
        assert_eq!(
            clock_answered(Err("ip ended".to_owned()), true, at),
            Answer::Failed("ip ended".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// What `time-connections` printed is read as a time in microseconds and judged against the
    /// claim's bound -- the judging itself is
    /// `a_time_is_judged_against_its_bound_either_way_with_both_values`' -- or, where it is no
    /// time, said (Q-256).
    ///
    /// The cases: a time on a line of its own, and a line that is none.
    ///
    /// Decided by: the claim's meaning; the answer names the port, where and from where, and
    /// the time to the microsecond; a line that is no time is said as it was printed, trimmed.
    #[test]
    fn what_time_connections_printed_is_read_as_a_time_or_said() {
        let at = (Port::tcp(443), MACHINE, "lan");
        assert_eq!(
            connections_answered("4999\n", at, 5, true),
            Answer::compared(
                true,
                "tcp/443 at 192.0.2.1 from lan answers in 4.999 ms".to_owned(),
                "within 5 ms".to_owned(),
                "4.999 ms".to_owned()
            )
        );
        assert_eq!(
            connections_answered(" refused\n", at, 5, true),
            Answer::Failed("no time was said: \"refused\"".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A connection's time is a TCP connection's (Q-256).
    ///
    /// The cases: a UDP port on a network the prober approaches.
    ///
    /// Decided by: not asked, and why, before anything is run.
    #[test]
    fn a_latency_is_not_asked_of_a_port_that_is_no_tcp_port() {
        assert_eq!(
            on_lan().waited(("lan", "lan"), Port::udp(53), 5, true),
            Answer::Failed("not asked: udp/53 is no TCP port".to_owned())
        );
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// `time-connections` says the middle time and ends well where its connections are made,
    /// and says why and ends badly where one is not (Q-256).
    ///
    /// The cases: a port a server the test holds listens on, and port 0, to which no connection
    /// is made.
    ///
    /// Decided by: the program's exit status.
    #[test]
    fn time_connections_ends_well_where_connections_are_made_and_badly_where_not() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let asked = |port: u16| time_connections(&["127.0.0.1".to_owned(), port.to_string()]);
        assert_eq!(asked(port), ExitCode::SUCCESS);
        assert_eq!(asked(0), ExitCode::FAILURE);
        drop(listener);
    }

    #[test]
    fn a_connection_is_timed_as_the_middle_of_five_and_none_is_said() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let std::net::SocketAddr::V4(at) = listener.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        let micros = super::middle_of(at).expect("connections are made");
        assert!(micros < 1_000_000, "{micros} microseconds on the loopback");
        // Port 0, which no connection is made to: a port freed here is one
        // another test may take at once.
        let nowhere = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0);
        let why = super::middle_of(nowhere).expect_err("nothing listens");
        assert!(
            why.starts_with("no connection is made to 127.0.0.1:0: "),
            "{why}"
        );
        drop(listener);
    }

    #[test]
    fn time_connections_refuses_what_is_no_address_and_port() {
        // Partition of the arguments: too few, too many, and two that are
        // no address and port; oracle: the program's failure, before any
        // connection is made.
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        for refused in [
            words(&[]),
            words(&["127.0.0.1"]),
            words(&["127.0.0.1", "22", "33"]),
            words(&["nowhere", "22"]),
            words(&["127.0.0.1", "ssh"]),
        ] {
            assert_eq!(
                super::time_connections(&refused),
                std::process::ExitCode::FAILURE,
                "{refused:?}"
            );
        }
    }
}
