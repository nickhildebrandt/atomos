// SPDX-License-Identifier: Apache-2.0

//! How long a connection takes (Q-256): the middle of a handful, timed by this
//! daemon again inside the namespace it is asked from.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};
use atomos_statistics::Sample;

use super::{PATIENCE, Prober, again, as_argument, itself};
use crate::answer::{Answer, Failing, content, output_within, value};

impl Prober {
    /// Whether the machine's clock, at its address on `on`, answers a time
    /// request sent from `network` -- this daemon asking it, in the
    /// network's namespace -- and whether it should. Where the asking says
    /// how it got no answer it takes ([`Failing`]), the claim fails so: no
    /// answer where the request went unanswered, a refusal where it was
    /// turned away.
    pub(super) fn timed(&self, network: &str, on: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let program = match itself().and_then(|path| as_argument(&path)) {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let argv = again(
            &from.namespace,
            &program,
            ("ask-time", &[&address.to_string()]),
        );
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let clock = format!("the clock at {address}");
        let ran = output_within(&argv, PATIENCE).map_err(Answer::from);
        let ran = ran
            .as_ref()
            .map(|ran| (ran.worked, ran.printed.as_str(), ran.said.as_str()))
            .map_err(Clone::clone);
        time_answered(should, ran, &clock, network)
    }

    /// Whether the machine's clock, at its own address on `network`, serves
    /// a client there over NTS as a client takes it, asked by this daemon in
    /// the network's namespace (`ask-nts`, [`crate::nts`]) for `name`, its
    /// keys agreed on `port`, trusting the roots `roots` writes out: its key
    /// exchange's certificate verified for the name, its answer
    /// authenticated, and that answer judged against the prober's own
    /// clock, which is the true one within [`super::clock::KEPT_WITHIN`]
    /// ([`crate::nts::judged`]) -- or failed as the asking says it got none
    /// ([`Failing`]). The asking is run by `run`, which says what it printed
    /// or why it failed.
    pub(super) fn served_over_nts(
        &self,
        (network, name, port): (&str, &str, u16),
        roots: &dyn Fn() -> Result<String, String>,
        run: &dyn Fn(&[&str]) -> Result<String, String>,
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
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
        let port = port.to_string();
        let argv = again(
            &from.namespace,
            &program,
            ("ask-nts", &[&address.to_string(), name, &port, &roots]),
        );
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let asked = format!("the clock of {name} at {address} from {network}");
        let printed = match run(&argv) {
            Ok(printed) => printed,
            Err(why) => return Answer::Failed(format!("{asked}: {why}")),
        };
        let line = printed.trim();
        match (crate::nts::Heard::read(line), Failing::read(line)) {
            (Some(heard), _) => crate::nts::judged(
                &heard,
                i64::try_from(super::clock::KEPT_WITHIN.as_nanos()).unwrap_or(i64::MAX),
                &asked,
            ),
            (None, Some(failing)) => failing.after(&asked).answer(),
            (None, None) => Answer::Failed(format!("{asked} said {line:?}")),
        }
    }

    /// Whether a connection to `port` at the machine's address on `on`,
    /// made from `network`, is made `within` milliseconds -- the middle of
    /// five -- and whether it should be (Q-256): timed as this daemon again
    /// inside the namespace. One that is not made at all is neither, and
    /// fails as it was not made ([`Failing`]): no answer where it was
    /// waited out, a refusal where it was turned away.
    pub(super) fn waited(
        &self,
        (network, on): (&str, &str),
        port: Port,
        within: u64,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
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
        let argv = again(
            &from.namespace,
            &program,
            ("time-connections", &[&address.to_string(), &number]),
        );
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => return Failing::of_program(&ran.printed, &ran.said),
            Err(why) => return why.into(),
        };
        connections_answered(&ran.said, (port, address, network), within, should)
    }
}

/// The answer to whether `clock` answers a time request from `network` as
/// it `should`, by what `ask-time` did: whether it `worked`, what it
/// `printed` -- the raw answer it was given, a value -- and all it `said`;
/// or why it could not be run, which fails either way. Where it held and
/// was answered, its raw answer is what the clock answered; where it held
/// by being refused, what `ask-time` said of it, by its digest.
fn time_answered(
    should: bool,
    ran: Result<(bool, &str, &str), Answer>,
    clock: &str,
    network: &str,
) -> Answer {
    let (worked, printed, said) = match ran {
        Ok(ran) => ran,
        Err(unanswered) => return unanswered,
    };
    match (should, worked) {
        (true, true) => Answer::Ok(value(printed.trim())),
        (false, false) => Answer::Ok(content(said)),
        (true, false) => Failing::of_program(printed, said),
        (false, true) => Answer::Failed(format!("{clock} answers a time request from {network}")),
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
/// bound of a test's is. The prober may not depend on the build's crates
/// (CONTRIBUTING §5), so it is data of its own, `data/connected-within-ms`,
/// compiled in; atomos-config refuses a `within` of that or more, and its
/// schema test of `within` holds the two to the same number (§5d rule 7).
const CONNECTED_WITHIN: Duration = Duration::from_millis(
    match u64::from_str_radix(
        include_str!("../../data/connected-within-ms").trim_ascii(),
        10,
    ) {
        Ok(number) => number,
        Err(_) => panic!("data/connected-within-ms holds no number"),
    },
);

/// `time-connections ADDRESS PORT`: how long a TCP connection to `at`
/// takes, in microseconds, the middle of [`TIMED`] -- said on a line of its
/// own -- or, where one is not made, how and why ([`Failing::written`]).
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn time_connections(at: std::net::SocketAddrV4) -> std::process::ExitCode {
    match middle_of(at) {
        Ok(micros) => {
            println!("{micros}");
            std::process::ExitCode::SUCCESS
        }
        Err(failing) => {
            println!("{}", failing.written());
            std::process::ExitCode::FAILURE
        }
    }
}

/// The middle of [`TIMED`] connections to `at`, in microseconds -- each
/// closed before the next -- or how and why one was not made: no answer
/// where it was not made within [`CONNECTED_WITHIN`], a refusal where it
/// was turned away. Their median by the one definition
/// (`atomos_statistics::Sample::median`, decision 0343), which of an odd
/// count is the middle one.
fn middle_of(at: std::net::SocketAddrV4) -> Result<u128, Failing> {
    let mut times: Vec<i64> = Vec::with_capacity(TIMED);
    for _ in 0..TIMED {
        let started = std::time::Instant::now();
        let connected = std::net::TcpStream::connect_timeout(&at.into(), CONNECTED_WITHIN)
            .map_err(|error| {
                Failing::of(
                    Some(error.kind()),
                    format!(
                        "no connection is made to {at}: {}",
                        atomos_error::said(&error)
                    ),
                )
            })?;
        // A connection past i64's microseconds, 292,000 years, is held as
        // their most.
        times.push(i64::try_from(started.elapsed().as_micros()).unwrap_or(i64::MAX));
        drop(connected);
    }
    let sample = Sample::of_integers(&times).map_err(|refused| atomos_error::said(&refused))?;
    Ok(u128::from(sample.median_rounded().unsigned_abs()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::Ipv4Addr;
    use std::process::ExitCode;

    use atomos_port::Port;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Prober, Side, Stand};
    use super::{connections_answered, time_connections};
    use crate::answer::{Answer, Outcome};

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

    #[test]
    fn a_time_request_answered_keeps_what_the_clock_answered_as_its_raw_answer() {
        // Technique: decision table of whether it should be answered and
        // whether it was. Oracle: docs/boot/testd.md (`ntp-answers` from a
        // network, "What it says"): a held answer carries its raw answer --
        // what `ask-time` printed of the clock's, a value; a refusal that
        // held, what was said of it by its digest -- and a failure its
        // reason; one that could not be run, why, either way.
        let clock = "the clock at 192.0.2.1";
        let printed = "LI 0 stratum 3 mode 4, 48 bytes\n";
        let refused = "no answer from 192.0.2.1:123 within 2 seconds\n";
        let at = |should, ran| super::time_answered(should, ran, clock, "lan");
        assert_eq!(
            at(true, Ok((true, printed, printed))),
            Answer::Ok(crate::answer::value("LI 0 stratum 3 mode 4, 48 bytes"))
        );
        assert_eq!(
            at(false, Ok((false, "", refused))),
            Answer::Ok(crate::answer::content(refused))
        );
        assert_eq!(
            at(true, Ok((false, "", refused))),
            Answer::Failed("no answer from 192.0.2.1:123 within 2 seconds".to_owned())
        );
        assert_eq!(
            at(false, Ok((true, printed, printed))),
            Answer::Failed("the clock at 192.0.2.1 answers a time request from lan".to_owned())
        );
        for should in [true, false] {
            assert_eq!(
                at(
                    should,
                    Err(Answer::Failed(
                        "ip could not be run: No such file or directory".to_owned()
                    ))
                ),
                Answer::Failed("ip could not be run: No such file or directory".to_owned())
            );
        }
        // And what `ask-time` prints of an answer is the value the daemon
        // drew from it, read back whole.
        let drawn = crate::answer::value("LI 3 stratum 0 mode 4, 48 bytes");
        let written = format!("{}\n", drawn.written());
        assert_eq!(at(true, Ok((true, &written, ""))), Answer::Ok(drawn));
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
        let line = ran.borrow().first().cloned().unwrap_or_default();
        let words: Vec<&str> = line.split(' ').collect();
        assert_eq!(
            crate::program::tests::reached(&words, &program.to_string()),
            ["ask-nts"]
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
        // An asking that met no answer, or was turned away, says so: each
        // its own outcome (M3.226).
        assert_eq!(
            asked(&printing(
                "silent: the time request to 192.0.2.1:123: no answer: timed out\n"
            )),
            Answer::Silent(
                "the clock of gw.home.arpa at 192.0.2.1 from lan: the time request to \
                 192.0.2.1:123: no answer: timed out"
                    .to_owned()
            )
        );
        assert_eq!(
            asked(&printing(
                "refused: no connection to 192.0.2.1:4460: Connection refused (os error 111)\n"
            )),
            Answer::Refused(
                "the clock of gw.home.arpa at 192.0.2.1 from lan: no connection to \
                 192.0.2.1:4460: Connection refused (os error 111)"
                    .to_owned()
            )
        );
        // No roots to trust, and no wire on the network: not asked.
        assert_eq!(
            prober.served_over_nts(
                ("lan", "gw.home.arpa", 4460),
                &|| Err("no root".to_owned()),
                &printing("")
            ),
            Answer::Unasked("not asked: no root".to_owned())
        );
        assert_eq!(
            prober.served_over_nts(("wan", "gw.home.arpa", 4460), &roots, &printing("")),
            Answer::Unasked("not asked: no wire is on wan".to_owned())
        );
        assert_eq!(ran.borrow().len(), 5);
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
            Answer::Unasked("not asked: udp/53 is no TCP port".to_owned())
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
        let asked =
            |port: u16| time_connections(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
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
        let failing = super::middle_of(nowhere).expect_err("nothing listens");
        assert!(
            failing
                .why
                .starts_with("no connection is made to 127.0.0.1:0: "),
            "{failing:?}"
        );
        // A port bound and never listening, turned away by the kernel's
        // reset: a refusal, as a latency's claim says it.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let refused = super::middle_of(refusing).expect_err("nothing listens");
        assert_eq!(refused.outcome, Outcome::Refused, "{refused:?}");
        drop(listener);
    }

    /// Verifies: REQ-ARG-17. Technique: partition (each clock and
    /// connection asked from a network's namespace). Oracle: specification
    /// (the daemon's tree reads each as the command meant).
    #[test]
    fn each_asking_is_started_as_the_daemon_s_tree_reads_it() {
        for (command, words) in [
            ("ask-time", &["192.0.2.1"][..]),
            ("time-connections", &["192.0.2.1", "22"]),
            (
                "ask-nts",
                &["192.0.2.1", "gw.home.arpa", "4460", "/run/r.pem"],
            ),
        ] {
            let argv = crate::probe::again("probe0", "/testd", (command, words));
            assert_eq!(crate::program::tests::reached(&argv, "/testd"), [command]);
        }
    }
}
