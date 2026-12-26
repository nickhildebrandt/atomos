// SPDX-License-Identifier: Apache-2.0

//! What the daemon says when it is run again as one of the servers and
//! clients the prober stands for (`src/main.rs`, `subcommand`) and told
//! what that one cannot take: each refuses before it touches the machine,
//! says why on its standard error, and ends in failure -- the line socat or
//! the prober leaves where a test reads it. And a claims file that cannot
//! be read is said to be nothing anybody asked.

use atomos_testkit::run::Run;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// How the daemon run with `arguments` ended: whether it worked, what it
/// printed, what it complained of.
fn ran(arguments: &[&str]) -> (bool, String, String) {
    let out = Run::new(DAEMON)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, the daemon run again by the prober: each command refuses arguments it
/// cannot take, says what it takes, and fails.
///
/// The cases: one command of each with no arguments, or ones that are no address.
///
/// Decided by: each command's own usage, as its source says it.
#[test]
fn each_command_run_without_what_it_needs_says_what_it_takes_and_fails() {
    for (arguments, said) in [
        (
            &["serve-provider"][..],
            "serve-provider: its arguments are the provider's directory and `address`, or not\n",
        ),
        (
            &["serve-page"][..],
            "serve-page: its one argument is the file of the world's pages\n",
        ),
        (&["serve-time"][..], "serve-time <address>...\n"),
        (
            &["audit-tls"][..],
            "audit-tls: <address> <port> <name> <root|-> <page|bare|nts>\n",
        ),
        (&["air"][..], "air <the list of access points>\n"),
        (
            &["time-connections"][..],
            "time-connections: <address> <port>\n",
        ),
        (
            &["listen", "nowhere", "tcp/7"][..],
            "listen <address> <tcp/port or udp/port>...\n",
        ),
        (&["ask-time", "clock.example"][..], "ask-time <address>\n"),
    ] {
        assert_eq!(
            ran(arguments),
            (false, String::new(), said.to_owned()),
            "{arguments:?}"
        );
    }
}

/// Technique: partition. Oracle: specification.
///
/// `listen` has every port before it answers on any, and says one that is no port.
///
/// The cases: a port written as no protocol writes one.
///
/// Decided by: `Port::read`'s grammar, `tcp/N` or `udp/N`.
#[test]
fn a_listener_told_what_is_no_port_says_so_and_fails() {
    assert_eq!(
        ran(&["listen", "127.0.0.1", "echo"]),
        (
            false,
            String::new(),
            "listen: \"echo\" is no port\n".to_owned()
        )
    );
}

/// Technique: boundary. Oracle: specification.
///
/// `listen` answers on each port it is told of, for as long as it has them.
///
/// The cases: no port at all.
///
/// Decided by: a listener of nothing has nothing to answer, and is done at once.
#[test]
fn a_listener_told_no_port_has_nothing_to_answer_and_ends() {
    assert_eq!(
        ran(&["listen", "127.0.0.1"]),
        (true, String::new(), String::new())
    );
}

/// Technique: partition. Oracle: observation.
///
/// `ask-time` asks the clock at an address and says why it could not.
///
/// The cases: the broadcast address, which the kernel gives a datagram socket no way to.
///
/// Decided by: connect(2) refuses it before anything is sent: EACCES without `SO_BROADCAST`
/// where a route leads there, ENETUNREACH in a network namespace with the loopback alone.
#[test]
fn a_clock_asked_where_no_way_leads_is_said_and_fails() {
    let (worked, printed, said) = ran(&["ask-time", "255.255.255.255"]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(
        said.starts_with("asking 255.255.255.255:123 for the time: a way there: ")
            && (said.ends_with("(os error 13)\n") || said.ends_with("(os error 101)\n")),
        "{said}"
    );
}

/// Technique: partition. Oracle: specification.
///
/// `serve-update` serves the zone of the provider whose terms its directory holds, and says
/// where it holds none.
///
/// The cases: a directory that is not there.
///
/// Decided by: the provider's terms file read first, before any port is had.
#[test]
fn a_zone_server_without_its_provider_s_terms_says_so_and_fails() {
    let (worked, printed, said) = ran(&["serve-update", "127.0.0.1:0", "/nonexistent/provider"]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(
        said.starts_with("serve-update: the provider's terms: ")
            && said.ends_with("(os error 2)\n"),
        "{said}"
    );
}

/// Technique: partition. Oracle: observation.
///
/// `serve-dhcp` answers on the device it is told and says where it cannot.
///
/// The cases: a device no machine has.
///
/// Decided by: the server's socket bound to its device, refused for one that is not there (or
/// for want of the privilege to have the port).
#[test]
fn a_dhcp_server_on_a_device_that_is_not_there_says_so_and_fails() {
    let (worked, printed, said) = ran(&[
        "serve-dhcp",
        "atomos-none0",
        "10.88.0.1",
        "10.88.0.2",
        "24",
        "/nonexistent/taken",
    ]);
    assert!(!worked && printed.is_empty(), "{printed}");
    assert!(said.starts_with("serve-dhcp: "), "{said}");
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, a machine with no claims file is a machine nobody asked anything about,
/// said as such, and no pass.
///
/// The cases: a claims file that is not there.
///
/// Decided by: the specification's `TESTD nothing` line.
#[test]
fn a_claims_file_that_cannot_be_read_is_said_to_be_nothing_and_fails() {
    assert_eq!(
        ran(&[]),
        (
            false,
            "TESTD nothing /usr/lib/atomos/expectations could not be read\n".to_owned(),
            String::new()
        )
    );
    assert_eq!(
        ran(&["/nonexistent/expectations"]),
        (
            false,
            "TESTD nothing /nonexistent/expectations could not be read\n".to_owned(),
            String::new()
        )
    );
}

/// Technique: partition -- a claims file whose one claim holds, and one
/// whose one claim does not, on a machine nobody runs with a line to the
/// daemon and no prober was handed anything. Oracle: specification --
/// docs/boot/testd.md's `TESTD ok` and `TESTD failed` lines and the
/// round's summary, and the daemon's exit: success only where nothing
/// failed.
///
/// The daemon answers each claim of its file, sums the round up, and ends
/// in failure where a claim failed.
#[test]
fn each_claim_of_the_file_is_answered_and_summed_and_a_failure_fails_the_daemon() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    for (holds, path, said) in [
        (true, "/", "TESTD ok tests:root/is [tests:1]"),
        (
            false,
            "/nonexistent",
            "TESTD failed tests:root/is [tests:1]",
        ),
    ] {
        let claims = scratch.path().join("expectations");
        std::fs::write(
            &claims,
            format!("tests:root/is\t3\ttests:1\tpath-is\t{path}\tdirectory\n"),
        )
        .expect("a claims file");
        let (worked, printed, complained) = ran(&[&claims.to_string_lossy()]);
        assert_eq!(worked, holds, "{printed}{complained}");
        assert!(
            printed.lines().any(|line| line.starts_with(said)),
            "{printed}"
        );
        // A summary counts as answered the claims that hold.
        let (answered, failed) = (usize::from(holds), usize::from(!holds));
        assert!(
            printed.lines().any(|line| line
                == format!(
                    "TESTD summary {answered} answered, {failed} failed, 0 elsewhere, 0 unbuilt"
                )),
            "{printed}"
        );
    }
}
