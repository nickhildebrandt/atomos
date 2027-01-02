// SPDX-License-Identifier: Apache-2.0

//! What the daemon says when it is run again as one of the servers and
//! clients the prober stands for (`src/program.rs`, its words read by the
//! daemon's tree, `src/command_line.rs`) and told what that one cannot
//! take: each refuses before it touches the machine, says why on its
//! standard error, and ends in failure -- the line the prober leaves where a
//! test reads it. And the daemon's own run over a claims file of one claim
//! that holds or fails, beside `tests/daemon.rs`'s file it cannot read and
//! file of no claims.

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

/// That the daemon's tree refuses the daemon run with `arguments` it cannot
/// take, saying `why` on standard error -- the program's name before it and
/// the way to the command's help after -- printing nothing, with the usage
/// status, 2.
fn refused_with_usage(arguments: &[&str], why: &str) {
    let out = Run::new(DAEMON)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(2), "{arguments:?}: {out:?}");
    assert!(out.stdout.is_empty(), "{arguments:?}: {out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "{DAEMON}: {why}\nTry '{DAEMON} {} --help' for more information.\n",
            arguments[0]
        ),
        "{arguments:?}"
    );
}

/// Technique: partition. Oracle: specification.
///
/// docs/boot/testd.md, the daemon run again by the prober: each command refuses arguments it
/// cannot take, says which, and fails.
///
/// The cases: one command of each with no arguments, or ones that are no address.
///
/// Decided by: each command's operands, as the daemon's tree names them.
#[test]
fn each_command_run_without_what_it_needs_says_what_it_takes_and_fails() {
    for (arguments, why) in [
        (&["serve-provider"][..], "missing at operand"),
        (&["serve-page"][..], "missing at operand"),
        (&["serve-time"][..], "missing address operand"),
        (&["audit-tls"][..], "missing address operand"),
        (&["air"][..], "missing list operand"),
        (&["time-connections"][..], "missing address operand"),
        (
            &["listen", "nowhere", "tcp/7"][..],
            "invalid argument 'nowhere' for 'ADDRESS': invalid IPv4 address syntax",
        ),
        (
            &["ask-time", "clock.example"][..],
            "invalid argument 'clock.example' for 'ADDRESS': invalid IPv4 address syntax",
        ),
    ] {
        refused_with_usage(arguments, why);
    }
}

/// Technique: partition. Oracle: specification.
///
/// `listen` has every port before it answers on any, and says one that is no port.
///
/// The cases: a port written as no protocol writes one.
///
/// Decided by: the grammar of a port the listener reads (`Listened`), `tcp/N`, `udp/N` or an
/// LLDP agent's `lldp/<network>`.
#[test]
fn a_listener_told_what_is_no_port_says_so_and_fails() {
    refused_with_usage(
        &["listen", "127.0.0.1", "echo"],
        "invalid argument 'echo' for 'PORT': no tcp/NUMBER, udp/NUMBER or lldp/NETWORK",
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
/// `ask-time` asks the clock at an address, and where it could not, prints how it failed and
/// says why.
///
/// The cases: the broadcast address, which the kernel gives a datagram socket no way to.
///
/// Decided by: connect(2) refuses it before anything is sent: EACCES without `SO_BROADCAST`
/// where a route leads there, ENETUNREACH in a network namespace with the loopback alone --
/// either a refusal, printed as its line (`refused: <why>`), the why said beside it.
#[test]
fn a_clock_asked_where_no_way_leads_is_said_and_fails() {
    let (worked, printed, said) = ran(&["ask-time", "255.255.255.255"]);
    let why = printed
        .trim_end()
        .strip_prefix("refused: ")
        .unwrap_or_default();
    assert!(
        !worked
            && why.starts_with("asking 255.255.255.255:123 for the time: a way there: ")
            && [13, 101]
                .iter()
                .any(|code| why.ends_with(&format!("(os error {code})"))),
        "{printed}"
    );
    assert!(said.contains(why), "{said}");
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

/// Technique: partition. Oracle: specification.
///
/// `serve-update` with its provider's terms but without the world's certificate the prober
/// writes beside them: its port had, then nothing served, and said.
///
/// The cases: terms that read, a port the system picks, no certificate in the directory.
///
/// Decided by: `provider::serve`, which reads the certificate and its key once the port is
/// had, before it takes a connection.
#[test]
fn a_zone_server_without_the_world_s_certificate_says_which_file_and_fails() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    std::fs::write(
        directory.path().join("terms"),
        "domain\toffice.example.com\ndyndns2\t/nic/update\tBasic b2ZmaWNlOnNlY3JldA==\n",
    )
    .expect("the terms");
    let at = directory.path().display().to_string();
    let (worked, printed, said) = ran(&["serve-update", "127.0.0.1:0", &at]);
    assert_eq!(
        (worked, printed, said),
        (
            false,
            String::new(),
            format!("serve-update: {at}/certificate.pem: No such file or directory (os error 2)\n")
        )
    );
}

/// Technique: partition. Oracle: observation.
///
/// `serve-dhcp` answers on the device it is told and says where it cannot.
///
/// The cases: a device no machine has.
///
/// Decided by: the server's socket on DHCP's server port bound to its device, refused for one
/// that is not there (or for want of the privilege to have the port), said as `bound` says it:
/// the port and the device, then the kernel's reason, which differs by the privilege the test
/// runs with.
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
    assert_eq!((worked, printed), (false, String::new()), "{said}");
    assert!(
        said.starts_with("serve-dhcp: port 67 on atomos-none0: "),
        "{said}"
    );
}

/// Technique: partition. Oracle: specification.
///
/// The daemon answers each claim of its file, sums the round up, and ends in failure where a
/// claim failed: docs/boot/testd.md's `TESTD ok` and `TESTD failed` lines and the round's
/// summary, and the daemon's exit, success only where nothing failed.
///
/// The cases: a claims file whose one claim holds, and one whose one claim does not, on a
/// machine nobody runs with a line to the daemon and no prober was handed anything; of level
/// two, about a file, so that the failing one is said at once and not asked again while the
/// machine settles; its id no test's step, which a round leaves to the run (decision 0277 §3).
#[test]
fn each_claim_of_the_file_is_answered_and_summed_and_a_failure_fails_the_daemon() {
    let scratch = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for (holds, path, said) in [
        (true, "/", "TESTD ok tests:the-root [tests:1]"),
        (
            false,
            "/nonexistent",
            "TESTD failed tests:the-root [tests:1]",
        ),
    ] {
        let claims = scratch.path().join("expectations");
        std::fs::write(
            &claims,
            format!("tests:the-root\t2\ttests:1\tpath-is\t{path}\tdirectory\n"),
        )
        .expect("a claims file");
        let (worked, printed, complained) = ran(&["verify", &claims.to_string_lossy()]);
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
                    "TESTD summary {answered} answered, {failed} failed, 0 elsewhere, 0 unbuilt, \
                     0 unjudged"
                )),
            "{printed}"
        );
    }
}
