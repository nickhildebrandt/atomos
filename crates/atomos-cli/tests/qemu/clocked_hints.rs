// SPDX-License-Identifier: Apache-2.0

//! A router whose names do not resolve until its clock is set, set by the
//! addresses shipped beside its time servers' names (the brief clockhints;
//! decision 0207). Requirements: where the name of a time server gives no
//! address -- the router's own resolver forwards only over DNS over TLS,
//! and judges its upstream's certificate by a clock that lies before it --
//! the time service asks the server at its hint, proving the server's
//! name over NTS exactly as for an address DNS gave, and the status record
//! says so; without a hint, nothing sets the clock.
//!
//! Technique: fault injection of the clock -- the router of the behind
//! fixture, started as a bench (no hypervisor's clock) with its real-time
//! clock dead, so that PID 1 starts it at the image's date, which lies
//! before every certificate of the world's: the world signs one
//! certificate for all its servers -- its resolvers over TLS and its time
//! servers alike -- from an hour before the run on
//! (`atomos_engine::world`), so that its resolvers' presented certificate
//! is not valid yet by the router's clock and Unbound refuses it, while
//! the time service takes a time server's certificate not valid yet while
//! the clock is unset (decision 0207, "Certificates and the clock"). No
//! option of the world's is needed for it: the machine's clock at its
//! start is the fault, and the world stays the one every test stands in.
//! Oracles: the router's own tests of the project -- the status record's
//! source lines, a name asked of its resolver -- answered by its daemon,
//! its claims of the clock, and the time service's lines on its console.
//!
//! The same world is 05-unboundcache's (item 2, coretech-r98 B-3): a
//! router started at its image's epoch whose DNS-over-TLS upstream's certificate
//! begins later -- [`started_at_its_image_s_epoch`]; the second of the
//! two to land runs its claim of that case on it.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use atomos_qemu::machine::{self, Moment};
use atomos_testkit::qemu::{
    Machine, Said, bench, booted_from, card, credential, enclosing, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::said::{each_held, the_time_service_s};
use super::{DEAD, KEYS_AGREED, STEPPED, THE_PROBER_S_CARD, the_image_s_date};
use crate::acceptance::booted::{reported, tail};
use crate::acceptance::building::{
    built_answering, enrolled_firmware, on_what_it_needs, setup_credential, signing_keys,
    started_from, wire,
};
use crate::acceptance::kept::machine_own;
use crate::acceptance::prober::{standing, the_prober_built, the_world};
use crate::acceptance::projects::BEHIND;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};

/// The files of [`BEHIND`]: the router is built and started, the desk
/// only read with the project.
const FILES: [&str; 3] = [
    "atomos.project.yaml",
    "router.atomos.yaml",
    "desk.atomos.yaml",
];

/// The router's card on its way out, as its file binds `uplink` to it.
const ITS_UPLINK: &str = "52:54:00:00:33:01";

/// The router's card on `lan`, the network it runs, on a wire of its own.
const ITS_LAN: &str = "52:54:00:00:33:02";

/// How long before the run the world's certificate begins: the router's
/// clock must start before it for its resolver to refuse its upstream.
const CERTIFIED_BEFORE_THE_RUN: Duration = atomos_engine::world::BEFORE;

/// Where the time service keeps its status record, which the project's
/// tests of the router read (`atomos_time_record::FILE`).
const STATUS: &str = "/run/atomos-time/status";

/// Two operators the shipped hints hold, one server each: the fewest
/// that set a clock (decision 0207's quorum).
const HINTED: [&str; 2] = ["ptbtime1.ptb.de", "sth1.nts.netnod.se"];

/// Two operators' servers the shipped hints do not hold, which the world
/// stands in its testing network, in this order, at the first addresses
/// after `atomos_engine::world`'s `CLOCKS_FROM` (198.19.0.1).
const UNHINTED: [(&str, &str, &str); 2] = [
    ("clock.example.net", "example.net", "198.19.0.1"),
    ("clock.example.org", "example.org", "198.19.0.2"),
];

/// The router of [`BEHIND`], its project's time servers `servers` -- the
/// entries of `time.servers`, as the project file writes them -- and its
/// tests `tests` -- entries of the project's `tests:`, on the router --
/// built in a directory of the test's workspace, and the prober in
/// another, standing as the world on its way out: the world's resolvers
/// over TLS and its time servers at their addresses, all certified from
/// an hour before the run (`atomos_engine::world`). The router started as
/// a bench -- no hypervisor's clock, so that the world's time servers
/// alone can set it -- with its real-time clock dead ([`DEAD`]): PID 1
/// starts the clock at the image's date, which lies before the world's
/// certificate, so that its resolver refuses its upstream and no name of
/// the world's resolves. What it said until its claims' summary, its
/// console in its words beside its daemon's transcript.
///
/// The world of a router at its image's epoch whose DNS-over-TLS
/// upstream's certificate begins later: this block's claims and
/// 05-unboundcache's item 2 (coretech-r98 B-3) both stand on it.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
pub(super) fn started_at_its_image_s_epoch(servers: &str, tests: &str) -> Said {
    let workspace = workspace();
    let at = workspace.directory("router");
    std::fs::create_dir_all(&at).expect("a directory for the project");
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(BEHIND);
    for file in FILES {
        std::fs::copy(fixtures.join(file), at.join(file)).expect("the fixture");
    }
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        with_tests(&with_servers(&declared, servers), tests),
    )
    .expect("the project, with its servers and tests");
    // Its clock is served over NTS from the instance's CA (Q-263), whose
    // root the build makes into the vault.
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    let router = at.join("router.atomos.yaml");
    let prober_at = workspace.directory("prober");
    std::thread::scope(|both| {
        let prober = both.spawn(|| the_prober_built(&prober_at));
        built_answering(
            &at,
            &router.display().to_string(),
            (true, None),
            &[PASSPHRASE],
        );
        prober.join().expect("the prober built");
    });
    let image = the_image_s_date(&at);
    assert!(
        image + CERTIFIED_BEFORE_THE_RUN < SystemTime::now(),
        "the image's date, {image:?}, lies within the hour before the run the world's \
         certificate begins at: the router's resolver would take its upstream"
    );
    let prober = standing(
        &prober_at,
        &the_world(&prober_at, &router, ("uplink", THE_PROBER_S_CARD)),
    );

    let (vault, own) = machine_own(&at, "router");
    let dead: Moment = DEAD.parse().expect("a moment a clock starts at");
    let started = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &on_what_it_needs(
            &at,
            machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                // A bench: the processor's flag that says a hypervisor runs
                // it off, and with it KVM's clock and the hypervisor's
                // clock (`ptp_kvm`), which a Linux guest looks for only
                // behind it.
                identity: bench(&at),
                clock: Some(dead),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![
                    card(ITS_UPLINK, None, wire(&prober_at, 0, false)),
                    card(ITS_LAN, None, wire(&at, 0, true)),
                ],
                // Beside its passphrase, the image's key the stand-in for
                // atomos Setup installs its vault with at the first start
                // (D-20261224-0120).
                credentials: vec![
                    credential("atomos.vault", &own),
                    setup_credential(&at, &vault, &own),
                ],
                // On the prober's wire: started where both directories are.
                directory: enclosing(&[&prober_at, &at]),
                ..atomos_testkit::qemu::described(&at)
            },
        ),
    );
    let said = started
        .until(&["TESTD summary"], Timeout::Scenario.duration())
        .plain();
    drop(started);
    let serving = atomos_testkit::qemu::plain(&prober.said());
    drop(prober);
    eprintln!(
        "the world's time servers on the prober's console:\n{}",
        the_time_service_s(&serving)
    );
    // Kept as evidence, never judged: what the router's resolver said of
    // its upstream, whose certificate its clock does not reach.
    eprintln!(
        "the router's resolver on its console:\n{}",
        said.lines()
            .filter(|line| line.contains("unbound"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    eprintln!(
        "the time service's lines on the router's console:\n{}",
        the_time_service_s(&said)
    );
    said
}

/// The project `declared` with its `time` block written anew: `servers`,
/// the entries of `time.servers`, in its place -- whatever the block held,
/// up to the next key of the file's top.
fn with_servers(declared: &str, servers: &str) -> String {
    let begins = declared.find("\ntime:\n").map_or_else(
        || panic!("the project writes no time block:\n{declared}"),
        |at| at + 1,
    );
    let rest = &declared[begins + "time:\n".len()..];
    let ends = rest
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|&at| {
            rest[at..]
                .chars()
                .next()
                .is_some_and(|first| first != ' ' && first != '\n')
        })
        .unwrap_or(rest.len());
    format!(
        "{}time:\n  servers:\n{servers}{}",
        &declared[..begins],
        &rest[ends..]
    )
}

/// The project `declared` with `tests`, entries of its `tests:`, first
/// among them.
fn with_tests(declared: &str, tests: &str) -> String {
    assert!(
        declared.contains("\ntests:\n"),
        "the project writes no tests:\n{declared}"
    );
    declared.replacen("\ntests:\n", &format!("\ntests:\n{tests}"), 1)
}

/// `servers` as the entries of `time.servers`: each by its name, with
/// the addresses beside it where it has any.
fn servers(servers: &[(&str, Option<&str>)]) -> String {
    servers
        .iter()
        .map(|(name, address)| match address {
            Some(address) => format!("    - name: {name}\n      addresses: [{address}]\n"),
            None => format!("    - name: {name}\n"),
        })
        .collect()
}

/// A test of the router's own, `name`, that its status record holds the
/// line part `holds`.
fn record_test(name: &str, holds: &str) -> String {
    format!("  - name: {name}\n    on: router\n    file: {STATUS}\n    contains: \"{holds}\"\n")
}

/// The claim of the router's own test `name`.
fn claim(name: &str) -> String {
    format!("tests:{name}")
}

/// The name of the router's test of what its record says of `server`.
fn recorded_name(server: &str) -> String {
    format!("recorded-{}", server.replace('.', "-"))
}

/// The first IPv4 address shipped beside `server`: where the world stands
/// it (`atomos_engine::world` places each recommended server at it), and
/// so the hint its key exchange agrees at.
fn first_hint(server: &str) -> String {
    atomos_time_interface::hints::of(server)
        .into_iter()
        .find(IpAddr::is_ipv4)
        .unwrap_or_else(|| panic!("no IPv4 address is shipped beside {server}"))
        .to_string()
}

/// That the time service said it agreed keys with `server` at `address`,
/// its hint, on the console `told`.
fn agreed_at_its_hint(told: &str, server: &str, address: &str) {
    let agreed = format!(
        "{KEYS_AGREED}{server} at {address}, an address shipped beside its name, as the name did \
         not resolve"
    );
    assert!(
        told.lines().any(|line| line.contains(&agreed)),
        "keys were not said agreed with {server} at its hint {address}:\n{told}"
    );
}

/// The clock's claims a router whose clock was set answers held.
const SET: [&str; 4] = [
    "time:kept",
    "time:synchronised",
    "time:sync_target",
    "time:synchronised_target",
];

/// Verifies: REQ-TIME-275, REQ-TIME-276, REQ-TIME-279, REQ-TIME-280. Technique: scenario. Oracle: observation.
#[test]
fn a_router_whose_names_do_not_resolve_sets_its_clock_at_the_hints_shipped_beside_them() {
    // The brief clockhints, end to end: the router's resolver refuses its
    // upstream, whose certificate begins after the router's clock, so no
    // name of its time servers resolves; the time service asks each at the
    // address shipped beside its name (atomos_time_interface::hints), the
    // name proven over NTS as ever, and two operators set the clock. The
    // console says the keys agreed there and why the name did not serve.
    // The record's reason is not asked here: once the clock is set, the
    // resolver judges its upstream again, the names resolve, and the
    // service asks each by its name anew, its record saying so (the reason
    // while a hint served is held by atomos-time's own tests).
    let addresses: Vec<String> = HINTED.iter().map(|server| first_hint(server)).collect();
    let entries = servers(&HINTED.map(|server| (server, None)));
    let said = started_at_its_image_s_epoch(&entries, "");
    let told = the_time_service_s(&said);
    for (server, address) in HINTED.iter().zip(&addresses) {
        agreed_at_its_hint(&told, server, address);
    }
    assert!(told.contains(STEPPED), "the clock was not stepped:\n{told}");
    each_held(&said, &SET);
}

/// Verifies: REQ-TIME-275. Technique: fault-injection. Oracle: observation.
#[test]
fn a_router_whose_names_do_not_resolve_and_whose_servers_have_no_hint_keeps_its_clock_unset() {
    // The breaker: the same router and the same world, two operators'
    // servers the world serves at their addresses, and no address beside
    // either name -- shipped or written. The name is the one way to them,
    // and it does not resolve: the router's resolver answers no name of
    // the world's (its own test of one), the time service says each
    // server unreached, nothing steps the clock, and the claim that it is
    // synchronised fails at the end of a round that gives every claim its
    // time to settle.
    let (server, _, _) = UNHINTED[0];
    let entries = servers(&UNHINTED.map(|(server, ..)| (server, None)));
    let unresolved = "unresolved-clock-example-net";
    let mut tests = format!(
        "  - name: {unresolved}\n    on: router\n    command: [/usr/bin/getent, hosts, \
         {server}]\n    holds: false\n"
    );
    for (server, operator, _) in UNHINTED {
        tests.push_str(&record_test(
            &recorded_name(server),
            &format!("source {server} {operator} unreached - -"),
        ));
    }
    let said = started_at_its_image_s_epoch(&entries, &tests);
    let told = the_time_service_s(&said);
    assert!(
        !told.contains(STEPPED),
        "the clock was stepped with no way to a server:\n{told}"
    );
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD failed time:synchronised ")),
        "the clock was taken as synchronised:\n{}",
        tail(&said)
    );
    let held: Vec<String> = std::iter::once(claim(unresolved))
        .chain(
            UNHINTED
                .iter()
                .map(|(server, ..)| claim(&recorded_name(server))),
        )
        .collect();
    each_held(&said, &held.iter().map(String::as_str).collect::<Vec<_>>());
}

/// Verifies: REQ-TIME-275, REQ-TIME-276, REQ-TIME-279. Technique: scenario. Oracle: observation.
#[test]
fn a_router_whose_names_do_not_resolve_sets_its_clock_at_the_addresses_its_project_writes() {
    // The project's own servers, which atomos ships no hint for, with the
    // addresses the project writes beside their names (`time.servers`'
    // `addresses`): the breaker's world and servers, the addresses added
    // and nothing else, set the clock -- each asked at the address written,
    // its name proven over NTS -- and the service's file holds each
    // address beside its name (the claim `time:located/<server>`).
    let entries = servers(&UNHINTED.map(|(server, _, address)| (server, Some(address))));
    let said = started_at_its_image_s_epoch(&entries, "");
    let told = the_time_service_s(&said);
    for (server, _, address) in UNHINTED {
        agreed_at_its_hint(&told, server, address);
    }
    assert!(told.contains(STEPPED), "the clock was not stepped:\n{told}");
    each_held(&said, &SET);
    let located: Vec<String> = UNHINTED
        .iter()
        .map(|(server, ..)| format!("time:located/{server}"))
        .collect();
    each_held(
        &said,
        &located.iter().map(String::as_str).collect::<Vec<_>>(),
    );
}

#[cfg(test)]
mod tests {
    use super::{record_test, servers, with_servers, with_tests};

    /// A project as a fixture writes it: a time block of entries between
    /// two other keys.
    const PROJECT: &str = "name: behind\ntime:\n  servers:\n    - name: ptbtime1.ptb.de\n    \
                           - name: sth1.nts.netnod.se  # two operators\nthreats:\n  - feed: \
                           feodo\ntests:\n  - name: a\n    on: router\n    unit: a.service\n";

    #[test]
    fn the_time_block_is_written_anew_whatever_it_held_and_the_rest_kept() {
        let written = with_servers(
            PROJECT,
            &servers(&[("clock.example.net", Some("198.19.0.1"))]),
        );
        assert_eq!(
            written,
            "name: behind\ntime:\n  servers:\n    - name: clock.example.net\n      addresses: \
             [198.19.0.1]\nthreats:\n  - feed: feodo\ntests:\n  - name: a\n    on: router\n    \
             unit: a.service\n"
        );
        // A block of the values' form, and one last in the file.
        let flowed = with_servers(
            "name: x\ntime:\n  servers: [a.example]\n",
            &servers(&[("b.example", None)]),
        );
        assert_eq!(
            flowed,
            "name: x\ntime:\n  servers:\n    - name: b.example\n"
        );
    }

    #[test]
    fn the_router_s_tests_come_first_among_the_project_s() {
        let written = with_tests(
            PROJECT,
            &record_test("r", "source a.example example unreached - -"),
        );
        assert!(
            written.contains(
                "\ntests:\n  - name: r\n    on: router\n    file: /run/atomos-time/status\n    \
                 contains: \"source a.example example unreached - -\"\n  \
                 - name: a\n"
            ),
            "{written}"
        );
    }

    #[test]
    #[should_panic(expected = "the project writes no time block")]
    fn a_project_without_a_time_block_is_no_router_s_of_this_test() {
        with_servers("name: x\n", "");
    }
}
