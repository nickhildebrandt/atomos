// SPDX-License-Identifier: Apache-2.0

//! The machine whose clock the world's time servers alone set, and the
//! world the prober serves it ([`super`]'s certificates' rule, decision
//! 0207): [`SKEWED_CONFIGURATION`] built with the servers a test names,
//! the hypervisor's clock kept from it ([`Hidden`]), started with its
//! real-time clock off, and the prober standing as the world beyond its
//! one network -- its time servers among it, which leave a server's first
//! requests unanswered where a test asks it to (REQ-TEST-885).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_config::expectations::{derive, wire as wired};
use atomos_qemu::machine::{self, Handed, Identity};
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{
    Machine, Said, bench, booted_from, card, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::{
    ITS_CARD, LEFT_UNANSWERED, Off, THE_PROBER_S_CARD, as_the_clock_starts, started_as_the_world,
    the_time_service_s,
};
use crate::acceptance::booted::tail;
use crate::acceptance::building::{
    built, enrolled_firmware, laying, signing_keys, started_from, wire,
};
use crate::acceptance::vm::{assembled, changed_in_its_project};

/// The machine whose clock the world's time servers alone set: on one
/// network the internet is behind, two operators' servers in its project.
pub(super) const SKEWED_CONFIGURATION: &str = "data/machines/skewed/skewed.atomos.yaml";

/// The servers its project names: PTB's and Netnod's, one each.
pub(super) const TWO_OPERATORS: &str = "[ptbtime1.ptb.de, sth1.nts.netnod.se]";

/// One operator's in their place: PTB's two.
pub(super) const ONE_OPERATOR: &str = "[ptbtime1.ptb.de, ptbtime4.ptb.de]";

/// How far ahead the machine's clock starts: past the end of the world's
/// clock's certificate, which `atomos_engine::world` makes for thirty days
/// from the run, so that the machine reads it as ended -- after the image's
/// date, as the run is.
pub(super) const PAST_ITS_END: Duration = Duration::from_hours(60 * 24);

/// How the hypervisor's clock is kept from the machine of
/// [`kept_by_the_world`], so that the world's time servers alone set it.
#[derive(Debug, Clone, Copy)]
pub(super) enum Hidden {
    /// A bench: the processor's flag that says a hypervisor runs it off,
    /// and with it KVM's clock and the hypervisor's clock (`ptp_kvm`),
    /// which a Linux guest looks for only behind it.
    Bench,
    /// KVM's virtual machine, its driver of the hypervisor's clock withheld
    /// by a drop-in of modprobe's the test lays ([`WITHHELD`]).
    Withheld,
}

/// The drop-in of modprobe's that withholds the hypervisor clock's driver
/// from a virtual machine, laid over its root by the test alone: its
/// load, which `modprobe@ptp_kvm.service` asks for, runs `/bin/false`
/// instead (`modprobe.d(5)`), so that the kernel never holds the clock.
pub(super) const WITHHELD: (&str, &str) = (
    "/etc/modprobe.d/99-atomos-test-ptp-kvm-withheld.conf",
    "install ptp_kvm /bin/false\n",
);

/// `(path, text)` as a file the test lays over a machine's root at boot.
pub(super) fn withheld((path, text): (&str, &str)) -> Laid {
    Laid::file(path, 0o644, text.as_bytes().to_vec()).unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// What a machine kept by the world said -- its console in its words,
/// beside its daemon's transcript -- and the time service's every entry
/// its journal holds, those below `info` among them
/// ([`super::journal::the_time_service_s_every_entry`]).
pub(super) type Kept = (Said, String);

/// [`SKEWED_CONFIGURATION`] with `servers` in its project's place, built in
/// a directory of the test's workspace and started with the hypervisor's
/// clock `hidden` and its clock `off`, the prober -- built in a directory of its own -- the network and the world
/// beyond it, which leaves the first requests to each server of
/// `unanswered` so, as many as it says: what the machine said until its
/// claims' summary -- its console in its words, beside its daemon's
/// transcript -- with the time service's every entry in its journal
/// ([`Kept`]), the moment its clock started at, and the test's readings
/// around its start.
pub(super) fn kept_by_the_world(
    servers: &str,
    off: Off,
    (hidden, unanswered): (Hidden, &[(&str, u32)]),
) -> (Kept, SystemTime, (SystemTime, SystemTime)) {
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SKEWED_CONFIGURATION, |fixture| fixture);
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    assert!(
        declared.contains(TWO_OPERATORS),
        "the fixture names {TWO_OPERATORS}"
    );
    std::fs::write(&project, declared.replacen(TWO_OPERATORS, servers, 1))
        .expect("the project, with its servers");
    signing_keys(&at.join("keys"));
    built(&at, &configuration.display().to_string(), true, None);
    let identity = match hidden {
        Hidden::Bench => bench(&at),
        Hidden::Withheld => {
            laying(&at, &configuration, &[withheld(WITHHELD)]);
            Identity::Virtual
        }
    };

    let prober_at = workspace.directory("prober");
    let prober = started_as_the_world(&prober_at, &configuration, Duration::ZERO, unanswered);

    let earliest = SystemTime::now();
    let starts_at = off.of_now();
    let skewed = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            identity,
            clock: Some(as_the_clock_starts(starts_at)),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![card(
                ITS_CARD.0,
                Some(ITS_CARD.1),
                wire(&prober_at, 0, false),
            )],
            // On the prober's wire: started where both directories are.
            directory: enclosing(&[&prober_at, &at]),
            ..described(&at)
        },
    );
    let latest = SystemTime::now();
    let said = skewed
        .until(&["TESTD summary"], Timeout::Scenario.duration())
        .plain();
    drop(skewed);
    // The world's time servers are atomos-time serve itself, its sockets
    // bound in the world's namespace -- at addresses only that namespace
    // has, which a socket of the prober's own could not bind.
    let serving = plain(&prober.said());
    drop(prober);
    let served = the_time_service_s(&serving);
    eprintln!("the world's time servers on the prober's console:\n{served}");
    for serves in ["answering NTP at ", "agreeing NTS keys at "] {
        assert!(
            served.contains(serves),
            "the world's time servers said nothing of {serves:?}:\n{}",
            tail(&serving)
        );
    }
    // The fault made as the world was told: each request left unanswered
    // said by the world's relay, as many as asked.
    let left: Vec<&str> = serving
        .lines()
        .filter(|line| line.contains(LEFT_UNANSWERED))
        .collect();
    eprintln!(
        "the requests the world left unanswered:\n{}",
        left.join("\n")
    );
    let asked: u32 = unanswered.iter().map(|(_, count)| count).sum();
    assert_eq!(
        left.len(),
        usize::try_from(asked).expect("few"),
        "{}",
        tail(&serving)
    );
    eprintln!(
        "the time service's lines on the console:\n{}",
        the_time_service_s(&said)
    );
    let every = super::journal::the_time_service_s_every_entry(&at);
    ((said, every), starts_at, (earliest, latest))
}

/// What the prober is handed for the machine of `configuration`, written
/// into `at`: the claims it asks, the machine's networks and the world it
/// expects -- its time servers among it -- the one wire, and the world's
/// names and clock signed for the run, as `atomos test` hands them; and,
/// where the world's time is `ahead` of the host's, how far, in its
/// `offset` line, the world's certificates dated by that time; and an
/// `unanswered` line for each time server of `unanswered`.
pub(super) fn handed_to_its_prober(
    at: &Path,
    configuration: &Path,
    ahead: Duration,
    unanswered: &[(&str, u32)],
) -> Vec<Handed> {
    let config = assembled(configuration);
    let mut world = wired::world(&config);
    let read = wired::world_read(&world).expect("the machine's world");
    if !ahead.is_zero() {
        let nanoseconds = ahead.as_nanos().to_string();
        world.push_str(&atomos_test_world::written(
            atomos_test_world::Kind::Offset,
            &[&nanoseconds],
        ));
    }
    for (server, count) in unanswered {
        world.push_str(&atomos_test_world::written(
            atomos_test_world::Kind::Unanswered,
            &[server, &count.to_string()],
        ));
    }
    let signed =
        atomos_engine::world::signed_naming(SystemTime::now() + ahead, &read.clocks, &[], &[])
            .expect("the world, signed");
    [
        ("claims", wired::write(&derive(&config))),
        (
            "networks",
            wired::networks(&config).expect("the networks written"),
        ),
        ("world", world),
        ("wires", format!("uplink\t{THE_PROBER_S_CARD}\tuntagged\n")),
        ("zone", signed.zone),
        ("clock", signed.clock),
    ]
    .into_iter()
    .map(|(name, text)| Handed {
        name: name.to_owned(),
        file: atomos_test_image::handed::written(at, name, &text).expect("handed"),
    })
    .collect()
}
