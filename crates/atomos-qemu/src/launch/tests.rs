// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine's launch that need no QEMU: its TPM's life, the
//! patience every wait is given, a program's end, what an error quotes,
//! and a launched machine's watch and lines with a process of the test's
//! own standing for QEMU ([`Launched::adopted`]).

use std::cell::Cell;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall_process::supervision::{Clock, Streams, Waited};
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use super::{
    Commands, Emulator, Error, Held, Launched, Life, MANUFACTURING_TOOK, MOMENT, Overdue, Patience,
    Spent, Unsaid, Waiting, Wall, Watching, emulated, launch, manufactured, prepared, said_last,
    unconnected, unstarted, whole_lines,
};
use crate::machine::{
    Accelerator, BLOCK, Bus, Disk, Display, End, Format, Identity, Iommu, Machine, Port, Processor,
    Reboot, Serial, Sound, Start, TESTD_PORT, Written, mebibytes,
};
use crate::serial::{Ending, HALTED};
use crate::tpm::{SWTPM_SETUP, Tpm};

/// A machine of `directory`, with `disks`: read on its own line, which is
/// a socket QEMU listens on, and asked on the line to its daemon.
fn machine(directory: &Path, disks: Vec<Disk>) -> Machine {
    Machine {
        accelerator: Accelerator::Emulated,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: mebibytes(64),
        identity: Identity::Virtual,
        reboot: Reboot::Ends,
        start: Start::Held,
        clock: None,
        directory: directory.to_owned(),
        variables: directory.join("vars.fd"),
        tpm: None,
        serial: Serial::Socket {
            socket: directory.join("serial.sock"),
            log: directory.join("serial.log"),
            listens: true,
        },
        harness_line: None,
        serial_loop: None,
        monitor: directory.join("qmp.sock"),
        disks,
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            end: End::Socket(directory.join("asked.sock")),
        }],
        display: Display::None,
        monitors: None,
        traced: None,
        iommu: Iommu::None,
        sound: Sound::None,
        measurement: None,
    }
}

/// A disk of `file`, written as `written` says.
fn disk(file: &str, written: Written) -> Disk {
    Disk {
        file: PathBuf::from(file),
        format: Format::Qcow2,
        bus: Bus::Virtio,
        slot: None,
        serial: None,
        written,
        boot_order: None,
        block: BLOCK,
        physical: BLOCK,
    }
}

/// `disk`, `order`th in its machine's boot order.
fn booted(disk: Disk, order: u16) -> Disk {
    Disk {
        boot_order: Some(order),
        ..disk
    }
}

/// A process standing for QEMU, which runs until it is stopped.
fn sleeping() -> std::process::Child {
    atomos_testkit::run::command("sleep")
        .arg("600")
        .spawn()
        .expect("sleep runs")
}

/// A machine of `directory` launched as far as a test launches one: its
/// serial line's log made, a process of the test's own standing for QEMU.
fn adopted(directory: &Path) -> Launched {
    std::fs::write(directory.join("serial.log"), b"").expect("made");
    Launched::adopted(
        sleeping(),
        &machine(directory, Vec::new()),
        &directory.join("qemu.log"),
    )
    .expect("adopted")
}

/// `said` appended to the serial line's log in `directory`, as QEMU
/// appends what the machine says.
fn said(directory: &Path, said: &str) {
    let mut log = std::fs::OpenOptions::new()
        .write(true)
        .open(directory.join("serial.log"))
        .and_then(|mut file| {
            std::io::Seek::seek(&mut file, std::io::SeekFrom::End(0)).map(|_| file)
        })
        .expect("the log");
    log.write_all(said.as_bytes()).expect("said");
}

/// A moment of a patience under test, handed to the code under test and
/// waited out: short beside every timeout category, long beside a look.
const A_MOMENT: Duration = Duration::from_millis(200);

/// A patience of one look that waits for nothing, then spent.
struct Glance;

/// A [`Glance`] begun: whether it looked.
struct Glancing(Cell<bool>);

impl Patience for Glance {
    fn begun(&self, _: u32) -> Box<dyn Waiting> {
        Box::new(Glancing(Cell::new(false)))
    }
}

impl Waiting for Glancing {
    fn rest(&mut self) -> Result<Duration, Spent> {
        if self.0.replace(true) {
            Err(Spent(Box::new(Overdue(Duration::ZERO))))
        } else {
            Ok(Duration::ZERO)
        }
    }

    fn within(&self) -> Duration {
        Duration::ZERO
    }
}

/// Requirement: a program a launch runs to its end is waited for by the
/// one runner, held to the caller's measure, looked at again while it
/// lasts, and ended once it is spent. Technique: state transition --
/// looked at, not ended, then spent; and a program that ends within its
/// patience. Oracle: how the patience was spent, the program ended and
/// reaped by the runner, and the end of the one that ended by itself.
#[test]
fn a_program_s_end_is_waited_for_until_its_patience_is_spent() {
    let mut running = atomos_testkit::run::program("/bin/sleep")
        .arg("600")
        .start(Streams::Discarded, |_| {})
        .expect("sleep runs");
    let mut held = Held {
        waiting: Glance.begun(0),
        spent: None,
    };
    assert_eq!(
        running.wait(&mut held, None).expect("waited for"),
        Waited::Overran
    );
    assert_eq!(
        held.spent.map(|spent| spent.to_string()),
        Some("0.0 s passed by the clock".to_owned())
    );
    assert!(running.id().is_none(), "ended and reaped");
    let mut ending = atomos_testkit::run::program("/bin/true")
        .start(Streams::Discarded, |_| {})
        .expect("true runs");
    let mut held = Held {
        waiting: Wall(Timeout::Answer.duration()).begun(0),
        spent: None,
    };
    let waited = ending.wait(&mut held, None).expect("waited for");
    assert!(
        matches!(waited, Waited::Exited(exit) if exit.success()),
        "{waited:?}"
    );
    assert!(held.spent.is_none(), "not spent");
    assert_eq!(
        Clock::within(&held),
        Timeout::Answer.duration(),
        "the patience, as the runner says it"
    );
}

/// Requirement: typed errors, each naming what it is about. Technique:
/// specification check of the error made. Oracle: the program's path,
/// and the cause under it.
#[test]
fn a_program_that_cannot_be_started_is_said_by_its_path() {
    let refused = unstarted(SWTPM_SETUP)(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert!(matches!(&refused, Error::Unstarted { program, .. } if *program == SWTPM_SETUP));
    assert_eq!(
        atomos_error::said(&refused),
        format!("{SWTPM_SETUP} cannot be started: entity not found")
    );
}

/// Requirement: a fresh TPM lives no longer than its machine (§15.9), and
/// its machine stopped twice -- ended, then dropped -- leaves the TPM the
/// next machine of the same name made alone; a kept one stays.
/// Technique: state transition -- stopped, made again by another, stopped
/// again. Oracle: the state, there or not.
#[test]
fn a_fresh_tpm_is_taken_away_once_and_the_next_machine_s_left_alone() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let emulator = |tpm: &Tpm, life| Emulator {
        process: Some(sleeping()),
        tpm: tpm.clone(),
        life,
    };
    let tpm = Tpm::named(temporary.path(), "tpm").expect("a name");
    tpm.readied().expect("readied");
    let mut fresh = emulator(&tpm, Life::Fresh);
    fresh.stopped();
    assert!(!tpm.state().exists(), "taken away with its machine");
    tpm.readied().expect("the next machine's");
    drop(fresh);
    assert!(tpm.state().is_dir(), "the next machine's left alone");
    drop(emulator(&tpm, Life::Kept));
    assert!(tpm.state().is_dir(), "kept, as its disk is");
}

/// Requirement: §15.9, a machine's TPM is as fresh as its disk; the
/// harness keeps a disk with its TPM. Technique: partition of the disk it
/// starts from -- none, thrown away, kept, kept with its writes recorded;
/// first in its boot order, or its first where it orders none -- and of the
/// disks after it, which decide nothing. Oracle: the rule's statement.
#[test]
fn a_tpm_lives_as_long_as_the_disk_its_machine_starts_from() {
    let at = Path::new("/run/m");
    for (disks, life) in [
        (Vec::new(), Life::Fresh),
        (vec![disk("a", Written::Discarded)], Life::Fresh),
        (vec![disk("a", Written::Kept)], Life::Kept),
        (
            vec![disk(
                "a",
                Written::Recorded {
                    log: at.join("a.log"),
                },
            )],
            Life::Kept,
        ),
        (
            vec![disk("a", Written::Discarded), disk("b", Written::Kept)],
            Life::Fresh,
        ),
        (
            vec![disk("a", Written::Kept), disk("b", Written::Discarded)],
            Life::Kept,
        ),
        (
            vec![
                disk("a", Written::Discarded),
                booted(disk("b", Written::Kept), 0),
            ],
            Life::Kept,
        ),
        (
            vec![
                booted(disk("a", Written::Kept), 1),
                booted(disk("b", Written::Discarded), 0),
            ],
            Life::Fresh,
        ),
    ] {
        assert_eq!(Life::of(&machine(at, disks.clone())), life, "{disks:?}");
    }
}

/// Requirement: every wait of a launch bounded by the caller's measure,
/// and a wait over says by how much. Technique: boundary -- no patience at
/// all, and a patience longer than the test. Oracle: [`Waiting::rest`]'s
/// contract.
#[test]
fn a_wait_by_the_clock_has_its_rest_until_its_patience_is_spent_and_says_how_long() {
    let spent = Wall(Duration::ZERO).begun(0).rest();
    assert_eq!(
        spent.map_err(|spent| spent.to_string()),
        Err("0.0 s passed by the clock".to_owned())
    );
    let patience = Timeout::Answer.duration();
    let long = Wall(patience).begun(0).rest();
    assert!(
        long.as_ref()
            .is_ok_and(|rest| *rest > Duration::ZERO && *rest <= patience),
        "{long:?}"
    );
}

/// The lesson of the summary of 72 claims read as `TESTD summary 7`.
/// Technique: boundary of a line's end. Oracle: the module's words.
#[test]
fn a_line_still_being_written_is_not_read() {
    assert_eq!(
        whole_lines("TESTD ok a\nTESTD summary 72"),
        "TESTD ok a\n",
        "the summary is read once its line has ended"
    );
    assert_eq!(
        whole_lines("TESTD summary 72 answered, 1 failed\n"),
        "TESTD summary 72 answered, 1 failed\n"
    );
    assert_eq!(whole_lines("nothing ended yet"), "");
    assert_eq!(whole_lines(""), "");
}

/// Requirement: an error about a program quotes its last lines, and
/// nothing where it said nothing. Technique: boundary -- nothing, only
/// blank lines, more lines than are quoted. Oracle: the last [`QUOTED`]
/// lines, labelled.
///
/// [`QUOTED`]: super::QUOTED
#[test]
fn what_was_said_last_is_its_last_lines_and_nothing_when_nothing_was() {
    assert_eq!(said_last("", "it said last"), "");
    assert_eq!(said_last("\n \n", "it said last"), "");
    let many = (0..30)
        .map(|line| format!("line {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let last = said_last(&many, "it said last");
    assert!(last.starts_with("\nit said last:\n  line 15\n"), "{last}");
    assert!(last.ends_with("line 29"));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: the serial line read in whole lines, a line still
    /// being written left for the next look. Technique: property. Oracle:
    /// a prefix of what was said, ending at a line's end or empty, with no
    /// line's end after it.
    #[test]
    fn whole_lines_are_the_longest_prefix_that_ends_a_line(said in "[a-z\n\r]{0,40}") {
        let whole = whole_lines(&said);
        prop_assert!(said.starts_with(whole));
        prop_assert!(whole.is_empty() || whole.ends_with('\n'));
        prop_assert!(!said[whole.len()..].contains('\n'));
    }
}

/// Partition of how a line's connection fails: refused is a QEMU that has
/// ended, as its sockets listen from before the machine runs until QEMU
/// ends; any other failure is said as a line that could not be connected
/// to.
#[test]
fn a_refused_line_is_a_qemu_that_ended_and_another_failure_a_line_unopened() {
    let socket = Path::new("/run/serial.sock");
    let refused = unconnected(
        socket,
        std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
    );
    assert!(
        matches!(&refused, Error::Ended { socket: at, .. } if at == socket),
        "{refused:?}"
    );
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied,
    ] {
        let unopened = unconnected(socket, std::io::Error::from(kind));
        assert!(
            matches!(&unopened, Error::Unopened { socket: at, .. } if at == socket),
            "{unopened:?}"
        );
    }
}

/// Requirement: one wait for what a machine says, woken by its log's
/// growth. Technique: state transition -- looked at first with nothing
/// said, then at a write that ends the line looked for. Oracle: what the
/// look found, and the files it names.
#[test]
fn a_watch_ends_at_the_look_that_finds_what_it_looks_for() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let launched = adopted(temporary.path());
    assert_eq!(launched.serial(), temporary.path().join("serial.log"));
    assert_eq!(launched.own_line(), launched.serial());
    assert_eq!(launched.log(), temporary.path().join("qemu.log"));
    assert_eq!(launched.qemu_said(), "");
    let mut log = launched.followed().expect("followed");
    let mut looks = 0;
    let found = launched
        .watch(
            (&mut log, &mut []),
            &Wall(Timeout::Answer.duration()),
            &[],
            |log, _| {
                looks += 1;
                if looks == 1 {
                    said(temporary.path(), "login: \nup\n");
                }
                Ok::<_, Error>(if log.lines().contains("up\n") {
                    ControlFlow::Break(log.text().into_owned())
                } else {
                    ControlFlow::Continue(None)
                })
            },
        )
        .expect("watched");
    assert_eq!(found.expect("found"), "login: \nup\n");
    assert_eq!(launched.said(), "login: \nup\n");
}

/// Requirement: a watch ends at QEMU's end, at the machine's halt and at
/// its patience, each named, never past them. Technique: partition of how
/// a watch ends without what it looks for. Oracle: [`Unsaid`].
#[test]
fn a_watch_ends_at_qemu_s_end_at_the_halt_and_at_its_patience() {
    let never = |_: &crate::serial::Log, _| {
        Ok::<_, Error>(ControlFlow::<(), Option<std::time::Instant>>::Continue(
            None,
        ))
    };
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let launched = adopted(temporary.path());
    let mut log = launched.followed().expect("followed");
    let spent = launched.watch((&mut log, &mut []), &Glance, &[], never);
    assert!(
        matches!(spent, Ok(Err(Unsaid::Spent { ref machines, .. })) if machines.len() == 1),
        "{spent:?}"
    );
    said(temporary.path(), &format!("[ 9.1] {HALTED}\n"));
    let halted = launched.watch(
        (&mut log, &mut []),
        &Wall(Timeout::Answer.duration()),
        &[],
        never,
    );
    assert!(
        matches!(halted, Ok(Err(Unsaid::Halted { machine: 0 }))),
        "{halted:?}"
    );

    let other = tempfile::tempdir().expect("a directory of the test's own");
    let launched = adopted(other.path());
    let mut log = launched.followed().expect("followed");
    launched.stopped();
    let ended = launched.watch(
        (&mut log, &mut []),
        &Wall(Timeout::Answer.duration()),
        &[],
        never,
    );
    assert!(
        matches!(ended, Ok(Err(Unsaid::Ended { machine: 0, .. }))),
        "{ended:?}"
    );
    assert!(launched.ended().expect("asked").is_some(), "reaped once");
}

/// A patience of each machine's own, begun on its QEMU's process as a
/// category of a program's own processor time is: spent after one look
/// for `glancing`'s, and for any other's `others` by the clock.
struct Owned {
    glancing: u32,
    others: Duration,
}

impl Patience for Owned {
    fn begun(&self, process: u32) -> Box<dyn Waiting> {
        if process == self.glancing {
            Glance.begun(process)
        } else {
            Wall(self.others).begun(process)
        }
    }
}

/// Breaker of the ruling on pullasksrelay: of two machines watched at once,
/// one halts -- said while the watch waits -- and the watch ends at once,
/// naming it, with its last line, long before its patience; then the
/// other's QEMU ends, which ends the next watch, naming that one, the first
/// still waited for to end. Technique: state transition. Oracle:
/// [`Unsaid`] and the clock.
#[test]
fn of_two_machines_watched_the_one_that_halts_ends_the_wait_at_once_named() {
    let (first_at, second_at) = (
        tempfile::tempdir().expect("a directory of the test's own"),
        tempfile::tempdir().expect("a directory of the test's own"),
    );
    let (first, second) = (adopted(first_at.path()), adopted(second_at.path()));
    said(first_at.path(), "[ 1.0] booting\n");
    let (mut first_log, mut second_log) = (
        first.followed().expect("followed"),
        second.followed().expect("followed"),
    );
    let mut machines = [
        Watching::new(&first, &mut first_log, Vec::new()),
        Watching::new(&second, &mut second_log, Vec::new()),
    ];
    let mut looks = 0;
    let began = std::time::Instant::now();
    let halted = Launched::watch_over(
        &mut machines,
        &Wall(Timeout::Answer.duration()),
        &[],
        |_, _| {
            looks += 1;
            if looks == 1 {
                said(second_at.path(), &format!("[ 9.1] {HALTED}\n"));
            }
            Ok::<_, Error>(ControlFlow::<(), _>::Continue(None))
        },
    )
    .expect("watched");
    assert!(
        began.elapsed() < Timeout::Answer.duration(),
        "ended at once"
    );
    assert!(
        matches!(halted, Err(Unsaid::Halted { machine: 1 })),
        "{halted:?}"
    );
    first.stopped();
    let ended = Launched::watch_over(
        &mut machines,
        &Wall(Timeout::Answer.duration()),
        &[],
        |_, _| Ok::<_, Error>(ControlFlow::<(), _>::Continue(None)),
    )
    .expect("watched");
    assert!(
        matches!(ended, Err(Unsaid::Ended { machine: 0, .. })),
        "{ended:?}"
    );
}

/// Two machines watched at once with `patience` -- of the one that says its
/// word at its first look and works on, `working`, and of a silent one,
/// `silent` -- until both are heard: how the watch ended, how long it
/// took, and whether each was heard.
fn silent_beside_working(
    patience: impl Fn(u32, u32) -> Owned,
) -> (Result<(), Unsaid>, Duration, [bool; 2]) {
    let (working_at, silent_at) = (
        tempfile::tempdir().expect("a directory of the test's own"),
        tempfile::tempdir().expect("a directory of the test's own"),
    );
    let (working, silent) = (adopted(working_at.path()), adopted(silent_at.path()));
    said(silent_at.path(), "[ 1.0] booting\n");
    let (mut working_log, mut silent_log) = (
        working.followed().expect("followed"),
        silent.followed().expect("followed"),
    );
    let mut machines = [
        Watching::new(&working, &mut working_log, Vec::new()),
        Watching::new(&silent, &mut silent_log, Vec::new()),
    ];
    let patience = patience(working.pid(), silent.pid());
    let began = std::time::Instant::now();
    let mut looks = 0;
    let unsaid = Launched::watch_over(&mut machines, &patience, &[], |machines, _| {
        looks += 1;
        // The working one says its word at the first look, and works on.
        said(working_at.path(), &format!("TESTD summary {looks}\n"));
        for machine in machines.iter_mut() {
            if machine.log().text().contains("TESTD summary") {
                machine.heard();
            }
        }
        Ok::<_, Error>(if machines.iter().all(Watching::is_heard) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(None)
        })
    })
    .expect("watched");
    let took = began.elapsed();
    (
        unsaid,
        took,
        [machines[0].is_heard(), machines[1].is_heard()],
    )
}

/// Breaker of the ruling on pullasksrelay: of two machines watched at once,
/// one says its word and works on, the other is silent. The patience
/// counted is the silent one's own, never its busy neighbour's -- neither
/// the longer, which would lengthen the wait for the silent one, nor the
/// shorter, which would end it before the silent one's is spent: the watch
/// ends at the silent one's, naming it alone with its last line.
/// Technique: state transition, each machine's patience the shorter once.
/// Oracle: [`Unsaid`] and the clock.
#[test]
fn of_two_machines_watched_the_silent_one_is_named_at_its_own_patience() {
    let short = A_MOMENT;
    for (whose, (unsaid, took, heard)) in [
        (
            "the silent one's",
            silent_beside_working(|_, silent| Owned {
                glancing: silent,
                others: Timeout::Answer.duration(),
            }),
        ),
        (
            "the heard one's",
            silent_beside_working(|working, _| Owned {
                glancing: working,
                others: short,
            }),
        ),
    ] {
        assert!(
            matches!(
                &unsaid,
                Err(Unsaid::Spent { machines, .. })
                    if machines == &[(1, "[ 1.0] booting".to_owned())]
            ),
            "{whose} the shorter: {unsaid:?}"
        );
        assert_eq!(heard, [true, false], "{whose} the shorter");
        assert!(
            took < Timeout::Answer.duration(),
            "{whose} the shorter: the busy neighbour's patience lengthened the wait"
        );
        if whose == "the heard one's" {
            assert!(
                took >= short,
                "the heard neighbour's patience ended the wait for the silent one: {took:?}"
            );
        }
    }
}

/// Breaker of the ruling on pullasksrelay: of two machines watched at once,
/// one says its word, then halts and its QEMU ends; the other says its
/// word after. A machine heard is no longer waited for: its halt and its
/// end never end the wait for the other. Technique: state transition.
/// Oracle: the look the other's word is found at.
#[test]
fn a_machine_heard_that_then_ends_does_not_end_the_wait_for_another() {
    let (first_at, second_at) = (
        tempfile::tempdir().expect("a directory of the test's own"),
        tempfile::tempdir().expect("a directory of the test's own"),
    );
    let (first, second) = (adopted(first_at.path()), adopted(second_at.path()));
    let (mut first_log, mut second_log) = (
        first.followed().expect("followed"),
        second.followed().expect("followed"),
    );
    let mut machines = [
        Watching::new(&first, &mut first_log, Vec::new()),
        Watching::new(&second, &mut second_log, Vec::new()),
    ];
    let mut looks = 0;
    let found = Launched::watch_over(
        &mut machines,
        &Wall(Timeout::Answer.duration()),
        &[],
        |machines, _| {
            looks += 1;
            for machine in machines.iter_mut() {
                if machine.log().text().contains("TESTD summary") {
                    machine.heard();
                }
            }
            match looks {
                1 => said(first_at.path(), "TESTD summary\n"),
                2 => {
                    assert!(machines[0].is_heard(), "heard at its word");
                    said(first_at.path(), &format!("[ 9.1] {HALTED}\n"));
                    first.stopped();
                    said(second_at.path(), "[ 2.0] working\n");
                }
                3 => said(second_at.path(), "TESTD summary\n"),
                _ => {}
            }
            Ok::<_, Error>(if machines.iter().all(Watching::is_heard) {
                ControlFlow::Break(looks)
            } else {
                ControlFlow::Continue(None)
            })
        },
    )
    .expect("watched");
    assert_eq!(found.expect("both heard"), 4);
    assert!(first.ended().expect("asked").is_some(), "the first ended");
}

/// Requirement: a watch begun before the machines it is for have started
/// waits on what it is told alone, within its patience. Technique: state
/// transition -- a word said at the first look, then the patience spent.
/// Oracle: the look the word wakes, long before the patience, and the
/// patience spent naming no machine.
#[test]
fn a_watch_of_no_machine_is_woken_by_a_word_it_was_told_to_listen_to() {
    use std::io::Write as _;

    let word = std::fs::File::from(
        atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::NONBLOCK)
            .expect("a counter"),
    );
    let mut looks = 0;
    let began = std::time::Instant::now();
    let found = Launched::watch_over(
        &mut [],
        &Wall(Timeout::Answer.duration()),
        &[std::os::fd::AsFd::as_fd(&word)],
        |_, woken| {
            looks += 1;
            if looks == 1 {
                (&word).write_all(&1_u64.to_ne_bytes()).expect("told");
            }
            Ok::<_, Error>(if woken.is_some() {
                ControlFlow::Break(looks)
            } else {
                ControlFlow::Continue(None)
            })
        },
    )
    .expect("watched");
    assert_eq!(found.expect("woken"), 2);
    assert!(began.elapsed() < Timeout::Answer.duration());
    let spent = Launched::watch_over(&mut [], &Glance, &[], |_, _| {
        Ok::<_, Error>(ControlFlow::<(), _>::Continue(None))
    })
    .expect("watched");
    assert!(
        matches!(
            &spent,
            Err(Unsaid::Spent { machines, .. }) if machines.is_empty()
        ),
        "{spent:?}"
    );
}

/// Requirement: a patience longer than the clock reaches is no wait cut
/// short and no clock overrun: each moment of it is a day at the most.
/// Technique: boundary. Oracle: the rest it gives.
#[test]
fn a_patience_longer_than_the_clock_reaches_is_waited_a_day_at_a_time() {
    let rest = Wall(Duration::MAX)
        .begun(std::process::id())
        .rest()
        .expect("never spent");
    assert_eq!(rest, MOMENT);
}

/// Requirement: a line to the machine is one it was described with: a
/// machine described without one says so, and a line whose socket is not
/// there is said as unopened, never as a QEMU that ended. What is typed
/// and told on a line is read at its other end by `atomos test`'s tests,
/// whose files are granted their own servers. Technique: partition of a
/// machine's lines -- none, and one not listened on. Oracle: the errors.
#[test]
fn a_machine_without_a_line_or_with_one_not_there_says_so() {
    let lineless = tempfile::tempdir().expect("a directory of the test's own");
    let described = Machine {
        serial: Serial::Logged {
            log: lineless.path().join("serial.log"),
        },
        ports: Vec::new(),
        ..machine(lineless.path(), Vec::new())
    };
    let launched = Launched::adopted(sleeping(), &described, &lineless.path().join("qemu.log"))
        .expect("adopted");
    assert!(matches!(launched.type_at("x"), Err(Error::Untyped)));
    assert!(matches!(launched.typed(), Err(Error::Untyped)));
    assert!(matches!(launched.tell("ask"), Err(Error::Undaemoned)));
    assert!(matches!(launched.asked(), Err(Error::Undaemoned)));
    let unlistened = Launched::adopted(
        sleeping(),
        &machine(lineless.path(), Vec::new()),
        &lineless.path().join("qemu.log"),
    )
    .expect("adopted");
    for refused in [unlistened.tell("ask"), unlistened.type_at("x")] {
        assert!(
            matches!(refused, Err(Error::Unopened { .. })),
            "no socket there: {refused:?}"
        );
    }
    assert_eq!(
        unlistened.monitor().file_name(),
        Some(std::ffi::OsStr::new("qmp.sock"))
    );
}

/// Requirement: a line said within a bound waits for its turn on the line
/// within that bound too -- never without one behind a line said before --
/// and is said once the line before is done. Technique: state transition
/// -- the line busy with another's line throughout, then done while one
/// waits. Oracle: the refusal at the bound, by the clock, and the line its
/// daemon reads.
#[test]
fn a_line_said_within_a_bound_waits_for_its_turn_within_it() {
    use std::io::BufRead as _;

    let temporary =
        atomos_testkit::shallow::directory("qemu-line").expect("a directory of the test's own");
    let listener = std::os::unix::net::UnixListener::bind(temporary.path().join("asked.sock"))
        .expect("the line");
    let launched = adopted(temporary.path());
    let line = launched.asked.as_ref().expect("a line to its daemon");
    let busy = |busy| {
        line.writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .busy = busy;
        line.done.notify_one();
    };
    busy(true);
    let (bound, began) = (A_MOMENT, std::time::Instant::now());
    let refused = launched
        .tell_within("ask a:b", bound)
        .expect_err("its turn never came");
    assert!(began.elapsed() >= bound, "{:?}", began.elapsed());
    assert!(
        atomos_error::said(&refused)
            .contains("another line was being said on it all the time it was given"),
        "{refused:?}"
    );
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| launched.tell_within("ask c:d", Timeout::Answer.duration()));
        busy(false);
        waiting
            .join()
            .expect("the one waiting")
            .expect("said once its turn came");
    });
    let heard = std::io::BufReader::new(crate::directory::tests::accepted(&listener))
        .lines()
        .next()
        .expect("a line")
        .expect("read");
    assert_eq!(heard, "ask c:d");
}

/// Requirement: every socket of a machine this process reaches -- the line
/// it types on, the line to its daemon, QMP -- is reached at its address
/// through the machine's directory, however deep that lies (CONTRIBUTING
/// §5d rule 40), and what a machine before left at its name is taken away
/// as it is launched. Technique: partition of a machine's lines -- one QEMU
/// listens on, one it connects to, a harness's line beside its own.
/// Oracle: the addresses, by the directory's descriptor, and no file left.
#[test]
fn a_machine_is_prepared_with_each_socket_it_reaches_at_its_address_and_none_left_over() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary
        .path()
        .join("a-directory-that-lies-deeper-than-a-socket-s-address-holds".repeat(2));
    std::fs::create_dir_all(&at).expect("made");
    // What a machine before left at each socket.
    for left in ["serial.sock", "asked.sock", "qmp.sock"] {
        std::fs::write(at.join(left), b"left behind").expect("written");
    }
    let lines = prepared(&machine(&at, Vec::new())).expect("prepared");
    lines.cleared();
    assert_eq!(lines.serial, at.join("serial.log"));
    assert_eq!(lines.own_line, lines.serial);
    assert_eq!(lines.directory.path(), at);
    let fd = |address: &Path| {
        address
            .strip_prefix("/proc/self/fd")
            .expect("by the directory's descriptor")
            .to_owned()
    };
    for (line, name) in [
        (lines.typed.as_ref().expect("typed at"), "serial.sock"),
        (lines.asked.as_ref().expect("asked"), "asked.sock"),
    ] {
        assert_eq!(line.socket, at.join(name));
        assert!(
            fd(&line.address).ends_with(name),
            "{}",
            line.address.display()
        );
        assert!(!line.socket.exists(), "{name}: none left over");
    }
    assert!(fd(&lines.monitor).ends_with("qmp.sock"));
    assert!(!at.join("qmp.sock").exists());
    // A line QEMU connects to is none this process types at.
    let connecting = Machine {
        serial: Serial::Socket {
            socket: at.join("serial.sock"),
            log: at.join("serial.log"),
            listens: false,
        },
        ports: Vec::new(),
        ..machine(&at, Vec::new())
    };
    let connecting = prepared(&connecting).expect("prepared");
    assert!(connecting.typed.is_none() && connecting.asked.is_none());
    // A machine with a harness's line is read by it, its own kept beside.
    let beside = Machine {
        harness_line: Some(Serial::Logged {
            log: at.join("harness.log"),
        }),
        ..machine(&at, Vec::new())
    };
    let beside = prepared(&beside).expect("prepared");
    assert_eq!(
        (beside.serial, beside.own_line),
        (at.join("harness.log"), at.join("serial.log"))
    );
}

/// Requirement: a machine whose socket has no address is found before
/// anything is started. Technique: error guessing, a name QEMU could be
/// told which the directory's descriptor leaves no address. Oracle: the
/// error's words.
#[test]
fn a_machine_whose_socket_has_no_address_is_not_launched() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let described = Machine {
        monitor: temporary.path().join("n".repeat(100)),
        ..machine(temporary.path(), Vec::new())
    };
    let refused = prepared(&described).expect_err("no address");
    let said = atomos_error::said(&refused);
    assert!(said.contains("and a socket's address holds 107"), "{said}");
}

/// Requirement: decision 0063 and §15.9 -- every machine starts on a TPM of
/// its own, manufactured as a PC's, as fresh as its disk, and gone with it.
/// `swtpm`, which the mechanism and coverage stages require
/// (ci/host-setup.sh installs it). Technique: state transition -- what an
/// earlier start left, made anew, emulated beside another of the run's,
/// stopped. Oracle: its seeds, what `swtpm_setup` says it made, the run's
/// one authority, its socket, and nothing left of it.
#[test]
fn a_fresh_tpm_is_manufactured_anew_emulated_on_its_socket_and_gone_with_it() {
    // Shallow (§5d rule 31): the test connects to its socket by its path.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-tpm-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let patience = Wall(Timeout::Answer.duration());
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    // What a start of the same machine before left of its TPM.
    let earlier = b"an earlier start's".as_slice();
    std::fs::create_dir_all(tpm.state()).expect("made");
    std::fs::write(tpm.state().join("tpm2-00.permall"), earlier).expect("written");
    let emulator = emulated(&tpm, Life::Fresh, Commands::Unrecorded, &patience).expect("emulated");
    // Manufactured afresh: its own seeds and endorsement keys, nothing an
    // earlier start left, certified by the run's authority, and the time
    // it took after what it said.
    let seeds = std::fs::read(tpm.state().join("tpm2-00.permall")).expect("manufactured");
    assert_ne!(seeds, earlier, "nothing an earlier start left");
    let said = std::fs::read_to_string(tpm.log()).expect("what it says");
    for made in [
        "Successfully created EK certificate locally.",
        "Successfully created platform certificate locally.",
        "Successfully activated PCR banks sha256,sha384 among ",
        "Successfully authored TPM state.",
    ] {
        assert!(said.contains(made), "{made:?} in:\n{said}");
    }
    assert_eq!(
        said.lines()
            .filter(|line| line.starts_with(MANUFACTURING_TOOK))
            .count(),
        1,
        "{said}"
    );
    let authority = at.join("tpm-manufacturer/issuercert.pem");
    let certified_by = std::fs::read(&authority).expect("the run's authority");
    assert!(
        std::os::unix::net::UnixStream::connect(tpm.socket()).is_ok(),
        "swtpm takes connections"
    );
    // Another machine of the run: a TPM of its own, made by the same
    // authority.
    let files = Tpm::named(at, "files.tpm").expect("a name");
    let neighbour =
        emulated(&files, Life::Fresh, Commands::Unrecorded, &patience).expect("emulated");
    let theirs = std::fs::read(files.state().join("tpm2-00.permall")).expect("manufactured");
    assert_ne!(theirs, seeds, "one TPM's seeds are another's");
    assert_eq!(
        std::fs::read(&authority).expect("kept"),
        certified_by,
        "one authority a run"
    );
    drop(neighbour);
    let pid = emulator.process.as_ref().expect("running").id();
    drop(emulator);
    assert!(
        !tpm.state().exists() && !tpm.socket().exists(),
        "its state gone with it"
    );
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "swtpm stopped and waited for"
    );
}

/// Requirement: a TPM's manufacture is held to its caller's patience by
/// the one runner, and one past it is stopped, said with how the patience
/// was spent, and a fresh state it made taken away; a manufacture the
/// launch's own signal ends is said by that signal. Technique: boundary --
/// a patience spent at its second look, before `swtpm_setup` can have
/// ended; specification check of the error made. Oracle: the error's
/// words and its cause, and no state left.
#[test]
fn a_manufacture_past_its_patience_is_stopped_and_said() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let tpm = Tpm::named(temporary.path(), "gw.tpm").expect("a name");
    let refused = manufactured(&tpm, Life::Fresh, &Glance).expect_err("past its patience");
    assert!(
        matches!(&refused, Error::Unended { spent: Some(_), .. }),
        "{refused:?}"
    );
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with(&format!(
            "{SWTPM_SETUP} did not manufacture {} within its patience, and was stopped",
            tpm.state().display()
        )) && said.ends_with("0.0 s passed by the clock"),
        "{said}"
    );
    assert!(!tpm.state().exists(), "a state half made is kept by none");
    let interrupted = Error::Interrupted {
        program: SWTPM_SETUP,
        signal: 15,
    };
    assert_eq!(
        atomos_error::said(&interrupted),
        format!("{SWTPM_SETUP} was ended, as the launch was asked to end by signal 15")
    );
}

/// Requirement: a TPM that cannot be made is said, as its file's, before
/// anything of it runs. Technique: error guessing -- its state a file, a
/// directory where its log goes, a name whose socket has no address.
/// Oracle: the error's words, and a kept TPM's state left made.
#[test]
fn a_tpm_whose_state_log_or_socket_cannot_be_made_is_not_started() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let patience = Wall(Timeout::Answer.duration());
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    let said =
        |refused: Result<Emulator, Error>| atomos_error::said(&refused.expect_err("not started"));
    // Its state a file, which is no directory to take away.
    std::fs::write(tpm.state(), b"").expect("written");
    let refused = said(emulated(&tpm, Life::Fresh, Commands::Unrecorded, &patience));
    assert!(
        refused.starts_with(&format!("{} cannot be made", tpm.state().display())),
        "{refused}"
    );
    std::fs::remove_file(tpm.state()).expect("removed");
    // A directory where its log would be, made anew or added to.
    std::fs::create_dir(tpm.log()).expect("made");
    for life in [Life::Fresh, Life::Kept] {
        let refused = manufactured(&tpm, life, &patience).expect_err("no log");
        let refused = atomos_error::said(&refused);
        assert!(
            refused.starts_with(&format!("{} cannot be made", tpm.log().display())),
            "{refused}"
        );
    }
    std::fs::remove_dir(tpm.log()).expect("removed");
    // A name so long that even its directory's descriptor leaves its
    // socket no address: its state made and manufactured -- swtpm is told
    // names -- and its socket refused, said; a kept TPM's state stays.
    let long = Tpm::named(at, &format!("{}.tpm", "n".repeat(95))).expect("a name");
    let refused = said(emulated(&long, Life::Kept, Commands::Unrecorded, &patience));
    assert!(
        refused.starts_with(&format!("{} cannot be made", long.socket().display())),
        "{refused}"
    );
    assert!(
        refused.contains("and a socket's address holds 107"),
        "{refused}"
    );
    assert!(
        long.state().join("tpm2-00.permall").is_file(),
        "manufactured"
    );
}

/// Requirement: a look with something of its own due says by when it is to
/// look again, and the watch wakes it then, as the deadline, though the
/// machine said nothing and its patience is far from spent. Technique:
/// state transition -- a look that asks for a moment, then the look that
/// moment wakes. Oracle: what woke the second look, and the clock: no
/// sooner than the moment asked for, long before the patience.
#[test]
fn a_look_that_asks_for_a_moment_is_woken_at_it_before_its_patience() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let launched = adopted(temporary.path());
    let mut log = launched.followed().expect("followed");
    let began = std::time::Instant::now();
    let mut due = None;
    let woken = launched
        .watch(
            (&mut log, &mut []),
            &Wall(Timeout::Answer.duration()),
            &[],
            |_, woken| {
                Ok::<_, Error>(match woken {
                    None => {
                        let at = std::time::Instant::now() + A_MOMENT;
                        due = Some(at);
                        ControlFlow::Continue(Some(at))
                    }
                    Some(woken) => ControlFlow::Break(woken),
                })
            },
        )
        .expect("watched");
    assert_eq!(woken.expect("woken"), Ending::Deadline);
    let due = due.expect("a moment asked for");
    assert!(
        std::time::Instant::now() >= due,
        "woken before the moment it asked for"
    );
    assert!(
        began.elapsed() < Timeout::Answer.duration(),
        "woken at the moment, not at the patience"
    );
}

/// Requirement: what a launch needs of a machine is found before anything
/// is started, each refusal saying which -- a description QEMU cannot be
/// told, its directory, a socket's address -- and a file it starts with
/// that cannot be made is said as that file's. Technique: partition of
/// the refusals before QEMU starts, one fault each. Oracle: [`Error`]'s
/// variants, the files they name, and no log of QEMU's made.
#[test]
fn a_machine_that_cannot_be_launched_is_refused_before_anything_starts_saying_why() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let patience = Wall(Timeout::Answer.duration());
    let refused = |described: &Machine, log: &Path| {
        launch(
            described,
            std::iter::empty(),
            log,
            Commands::Unrecorded,
            &patience,
        )
        .expect_err("not launched")
    };
    let log = at.join("qemu.log");
    // A description QEMU cannot be told: an NVMe disk without a serial.
    let untold = machine(
        at,
        vec![Disk {
            bus: Bus::Nvme,
            ..disk("a", Written::Discarded)
        }],
    );
    let untold = refused(&untold, &log);
    assert!(
        matches!(
            untold,
            Error::Described(crate::machine::Error::Unnumbered { disk: 0 })
        ),
        "{untold:?}"
    );
    // A directory that is not there.
    let missing = at.join("missing");
    let undirected = refused(&machine(&missing, Vec::new()), &log);
    assert!(
        matches!(&undirected, Error::Directory { directory, .. } if *directory == missing),
        "{undirected:?}"
    );
    // A socket whose name leaves it no address.
    let unaddressed = Machine {
        monitor: at.join("n".repeat(100)),
        ..machine(at, Vec::new())
    };
    let unaddressed = refused(&unaddressed, &log);
    assert!(
        matches!(unaddressed, Error::Unaddressed(_)),
        "{unaddressed:?}"
    );
    assert!(!log.exists(), "nothing made before what it needs is found");
    // A bench's firmware table, and QEMU's own log, where no file can be
    // made.
    let table = missing.join("table.bin");
    let bench = Machine {
        identity: Identity::Bench {
            table: table.clone(),
        },
        ..machine(at, Vec::new())
    };
    let untabled = refused(&bench, &log);
    assert!(
        matches!(&untabled, Error::Unmade { file, .. } if *file == table),
        "{untabled:?}"
    );
    let unlogged = missing.join("qemu.log");
    let unlogged_refused = refused(&machine(at, Vec::new()), &unlogged);
    assert!(
        matches!(&unlogged_refused, Error::Unmade { file, .. } if *file == unlogged),
        "{unlogged_refused:?}"
    );
}

/// Requirement: a fresh TPM that could not be started is taken away, as it
/// would have been with its machine: nothing a failed start made is left
/// for the next. Technique: fault injection -- a name so long that its
/// socket has no address, found once it is manufactured. Oracle: the
/// refusal's words, and no state left.
#[test]
fn a_fresh_tpm_whose_emulator_cannot_be_started_is_taken_away() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let long = Tpm::named(temporary.path(), &format!("{}.tpm", "n".repeat(95))).expect("a name");
    let refused = emulated(
        &long,
        Life::Fresh,
        Commands::Unrecorded,
        &Wall(Timeout::Answer.duration()),
    )
    .expect_err("no socket");
    let refused = atomos_error::said(&refused);
    assert!(
        refused.starts_with(&format!("{} cannot be made", long.socket().display())),
        "{refused}"
    );
    assert!(!long.state().exists(), "taken away, as with its machine");
}

/// Requirement: a TPM that is not manufactured is said with what its
/// manufacturer said, and a state the failed manufacture made is taken
/// away, fresh or kept: no TPM half made is kept for the next start.
/// Technique: fault injection -- an authority that is none, its key and
/// its certificate not what its tool reads. Oracle: [`Error::Unmanufactured`]
/// and what `swtpm_setup` said, quoted, and no state left.
#[test]
fn a_tpm_whose_authority_is_none_is_not_manufactured_and_said() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let tpm = Tpm::named(temporary.path(), "gw.tpm").expect("a name");
    let authority = tpm.manufacturer();
    authority.readied().expect("readied");
    for file in ["signkey.pem", "issuercert.pem"] {
        std::fs::write(authority.directory().join(file), b"no key").expect("written");
    }
    for life in [Life::Fresh, Life::Kept] {
        let refused = manufactured(&tpm, life, &Wall(Timeout::Answer.duration()))
            .expect_err("not manufactured");
        assert!(
            matches!(&refused, Error::Unmanufactured { state, .. } if *state == tpm.state()),
            "{life:?}: {refused:?}"
        );
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(&format!(
                "{SWTPM_SETUP} did not manufacture {}: it ended (",
                tpm.state().display()
            )) && said.contains("\nit said:\n  "),
            "{life:?}: {said}"
        );
        assert!(!tpm.state().exists(), "{life:?}: no state half made kept");
    }
}

/// Requirement: a serial line whose log is not there cannot be followed,
/// and says which log. Technique: fault injection -- the log taken away
/// after the machine was launched. Oracle: [`Error::Unread`] and the log it
/// names.
#[test]
fn a_serial_line_whose_log_is_gone_cannot_be_followed_and_says_which() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let launched = adopted(temporary.path());
    std::fs::remove_file(launched.serial()).expect("taken away");
    let refused = launched.followed().expect_err("no log to follow");
    assert!(
        matches!(&refused, Error::Unread { log, .. } if log == launched.serial()),
        "{refused:?}"
    );
}
