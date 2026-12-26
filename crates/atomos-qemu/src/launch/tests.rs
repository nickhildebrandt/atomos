// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine's launch that need no QEMU: its TPM's life, the
//! patience every wait is given, a program's end and what an error quotes.
//! What needs QEMU or a process standing for it is in `tests/launch.rs`.

#![cfg(test)]

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use super::{
    Emulator, Error, Life, Overdue, Patience, Spent, Waiting, Wall, descriptor, ended, said_last,
    unstarted, whole_lines,
};
use crate::machine::{
    Accelerator, BLOCK, Bus, Disk, Display, Format, Identity, Machine, Processor, Reboot, Serial,
    Sound, Start, Written, mebibytes,
};
use crate::tpm::{SWTPM_SETUP, Tpm};

/// A machine of `directory`, with `disks`.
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
        serial: Serial::Logged {
            log: directory.join("serial.log"),
        },
        monitor: directory.join("qmp.sock"),
        disks,
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: Vec::new(),
        display: Display::None,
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
    }
}

/// `disk`, `order`th in its machine's boot order.
fn booted(disk: Disk, order: u16) -> Disk {
    Disk {
        boot_order: Some(order),
        ..disk
    }
}

/// A patience of one look that waits for nothing, then spent.
struct Glance;

/// A [`Glance`] begun: whether it looked.
struct Glancing(std::cell::Cell<bool>);

impl Patience for Glance {
    fn begun(&self, _: u32) -> Box<dyn Waiting> {
        Box::new(Glancing(std::cell::Cell::new(false)))
    }
}

impl Waiting for Glancing {
    fn rest(&self) -> Result<Duration, Spent> {
        if self.0.replace(true) {
            Err(Spent(Box::new(Overdue(Duration::ZERO))))
        } else {
            Ok(Duration::ZERO)
        }
    }
}

/// Requirement: every wait of a launch bounded by the caller's measure,
/// looked at again while it lasts. Technique: state transition -- looked
/// at, not ended, then spent. Oracle: how it was spent, with the program
/// still running.
#[test]
fn a_program_s_end_is_looked_for_until_its_patience_is_spent() {
    let mut program = atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("sleep runs");
    let process = descriptor(&program).expect("its descriptor");
    let looked = ended(&process, program.id(), &Glance).expect("looked for");
    assert_eq!(
        looked.map_err(|spent| spent.to_string()),
        Err("0.0 s passed by the clock".to_owned())
    );
    assert_eq!(program.try_wait().expect("asked"), None, "still running");
    program.kill().expect("killed");
    program.wait().expect("waited for");
    let looked = ended(&process, program.id(), &Wall(Timeout::Answer.duration()));
    assert!(matches!(looked, Ok(Ok(()))), "{looked:?}");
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
/// its machine stopped twice -- finished, then dropped -- leaves the TPM
/// the next machine of the same name made alone; a kept one stays.
/// Technique: state transition -- stopped, made again by another, stopped
/// again. Oracle: the state, there or not.
#[test]
fn a_fresh_tpm_is_taken_away_once_and_the_next_machine_s_left_alone() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let emulator = |tpm: &Tpm, life| Emulator {
        process: Some(
            atomos_testkit::run::command("sleep")
                .arg("60")
                .spawn()
                .expect("sleep runs"),
        ),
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
/// harness keeps a disk with its TPM (13.2 (a)). Technique: partition of
/// the disk it starts from -- none, thrown away, kept; first in its boot
/// order, or its first where it orders none -- and of the disks after it,
/// which decide nothing. Oracle: the rule's statement.
#[test]
fn a_tpm_lives_as_long_as_the_disk_its_machine_starts_from() {
    let at = Path::new("/run/m");
    for (disks, life) in [
        (Vec::new(), Life::Fresh),
        (vec![disk("a", Written::Discarded)], Life::Fresh),
        (vec![disk("a", Written::Kept)], Life::Kept),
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
/// ended, as its sockets listen from before it starts until it ends; any
/// other failure is said as a line that could not be connected to.
#[test]
fn a_wait_that_cannot_go_on_is_said_as_the_log_or_as_what_the_watch_was_told() {
    // Partition of why a watch's wait stops: the serial log, and one of the
    // descriptors its caller gave. Oracle: the log named in the first, the
    // descriptor in the second, never the log.
    let log = Path::new("/run/serial.log");
    let unread = super::unwatched(log)(crate::serial::Unwatched::Log(std::io::Error::from(
        std::io::ErrorKind::PermissionDenied,
    )));
    assert!(
        matches!(&unread, super::Error::Unread { log: at, .. } if at == log),
        "{unread:?}"
    );
    let untold = super::unwatched(log)(crate::serial::Unwatched::Told {
        which: 2,
        source: std::io::Error::from(std::io::ErrorKind::IsADirectory),
    });
    assert!(
        matches!(
            &untold,
            super::Error::Untold(crate::serial::Unwatched::Told { which: 2, .. })
        ),
        "{untold:?}"
    );
}

#[test]
fn a_refused_line_is_a_qemu_that_ended_and_another_failure_a_line_unopened() {
    let socket = Path::new("/run/serial.sock");
    let refused = super::unconnected(
        socket,
        std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
    );
    assert!(
        matches!(&refused, super::Error::Ended { socket: at, .. } if at == socket),
        "{refused:?}"
    );
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::PermissionDenied,
    ] {
        let unopened = super::unconnected(socket, std::io::Error::from(kind));
        assert!(
            matches!(&unopened, super::Error::Unopened { socket: at, .. } if at == socket),
            "{unopened:?}"
        );
    }
}
