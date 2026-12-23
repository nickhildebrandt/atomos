// SPDX-License-Identifier: Apache-2.0

// The machines the harness's tests hold as having said something, and the
// transcripts their daemons wrote, in a source file of their own included
// by those tests (`qemu/tests.rs`), which C-LENGTH-1 holds under its bound.

use std::path::Path;

use super::super::Machine;

/// A machine whose QEMU ended before it opened its serial line, as
/// [`Machine::start`] returns one, that said `said` first.
pub(in crate::qemu) fn ended_before_its_line(workspace: &Path, said: &str) -> Machine {
    having_said(workspace, said, super::ended_at_once())
}

/// A machine whose QEMU is `guest`, that said `said` on its console -- and
/// in its daemon's transcript each daemon's line of it, from its `TESTD `
/// A machine's reservation where no broker is named: nothing asked.
pub(in crate::qemu) fn nothing_reserved() -> atomos_qemu::reservation::Reservation {
    use atomos_qemu::reservation::{Beside, Reservation};
    Reservation::taken((0, Beside::Held), None, None).expect("nothing asked")
}

/// on: the last one, where it has not ended, a record begun.
fn having_said(workspace: &Path, said: &str, guest: std::process::Child) -> Machine {
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, said).expect("what it said");
    let transcript = workspace.join(super::super::TRANSCRIPT);
    std::fs::write(&transcript, "").expect("its transcript");
    for line in said.split_inclusive('\n') {
        let Some(at) = line.find(super::super::DAEMON) else {
            continue;
        };
        if let Some(whole) = line[at..].strip_suffix('\n') {
            transcribed(&transcript, &format!("{whole}\n"));
        } else {
            // Begun: a head that says more than has come.
            let number = records_in(&transcript) + 1;
            let begun = &line[at..];
            atomos_append::Log::open(&transcript)
                .and_then(|mut log| {
                    log.append(format!("{number} {} {begun}", begun.len() + 1).as_bytes())
                })
                .expect("begun");
        }
    }
    Machine {
        transcript: super::super::said::Written {
            file: transcript,
            from: 0,
        },
        _held: (
            atomos_qemu::directory::Directory::open(workspace).expect("its directory"),
            nothing_reserved(),
        ),
        guest,
        serial,
        own_line: workspace.join("own-line.serial.log"),
        secure_boot: (
            atomos_qemu::verdict::Verdict::Enabled,
            workspace.join("enrolled.vars.fd"),
        ),
        line: None,
        qmp: workspace.join("qmp.sock"),
        asked: None,
        picture: workspace.join("screen.ppm"),
        tpm: Some(super::ended_at_once()),
        monitors: None,
        records: crate::qemu::Records::Console,
        provoked: None,
        excused: Vec::new(),
        journal: workspace.join(crate::qemu::JOURNAL),
    }
}

/// How many whole records the transcript at `file` holds.
fn records_in(file: &Path) -> usize {
    atomos_test_answer::transcript::read(&std::fs::read(file).unwrap_or_default())
        .map_or(0, |read| read.said().lines().count())
}

/// `text` written on the transcript at `file` as its daemon writes it: a
/// record each line, numbered on from those there.
pub(in crate::qemu) fn transcribed(file: &Path, text: &str) {
    let records: String = atomos_test_answer::transcript::lines(text)
        .zip(records_in(file) + 1..)
        .map(|(line, number)| atomos_test_answer::transcript::record(number as u64, line))
        .collect();
    // Made where it is not there yet, and appended to by the one leaf.
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(file)
        .and_then(|_| atomos_append::Log::open(file))
        .and_then(|mut log| log.append(records.as_bytes()))
        .expect("transcribed");
}

/// A machine whose QEMU still runs -- a process of the test's own that
/// sleeps, stopped as the machine is dropped -- that said `said`.
pub(in crate::qemu) fn running_having_said(workspace: &Path, said: &str) -> Machine {
    let sleeping = crate::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("it runs");
    having_said(workspace, said, sleeping)
}

/// What a test failed saying, a panic's message.
pub(in crate::qemu) fn failed_saying<T: std::fmt::Debug>(test: impl FnOnce() -> T) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(test))
        .expect_err("the wait failed the test");
    payload
        .downcast_ref::<String>()
        .cloned()
        .expect("a message of words")
}
