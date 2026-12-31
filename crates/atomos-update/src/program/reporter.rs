// SPDX-License-Identifier: Apache-2.0

//! The reporter's mode ([`super`], `atomos-update report`): what the machine
//! is, said on the connection it was asked over, held here beside the
//! program, which with it would be over the length a file may have
//! (CONTRIBUTING.md §5d rule 10).

use std::io::Write;

use atomos_journal::message::update;
use atomos_journal::{Priority, say};

use super::pending;
use crate::floor::Clock;
use crate::machine::Machine;

/// The report not said to the connection it was asked over.
#[derive(Debug, thiserror::Error)]
#[error("the report was not said")]
pub(super) struct Unsaid(#[source] pub(super) std::io::Error);

impl atomos_error::Sided for Unsaid {
    /// The reader's where it ended the connection before the report was
    /// said, the reporter's own where its connection failed otherwise.
    fn side(&self) -> atomos_error::Side {
        atomos_error::Side::of_stream(&self.0)
    }
}

/// `report`: what the machine is, said on `output` ([`crate::report`]) --
/// what holds it back from its updates among it, judged with the clock not
/// known: the reporter asks no time service (its `/run` shows more than
/// section 12b lets a unit of root's that asks it see), so a release past
/// its days is left to the unit that says what holds the machine back,
/// which says it once the clock is set. Where the states do not read, the
/// report all the same, without them, as that unit says why.
pub(super) fn report(machine: &Machine, output: &mut dyn Write) -> u8 {
    let read = || -> Result<crate::report::Report, Box<dyn std::error::Error + Send + Sync>> {
        let settings = machine.settings()?;
        // The report all the same where the minimum was not read -- a TPM
        // out of reach, or one whose owner another system set: `minimum
        // unread`, which the administrator is shown.
        let version = machine.version()?;
        let esp = crate::esp::Esp::at(&machine.esp());
        let boot = if esp.on_trial(&version)? {
            crate::report::Boot::OnTrial
        } else {
            crate::report::Boot::Good
        };
        let cluster = settings.cluster.as_deref();
        // The publication it took last, as its brake's ledger records it
        // (the coordinator's R10-1): none where the ledger holds none, and
        // where it does not read, as the writer's next pass begins it anew
        // -- nor where the ESP does not let it be read, which no report is
        // held back for: the writer refuses what follows none then, once
        // the ledger reads again and holds one, and is read again.
        let published = crate::ledger::read(&machine.esp())
            .ok()
            .and_then(Result::ok)
            .and_then(|ledger| crate::published::Published::last(&ledger));
        let pending = pending(machine)?;
        Ok(crate::report::Report {
            admission: crate::quorum::admission_standing(machine, cluster)?,
            rejoin: crate::quorum::rejoin_standing(machine, cluster)?,
            project: settings.project,
            machine: settings.machine,
            version,
            root_hash: machine.root_hash()?,
            boot,
            minimum: machine.floor().ok().map(crate::floor::day),
            published,
            pending,
            // What holds the machine back, or, where it is not read, that
            // it is not: the report is said all the same, as with its
            // minimum, and an unread state is never shown as none.
            held: match crate::held_back::Facts::read(machine, Clock::Unsynchronised) {
                Ok(facts) => crate::held_back::held_back(&facts)
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                Err(error) => vec![format!(
                    "what holds this machine back from its updates is not read: {}",
                    atomos_error::said(&error)
                )],
            },
        })
    };
    match read() {
        // Flushed here, its failure read: what a buffered standard output
        // holds back -- a tail after the last newline -- would otherwise be
        // written at the exit, where a failure goes unsaid.
        Ok(report) => match output
            .write_all(report.text().as_bytes())
            .and_then(|()| output.flush())
        {
            Ok(()) => 0,
            // A reader gone before the report was said is its doing; a
            // connection the reporter cannot write to its own (CONTRIBUTING
            // §6).
            Err(error) => {
                let unsaid = Unsaid(error);
                let (priority, status) = atomos_journal::per_connection::ended(&unsaid);
                crate::journal::answer_not_written(priority, atomos_error::said(&unsaid));
                status
            }
        },
        Err(error) => {
            say(
                Priority::Error,
                &update::REPORT_UNREAD,
                atomos_error::said(error.as_ref()),
            );
            1
        }
    }
}
