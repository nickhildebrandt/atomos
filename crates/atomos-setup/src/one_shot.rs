// SPDX-License-Identifier: Apache-2.0

//! atomos Setup started again until its disks are found (the setupinstall
//! review, finding 4): systemd-boot spends `LoaderEntryOneShot` as it
//! starts the entry the variable names, so a Setup that waits for a disk
//! udev has not recorded yet -- one cut off by a power cut, or
//! stopped by the wait's deadline -- would leave the next start to the
//! medium's default entry. Before the program waits, it names its own
//! entry there again ([`Armed::of`]); once every disk is found, it spends
//! the variable itself ([`Armed::spent`]), before anything is written.
//!
//! systemd-boot's variable is none the kernel knows, so efivarfs makes its
//! file immutable: the variable is made new -- where it is already there,
//! somebody chose the next start, and it is left to them -- kept open, and
//! spent through what made it ([`atomos_uefi_variables::Held`]).

use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::{Attributes, Held, Value, Variables};

atomos_error::error! {
    /// Why the next start was not held to Setup, or not given back.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// Setup's entry could not be made the next start.
        #[error("naming atomos Setup the next start")]
        Armed(#[source] atomos_uefi_variables::Error),
        /// Setup's entry, the next start, could not be spent.
        #[error("taking atomos Setup back as the next start")]
        Spent(#[source] atomos_uefi_variables::Error),
    }
}

/// `LoaderEntryOneShot`, made by this program and naming its own entry.
#[derive(Debug)]
pub(crate) struct Armed(Held);

impl Armed {
    /// The next start held to `entry`, the one systemd-boot started --
    /// atomos Setup's -- among the firmware's `variables`: nothing where
    /// the variable names a start already, somebody's choice, which is
    /// said.
    ///
    /// # Errors
    ///
    /// A variable that cannot be made.
    pub(crate) fn of(variables: &Variables, entry: &str) -> Result<Option<Self>, Error> {
        let value = Value::text_of(Attributes::PERSISTENT_RUNTIME, entry);
        Ok(variables
            .make(
                &Variable::LOADER_ENTRY_ONE_SHOT,
                value.attributes(),
                value.data(),
            )
            .map_err(Error::Armed)?
            .map(Self))
    }

    /// The variable spent, as systemd-boot spends it: deleted, through
    /// what made it.
    ///
    /// # Errors
    ///
    /// Where the firmware does not take it away: the machine would start
    /// Setup again.
    pub(crate) fn spent(self) -> Result<(), Error> {
        self.0.spent().map_err(Error::Spent)
    }
}

#[cfg(test)]
mod tests {
    use atomos_uefi_identifiers::Variable;
    use atomos_uefi_variables::StandIn;

    use super::Armed;

    #[test]
    fn setup_names_itself_the_next_start_and_spends_it_through_what_made_it() {
        // Requirement: the one-shot entry is spent only once the disks were
        // found (setupinstall review, finding 4). Technique: example of
        // each step on the stand-in for efivarfs, and the partition -- the
        // variable there already, a place it cannot be made. Oracle:
        // systemd-boot's encoding (four bytes of attributes, UTF-16LE
        // ended by a nought), read back by the variables' reader, and
        // efivarfs's deletion, a write of the attributes alone, through
        // the descriptor that made the variable the kernel made immutable.
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        let variables = stand_in.variables();
        let armed = Armed::of(&variables, "atomos_20261223t0900z-setup.conf")
            .expect("made")
            .expect("not there before");
        let value = std::fs::read(variables.file(&Variable::LOADER_ENTRY_ONE_SHOT)).expect("there");
        assert_eq!(value[..4], [7, 0, 0, 0]);
        assert_eq!(
            variables
                .read(&Variable::LOADER_ENTRY_ONE_SHOT)
                .expect("read")
                .and_then(|value| value.text())
                .as_deref(),
            Some("atomos_20261223t0900z-setup.conf")
        );
        assert_eq!(value[value.len() - 2..], [0, 0], "ended by a nought");
        assert!(stand_in.immutable(&Variable::LOADER_ENTRY_ONE_SHOT));
        // Somebody's choice of the next start, while it is there, is left.
        assert!(
            Armed::of(&variables, "atomos_20261223t0900z-setup.conf")
                .expect("read")
                .is_none()
        );
        armed.spent().expect("spent");
        assert_eq!(
            variables
                .read(&Variable::LOADER_ENTRY_ONE_SHOT)
                .expect("read"),
            None
        );
        let refused = Armed::of(
            &StandIn::at(directory.path().join("absent")).variables(),
            "x",
        )
        .expect_err("nowhere to make it");
        assert!(
            atomos_error::said(&refused)
                .starts_with("naming atomos Setup the next start: making the firmware's variable "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_firmware_that_refuses_the_entry_or_its_spending_is_said() {
        // Breakers of the writer: a firmware without room for the entry
        // refuses it, and one whose entry somebody took away meanwhile
        // refuses its spending, as UEFI's EFI_NOT_FOUND. Technique: fault
        // injection on the stand-in for efivarfs. Oracle: the kernel's
        // errors, ENOSPC and EIO, said under what was being done.
        let directory = tempfile::tempdir().expect("a directory");
        let stand_in = StandIn::at(directory.path());
        let variables = stand_in.variables();
        stand_in.bounded(StandIn::LARGEST, 8);
        let full = Armed::of(&variables, "atomos_20261223t0900z-setup.conf").expect_err("no room");
        assert_eq!(
            atomos_error::said(&full),
            format!(
                "naming atomos Setup the next start: making the firmware's variable {}: No space \
                 left on device (os error 28)",
                variables.file(&Variable::LOADER_ENTRY_ONE_SHOT).display()
            )
        );
        std::fs::remove_file(variables.file(&Variable::LOADER_ENTRY_ONE_SHOT)).expect("gone");
        stand_in.bounded(StandIn::LARGEST, StandIn::ROOM);
        let armed = Armed::of(&variables, "atomos_20261223t0900z-setup.conf")
            .expect("made")
            .expect("not there before");
        std::fs::remove_file(variables.file(&Variable::LOADER_ENTRY_ONE_SHOT)).expect("taken");
        let unspent = armed.spent().expect_err("not there");
        assert_eq!(
            atomos_error::said(&unspent),
            format!(
                "taking atomos Setup back as the next start: spending the firmware's variable {}: \
                 Input/output error (os error 5)",
                variables.file(&Variable::LOADER_ENTRY_ONE_SHOT).display()
            )
        );
    }
}
