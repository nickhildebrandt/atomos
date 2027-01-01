// SPDX-License-Identifier: Apache-2.0

//! A replicated volume's **home**: the one machine the volume's record
//! names, at the volume's generation (decision 0127 as amended 2026-12-30,
//! rule 9).
//!
//! The record is the cluster's, written by compare-and-swap: a new home --
//! the target of a planned move ([`crate::moves`]), or a copy started by one
//! administrator's declaration -- is written there with the generation raised
//! by one ([`Generation::next_home`]), and the machine writes the same on its
//! datasets. Only the home's datasets are writable and only its volume is
//! staged; a copy and the backup's hub pull from it alone
//! ([`crate::copies::plan`], [`crate::hub::plan`]). Nothing names a home by
//! itself after an unplanned failure: a machine's loss changes no record
//! (D-20261226-1644, D-20261227-2253).

use crate::generation::Generation;

/// The volume's home as its record names it: the machine, and the
/// generation the volume is in there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Home {
    machine: String,
    generation: Generation,
}

atomos_error::error! {
    /// Why a record names no home.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unnamed {
        /// The machine's name was empty.
        #[error("a volume's record names its home by a machine's name, never by an empty one")]
        Empty,
    }
}

impl Home {
    /// The home `machine` at `generation`, as the volume's record names it.
    ///
    /// # Errors
    ///
    /// [`Unnamed::Empty`] where the name is empty.
    pub fn read(machine: &str, generation: Generation) -> Result<Home, Unnamed> {
        if machine.is_empty() {
            return Err(Unnamed::Empty);
        }
        Ok(Home {
            machine: machine.to_owned(),
            generation,
        })
    }

    /// The machine the record names.
    #[must_use]
    pub fn machine(&self) -> &str {
        &self.machine
    }

    /// The generation the volume is in at its home.
    #[must_use]
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// Whether the record names `machine`.
    #[must_use]
    pub fn names(&self, machine: &str) -> bool {
        self.machine == machine
    }
}

#[cfg(test)]
mod tests {
    use super::{Home, Unnamed};
    use crate::generation::{Generation, read};

    /// Verifies: REQ-REPLICATION-6. Technique: partition. Oracle:
    /// specification -- a record names one machine, by a name, at a
    /// generation.
    #[test]
    fn a_record_names_its_home_by_a_machine_s_name_at_a_generation() {
        let generation = read("0.3").expect("a generation");
        let home = Home::read("b", generation).expect("a home");
        assert_eq!((home.machine(), home.generation()), ("b", generation));
        assert!(home.names("b"));
        assert!(!home.names("a"));
        assert!(!home.names(""));
        assert_eq!(Home::read("", Generation::FIRST), Err(Unnamed::Empty));
        assert_eq!(
            Unnamed::Empty.to_string(),
            "a volume's record names its home by a machine's name, never by an empty one"
        );
    }
}
