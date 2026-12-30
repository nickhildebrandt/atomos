// SPDX-License-Identifier: Apache-2.0

//! Where a machine a unit's failure stops says why (decision 0269 point 3,
//! as amended 2026-12-28): a unit whose failure halts the machine
//! (`FailureAction=halt`) says its reason on the console, and a machine
//! whose kernel line keeps the consoles off the screen for a desktop's
//! session puts them back on it first -- the unit starts
//! `atomos-consoles-halted.service` as it fails (`OnFailure=`), which systemd
//! queues before it carries out the halt.
//!
//! What each such unit does is one word of the configuration's, carried by
//! every step that lays one ([`Halted::carried`]) and read back by its run
//! ([`Halted::declared`]), as [`super::Failed`] is: a unit from the cache is
//! the unit the configuration asks for. Every such unit is written by the
//! unit builder, which refuses one that does not say it
//! ([`super::Service::halted`]), or by the one drop-in that lays a halt over
//! a package's unit, decision 0065's barrier
//! ([`super::hold_the_pcr_barrier`]), which reads it from its step.

use atomos_config::schema::Config;
use atomos_config::schema::desktop::CONSOLES_HALTED_UNIT;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Step;

use super::ID;

/// Where the reason of a machine a unit's failure halted is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halted {
    /// On its consoles, which are on its screen already: a machine no
    /// session draws on the screen of.
    OnItsConsoles,
    /// On its consoles, put back on its screen as the unit fails, before
    /// the machine stops: a machine whose kernel line keeps them off the
    /// screen for a desktop's session (decision 0269,
    /// `atomos_config::expectations::SCREEN_COMMAND_LINE`).
    ConsolesPutBack,
}

/// The input of a step that lays a unit whose failure halts the machine,
/// [`Halted`] as a word.
const HALTED: &str = "where a halt says why";

impl Halted {
    /// Where a halt says why on a machine of `config`: on the consoles put
    /// back on the screen where a desktop's session keeps them off it.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        if config.has_a_desktop() {
            Self::ConsolesPutBack
        } else {
            Self::OnItsConsoles
        }
    }

    /// `step`, carrying where a halt says why on a machine of `config`.
    #[must_use]
    pub fn carried(step: Step, config: &Config) -> Step {
        Self::of(config).carry(step)
    }

    /// `step`, carrying this: what [`Self::carried`] gives a step once the
    /// configuration has said which.
    #[must_use]
    pub fn carry(self, step: Step) -> Step {
        step.with(HALTED, self.word())
    }

    /// What `step` carries.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a step that carries none, or a word the
    /// planner does not write.
    pub fn declared(step: &Step) -> Result<Self, Error> {
        match step.inputs.get(HALTED).map(String::as_str) {
            Some("on its consoles") => Ok(Self::OnItsConsoles),
            Some("on the consoles put back on the screen") => Ok(Self::ConsolesPutBack),
            other => Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step that lays a unit whose failure halts the machine carries {other:?} \
                     for where the halt says why, which the planner does not write \
                     (`systemd::Halted::carried`)"
                ),
            }),
        }
    }

    /// The units a unit whose failure halts the machine starts as it fails
    /// (`OnFailure=`): the one that puts the consoles back on the screen,
    /// or none.
    #[must_use]
    pub fn started(self) -> &'static [&'static str] {
        match self {
            Self::OnItsConsoles => &[],
            Self::ConsolesPutBack => &[CONSOLES_HALTED_UNIT],
        }
    }

    /// The word a step carries it as.
    fn word(self) -> &'static str {
        match self {
            Self::OnItsConsoles => "on its consoles",
            Self::ConsolesPutBack => "on the consoles put back on the screen",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Halted;

    /// Verifies: decision 0269 point 3 (as amended 2026-12-28). Technique:
    /// round trip, each value carried by a step and read back, and a step
    /// that carries none or another word. Oracle: the value carried, and a
    /// refusal that names what the step carries.
    #[test]
    fn a_step_carries_where_a_halt_says_why_and_its_run_reads_it_back() {
        for halted in [Halted::OnItsConsoles, Halted::ConsolesPutBack] {
            let step = halted.carry(atomos_modulekit::step::Step::new(
                super::ID,
                "lay a unit",
                crate::limits::WRITES,
            ));
            assert_eq!(Halted::declared(&step).expect("read back"), halted);
        }
        let bare =
            atomos_modulekit::step::Step::new(super::ID, "lay a unit", crate::limits::WRITES);
        let refused = Halted::declared(&bare).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("carries None"), "{said}");
        let other = bare.with(super::HALTED, "on the floor");
        let refused = Halted::declared(&other).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("\"on the floor\""), "{said}");
    }

    /// Verifies: decision 0269 point 3 (as amended 2026-12-28). Technique:
    /// partition, a machine with a desktop's session and one without.
    /// Oracle: the consoles' unit started where the desktop keeps the
    /// consoles off the screen, and nothing where they are on it.
    #[test]
    fn only_a_machine_whose_session_keeps_the_consoles_off_the_screen_puts_them_back() {
        assert_eq!(
            Halted::ConsolesPutBack.started(),
            [atomos_config::schema::desktop::CONSOLES_HALTED_UNIT]
        );
        assert_eq!(Halted::OnItsConsoles.started(), [] as [&str; 0]);
    }
}
