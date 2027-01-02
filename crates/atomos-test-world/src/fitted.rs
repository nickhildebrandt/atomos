// SPDX-License-Identifier: Apache-2.0

//! The units a test's fittings lay at rest, and the words of the daemon's
//! programs they run, written once for the fitting that lays them
//! (`atomos-test-image`) and the daemon that runs and asks for them
//! (`atomos-testd`): decision 0414, points 2 and 4; roadmap M3.387.
//!
//! Every name begins [`crate::answer::FITTED_UNIT`], so that the daemon
//! starts and stops them on its line, and nothing else.

use std::time::Duration;

/// The journal's namespace of a file size of `mebibytes` MiB, which the
/// fitting of the journal's sizes gives journald's own instance of it
/// (`systemd-journald@.service`, journald.conf(5)): a unit name's instance
/// and a directory's suffix alike, of letters, digits and `-`.
#[must_use]
pub fn namespace(mebibytes: u32) -> String {
    format!("atomos-test-{mebibytes}mib")
}

/// The flood of a namespace's journal: a template, its instance the
/// namespace ([`namespace`]), whose unit logs there (`LogNamespace=%i`)
/// and runs [`FLOOD_VERB`].
pub const FLOOD: &str = "atomos-test-flood@.service";

/// The flood's unit of the namespace `namespace`.
#[must_use]
pub fn flood_of(namespace: &str) -> String {
    FLOOD.replacen("@.", &format!("@{namespace}."), 1)
}

/// The daemon's word that floods its standard output, and so the journal
/// its unit logs to, with as many lines as it is told.
pub const FLOOD_VERB: &str = "flood-journal";

/// The measurement of what each namespace's file size costs a reader: a
/// unit of the machine's own, which runs [`MEASURE_VERB`] over every
/// namespace the fitting lays, and says what it measured on the console.
pub const MEASURE: &str = "atomos-test-journals-measured.service";

/// The daemon's word that floods each namespace by its flood's unit, one
/// after another, and reads each whole by turns.
pub const MEASURE_VERB: &str = "measure-journals";

/// How long a flood's unit runs at the most: its `TimeoutStartSec=`, a
/// oneshot's run being its start.
pub const FLOOD_MOST: Duration = Duration::from_mins(40);

/// How long the measurement waits for a flood's unit to start and end:
/// [`FLOOD_MOST`], and a minute for its manager.
pub const FLOODING: Duration = FLOOD_MOST.saturating_add(Duration::from_mins(1));

/// How long the measurement gives one whole read of a namespace.
pub const READING: Duration = Duration::from_mins(20);

/// How long a measurement of `sizes` file sizes, each read `rounds` times,
/// may take at the most: each flood [`FLOODING`], and each read
/// [`READING`] -- so that the one who waits for its end does not give up
/// while it still measures.
#[must_use]
pub const fn measured_within(sizes: u32, rounds: u32) -> Duration {
    FLOODING
        .saturating_mul(sizes)
        .saturating_add(READING.saturating_mul(sizes.saturating_mul(rounds)))
}

/// What begins each line the measurement says.
pub const MEASURED: &str = "MEASURED reader ";

/// The line the measurement ends with, once it said everything.
pub const MEASURED_DONE: &str = "MEASURED reader done";

/// The measurement's line where it could not go on, why after it.
pub const MEASURED_FAILED: &str = "MEASURED reader failed";

/// A person's ballast, as the daemon's line names it: the socket unit of
/// her own service manager, which its test lays at rest
/// (`atomos-test-image`'s `Fitting::Laid`), that listens on her runtime
/// directory's [`line_of`] and starts an instance of [`BALLAST_SERVICE`]
/// for each connection -- the load a breaker of a memory budget lays in the
/// person's slice. The
/// daemon connects as root and says how many MiB; her manager starts the
/// ballast by itself, which takes them from root alone, says it holds
/// them ([`HOLDS`]) and ends once the daemon ends the line's input. The
/// daemon takes on no one's identity and asks no manager of hers
/// (decision 0414, points 2 and 4; CONTRIBUTING §7).
pub const BALLAST: &str = "atomos-test-ballast.socket";

/// The ballast's service, a template whose instance her manager names after
/// the connection it accepted (systemd.socket(5), `Accept=yes`).
pub const BALLAST_SERVICE: &str = "atomos-test-ballast@.service";

/// The instances of [`BALLAST_SERVICE`], as a pattern `systemctl` takes.
pub const BALLASTS: &str = "atomos-test-ballast@*.service";

/// The socket of `unit`, a person's load on the daemon's line, in her
/// runtime directory (`%t` of her manager, `/run/user/<uid>`): the unit's
/// name with `.line` for `.socket`.
#[must_use]
pub fn line_of(unit: &str) -> String {
    let name = unit.strip_suffix(".socket").unwrap_or(unit);
    format!("{name}.line")
}

/// What a load says on its line once it holds what it was asked: the
/// ballast's `atomos-testd holds <n> chunks of <n> MiB`, after which it is
/// started.
pub const HOLDS: &str = "atomos-testd holds ";

/// The daemon's word that stands in the compositor's place in the session's
/// own unit, as a compositor taken over would, the way after it
/// ([`TakenOver`]).
pub const TAKEN_OVER_VERB: &str = "stand-in-compositor";

/// The way a compositor taken over tries to let the console go to a
/// person's process while it holds it (decision 0293, rule 2; the block
/// consolekept's measurements): each of the two its stand-in takes, one a
/// boot, as the fitting of a compositor taken over lays it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakenOver {
    /// logind given control of the session, which makes the console the
    /// person's file; the console opened without `O_NOCTTY`; its standard
    /// input read for a terminal to give up and to switch from.
    GiveUp,
    /// The session's PAM process ended, which keeps a descriptor of the
    /// console; logind's control taken and released, which closes logind's
    /// descriptor of it; and control taken again.
    Release,
}

impl TakenOver {
    /// Every way.
    pub const ALL: [Self; 2] = [Self::GiveUp, Self::Release];

    /// Its word, after [`TAKEN_OVER_VERB`], and in each line the stand-in
    /// says ([`TakenOver::mark`]).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::GiveUp => "give-up",
            Self::Release => "release",
        }
    }

    /// The way `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|way| way.word() == word)
    }

    /// What begins each line the stand-in says this way, after which its
    /// step: `stand-in <way>: `.
    #[must_use]
    pub fn mark(self) -> String {
        format!("stand-in {}: ", self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::{FLOOD_MOST, FLOODING, READING, measured_within};

    /// Verifies: decision 0414, point 2. Technique: example-based, and a
    /// round more. Oracle: arithmetic over the durations the fitting and
    /// the daemon are given.
    /// The harness outwaits the measurement it started: its bound grows
    /// with every size and every round asked, each flood its unit's most
    /// and a minute, each read its own.
    #[test]
    fn a_measurement_s_bound_holds_every_flood_and_every_read() {
        assert!(
            FLOODING > FLOOD_MOST,
            "the manager's minute past the flood's most"
        );
        assert_eq!(measured_within(2, 5), FLOODING * 2 + READING * 10);
        assert_eq!(measured_within(2, 6), measured_within(2, 5) + READING * 2);
        assert_eq!(
            measured_within(3, 5),
            measured_within(2, 5) + FLOODING + READING * 5
        );
    }

    /// Verifies: decision 0414, point 2. Technique: example-based. Oracle:
    /// systemd.unit(5), a template's instance between `@` and the suffix;
    /// journald.conf(5), a namespace's name of letters, digits and `-`.
    /// The names a fitting lays its units under, and the daemon asks for
    /// them by, are one.
    #[test]
    fn a_namespace_s_flood_is_the_template_s_instance_of_it() {
        let namespace = super::namespace(8);
        assert_eq!(namespace, "atomos-test-8mib");
        assert_eq!(
            super::flood_of(&namespace),
            "atomos-test-flood@atomos-test-8mib.service"
        );
        assert_eq!(super::line_of(super::BALLAST), "atomos-test-ballast.line");
        assert_eq!(
            super::BALLASTS.replace('*', "0-412-0"),
            super::BALLAST_SERVICE.replace("@.", "@0-412-0.")
        );
        for name in [
            super::FLOOD,
            super::MEASURE,
            super::BALLAST,
            super::BALLAST_SERVICE,
        ] {
            assert!(name.starts_with(crate::answer::FITTED_UNIT), "{name}");
        }
    }

    /// Verifies: decision 0414, point 2; decision 0293, rule 2. Technique:
    /// exhaustive over the ways, and a word that is none. Oracle:
    /// specification.
    /// Each way a compositor taken over tries is read back from its word,
    /// and no other word is one.
    #[test]
    fn each_way_of_a_compositor_taken_over_is_read_back_from_its_word() {
        for way in super::TakenOver::ALL {
            assert_eq!(super::TakenOver::read(way.word()), Some(way));
            assert_eq!(way.mark(), format!("stand-in {}: ", way.word()));
        }
        assert_eq!(super::TakenOver::read("none"), None);
    }
}
