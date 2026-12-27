// SPDX-License-Identifier: Apache-2.0

//! `pointer-motions`: the virtual pointer -- a mouse of relative motions,
//! made through the machine's `/dev/uinput` -- moved through libinput
//! (roadmap M22.373; decision 0263): [`MOTIONS`] steps, or the run's
//! `--samples`, of [`injection::POINTER_STEP`] pixels one way and back,
//! [`GAP`] apart, the device taken away after.
//!
//! What the session did with them -- which client heard them, and as
//! what -- is not the claim's to see: it is recorded, and the test that
//! asked it reads the client's side (the kiosk of a page that locks the
//! pointer, whose page hears them as `movementX` through the lock, roadmap
//! M22.373). The claim is the act alone: it reads nothing of the machine's
//! display, so no test that moves a mouse leans on another claim's order.

use std::time::Duration;

use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::injection::{self, Hardware, Pointing};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;

/// The claim's word.
pub const CLAIM: &str = "pointer-motions";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 2] = ["M22.373", "0263"];

/// The motions made where the run names no other number of samples.
pub const MOTIONS: u32 = 10;

/// The time between two motions: a refresh at 60 Hz, as `cursor-plane`
/// moves the same pointer.
pub const GAP: Duration = Duration::from_micros(16_667);

/// The claim asked of `machine` with `settings`.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Conclusion {
    played(
        settings.samples.unwrap_or(MOTIONS),
        &mut Hardware::new(machine, Uinput::of(machine), Wall),
    )
}

/// `motions` of the virtual pointer played through `drive`: recorded where
/// each was sent; unmet where the pointer could not be made, the run
/// invalid where it was made and a motion was not sent.
pub fn played(motions: u32, drive: &mut impl Pointing) -> Conclusion {
    let (verdict, measures, evidence) = match injection::pointer_moved(drive, motions, GAP) {
        Err((verdict, why)) => (verdict, Vec::new(), vec![why]),
        Ok(()) => (
            Verdict::Recorded,
            vec![Measure::new(
                "motions-played",
                i64::from(motions),
                Unit::Count,
            )],
            vec![format!(
                "{motions} motions of the virtual pointer played, {} ms apart",
                GAP.as_micros() / 1_000
            )],
        ),
    };
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_test_record::Verdict;

    use super::{GAP, MOTIONS, played, run};
    use crate::command::Settings;
    use crate::injection::{self, Device, Drive, Pointing};
    use crate::machine::Machine;

    /// A mouse that keeps the steps and waits asked of it, and is not made
    /// or refuses a step as it is told.
    #[derive(Default)]
    struct Mouse {
        unmade: Option<injection::Error>,
        refused_at: Option<u32>,
        steps: Vec<u32>,
        pauses: Vec<Duration>,
        detached: bool,
    }

    impl Pointing for Mouse {
        fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
            assert_eq!(device, Device::Pointer);
            self.unmade
                .take()
                .map_or_else(|| Ok("/dev/input/event21".to_owned()), Err)
        }

        fn step(&mut self, index: u32) -> Result<(), injection::Error> {
            if self.refused_at == Some(index) {
                return Err(injection::Error::Detached);
            }
            self.steps.push(index);
            Ok(())
        }
    }

    impl Drive for Mouse {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.detached = true;
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.pauses.push(duration);
        }
    }

    /// Requirement: M22.373 -- a mouse's motion read through a lock.
    /// Technique: equivalence partitioning of the motions asked, the
    /// default and one given. Oracle: each step sent in its order, a
    /// refresh apart, the device taken away, the record recorded with the
    /// motions' count.
    #[test]
    fn the_motions_asked_are_each_played_a_refresh_apart() {
        let mut mouse = Mouse::default();
        let record = played(20, &mut mouse);
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "pointer-motions");
        assert_eq!(record.requirements, ["M22.373", "0263"]);
        assert_eq!(mouse.steps, (0..20).collect::<Vec<_>>());
        assert_eq!(mouse.pauses, [GAP; 20]);
        assert!(mouse.detached);
        assert_eq!(record.measures[0].name, "motions-played");
        assert_eq!(record.measures[0].value, 20);
        assert_eq!(
            record.evidence,
            ["20 motions of the virtual pointer played, 16 ms apart"]
        );
        let mut mouse = Mouse::default();
        assert_eq!(played(MOTIONS, &mut mouse).measures[0].value, 10);
    }

    /// Technique: equivalence partitioning of what leaves the motions
    /// unplayed -- no uinput, a pointer not made, a motion refused.
    /// Oracle: unmet where what it needs is not there, invalid where the
    /// run failed, with no count of motions; never recorded.
    #[test]
    fn a_pointer_not_made_or_not_moved_plays_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let unmade = run(&machine, &Settings::default());
        assert_eq!(unmade.verdict, Verdict::Unmet, "{unmade:?}");
        assert!(unmade.evidence[0].starts_with("the virtual pointer was not attached"));
        assert_eq!(unmade.measures, []);
        let mut lost = Mouse {
            unmade: Some(injection::Error::NoNode("input9".to_owned())),
            ..Mouse::default()
        };
        assert_eq!(played(MOTIONS, &mut lost).verdict, Verdict::Invalid);
        let mut refused = Mouse {
            refused_at: Some(3),
            ..Mouse::default()
        };
        let invalid = played(MOTIONS, &mut refused);
        assert_eq!(invalid.verdict, Verdict::Invalid);
        assert_eq!(refused.steps, [0, 1, 2]);
        assert!(refused.detached);
        assert!(invalid.evidence[0].starts_with("the pointer's motions were not injected"));
        assert_eq!(invalid.measures, []);
    }
}
