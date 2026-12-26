// SPDX-License-Identifier: Apache-2.0

//! The claims, a module each: what each asks the machine, the bound it
//! holds the answer to, and the requirements it traces to (decision 0263).
//! Each is `run(machine, settings) -> Record`; a claim that acts on the
//! machine -- sleeps it, loads it, injects input -- does so through a
//! seam its tests replace, and everything it judges is a pure function of
//! what it read.

pub mod animation;
pub mod camera;
pub mod cursor;
pub mod gpu;
pub mod latency;
pub mod lid;
pub mod power;
pub mod renderer;
pub mod resize;
pub mod rollback;
pub mod sound;
pub mod suspend;
pub mod thermal;
pub mod wifi;

use crate::command::{Claim, Settings};
use crate::machine::Machine;
use crate::record::Record;

/// `claim` asked of `machine` with `settings`: its record, led by its
/// headline ([`Claim::headline`]).
#[must_use]
pub fn run(claim: Claim, machine: &Machine, settings: &Settings) -> Record {
    asked(claim, machine, settings).led_by(claim.headline())
}

/// `claim` asked of `machine` with `settings`, its measures in the order
/// it measured them.
fn asked(claim: Claim, machine: &Machine, settings: &Settings) -> Record {
    match claim {
        Claim::Suspend => suspend::run(machine, settings),
        Claim::Power => power::run(machine, settings),
        Claim::Thermal => thermal::run(machine, settings),
        Claim::Gpu => gpu::run(machine, settings),
        Claim::Renderer => renderer::run(machine, settings),
        Claim::CursorPlane => cursor::run(machine, settings),
        Claim::PointerLatency => latency::run(crate::injection::Device::Pointer, machine, settings),
        Claim::TouchpadLatency => {
            latency::run(crate::injection::Device::Touchpad, machine, settings)
        }
        Claim::Overview => animation::run(animation::Animation::Overview, machine, settings),
        Claim::WindowSwitcher => {
            animation::run(animation::Animation::WindowSwitcher, machine, settings)
        }
        Claim::FilesResize => resize::run(resize::Resize::Files, machine, settings),
        Claim::FilesResizeReference => resize::run(resize::Resize::Reference, machine, settings),
        Claim::Lid => lid::run(machine, settings),
        Claim::Camera => camera::run(machine, settings),
        Claim::Sound => sound::run(machine, settings),
        Claim::Wifi => wifi::run(machine, settings),
        Claim::RollbackTrial => rollback::trial(machine, settings),
        Claim::Rollback => rollback::judged(machine, settings),
    }
}

#[cfg(test)]
mod tests {
    use super::run;
    use crate::command::{Claim, Settings};
    use crate::machine::Machine;
    use crate::record::Verdict;

    /// Every claim's headline is a measure its module writes, by that name:
    /// a headline misspelt would leave the trend drawn by a count.
    #[test]
    fn every_headline_is_a_measure_its_claim_writes() {
        let sources = [
            (Claim::Suspend, include_str!("suspend.rs")),
            (Claim::Power, include_str!("power.rs")),
            (Claim::Thermal, include_str!("thermal.rs")),
            (Claim::Gpu, include_str!("gpu.rs")),
            (Claim::Renderer, include_str!("renderer.rs")),
            (Claim::CursorPlane, include_str!("cursor.rs")),
            (Claim::PointerLatency, include_str!("latency.rs")),
            (Claim::TouchpadLatency, include_str!("latency.rs")),
            (Claim::Overview, include_str!("animation.rs")),
            (Claim::WindowSwitcher, include_str!("animation.rs")),
            (Claim::FilesResize, include_str!("resize.rs")),
            (Claim::FilesResizeReference, include_str!("resize.rs")),
            (Claim::Lid, include_str!("lid.rs")),
            (Claim::Camera, include_str!("camera.rs")),
            (Claim::Sound, include_str!("sound.rs")),
            (Claim::Wifi, include_str!("wifi.rs")),
            (Claim::RollbackTrial, include_str!("rollback.rs")),
            (Claim::Rollback, include_str!("rollback.rs")),
        ];
        assert_eq!(sources.map(|(claim, _)| claim), Claim::ALL);
        for (claim, source) in sources {
            for headline in claim.headline() {
                assert!(
                    source.contains(&format!("\"{headline}\"")),
                    "{} writes no measure {headline}",
                    claim.word()
                );
            }
        }
    }

    /// Every claim asked of a machine that has none of the files any claim
    /// reads: each answers under its own word, and none holds -- a claim
    /// that finds nothing to ask says so, it never passes.
    #[test]
    fn every_claim_answers_under_its_word_and_holds_nothing_on_an_empty_machine() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let settings = Settings {
            cycles: Some(1),
            seconds: Some(1),
            samples: Some(1),
        };
        for claim in Claim::ALL {
            let record = run(claim, &machine, &settings);
            assert_eq!(record.claim, claim.word(), "{record:?}");
            assert!(
                !matches!(record.verdict, Verdict::Held | Verdict::Recorded),
                "{record:?}"
            );
            assert!(!record.evidence.is_empty(), "{record:?}");
        }
    }
}
