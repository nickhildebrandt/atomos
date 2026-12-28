// SPDX-License-Identifier: Apache-2.0

//! The claims, a module each: what each asks the machine, the bound it
//! holds the answer to, and the requirements it traces to (decision 0263).
//! Each is `run(machine, settings) -> Record`; a claim that acts on the
//! machine -- sleeps it, loads it, injects input -- does so through a
//! seam its tests replace, and everything it judges is a pure function of
//! what it read. A claim that acts in a person's session runs only after
//! the seat was quiet, and one that starts the person's apps anew only on
//! a marked test machine ([`crate::guard`]).

pub mod animation;
pub mod app_memory;
pub mod app_searches;
pub mod app_starts;
pub mod at_once;
pub mod boot_authority;
pub mod camera;
pub mod camera_app;
pub mod click_after_drag;
pub mod clicks;
pub mod cursor;
pub mod delay_accounting;
pub mod dmabuf;
pub mod drawing;
pub mod gestures;
pub mod gpu;
pub mod idle;
pub mod latency;
pub mod lid;
pub mod memory;
pub mod memory_overwrite;
pub mod motion;
pub mod opening;
pub mod overview_shaders;
pub mod pointer_motions;
pub mod power;
pub mod renderer;
pub mod resize;
pub mod restore;
pub mod rollback;
pub mod scrolling;
pub mod sound;
pub mod storm;
pub mod surface;
pub mod suspend;
pub mod thermal;
pub mod tpm_parameters;
pub mod typing;
pub mod undriven_graphics;
pub mod unlock_policy;
pub mod wifi;
pub mod workload;

use crate::command::{Claim, Settings};
use crate::guard;
use crate::machine::Machine;
use crate::record::Record;

/// `claim` asked of `machine` with `settings`: its record, led by its
/// headline ([`Claim::headline`]); refused, unasked, where it would start
/// the apps of a machine no test machine's mark is on, or act in a session
/// a person used within [`guard::QUIET`].
#[must_use]
pub fn run(claim: Claim, machine: &Machine, settings: &Settings) -> Record {
    // What a run of `app-starts` that is gone left in tracefs is taken away
    // first: its probes would keep the frame claims' from being set.
    let swept = app_starts::swept(machine, &app_starts::Kernel);
    let refused = guard::refusal(
        claim.word(),
        machine,
        claim.starts_apps_anew(),
        claim.acts_in_the_session(),
    );
    let mut record = refused
        .unwrap_or_else(|| asked(claim, machine, settings))
        .led_by(claim.headline());
    record.evidence.extend(swept_said(swept));
    record
}

/// What the sweep before a claim came to, said where it took something
/// away or failed; nothing where nothing was left.
fn swept_said(swept: Result<Vec<u32>, app_starts::Error>) -> Option<String> {
    match swept {
        Ok(runs) if runs.is_empty() => None,
        Ok(runs) => Some(format!(
            "the tracing that app-starts' runs {runs:?}, gone, left was taken away before the \
             claim"
        )),
        Err(error) => Some(format!(
            "the tracing that app-starts' gone runs left was not taken away before the claim: {}",
            atomos_error::said(&error)
        )),
    }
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
        Claim::Gestures => gestures::run(machine, settings),
        Claim::Clicks => clicks::run(machine, settings),
        Claim::PointerMotions => pointer_motions::run(machine, settings),
        Claim::Drawing => drawing::run(machine, settings),
        Claim::Overview => animation::run(animation::Animation::Overview, machine, settings),
        Claim::OverviewPointer => {
            animation::run(animation::Animation::OverviewPointer, machine, settings)
        }
        Claim::WindowSwitcher => {
            animation::run(animation::Animation::WindowSwitcher, machine, settings)
        }
        Claim::WorkspaceSwitch => {
            animation::run(animation::Animation::WorkspaceSwitch, machine, settings)
        }
        Claim::WorkspaceSwipe => {
            animation::run(animation::Animation::WorkspaceSwipe, machine, settings)
        }
        Claim::FilesResize => resize::run(resize::Resize::Files, machine, settings),
        Claim::TypedAtOnce => at_once::run(at_once::Way::Typed, machine, settings),
        Claim::ClickedAtOnce => at_once::run(at_once::Way::Clicked, machine, settings),
        Claim::FilesResizeReference => resize::run(resize::Resize::Reference, machine, settings),
        Claim::AppMotion => motion::run(machine, settings),
        Claim::ClickAfterDrag => click_after_drag::run(machine, settings),
        Claim::Lid => lid::run(machine, settings),
        Claim::Camera => camera::run(machine, settings),
        Claim::CameraPath => camera_app::run(camera_app::Use::Path, machine, settings),
        Claim::CameraRecord => camera_app::run(camera_app::Use::Record, machine, settings),
        Claim::Sound => sound::run(machine, settings),
        Claim::Wifi => wifi::run(machine, settings),
        Claim::IdleMemory => memory::run(machine, settings),
        Claim::RollbackTrial => rollback::trial(machine, settings),
        Claim::Rollback => rollback::judged(machine, settings),
        Claim::BootAuthority => boot_authority::run(machine, settings),
        Claim::UnlockPolicy => unlock_policy::run(machine, settings),
        Claim::TpmParameters => tpm_parameters::run(machine, settings),
        Claim::IdleLit => idle::run(idle::Panel::Lit, machine, settings),
        Claim::IdleBlanked => idle::run(idle::Panel::Blanked, machine, settings),
        Claim::AttackSurface => surface::run(machine, settings),
        Claim::AppMemory => app_memory::run(machine, settings),
        Claim::AppStarts => app_starts::run(machine, settings),
        Claim::AppStartsUncached => app_starts::run_uncached(machine, settings),
        Claim::AppSearches => app_searches::run(machine, settings),
        Claim::Storm => storm::run(machine, settings),
        Claim::SealOpening => opening::run(machine, settings),
        Claim::MemoryOverwrite => memory_overwrite::run(machine, settings),
        Claim::RestoreRate => restore::run(machine, settings),
        Claim::UndrivenGraphics => undriven_graphics::run(machine, settings),
        Claim::Dmabuf => dmabuf::run(machine, settings),
        Claim::Typing => typing::run(machine, settings),
        Claim::Scrolling => scrolling::run(machine, settings),
        Claim::OverviewShaders => overview_shaders::run(machine, settings),
        Claim::DelayAccounting => delay_accounting::run(machine, settings),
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
            (Claim::Gestures, include_str!("gestures.rs")),
            (Claim::Clicks, include_str!("clicks.rs")),
            (Claim::PointerMotions, include_str!("pointer_motions.rs")),
            (Claim::Drawing, include_str!("drawing.rs")),
            (Claim::Overview, include_str!("animation.rs")),
            (Claim::OverviewPointer, include_str!("animation.rs")),
            (Claim::WindowSwitcher, include_str!("animation.rs")),
            (Claim::WorkspaceSwitch, include_str!("animation.rs")),
            (Claim::WorkspaceSwipe, include_str!("animation.rs")),
            (Claim::FilesResize, include_str!("resize.rs")),
            (Claim::FilesResizeReference, include_str!("resize.rs")),
            (Claim::TypedAtOnce, include_str!("at_once.rs")),
            (Claim::ClickedAtOnce, include_str!("at_once.rs")),
            (Claim::AppMotion, include_str!("motion.rs")),
            (Claim::ClickAfterDrag, include_str!("click_after_drag.rs")),
            (Claim::Lid, include_str!("lid.rs")),
            (Claim::Camera, include_str!("camera.rs")),
            (Claim::CameraPath, include_str!("camera_app/mod.rs")),
            (Claim::CameraRecord, include_str!("camera_app/mod.rs")),
            (Claim::Sound, include_str!("sound.rs")),
            (Claim::Wifi, include_str!("wifi.rs")),
            (Claim::IdleMemory, include_str!("memory.rs")),
            (Claim::RollbackTrial, include_str!("rollback.rs")),
            (Claim::Rollback, include_str!("rollback.rs")),
            (Claim::BootAuthority, include_str!("boot_authority.rs")),
            (Claim::UnlockPolicy, include_str!("unlock_policy.rs")),
            (Claim::TpmParameters, include_str!("tpm_parameters.rs")),
            (Claim::IdleLit, include_str!("power.rs")),
            (Claim::IdleBlanked, include_str!("power.rs")),
            (Claim::AttackSurface, include_str!("surface.rs")),
            (Claim::AppMemory, include_str!("app_memory.rs")),
            (Claim::AppStarts, include_str!("app_starts/mod.rs")),
            (Claim::AppStartsUncached, include_str!("app_starts/mod.rs")),
            (Claim::AppSearches, include_str!("app_searches.rs")),
            (Claim::Storm, include_str!("storm.rs")),
            (Claim::SealOpening, include_str!("opening.rs")),
            (Claim::MemoryOverwrite, include_str!("memory_overwrite.rs")),
            (Claim::RestoreRate, include_str!("restore.rs")),
            (
                Claim::UndrivenGraphics,
                include_str!("undriven_graphics.rs"),
            ),
            (Claim::Dmabuf, include_str!("dmabuf.rs")),
            (Claim::Typing, include_str!("power.rs")),
            (Claim::Scrolling, include_str!("power.rs")),
            (Claim::OverviewShaders, include_str!("overview_shaders.rs")),
            (Claim::DelayAccounting, include_str!("delay_accounting.rs")),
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

    /// Every figure the comparison judges (`data/figures`, measurement
    /// 0337) is a measure a claim writes: by its name in quotes, or -- a
    /// partition's figure -- by the suffix the idle claims put after the
    /// partition's word. A figure no claim writes would be compared never.
    #[test]
    fn every_figure_compared_is_a_measure_a_claim_writes() {
        let sources = [
            include_str!("power.rs"),
            include_str!("idle.rs"),
            include_str!("latency.rs"),
            include_str!("animation.rs"),
            include_str!("suspend.rs"),
        ]
        .concat();
        let figures: Vec<&str> = include_str!("../../data/figures")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split('\t').next())
            .collect();
        assert_eq!(figures.len(), 17);
        for figure in figures {
            let partitioned = crate::accounting::Partition::ALL
                .iter()
                .find_map(|partition| figure.strip_prefix(&format!("{}-", partition.word())))
                .is_some_and(|rest| sources.contains(&format!("-{rest}\"")));
            assert!(
                sources.contains(&format!("\"{figure}\"")) || partitioned,
                "{figure} is written by no claim"
            );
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
            app: None,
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
        // Marked a test machine, with no person's device to wait for: the
        // claims that start the apps anew are asked, and find no session.
        let mark = machine.path(crate::guard::MARK);
        std::fs::create_dir_all(mark.parent().expect("a directory")).expect("laid out");
        std::fs::write(&mark, b"").expect("marked");
        for claim in [Claim::AppMotion, Claim::ClickAfterDrag] {
            let record = run(claim, &machine, &settings);
            assert_eq!(record.claim, claim.word(), "{record:?}");
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert!(
                !record.evidence[0].starts_with("the machine carries no test machine's mark"),
                "{record:?}"
            );
        }
    }

    /// Verifies: what a run of `app-starts` that is gone left in tracefs
    /// is taken away before any claim, and said; a sweep that fails is
    /// said and the claim still asked; nothing left, nothing said.
    /// Technique: partition (left, not left, unreadable). Oracle:
    /// specification -- the coordinator's finding on the test laptop,
    /// 2026-12-29 (a killed run's probes kept the frame claims' from being
    /// set).
    #[test]
    fn what_a_gone_run_left_in_tracefs_is_taken_away_before_any_claim() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let events = machine.path(super::app_starts::KPROBE_EVENTS);
        std::fs::create_dir_all(events.parent().expect("a parent")).expect("laid out");
        std::fs::write(
            &events,
            "p:atomos_harness_starts_4141/start_send __x64_sys_sendmsg fd=+112(%di):s32\n",
        )
        .expect("written");
        let settings = Settings::default();
        let said = "the tracing that app-starts' runs [4141], gone, left was taken away before the \
                    claim";
        let record = run(Claim::Thermal, &machine, &settings);
        assert_eq!(record.evidence.last().map(String::as_str), Some(said));
        assert!(
            std::fs::read_to_string(&events)
                .expect("read")
                .ends_with("-:atomos_harness_starts_4141/start_send\n")
        );
        // The kernel lists what is left: nothing.
        std::fs::write(&events, "").expect("written");
        let record = run(Claim::Thermal, &machine, &settings);
        assert!(
            !record.evidence.iter().any(|line| line.contains("tracing")),
            "{record:?}"
        );
        std::fs::remove_file(&events).expect("removed");
        std::fs::create_dir(&events).expect("refusing");
        let record = run(Claim::Thermal, &machine, &settings);
        assert!(
            record.evidence.last().is_some_and(|line| line.starts_with(
                "the tracing that app-starts' gone runs left was not taken away before the claim: "
            )),
            "{record:?}"
        );
    }
}
