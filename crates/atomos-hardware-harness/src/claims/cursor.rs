// SPDX-License-Identifier: Apache-2.0

//! `cursor-plane`: the ordinary pointer is shown in a cursor plane no
//! larger than it needs (roadmap M22.419; decision 0263). On the test
//! laptop's i915 the compositor showed the pointer in a buffer of 256x256
//! pixels, the largest its planes take, and the lit, idle desktop drew 267
//! to 277 mW more than with one of 64x64 or none (measurement 0391): this
//! is the claim that it does not again unseen.
//!
//! The claim moves the virtual pointer [`MOTIONS`] times [`GAP`] apart, so
//! that the compositor shows it, and reads after [`SETTLING`] each DRM
//! device's [`DISPLAY_INFO`] in debugfs, a read-only file the kernel's
//! lockdown leaves readable: every cursor plane, and of each one shown,
//! its framebuffer's size. It holds where none shown is larger than
//! [`MOST_PIXELS`], the 64x64 of i915's smallest size hint, which holds
//! the ordinary pointer -- 24 logical pixels -- at every scale up to 8/3.
//! A pointer of the accessibility sizes takes a larger plane on purpose,
//! and its power with it: the claim is asked of the pointer's ordinary
//! size. No plane shown -- debugfs not mounted, no i915 there, or the
//! pointer drawn into the frames -- leaves it unmet, never held.

use std::time::Duration;

use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::capture::display::DEBUG;
use crate::command::Settings;
use crate::injection::{self, Hardware, Pointing};
use crate::input::Uinput;
use crate::machine::Machine;
use crate::pace::Wall;

/// The word the claim is asked by.
pub const CLAIM: &str = "cursor-plane";

/// The requirements the claim traces to.
pub const REQUIREMENTS: [&str; 2] = ["M22.419", "0263"];

/// The pointer's motions made before the planes are read, where the run
/// names no other number of samples.
pub const MOTIONS: u32 = 10;

/// The time between two motions: a refresh at 60 Hz.
pub const GAP: Duration = Duration::from_micros(16_667);

/// The time after the last motion for its commit to be latched.
pub const SETTLING: Duration = Duration::from_millis(200);

/// The most pixels a shown cursor plane's framebuffer may hold: 64x64.
pub const MOST_PIXELS: u64 = 64 * 64;

/// The file in a device's debugfs i915 says its display's state in:
/// `intel_display_debugfs.c`'s `i915_display_info`.
pub const DISPLAY_INFO: &str = "i915_display_info";

/// A cursor plane as i915 says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plane {
    /// Its name: `cursor A`.
    pub name: String,
    /// Its framebuffer's width and height where it is shown; none where it
    /// is hidden.
    pub shown: Option<(u32, u32)>,
}

/// The cursor planes `text`, an [`DISPLAY_INFO`], says, in its order: of
/// each plane its header -- `[PLANE:77:cursor A]: type=CUR` -- and the
/// `uapi:` line after it, its state as userspace set it.
#[must_use]
pub fn planes(text: &str) -> Vec<Plane> {
    let mut planes = Vec::new();
    let mut named = None;
    for line in text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix("[PLANE:") {
            named = header
                .split_once("]: type=")
                .filter(|&(_, kind)| kind == "CUR")
                .and_then(|(plane, _)| plane.split_once(':'))
                .map(|(_, name)| name.to_owned());
        } else if let Some(uapi) = line.strip_prefix("uapi: ")
            && let Some(name) = named.take()
        {
            planes.push(Plane {
                name,
                shown: shown(uapi),
            });
        }
    }
    planes
}

/// The framebuffer's size a plane's `uapi:` line says, where it says the
/// plane shown: `[FB:242] AR24 little-endian (0x34325241),0x0,256x256,
/// visible=visible, src=...` -- its format, its modifier, its size, then
/// whether it shows.
fn shown(uapi: &str) -> Option<(u32, u32)> {
    let fields: Vec<&str> = uapi.split(',').map(str::trim).collect();
    let (width, height) = fields.get(2)?.split_once('x')?;
    let size = (width.parse().ok()?, height.parse().ok()?);
    fields.contains(&"visible=visible").then_some(size)
}

/// Each DRM device's [`DISPLAY_INFO`], by its path, as `machine` has it:
/// a device's directory is named for its bus address, its minors link to
/// it and are not read again.
#[must_use]
pub fn displays(machine: &Machine) -> Vec<(String, String)> {
    machine
        .names(DEBUG)
        .into_iter()
        .map(|minor| format!("{DEBUG}/{minor}"))
        .filter(|at| !machine.path(at).is_symlink())
        .filter_map(|at| {
            let path = format!("{at}/{DISPLAY_INFO}");
            machine.text(&path).ok().map(|text| (path, text))
        })
        .collect()
}

/// The claim asked of `machine` with `settings`.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Conclusion {
    measured(
        machine,
        settings.samples.unwrap_or(MOTIONS),
        &mut Hardware::new(machine, Uinput::of(machine), Wall),
    )
}

/// A record of the claim.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Conclusion {
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim measured on `machine` through `drive`, with `motions` of the
/// pointer.
pub fn measured(machine: &Machine, motions: u32, drive: &mut impl Pointing) -> Conclusion {
    if let Err((verdict, why)) = injection::pointer_moved(drive, motions, GAP) {
        return record(verdict, Vec::new(), vec![why]);
    }
    drive.pause(SETTLING);
    judged(&displays(machine))
}

/// The claim judged from the devices' `displays`, each by its path.
fn judged(displays: &[(String, String)]) -> Conclusion {
    if displays.is_empty() {
        return record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "debugfs says no {DISPLAY_INFO}: not mounted, or no i915 there"
            )],
        );
    }
    let planes: Vec<Plane> = displays.iter().flat_map(|(_, text)| planes(text)).collect();
    let shown: Vec<(&str, (u32, u32))> = planes
        .iter()
        .filter_map(|plane| plane.shown.map(|size| (plane.name.as_str(), size)))
        .collect();
    let pixels = |(width, height): (u32, u32)| u64::from(width) * u64::from(height);
    let largest = shown.iter().map(|&(_, size)| pixels(size)).max();
    let read: Vec<&str> = displays.iter().map(|(path, _)| path.as_str()).collect();
    let named: Vec<String> = shown
        .iter()
        .map(|(name, (width, height))| format!("{name} at {width}x{height}"))
        .collect();
    let mut evidence = vec![format!(
        "{}: {} cursor planes, shown: {}",
        read.join(", "),
        planes.len(),
        if named.is_empty() {
            "none".to_owned()
        } else {
            named.join(", ")
        }
    )];
    let measures = vec![
        Measure::new(
            "cursor-planes-shown",
            i64::try_from(shown.len()).unwrap_or(i64::MAX),
            Unit::Count,
        ),
        Measure::new(
            "cursor-plane-pixels",
            largest.map_or(0, |most| i64::try_from(most).unwrap_or(i64::MAX)),
            Unit::Count,
        ),
    ];
    let verdict = match largest {
        None => {
            evidence.push(
                "no cursor plane shows the pointer: it is drawn into the frames, or hidden"
                    .to_owned(),
            );
            Verdict::Unmet
        }
        Some(most) if most > MOST_PIXELS => {
            evidence.push(format!(
                "the largest holds {most} pixels, more than the {MOST_PIXELS} of 64x64 the \
                 ordinary pointer needs (measurement 0391)"
            ));
            Verdict::Failed
        }
        Some(_) => Verdict::Held,
    };
    record(verdict, measures, evidence)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_test_record::Verdict;

    use super::{DISPLAY_INFO, MOTIONS, Plane, displays, measured, planes, run};
    use crate::command::Settings;
    use crate::injection::{self, Device, Drive, Pointing};
    use crate::machine::Machine;

    /// A part of `i915_display_info` as Linux 6.12 wrote it on the test
    /// laptop (measurement 0391): pipe A's CRTC with its primary plane, its
    /// cursor plane at `cursor` -- the `uapi:` line's size and whether it
    /// shows --, and pipe B's hidden.
    fn display_info(cursor: &str) -> String {
        format!(
            "CRTC info\n---------\n[CRTC:82:pipe A]:\n\
             \tuapi: enable=yes, active=yes, mode=\"1920x1080\": 60 142300\n\
             \t[ENCODER:235:DDI A/PHY A]: connectors:\n\
             \t[PLANE:32:plane 1A]: type=PRI\n\
             \t\tuapi: [FB:240] XR24 little-endian (0x34325258),0x100000000000001,1920x1080, visible=visible, src=1920.000000x1080.000000+0.000000+0.000000, dst=1920x1080+0+0, rotation=0 (0x00000001)\n\
             \t[PLANE:77:cursor A]: type=CUR\n\
             \t\tuapi: [FB:242] AR24 little-endian (0x34325241),0x0,{cursor}, src=0.000000x0.000000+0.000000+0.000000, dst=0x0+951+539, rotation=0 (0x00000001)\n\
             \t\thw: [FB:242] AR24 little-endian (0x34325241),0x0,{cursor}, src=0.000000x0.000000+0.000000+0.000000, dst=0x0+951+539, rotation=0 (0x00000001)\n\
             \tunderrun reporting: cpu=yes pch=yes\n\
             [CRTC:134:pipe B]:\n\
             \tuapi: enable=no, active=no, mode=\"\": 0 0\n\
             \t[PLANE:129:cursor B]: type=CUR\n\
             \t\tuapi: [FB:0] n/a,0x0,0x0,, visible=hidden, src=0.000000x0.000000+0.000000+0.000000, dst=0x0+0+0, rotation=0 (0x00000001)\n"
        )
    }

    /// A machine whose i915 device says `cursor` of its first cursor
    /// plane, its two minors linking to the device's directory.
    fn laptop(cursor: &str) -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/kernel/debug/dri/0000:00:02.0"))
            .expect("laid out");
        machine
            .write(
                &format!("/sys/kernel/debug/dri/0000:00:02.0/{DISPLAY_INFO}"),
                &display_info(cursor),
            )
            .expect("written");
        for minor in ["0", "128"] {
            std::os::unix::fs::symlink(
                "0000:00:02.0",
                machine.path(&format!("/sys/kernel/debug/dri/{minor}")),
            )
            .expect("linked");
        }
        (directory, machine)
    }

    /// A drive that moves the pointer, or fails to as it is told.
    #[derive(Default)]
    struct Moving {
        unattached: Option<injection::Error>,
        refused: bool,
        steps: u32,
    }

    impl Pointing for Moving {
        fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
            assert_eq!(device, Device::Pointer);
            self.unattached
                .take()
                .map_or_else(|| Ok("/dev/input/event21".to_owned()), Err)
        }

        fn step(&mut self, _index: u32) -> Result<(), injection::Error> {
            self.steps += 1;
            if self.refused {
                return Err(injection::Error::Detached);
            }
            Ok(())
        }
    }

    impl Drive for Moving {
        fn detach(&mut self) -> Result<(), injection::Error> {
            Ok(())
        }

        fn pause(&mut self, _duration: Duration) {}
    }

    /// Technique: equivalence partitioning of the lines of the file --
    /// a cursor plane shown, one hidden, a primary plane shown, a CRTC's
    /// own `uapi:` line. Oracle: the two cursor planes in their order, the
    /// shown one with its framebuffer's size; nothing of the others.
    #[test]
    fn the_cursor_planes_read_with_the_size_of_the_one_shown() {
        assert_eq!(
            planes(&display_info("256x256, visible=visible")),
            [
                Plane {
                    name: "cursor A".to_owned(),
                    shown: Some((256, 256)),
                },
                Plane {
                    name: "cursor B".to_owned(),
                    shown: None,
                },
            ]
        );
        // A size that does not read is no size shown.
        assert_eq!(
            planes(&display_info("wide, visible=visible"))[0].shown,
            None
        );
        assert_eq!(planes("no display\n"), []);
    }

    /// Verifies: M22.419. Technique: boundary (of the shown plane's size, 64x64 and 128x128 and
    /// r7's 256x256). Oracle: observation (held at 64, failed above, the largest's pixels measured;
    /// the device read once through its minors).
    ///
    /// M22.419 -- the ordinary pointer in a plane of 64x64.
    #[test]
    fn a_shown_cursor_plane_holds_at_64_and_fails_above() {
        let (_kept, machine) = laptop("64x64, visible=visible");
        let held = measured(&machine, MOTIONS, &mut Moving::default());
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(held.measures[1].name, "cursor-plane-pixels");
        assert_eq!(
            held.measures
                .iter()
                .map(|measure| measure.value)
                .collect::<Vec<_>>(),
            [1, 4_096]
        );
        assert_eq!(
            held.evidence,
            [
                "/sys/kernel/debug/dri/0000:00:02.0/i915_display_info: 2 cursor planes, shown: cursor A at 64x64"
            ]
        );
        for (size, pixels) in [("128x128", 16_384), ("256x256", 65_536)] {
            let (_kept, machine) = laptop(&format!("{size}, visible=visible"));
            let mut moving = Moving::default();
            let failed = measured(&machine, MOTIONS, &mut moving);
            assert_eq!(moving.steps, MOTIONS);
            assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
            assert_eq!(failed.measures[1].value, pixels);
            assert_eq!(
                failed.evidence[1],
                format!(
                    "the largest holds {pixels} pixels, more than the 4096 of 64x64 the \
                     ordinary pointer needs (measurement 0391)"
                )
            );
        }
    }

    /// Technique: equivalence partitioning of what leaves the claim
    /// unasked -- no plane shown, no debugfs, no uinput, a pointer not
    /// attached or not moved. Oracle: unmet where what it needs is not
    /// there, invalid where the run failed; never held.
    #[test]
    fn a_pointer_not_shown_on_a_plane_or_not_moved_leaves_it_unasked() {
        let (_kept, machine) = laptop("64x64, visible=hidden");
        let unmet = measured(&machine, MOTIONS, &mut Moving::default());
        assert_eq!(unmet.verdict, Verdict::Unmet);
        assert_eq!(
            unmet.evidence[1],
            "no cursor plane shows the pointer: it is drawn into the frames, or hidden"
        );
        assert_eq!(unmet.measures[1].value, 0);
        let directory = tempfile::tempdir().expect("a directory");
        let empty = Machine::under(directory.path());
        assert_eq!(displays(&empty), []);
        let silent = measured(&empty, MOTIONS, &mut Moving::default());
        assert_eq!(silent.verdict, Verdict::Unmet);
        assert_eq!(
            silent.evidence,
            ["debugfs says no i915_display_info: not mounted, or no i915 there"]
        );
        let unattached = run(&machine, &Settings::default());
        assert_eq!(unattached.verdict, Verdict::Unmet, "{unattached:?}");
        assert_eq!(unattached.claim, "cursor-plane");
        assert!(unattached.evidence[0].starts_with("the virtual pointer was not attached"));
        let mut lost = Moving {
            unattached: Some(injection::Error::NoNode("input9".to_owned())),
            ..Moving::default()
        };
        let invalid = measured(&machine, MOTIONS, &mut lost);
        assert_eq!(invalid.verdict, Verdict::Invalid);
        let mut refused = Moving {
            refused: true,
            ..Moving::default()
        };
        let invalid = measured(&machine, MOTIONS, &mut refused);
        assert_eq!(invalid.verdict, Verdict::Invalid);
        assert!(invalid.evidence[0].starts_with("the pointer's motions were not injected"));
    }
}
