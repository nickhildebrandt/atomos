// SPDX-License-Identifier: Apache-2.0

//! `capture frames`: the kernel's frame traces of the latency and
//! animation claims, kept -- the decemberplan's #6 and #7, for
//! `atomos-frametrace`'s i915 fixtures beside its vkms ones, re-judged
//! offline whenever decision 0225's judgement changes (M22.31, M22.102).
//!
//! The five claims that record the display run as they run on their own
//! -- `pointer-latency`, `touchpad-latency` (their idle baseline first),
//! `overview`, `window-switcher` and `app-motion` -- through a drive that
//! keeps each trace it records ([`Kept`]). For each claim the capture holds
//! its record, every trace, and for each trace that reads, the latencies of
//! the motions marked in it, one in nanoseconds a line: the vector the
//! claim's percentiles were drawn from. `--samples` is the most motions of
//! each latency claim, which stops earlier once its samples decide (1,000
//! by default, `claims::latency::SAMPLES`), `--cycles` the runs of each
//! animation (10) and of each app's step (5): `app-motion`'s traces are
//! what its measurement re-judges offline whenever its rule changes
//! (decision 0263, amended 2026-12-24). As `app-motion` starts the person's
//! apps anew, the capture is held to its guards: a marked test machine,
//! and a quiet seat ([`crate::guard`]).

use std::fmt::Write as _;
use std::time::Duration;

use atomos_frametrace::latency;
use atomos_frametrace::marker::{Input, Marker};
use atomos_frametrace::trace;
use atomos_syscall_process::Errno;
use atomos_test_record::Conclusion;

use super::Captured;
use super::archive::Archive;
use crate::claims::animation::{self, Animation, Desktop};
use crate::claims::latency as latency_claim;
use crate::claims::motion::{self, Manager, Restarting};
use crate::command::Settings;
use crate::injection::{
    self, Blanks, Device, Drive, Hardware, Pointing, Recording, Timing, Touching, Typing,
};
use crate::machine::Machine;
use crate::pace::Wall;

/// A drive that keeps every trace it records.
#[derive(Debug)]
pub struct Kept<D> {
    drive: D,
    traces: Vec<String>,
}

impl<D> Kept<D> {
    /// `drive`, keeping its traces.
    pub const fn new(drive: D) -> Self {
        Self {
            drive,
            traces: Vec::new(),
        }
    }

    /// The traces recorded since this was last asked, in their order.
    pub fn taken(&mut self) -> Vec<String> {
        std::mem::take(&mut self.traces)
    }
}

impl<D: Drive> Drive for Kept<D> {
    fn detach(&mut self) -> Result<(), injection::Error> {
        self.drive.detach()
    }

    fn pause(&mut self, duration: Duration) {
        self.drive.pause(duration);
    }
}

impl<D: Pointing> Pointing for Kept<D> {
    fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
        self.drive.attach(device)
    }

    fn step(&mut self, index: u32) -> Result<(), injection::Error> {
        self.drive.step(index)
    }
}

impl<D: Touching> Touching for Kept<D> {
    fn attach_touchpad(&mut self) -> Result<String, injection::Error> {
        self.drive.attach_touchpad()
    }

    fn touch(&mut self, events: &[atomos_syscall::uinput::Event]) -> Result<(), injection::Error> {
        self.drive.touch(events)
    }
}

impl<D: Typing> Typing for Kept<D> {
    fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
        self.drive.attach_keyboard()
    }

    fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
        self.drive.press(code, pressed)
    }
}

impl<D: Recording> Recording for Kept<D> {
    fn record(&mut self, blanks: Blanks) -> Result<(), injection::Error> {
        self.drive.record(blanks)
    }

    fn mark(&mut self, marker: &Marker) -> Result<(), injection::Error> {
        self.drive.mark(marker)
    }

    fn recorded(&mut self) -> Result<String, injection::Error> {
        let trace = self.drive.recorded()?;
        self.traces.push(trace.clone());
        Ok(trace)
    }
}

impl<D: Timing> Timing for Kept<D> {
    fn so_far(&mut self) -> Result<String, injection::Error> {
        self.drive.so_far()
    }

    fn monotonic_ns(&mut self) -> Result<i64, injection::Error> {
        self.drive.monotonic_ns()
    }

    fn wait_until(&mut self, at_ns: i64) -> Result<(), injection::Error> {
        self.drive.wait_until(at_ns)
    }
}

/// The frames captured on the machine.
#[must_use]
pub fn captured(machine: &Machine, settings: &Settings) -> Captured {
    let mut drive = Kept::new(Hardware::new(machine, machine.uinput(), Wall));
    let desktop = animation::desktop(machine);
    measured(
        &mut drive,
        settings,
        desktop.as_ref(),
        atomos_syscall_process::random::fill,
        &mut Manager::of(machine),
    )
}

/// The five claims asked through `drive`, their phases drawn from `fill`,
/// the animations' of `desktop` where the claims know it, the apps started
/// anew by `manager`: what the capture holds of each.
pub fn measured<D: Pointing + Typing + Touching + Timing>(
    drive: &mut Kept<D>,
    settings: &Settings,
    desktop: Result<&Desktop, &animation::Error>,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), Errno>,
    manager: &mut impl Restarting,
) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let samples = settings.samples.unwrap_or(latency_claim::SAMPLES);
    let runs = settings.cycles.unwrap_or(animation::RUNS);
    let mut kept = 0;
    for device in [Device::Pointer, Device::Touchpad] {
        let (phases, _) = latency_claim::phases(samples, &mut fill);
        let record = latency_claim::measured(device, samples, &phases, drive);
        kept += put(&mut archive, &mut evidence, &record, &drive.taken(), true);
    }
    for kind in [Animation::Overview, Animation::WindowSwitcher] {
        let record = match desktop {
            Ok(desktop) => animation::measured(kind, desktop, runs, drive),
            Err(error) => animation::refused(kind, error),
        };
        kept += put(&mut archive, &mut evidence, &record, &drive.taken(), false);
    }
    let steps = settings.cycles.unwrap_or(motion::RUNS);
    let record = motion::measured(&motion::APPS, steps, drive, manager);
    kept += put(&mut archive, &mut evidence, &record, &drive.taken(), false);
    let unmet = (kept == 0).then(|| "no claim recorded a trace".to_owned());
    Captured {
        archive,
        evidence,
        unmet,
    }
}

/// `record` and its `traces` put into `archive` under its claim, the
/// latencies of each trace's motions beside it where `motions`, and said:
/// how many traces were kept.
fn put(
    archive: &mut Archive,
    evidence: &mut Vec<String>,
    record: &Conclusion,
    traces: &[String],
    motions: bool,
) -> usize {
    let at = format!("capture/frames/{}", record.claim);
    archive.put(
        format!("{at}/record.json"),
        format!("{}\n", record.line()).into_bytes(),
    );
    for (index, text) in traces.iter().enumerate() {
        archive.put(
            format!("{at}/trace-{index}.trace"),
            text.clone().into_bytes(),
        );
        if motions
            && let Ok(read) = trace::read(text)
            && let Ok(measured) = latency::measured(&read, Input::Motion)
            && !measured.samples_ns.is_empty()
        {
            let mut lines = String::new();
            for sample in &measured.samples_ns {
                let _ = writeln!(lines, "{sample}");
            }
            archive.put(format!("{at}/latencies-{index}.ns"), lines.into_bytes());
        }
    }
    evidence.push(format!(
        "{} {}, {} traces kept",
        record.claim,
        record.verdict.told(),
        traces.len()
    ));
    traces.len()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_frametrace::marker::Marker;
    use atomos_frametrace::scene::{CURSOR, Scene};

    use super::{Kept, animation, measured};
    use crate::apps;
    use crate::claims::animation::ATOMOS;
    use crate::claims::motion::{APPS, Restarting};
    use crate::command::Settings;
    use crate::injection::{
        self, Blanks, Device, Drive, Pointing, Recording, Timing, Touching, Typing,
    };

    /// The person's apps, none of which is on the machine: every call
    /// noted.
    #[derive(Default)]
    struct Session {
        asked: Vec<String>,
    }

    impl Restarting for Session {
        fn restart(&mut self, identifier: &str) -> Result<(), apps::Error> {
            self.asked.push(format!("restart {identifier}"));
            Err(apps::Error::NoSession)
        }
    }

    /// A drive whose recorder hands out `traces` in turn, and refuses
    /// once they are gone; every device attaches.
    struct Scripted {
        traces: Vec<String>,
        keyboards_refused: u32,
        asked: Vec<String>,
    }

    impl Drive for Scripted {
        fn detach(&mut self) -> Result<(), injection::Error> {
            Ok(())
        }

        fn pause(&mut self, _duration: Duration) {}
    }

    impl Pointing for Scripted {
        fn attach(&mut self, device: Device) -> Result<String, injection::Error> {
            self.asked.push(format!("attach {}", device.word()));
            Ok("/dev/input/event30".to_owned())
        }

        fn step(&mut self, _index: u32) -> Result<(), injection::Error> {
            Ok(())
        }
    }

    impl Touching for Scripted {
        fn attach_touchpad(&mut self) -> Result<String, injection::Error> {
            self.asked.push("attach touchpad".to_owned());
            Ok("/dev/input/event32".to_owned())
        }

        fn touch(
            &mut self,
            events: &[atomos_syscall::uinput::Event],
        ) -> Result<(), injection::Error> {
            self.asked.push(format!("touch {}", events.len()));
            Ok(())
        }
    }

    /// The touchpad's acts reach the drive kept: the capture's drive is
    /// every claim's that plays a touchpad too.
    #[test]
    fn a_kept_drive_plays_the_touchpad_through() {
        let mut drive = Kept::new(Scripted {
            traces: Vec::new(),
            keyboards_refused: 0,
            asked: Vec::new(),
        });
        assert_eq!(
            drive.attach_touchpad().ok().as_deref(),
            Some("/dev/input/event32")
        );
        assert!(
            drive
                .touch(&atomos_session_driver::input::fingers_up(3))
                .is_ok()
        );
        assert_eq!(drive.drive.asked, ["attach touchpad", "touch 8"]);
    }

    impl Typing for Scripted {
        fn attach_keyboard(&mut self) -> Result<String, injection::Error> {
            self.asked.push("attach keyboard".to_owned());
            if self.keyboards_refused == 0 {
                return Ok("/dev/input/event31".to_owned());
            }
            self.keyboards_refused -= 1;
            Err(injection::Error::Detached)
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), injection::Error> {
            self.asked.push(format!("press {code} {pressed}"));
            Ok(())
        }
    }

    impl Recording for Scripted {
        fn record(&mut self, _blanks: Blanks) -> Result<(), injection::Error> {
            Ok(())
        }

        fn mark(&mut self, _marker: &Marker) -> Result<(), injection::Error> {
            Ok(())
        }

        fn recorded(&mut self) -> Result<String, injection::Error> {
            if self.traces.is_empty() {
                return Err(injection::Error::Detached);
            }
            Ok(self.traces.remove(0))
        }
    }

    impl Timing for Scripted {
        fn so_far(&mut self) -> Result<String, injection::Error> {
            self.asked.push("so far".to_owned());
            Ok(idle())
        }

        fn monotonic_ns(&mut self) -> Result<i64, injection::Error> {
            self.asked.push("monotonic".to_owned());
            Ok(7)
        }

        fn wait_until(&mut self, at_ns: i64) -> Result<(), injection::Error> {
            self.asked.push(format!("until {at_ns}"));
            Ok(())
        }
    }

    /// The display's timing reaches the drive kept: the capture's drive is
    /// every claim's that times its steps by the blanks too.
    #[test]
    fn a_kept_drive_times_by_the_drive_it_keeps() {
        let mut drive = Kept::new(Scripted {
            traces: Vec::new(),
            keyboards_refused: 0,
            asked: Vec::new(),
        });
        assert_eq!(drive.so_far().ok(), Some(idle()));
        assert_eq!(drive.monotonic_ns().ok(), Some(7));
        assert!(drive.wait_until(9).is_ok());
        assert_eq!(drive.drive.asked, ["so far", "monotonic", "until 9"]);
    }

    /// A trace of an idle display: the start, blanks, the stop.
    fn idle() -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        for index in 0..8 {
            scene.blank(index, 30);
        }
        scene.mark(Scene::blank_us(8), "frametrace stop");
        scene.text()
    }

    /// A trace of `motions` motions, each answered by a cursor commit
    /// `answer_us` after its mark.
    fn motions(motions: u32, answer_us: i64) -> String {
        let mut scene = Scene::new();
        scene.mark(Scene::blank_us(0) - 500, "frametrace start");
        let blanks = 4 * motions + 4;
        for index in 0..blanks {
            scene.blank(index, 30);
        }
        for motion in 0..motions {
            let blank = 4 * motion + 2;
            let marked = Scene::blank_us(blank) - answer_us;
            scene.mark(marked, "frametrace input motion");
            scene.commit(marked + 100, 0x201, &[(CURSOR, 0xc0)], Some(0));
            scene.flip(blank, 40);
        }
        scene.mark(Scene::blank_us(blanks), "frametrace stop");
        scene.text()
    }

    #[test]
    fn a_kept_drive_types_on_the_drive_it_keeps() {
        let mut drive = Kept::new(Scripted {
            traces: Vec::new(),
            keyboards_refused: 0,
            asked: Vec::new(),
        });
        assert!(drive.press(125, true).is_ok());
        assert_eq!(drive.drive.asked, ["press 125 true"]);
    }

    #[test]
    fn every_trace_a_claim_records_is_kept_with_its_record_and_its_motions_latencies() {
        let mut drive = Kept::new(Scripted {
            traces: vec![
                idle(),
                motions(50, 5_000),
                motions(50, 5_000),
                idle(),
                "no trace".to_owned(),
            ],
            keyboards_refused: 2,
            asked: Vec::new(),
        });
        let mut manager = Session::default();
        let settings = Settings {
            cycles: Some(2),
            seconds: None,
            samples: Some(100),
            app: None,
        };
        let captured = measured(
            &mut drive,
            &settings,
            Ok(&ATOMOS),
            |bytes| {
                bytes.fill(0);
                Ok(())
            },
            &mut manager,
        );
        let members: Vec<(&str, String)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name, String::from_utf8_lossy(bytes).into_owned()))
            .collect();
        let names: Vec<&str> = members.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "capture/frames/app-motion/record.json",
                "capture/frames/overview/record.json",
                "capture/frames/pointer-latency/latencies-1.ns",
                "capture/frames/pointer-latency/latencies-2.ns",
                "capture/frames/pointer-latency/record.json",
                "capture/frames/pointer-latency/trace-0.trace",
                "capture/frames/pointer-latency/trace-1.trace",
                "capture/frames/pointer-latency/trace-2.trace",
                "capture/frames/touchpad-latency/record.json",
                "capture/frames/touchpad-latency/trace-0.trace",
                "capture/frames/touchpad-latency/trace-1.trace",
                "capture/frames/window-switcher/record.json",
            ]
        );
        // Each motion's latency, a line each: the vector the claim's
        // percentiles were drawn from.
        let latencies = &members[2].1;
        assert_eq!(latencies.lines().count(), 50, "{latencies}");
        assert!(
            latencies
                .lines()
                .all(|line| line.parse::<i64>().is_ok_and(|ns| ns > 0)),
            "{latencies}"
        );
        assert!(
            members[4].1.contains("\"claim\":\"pointer-latency\""),
            "{}",
            members[4].1
        );
        assert_eq!(captured.evidence.len(), 5, "{:?}", captured.evidence);
        // Its 98 motions within the budget decide it: the claim holds.
        assert_eq!(captured.evidence[0], "pointer-latency held, 3 traces kept");
        assert_eq!(
            captured.evidence[1],
            "touchpad-latency invalid, 2 traces kept"
        );
        assert_eq!(
            captured.evidence[2..],
            [
                "overview invalid, 0 traces kept",
                "window-switcher invalid, 0 traces kept",
                "app-motion not applicable, 0 traces kept"
            ]
        );
        assert_eq!(captured.unmet, None);
        assert_eq!(
            drive.drive.asked,
            [
                "attach pointer",
                "attach touchpad",
                "attach keyboard",
                "attach keyboard",
                "attach keyboard"
            ]
        );
        // Every app's every step started its app anew: none of them is on
        // the machine, so nothing was recorded.
        let steps: usize = APPS.iter().map(|app| app.steps.len()).sum();
        assert_eq!(manager.asked.len(), steps);
        assert_eq!(manager.asked[0], format!("restart {}", APPS[0].identifier));
        assert_eq!(drive.taken(), Vec::<String>::new());
    }

    /// Verifies: M22.401. Technique: partition. Oracle: specification.
    ///
    /// A desktop whose durations the claims do not know: its animations
    /// are not asked -- no key is typed for them, no trace kept -- and
    /// their records say why; the latency claims are asked as ever.
    #[test]
    fn the_animations_of_a_desktop_the_claims_do_not_know_are_not_asked() {
        let mut drive = Kept::new(Scripted {
            traces: vec![idle(), idle(), idle(), idle()],
            keyboards_refused: 0,
            asked: Vec::new(),
        });
        let settings = Settings {
            cycles: Some(2),
            seconds: None,
            samples: Some(1),
            app: None,
        };
        let unknown = animation::Error::NotOneKnown { running: 0 };
        let captured = measured(
            &mut drive,
            &settings,
            Err(&unknown),
            |bytes| {
                bytes.fill(0);
                Ok(())
            },
            &mut Session::default(),
        );
        assert_eq!(
            captured.evidence[2..],
            [
                "overview not applicable, 0 traces kept",
                "window-switcher not applicable, 0 traces kept",
                "app-motion not applicable, 0 traces kept"
            ]
        );
        // The apps' motions are asked as ever: their keyboard attached.
        assert_eq!(
            drive.drive.asked,
            ["attach pointer", "attach touchpad", "attach keyboard"],
            "{:?}",
            drive.drive.asked
        );
        let overview = captured
            .archive
            .members()
            .find(|(name, _)| *name == "capture/frames/overview/record.json")
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("the overview's record");
        assert!(overview.contains(&unknown.to_string()), "{overview}");
    }
}
