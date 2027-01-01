// SPDX-License-Identifier: Apache-2.0

//! `idle-lit` and `idle-blanked`: the desktop at rest, measured the same
//! way on atomos and on GNOME (roadmap M22.353, measurement 0337; the
//! rulebook's SP-11 and SP-20, SP-22's memory).
//!
//! Every run begins at the person's last touch: one motion of a virtual
//! pointer through uinput ([`crate::injection`]), which wakes a blanked
//! display and starts the desktop's idle time anew, so that every run of a
//! batch starts alike. Then the session is left alone for `seconds` (ten
//! minutes by default), and what the machine spent in that time is read
//! from the kernel's files alone, never from the desktop: the processor
//! package's power by RAPL, the battery's drain where it discharges and the
//! interrupts a second ([`super::power::Start`], the `power` claim's own
//! readings), and the processor time of the session's and the system's
//! control groups, every process's wakeups and proportional memory, by the
//! partition it is counted in ([`crate::accounting`]). Times and wakeups
//! are said an hour of the time between the two readings of the processes,
//! so that runs of any length compare; memory is the processes' at the
//! end. The processes are read before the package's counter starts and
//! after it stops, so that what reading them costs is not in the power.
//!
//! **The display** is read from the DRM core's own account of its atomic
//! state in debugfs (`dri/<n>/state`, a CRTC's `active=1`), which every
//! atomic driver writes, whichever compositor drives it, at the run's start
//! and end and once every [`LOOK_DURING`] within it.
//!
//! - **Lit**: the panel's backlight -- the firmware's before the platform's
//!   before a raw one, as the kernel types them -- is set to [`BACKLIGHT`]
//!   of its range before the touch settles, so that both desktops are
//!   measured at one brightness and what a desktop does at the change is
//!   over before the run. A desktop that dims or blanks during the run
//!   makes it `invalid`.
//!   (GNOME dims after four and a half minutes and blanks after five by
//!   default; the measurement's protocol turns both off for this workload,
//!   and the claim proves it was.)
//! - **Blanked**: the desktop's own blanking is waited for -- every CRTC
//!   inactive -- for at most [`BLANKING`], not asked of the desktop, and
//!   the run is measured from there, invalid where the panel lit again.
//!   A desktop that does not blank within the wait leaves the claim
//!   `unmet`.
//!
//! **A run the machine slept in is `invalid`**: the kernel's count of
//! suspends that succeeded (`/sys/power/suspend_stats/success`) is the same
//! at both ends, so that a desktop that suspended the machine at idle is
//! never measured as one that drew little; and so is a run where the count
//! could not be read, which may have slept.
//!
//! The record names the desktop by the compositor running
//! ([`session::COMPOSITORS`]) and the largest processes by memory,
//! processor time and wakeups. No bound holds it: its bound is the
//! comparison with GNOME's frozen records (`cargo xtask trend verify`),
//! so it is recorded.

use std::time::Duration;

use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use super::power::{Counted, Start, stated};
use crate::accounting::{self, Partition, Snapshot, Spent};
use crate::command::Settings;
use crate::injection::{self, Device, Hardware, Pointing};
use crate::machine::Machine;
use crate::pace::{Pace, Wall};
use crate::session;

/// The requirements the claims trace to.
pub const REQUIREMENTS: [&str; 6] = ["SP-11", "SP-20", "SP-22", "M22.353", "M22.33", "0263"];

/// Seconds at rest where none are given: the workload table's ten minutes.
pub const SECONDS: u32 = 600;

/// The backlight a lit run is measured at, in thousandths of its range.
pub const BACKLIGHT: i64 = 500;

/// The longest a blanked run waits for the desktop to blank: twice GNOME's
/// default of five minutes.
pub const BLANKING: Duration = Duration::from_mins(10);

/// How often a blanked run looks whether the desktop has blanked.
pub const LOOK: Duration = Duration::from_secs(5);

/// How often a run looks at the display while it measures: ten looks in
/// ten minutes, each a read of a debugfs file, the same on every desktop.
pub const LOOK_DURING: Duration = Duration::from_mins(1);

/// How long a lit run waits after its touch, for what the touch drew to
/// settle: a pointer's motion shows the cursor, which a desktop may fade.
pub const SETTLING: Duration = Duration::from_secs(10);

/// How long the touch's device stays after its motion, for the
/// compositor to read it: once a device is gone, evdev answers a reader
/// `ENODEV` for whatever it had not read yet.
pub const READING: Duration = Duration::from_secs(1);

/// Where the DRM core's debugfs directories are, one a device minor.
pub const DRI: &str = "/sys/kernel/debug/dri";

/// Where the backlights are.
pub const BACKLIGHTS: &str = "/sys/class/backlight";

/// The kernel's count of suspends that succeeded.
pub const SUSPENDS: &str = "/sys/power/suspend_stats/success";

/// How many processes a record names as the largest of each kind.
pub const LARGEST: usize = 10;

/// The panel a run asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    /// Lit throughout, at a fixed brightness.
    Lit,
    /// Blanked by the desktop's own idle rule.
    Blanked,
}

impl Panel {
    /// The claim's word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Lit => "idle-lit",
            Self::Blanked => "idle-blanked",
        }
    }

    /// Whether `lit`, what a look saw, is the display this panel asks for.
    const fn holds(self, lit: Option<bool>) -> bool {
        matches!(
            (self, lit),
            (Self::Lit, Some(true)) | (Self::Blanked, Some(false))
        )
    }
}

/// Whether the CRTCs of a DRM state `text` -- the debugfs file `state`
/// the DRM core writes for an atomic driver -- are active, each by its
/// `active=` line in the order written.
#[must_use]
pub fn crtcs_active(text: &str) -> Vec<bool> {
    let mut active = Vec::new();
    let mut in_crtc = false;
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            in_crtc = line.starts_with("crtc[");
        } else if in_crtc && let Some(value) = line.trim().strip_prefix("active=") {
            active.push(value == "1");
        }
    }
    active
}

/// Whether `machine`'s display is lit: some CRTC of a device active, or
/// none where no device's state could be read or none has a CRTC.
#[must_use]
pub fn lit(machine: &Machine) -> Option<bool> {
    let active: Vec<bool> = machine
        .names(DRI)
        .iter()
        .filter_map(|device| machine.text(&format!("{DRI}/{device}/state")).ok())
        .flat_map(|state| crtcs_active(&state))
        .collect();
    (!active.is_empty()).then(|| active.contains(&true))
}

/// The panel's backlight of `machine`: the firmware's first, then the
/// platform's, then a raw one, as the kernel types them, by name among
/// equals -- the one a desktop sets.
#[must_use]
pub fn backlight(machine: &Machine) -> Option<String> {
    machine.names(BACKLIGHTS).into_iter().min_by_key(|name| {
        let kind = machine
            .text(&format!("{BACKLIGHTS}/{name}/type"))
            .map_or_default(|kind| kind.trim().to_owned());
        (
            match kind.as_str() {
                "firmware" => 0,
                "platform" => 1,
                "raw" => 2,
                _ => 3,
            },
            name.clone(),
        )
    })
}

/// The backlight `name` set to [`BACKLIGHT`] of its range: the raw value
/// written.
fn brighten(machine: &Machine, name: &str) -> Result<i64, crate::machine::Error> {
    let most = machine.integer(&format!("{BACKLIGHTS}/{name}/max_brightness"))?;
    let raw = most * BACKLIGHT / 1_000;
    machine.write(&format!("{BACKLIGHTS}/{name}/brightness"), &raw.to_string())?;
    Ok(raw)
}

/// The claim asked of the machine: its touch through uinput.
#[must_use]
pub fn run(panel: Panel, machine: &Machine, settings: &Settings) -> Conclusion {
    let mut touch = || touched(&mut Hardware::new(machine, machine.uinput(), Wall));
    measured(panel, machine, settings, &mut Wall, &mut touch)
}

/// The person's last touch made through `drive`: a pointer attached, moved
/// one step, left [`READING`] for the compositor to read, and taken away.
fn touched(drive: &mut impl Pointing) -> Result<(), injection::Error> {
    drive.attach(Device::Pointer)?;
    drive.step(1)?;
    drive.pause(READING);
    drive.detach()
}

/// A record of `panel`'s claim with nothing measured yet.
fn begun(panel: Panel) -> Conclusion {
    Conclusion {
        claim: panel.word().to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Recorded,
        measures: Vec::new(),
        evidence: Vec::new(),
    }
}

/// The claim asked of `machine`, its time read and its waits made by
/// `pace`, the person's touch made by `touch`.
pub fn measured(
    panel: Panel,
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    touch: &mut impl FnMut() -> Result<(), injection::Error>,
) -> Conclusion {
    let mut record = begun(panel);
    record.evidence.push(desktop(machine));
    if let Err(error) = touch() {
        record.verdict = Verdict::Unmet;
        record.evidence.push(format!(
            "the run could not begin at a touch: {}",
            atomos_error::said(&error)
        ));
        return record;
    }
    let light = backlight(machine);
    let prepared = match panel {
        Panel::Lit => {
            let written = brightened(machine, light.as_deref(), &mut record);
            // The counters read before the settling, which outlasts what
            // their reading woke ([`Counted`]).
            let counted = Counted::of(machine, pace);
            pace.pause(counted.settling(SETTLING));
            if shown_lit(machine, &mut record) {
                Prepared::Ready(written, counted)
            } else {
                Prepared::Refused
            }
        }
        Panel::Blanked if blanked(machine, pace, &mut record) => {
            let counted = Counted::of(machine, pace);
            let settling = counted.settling(Duration::ZERO);
            if !settling.is_zero() {
                pace.pause(settling);
            }
            Prepared::Ready(None, counted)
        }
        Panel::Blanked => Prepared::Refused,
    };
    let Prepared::Ready(written, counted) = prepared else {
        return record;
    };
    let excluded = accounting::own_group(machine);
    let slept = machine.integer(SUSPENDS).ok();
    let read_from = pace.now();
    let before = Snapshot::of(machine, &excluded);
    let start = Start::of(machine, pace, counted);
    let looks = watched(panel, machine, settings, pace, &mut record);
    start.ended(machine, pace, &mut record);
    let after = Snapshot::of(machine, &excluded);
    stated(machine, &mut record);
    let milliseconds = (pace.now() - read_from) / 1_000_000;
    let spent = accounting::spent(&before, &after);
    accounted(
        &mut record,
        (&before, &after, &spent),
        &excluded,
        milliseconds,
    );
    record.evidence.push(format!(
        "the display was looked at {looks} times during the run"
    ));
    awake(machine, slept, &mut record);
    held_to_its_backlight(machine, light.as_deref().zip(written), &mut record);
    record
}

/// The run held to `machine`'s count of suspends, `slept` at its start,
/// into `record`: invalid where the machine slept, or where the count was
/// not read at either end, which leaves it unknown.
pub(super) fn awake(machine: &Machine, slept: Option<i64>, record: &mut Conclusion) {
    match (slept, machine.integer(SUSPENDS).ok()) {
        (Some(before), Some(after)) if before == after => {}
        (Some(before), Some(after)) => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "the machine slept during the run: {} suspend(s)",
                after - before
            ));
        }
        _ => {
            record.verdict = Verdict::Invalid;
            record.evidence.push(format!(
                "{SUSPENDS} could not be read: whether the machine slept is not known"
            ));
        }
    }
}

/// The run's `seconds` waited out, the display looked at every
/// [`LOOK_DURING`] and a look that did not see `panel`'s display said into
/// `record` and made it invalid: the looks made.
fn watched(
    panel: Panel,
    machine: &Machine,
    settings: &Settings,
    pace: &mut impl Pace,
    record: &mut Conclusion,
) -> u32 {
    let mut left = Duration::from_secs(u64::from(settings.seconds.unwrap_or(SECONDS)));
    let mut looks = 0;
    while !left.is_zero() {
        let wait = left.min(LOOK_DURING);
        pace.pause(wait);
        left -= wait;
        looks += 1;
        let seen = lit(machine);
        if !panel.holds(seen) && record.verdict != Verdict::Invalid {
            record.verdict = Verdict::Invalid;
            let saw = match seen {
                Some(true) => "saw the display lit",
                Some(false) => "saw the display blanked",
                None => "could not read the display's state",
            };
            record.evidence.push(format!(
                "look {looks} {saw} during the {} run",
                panel.word()
            ));
        }
    }
    looks
}

/// Which desktop runs on `machine`, said by its compositor's program.
pub(super) fn desktop(machine: &Machine) -> String {
    let found: Vec<String> = session::COMPOSITORS
        .iter()
        .filter_map(|(program, name)| {
            let pids = session::running(machine, program);
            (!pids.is_empty()).then(|| format!("{name} ({program})"))
        })
        .collect();
    if found.is_empty() {
        "the desktop: no compositor this harness knows runs".to_owned()
    } else {
        format!("the desktop: {}", found.join(", "))
    }
}

/// Whether a run could be made ready.
enum Prepared {
    /// It could not: the record says why.
    Refused,
    /// It is, with the backlight's raw value written where one was, and
    /// the power counters read before its settling.
    Ready(Option<i64>, Counted),
}

/// Whether the display is lit as a lit run begins; the record said and
/// judged where it is not, or cannot be known.
pub(super) fn shown_lit(machine: &Machine, record: &mut Conclusion) -> bool {
    match lit(machine) {
        Some(true) => true,
        Some(false) => {
            record.verdict = Verdict::Invalid;
            record
                .evidence
                .push("the display was blanked when the lit run began".to_owned());
            false
        }
        None => {
            record.verdict = Verdict::Unmet;
            record.evidence.push(format!(
                "no DRM device's atomic state could be read under {DRI}: whether the display is lit cannot be known"
            ));
            false
        }
    }
}

/// The backlight `light`, where the machine has one, set for a lit run and
/// said into `record`: the raw value written, where it could be.
pub(super) fn brightened(
    machine: &Machine,
    light: Option<&str>,
    record: &mut Conclusion,
) -> Option<i64> {
    match light.map(|name| (name, brighten(machine, name))) {
        Some((name, Ok(raw))) => {
            record.evidence.push(format!(
                "the backlight {name} was set to {raw}, {BACKLIGHT} per mille of its range"
            ));
            Some(raw)
        }
        Some((name, Err(error))) => {
            record.evidence.push(format!(
                "the backlight {name} could not be set: {}",
                atomos_error::said(&error)
            ));
            None
        }
        None => {
            record
                .evidence
                .push("the machine has no backlight".to_owned());
            None
        }
    }
}

/// A blanked run made ready: the desktop's own blanking waited for. False,
/// with the record said, where it did not come.
fn blanked(machine: &Machine, pace: &mut impl Pace, record: &mut Conclusion) -> bool {
    let began = pace.now();
    loop {
        match lit(machine) {
            Some(false) => {
                record.evidence.push(format!(
                    "the desktop blanked the display {} s after the touch",
                    (pace.now() - began) / 1_000_000_000
                ));
                return true;
            }
            None => {
                record.verdict = Verdict::Unmet;
                record.evidence.push(format!(
                    "no DRM device's atomic state could be read under {DRI}: whether the display is blanked cannot be known"
                ));
                return false;
            }
            Some(true) => {}
        }
        if pace.now() - began >= i64::try_from(BLANKING.as_nanos()).unwrap_or(i64::MAX) {
            record.verdict = Verdict::Unmet;
            record.evidence.push(format!(
                "the desktop did not blank the display within {} s",
                BLANKING.as_secs()
            ));
            return false;
        }
        pace.pause(LOOK);
    }
}

/// A lit run's backlight, `light` -- its name and the raw value written --
/// where it was set, measured at the run's end and held to what was written
/// within one of its steps: invalid where the desktop changed it, and
/// where it could not be read, as nobody then knows. (The display itself
/// was looked at last at the run's end.)
pub(super) fn held_to_its_backlight(
    machine: &Machine,
    light: Option<(&str, i64)>,
    record: &mut Conclusion,
) {
    let Some((name, written)) = light else {
        return;
    };
    let read = |file: &str| machine.integer(&format!("{BACKLIGHTS}/{name}/{file}")).ok();
    let (Some(actual), Some(most)) = (
        read("actual_brightness"),
        read("max_brightness").filter(|most| *most > 0),
    ) else {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "the backlight {name} could not be read at the run's end: whether the desktop changed it is not known"
        ));
        return;
    };
    record.measures.push(Measure::new(
        "backlight",
        actual * 1_000 / most,
        Unit::PerMille,
    ));
    if (actual - written).abs() > 1 {
        record.verdict = Verdict::Invalid;
        record.evidence.push(format!(
            "the desktop changed the backlight during the run: {actual} at its end, not the {written} written"
        ));
    }
}

/// `count` an hour, counted over `milliseconds`.
fn hourly(count: u64, milliseconds: i64) -> i64 {
    let count = i64::try_from(count).unwrap_or(i64::MAX);
    count.saturating_mul(3_600_000) / milliseconds.max(1)
}

/// What the processes spent, `(before, after, spent)`, measured into
/// `record`: each partition's processor time and wakeups an hour and its
/// memory, and the largest processes named.
pub(super) fn accounted(
    record: &mut Conclusion,
    (before, after, spent): (&Snapshot, &Snapshot, &[Spent]),
    excluded: &str,
    milliseconds: i64,
) {
    for partition in Partition::ALL {
        let sums = accounting::summed(spent, partition);
        let word = partition.word();
        match accounting::processor_time((before, after), spent, partition, excluded) {
            Some(time) => record.measures.push(Measure::new(
                &format!("{word}-processor-time-per-hour"),
                hourly(time, milliseconds),
                Unit::Milliseconds,
            )),
            None => record.evidence.push(format!(
                "the {word}'s processor time was not measured: no control group's account could be read under {}",
                accounting::CGROUP
            )),
        }
        if sums.processes == 0 {
            record.evidence.push(format!(
                "no process of the {word} was read: its wakeups and memory were not measured"
            ));
        } else {
            record.measures.push(Measure::new(
                &format!("{word}-wakeups-per-hour"),
                hourly(sums.wakeups, milliseconds),
                Unit::Count,
            ));
            if partition != Partition::Kernel {
                record.measures.push(Measure::new(
                    &format!("{word}-pss"),
                    i64::try_from(sums.pss).unwrap_or(i64::MAX),
                    Unit::Bytes,
                ));
            }
        }
        record.measures.push(Measure::new(
            &format!("{word}-processes"),
            i64::try_from(sums.processes).unwrap_or(i64::MAX),
            Unit::Count,
        ));
    }
    for (kind, key, unit) in [
        (
            "memory",
            (|p: &Spent| p.pss.unwrap_or(0) / 1024) as fn(&Spent) -> u64,
            " KiB",
        ),
        ("processor time", |p: &Spent| p.milliseconds, " ms"),
        ("wakeups", |p: &Spent| p.wakeups, ""),
    ] {
        let named: Vec<String> = accounting::largest(spent, LARGEST, key)
            .iter()
            .map(|process| {
                format!(
                    "{} ({}) {}{unit}",
                    process.name,
                    process.partition.word(),
                    key(process)
                )
            })
            .collect();
        if !named.is_empty() {
            record
                .evidence
                .push(format!("the largest by {kind}: {}", named.join(", ")));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_test_record::{Conclusion, Unit, Verdict};

    use super::{
        BLANKING, DRI, LOOK, LOOK_DURING, Panel, SETTLING, backlight, crtcs_active, lit, measured,
    };
    use crate::command::Settings;
    use crate::injection;
    use crate::machine::Machine;
    use crate::pace::Pace;

    const LIT: &str = "plane[31]: plane 1A\n\tcrtc=pipe A\n\tactive=9\ncrtc[51]: pipe A\n\tenable=1\n\tactive=1\n\tself_refresh_active=0\ncrtc[52]: pipe B\n\tenable=0\n\tactive=0\nconnector[236]: eDP-1\n\tcrtc=pipe A\n";
    const DARK: &str = "crtc[51]: pipe A\n\tenable=1\n\tactive=0\nconnector[236]: eDP-1\n";
    const STATE: &str = "/sys/kernel/debug/dri/1/state";
    const PERSON: &str = "/sys/fs/cgroup/user.slice/user-1000.slice/cpu.stat";
    const USERS: &str = "/sys/fs/cgroup/user.slice/cpu.stat";
    const BRIGHTNESS: &str = "/sys/class/backlight/intel_backlight/brightness";

    #[test]
    fn a_crtc_s_activity_is_read_from_its_own_block_alone() {
        // The plane's "active=9" is not a CRTC's.
        assert_eq!(crtcs_active(LIT), [true, false]);
        assert_eq!(crtcs_active(DARK), [false]);
        assert_eq!(
            crtcs_active("connector[1]: DP-1\n\tactive=1\n"),
            Vec::<bool>::new()
        );
    }

    /// A machine laid out with one DRM device in `state`, a backlight of
    /// 1000 steps at `actual`, RAPL, the suspend count, a person's control
    /// group and one person's process.
    fn laid_out(directory: &std::path::Path, state: &str, actual: &str) -> Machine {
        let machine = Machine::under(directory);
        for directory in [
            "/sys/kernel/debug/dri/1",
            "/sys/class/backlight/intel_backlight",
            "/sys/class/powercap/intel-rapl:0",
            "/sys/power/suspend_stats",
            "/sys/fs/cgroup/user.slice/user-1000.slice",
            "/proc/self",
            "/proc/2000/task/2000",
        ] {
            std::fs::create_dir_all(machine.path(directory)).expect("laid out");
        }
        for (path, contents) in [
            (STATE, state),
            (
                "/sys/class/backlight/intel_backlight/max_brightness",
                "1000\n",
            ),
            (
                "/sys/class/backlight/intel_backlight/actual_brightness",
                actual,
            ),
            ("/sys/class/backlight/intel_backlight/type", "raw\n"),
            ("/sys/class/powercap/intel-rapl:0/energy_uj", "0\n"),
            (
                "/sys/class/powercap/intel-rapl:0/max_energy_range_uj",
                "262143328850\n",
            ),
            ("/sys/power/suspend_stats/success", "4\n"),
            (PERSON, "usage_usec 0\n"),
            (USERS, "usage_usec 0\n"),
            ("/proc/self/cgroup", "0::/system.slice/harness.service\n"),
            (
                "/proc/2000/cgroup",
                "0::/user.slice/user-1000.slice/session-2.scope\n",
            ),
            ("/proc/2000/comm", "gnome-shell\n"),
            ("/proc/2000/smaps_rollup", "Pss: 102400 kB\n"),
        ] {
            machine.write(path, contents).expect("written");
        }
        Rest::counted(&machine, 0);
        machine
    }

    /// A clock whose waits move the machine on: at each look during a run,
    /// the package by 1.5 W, the session's group by 60 ms and its process
    /// by 6 ticks and 10 wakeups; and the display's state or the backlight
    /// changed at the look named.
    struct Rest {
        machine: Machine,
        now: i64,
        pauses: u32,
        looks: u32,
        state_at: Option<(u32, &'static str)>,
        unread_at: Option<u32>,
        actual_at_end: Option<&'static str>,
        suspended: bool,
        brightness_while_settling: Option<String>,
    }

    impl Rest {
        fn new(machine: &Machine) -> Self {
            Self {
                machine: machine.clone(),
                now: 0,
                pauses: 0,
                looks: 0,
                state_at: None,
                unread_at: None,
                actual_at_end: None,
                suspended: false,
                brightness_while_settling: None,
            }
        }

        /// The counters after `looks` looks.
        fn counted(machine: &Machine, looks: u32) {
            let looks = u64::from(looks);
            for (path, contents) in [
                ("/sys/class/powercap/intel-rapl:0/energy_uj", (90_000_000 * looks).to_string()),
                (PERSON, format!("usage_usec {}\n", 60_000 * looks)),
                (USERS, format!("usage_usec {}\n", 60_000 * looks)),
                ("/proc/2000/stat", format!("2000 (gnome-shell) S 1 2000 2000 0 -1 4194560 0 0 0 0 {} 0 0 0 20 0 4 0 77 1 1\n", 100 + 6 * looks)),
                ("/proc/2000/task/2000/stat", "2000 (gnome-shell) S 1 2000 2000 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 4 0 77 1 1\n".to_owned()),
                ("/proc/2000/task/2000/status", format!("voluntary_ctxt_switches:\t{}\n", 10 + 10 * looks)),
            ] {
                // A file of a directory the test removed stays away.
                if machine.path(path).parent().is_some_and(std::path::Path::is_dir) {
                    machine.write(path, &contents).expect("written");
                }
            }
        }
    }

    impl Pace for Rest {
        fn now(&mut self) -> i64 {
            self.now
        }

        fn pause(&mut self, duration: Duration) {
            self.now += i64::try_from(duration.as_nanos()).expect("short");
            self.pauses += 1;
            if duration == SETTLING {
                self.brightness_while_settling = self.machine.text(BRIGHTNESS).ok();
            }
            if duration == LOOK_DURING {
                self.looks += 1;
                Self::counted(&self.machine, self.looks);
                if self.looks == 10 {
                    if let Some(actual) = self.actual_at_end {
                        self.machine
                            .write(
                                "/sys/class/backlight/intel_backlight/actual_brightness",
                                actual,
                            )
                            .expect("written");
                    }
                    if self.suspended {
                        self.machine
                            .write("/sys/power/suspend_stats/success", "5\n")
                            .expect("written");
                    }
                }
            }
            if let Some((at, state)) = self.state_at
                && self.pauses == at
            {
                self.machine.write(STATE, state).expect("written");
            }
            if self.unread_at == Some(self.pauses) {
                std::fs::remove_file(self.machine.path(STATE)).expect("removed");
            }
        }
    }

    fn value(record: &Conclusion, name: &str) -> Option<(i64, Unit)> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| (measure.value, measure.unit))
    }

    fn touched() -> impl FnMut() -> Result<(), injection::Error> {
        || Ok(())
    }

    fn asked(panel: Panel, machine: &Machine, pace: &mut Rest) -> Conclusion {
        measured(panel, machine, &Settings::default(), pace, &mut touched())
    }

    #[test]
    fn a_lit_rest_is_measured_by_partition_at_the_set_backlight() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut pace = Rest::new(&machine);
        let mut touches = 0;
        let record = measured(
            Panel::Lit,
            &machine,
            &Settings::default(),
            &mut pace,
            &mut || {
                touches += 1;
                Ok(())
            },
        );
        assert_eq!(touches, 1, "the run begins at one touch");
        assert_eq!(
            pace.brightness_while_settling.as_deref(),
            Some("500"),
            "the backlight is set before the touch settles"
        );
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "idle-lit");
        assert_eq!(
            machine
                .text("/sys/class/backlight/intel_backlight/brightness")
                .expect("set"),
            "500"
        );
        assert_eq!(
            value(&record, "package-power"),
            Some((1_500, Unit::Milliwatts))
        );
        // 600 ms of the person's group and 100 wakeups in ten minutes:
        // 3,600 ms and 600 an hour.
        assert_eq!(
            value(&record, "session-processor-time-per-hour"),
            Some((3_600, Unit::Milliseconds))
        );
        assert_eq!(
            value(&record, "system-processor-time-per-hour"),
            Some((0, Unit::Milliseconds))
        );
        assert_eq!(
            value(&record, "session-wakeups-per-hour"),
            Some((600, Unit::Count))
        );
        assert_eq!(
            value(&record, "session-pss"),
            Some((104_857_600, Unit::Bytes))
        );
        // No process of the system or the kernel in this machine: said, and
        // no nought written for what was not read.
        assert_eq!(value(&record, "system-pss"), None);
        assert_eq!(value(&record, "kernel-wakeups-per-hour"), None);
        assert_eq!(value(&record, "kernel-pss"), None);
        assert_eq!(value(&record, "system-processes"), Some((0, Unit::Count)));
        assert_eq!(value(&record, "backlight"), Some((500, Unit::PerMille)));
        for line in [
            "the desktop: no compositor this harness knows runs",
            "the backlight intel_backlight was set to 500, 500 per mille of its range",
            "the largest by memory: gnome-shell (session) 102400 KiB",
            "the largest by processor time: gnome-shell (session) 600 ms",
            "the largest by wakeups: gnome-shell (session) 100",
            "the display was looked at 10 times during the run",
            "no process of the system was read: its wakeups and memory were not measured",
            "no process of the kernel was read: its wakeups and memory were not measured",
        ] {
            assert!(
                record.evidence.contains(&line.to_owned()),
                "{line}: {record:?}"
            );
        }
    }

    /// A pointer that says what was done with it.
    struct Touch {
        done: Vec<&'static str>,
        step_fails: bool,
    }

    impl injection::Drive for Touch {
        fn detach(&mut self) -> Result<(), injection::Error> {
            self.done.push("detach");
            Ok(())
        }

        fn pause(&mut self, _: Duration) {
            self.done.push("pause");
        }
    }

    #[test]
    fn the_touch_double_says_a_pause_too() {
        let mut touch = Touch {
            done: Vec::new(),
            step_fails: false,
        };
        injection::Drive::pause(&mut touch, LOOK);
        assert_eq!(touch.done, ["pause"]);
    }

    impl injection::Pointing for Touch {
        fn attach(&mut self, device: injection::Device) -> Result<String, injection::Error> {
            assert_eq!(device, injection::Device::Pointer);
            self.done.push("attach");
            Ok("event9".to_owned())
        }

        fn step(&mut self, index: u32) -> Result<(), injection::Error> {
            assert_eq!(index, 1);
            self.done.push("step");
            if self.step_fails {
                Err(injection::Error::Detached)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn the_touch_attaches_a_pointer_moves_it_once_and_takes_it_away() {
        let mut touch = Touch {
            done: Vec::new(),
            step_fails: false,
        };
        assert!(super::touched(&mut touch).is_ok());
        assert_eq!(touch.done, ["attach", "step", "pause", "detach"]);
        let mut failing = Touch {
            done: Vec::new(),
            step_fails: true,
        };
        assert!(matches!(
            super::touched(&mut failing),
            Err(injection::Error::Detached)
        ));
        assert_eq!(failing.done, ["attach", "step"]);
    }

    #[test]
    fn a_backlight_unread_at_the_end_and_a_machine_without_processes_are_said_by_what_is_missing() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        std::fs::remove_file(
            machine.path("/sys/class/backlight/intel_backlight/actual_brightness"),
        )
        .expect("removed");
        std::fs::remove_dir_all(machine.path("/proc/2000")).expect("removed");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(value(&record, "backlight"), None);
        assert!(record.evidence.contains(
            &"the backlight intel_backlight could not be read at the run's end: whether the desktop changed it is not known"
                .to_owned()
        ));
        assert_eq!(value(&record, "session-processes"), Some((0, Unit::Count)));
        assert_eq!(value(&record, "session-wakeups-per-hour"), None);
        assert_eq!(value(&record, "session-pss"), None);
        assert!(
            record.evidence.contains(
                &"no process of the session was read: its wakeups and memory were not measured"
                    .to_owned()
            )
        );
        assert!(
            record
                .evidence
                .iter()
                .all(|line| !line.starts_with("the largest by")),
            "{record:?}"
        );
    }

    #[test]
    fn a_kernel_thread_s_wakeups_are_counted_and_its_memory_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        std::fs::create_dir_all(machine.path("/proc/2/task/2")).expect("laid out");
        // kthreadd: its flags carry PF_KTHREAD (0x200000), it has no
        // memory of its own to read, and it did not wake during the run.
        let stat = "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 2 0 0\n";
        for (path, contents) in [
            ("/proc/2/cgroup", "0::/\n"),
            ("/proc/2/comm", "kthreadd\n"),
            ("/proc/2/stat", stat),
            ("/proc/2/task/2/stat", stat),
            ("/proc/2/task/2/status", "voluntary_ctxt_switches:\t50\n"),
        ] {
            machine.write(path, contents).expect("written");
        }
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(value(&record, "kernel-processes"), Some((1, Unit::Count)));
        assert_eq!(
            value(&record, "kernel-wakeups-per-hour"),
            Some((0, Unit::Count))
        );
        assert_eq!(value(&record, "kernel-pss"), None);
        assert!(
            record
                .evidence
                .iter()
                .all(|line| !line.starts_with("no process of the kernel")),
            "{record:?}"
        );
    }

    #[test]
    fn a_lit_rest_the_desktop_dimmed_blanked_or_slept_in_is_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut dimmed = Rest::new(&machine);
        dimmed.actual_at_end = Some("120\n");
        let record = asked(Panel::Lit, &machine, &mut dimmed);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(record.evidence.contains(
            &"the desktop changed the backlight during the run: 120 at its end, not the 500 written".to_owned()
        ));
        // Blanked at the third look: seen then, and said once.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut blanking = Rest::new(&machine);
        blanking.state_at = Some((4, DARK));
        let record = {
            let mut pace = blanking;
            let record = asked(Panel::Lit, &machine, &mut pace);
            assert_eq!(pace.looks, 10);
            record
        };
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .contains(&"look 3 saw the display blanked during the idle-lit run".to_owned()),
            "{record:?}"
        );
        // A look that cannot read the display's state says so.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut unread = Rest::new(&machine);
        unread.unread_at = Some(3);
        let record = asked(Panel::Lit, &machine, &mut unread);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record.evidence.contains(
                &"look 2 could not read the display's state during the idle-lit run".to_owned()
            ),
            "{record:?}"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut slept = Rest::new(&machine);
        slept.suspended = true;
        let record = asked(Panel::Lit, &machine, &mut slept);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .contains(&"the machine slept during the run: 1 suspend(s)".to_owned())
        );
    }

    #[test]
    fn a_lit_rest_needs_a_touch_and_a_lit_display_it_can_see() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), DARK, "500\n");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(record.measures, Vec::<atomos_test_record::Measure>::new());
        std::fs::remove_file(machine.path(STATE)).expect("removed");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(lit(&machine), None);
        assert_eq!(
            record.evidence[2],
            format!(
                "no DRM device's atomic state could be read under {DRI}: whether the display is lit cannot be known"
            )
        );
        // A run that cannot begin at a touch is not asked.
        let record = measured(
            Panel::Lit,
            &machine,
            &Settings::default(),
            &mut Rest::new(&machine),
            &mut || Err(injection::Error::NoNode("event9".to_owned())),
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[1].starts_with("the run could not begin at a touch: "),
            "{record:?}"
        );
    }

    #[test]
    fn the_panel_s_backlight_is_the_firmware_s_and_its_absence_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        for (name, kind) in [
            ("acpi_video0", "firmware"),
            ("zz_platform", "platform"),
            ("aa_unknown", "other"),
        ] {
            std::fs::create_dir_all(machine.path(&format!("/sys/class/backlight/{name}")))
                .expect("laid out");
            machine
                .write(&format!("/sys/class/backlight/{name}/type"), kind)
                .expect("written");
        }
        assert_eq!(backlight(&machine).as_deref(), Some("acpi_video0"));
        std::fs::remove_dir_all(machine.path("/sys/class/backlight/acpi_video0")).expect("removed");
        assert_eq!(backlight(&machine).as_deref(), Some("zz_platform"));
        // Without one, the run is measured and says so.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        std::fs::remove_dir_all(machine.path("/sys/class/backlight/intel_backlight"))
            .expect("removed");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Recorded);
        assert!(
            record
                .evidence
                .contains(&"the machine has no backlight".to_owned())
        );
        assert_eq!(value(&record, "backlight"), None);
        // A backlight whose brightness cannot be written is said.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        std::fs::remove_file(machine.path("/sys/class/backlight/intel_backlight/max_brightness"))
            .expect("removed");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert!(record.evidence.iter().any(|line| line.starts_with(
            "the backlight intel_backlight could not be set: /sys/class/backlight/intel_backlight/max_brightness could not be read"
        )));
        assert_eq!(value(&record, "backlight"), None);
    }

    #[test]
    fn a_blanked_rest_waits_for_the_desktop_s_own_blanking() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut pace = Rest::new(&machine);
        pace.state_at = Some((1, DARK));
        let record = asked(Panel::Blanked, &machine, &mut pace);
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "idle-blanked");
        assert!(
            record
                .evidence
                .contains(&"the desktop blanked the display 5 s after the touch".to_owned())
        );
        assert_eq!(value(&record, "backlight"), None);
        assert_eq!(
            value(&record, "package-power"),
            Some((1_500, Unit::Milliwatts))
        );
    }

    #[test]
    fn a_desktop_that_never_blanks_leaves_the_blanked_rest_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        let mut pace = Rest::new(&machine);
        let record = asked(Panel::Blanked, &machine, &mut pace);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.measures, Vec::<atomos_test_record::Measure>::new());
        assert_eq!(
            u64::from(pace.pauses),
            BLANKING.as_secs() / LOOK.as_secs(),
            "a look every {} s until the bound",
            LOOK.as_secs()
        );
        std::fs::remove_file(machine.path(STATE)).expect("removed");
        let record = asked(Panel::Blanked, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Unmet);
    }

    #[test]
    fn a_blanked_rest_the_display_lit_again_in_is_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), DARK, "500\n");
        let mut pace = Rest::new(&machine);
        pace.state_at = Some((1, LIT));
        let record = measured(
            Panel::Blanked,
            &machine,
            &Settings {
                seconds: Some(60),
                ..Settings::default()
            },
            &mut pace,
            &mut touched(),
        );
        assert_eq!(record.verdict, Verdict::Invalid);
        assert!(
            record
                .evidence
                .contains(&"look 1 saw the display lit during the idle-blanked run".to_owned()),
            "{record:?}"
        );
        assert!(
            record
                .evidence
                .contains(&"the desktop blanked the display 0 s after the touch".to_owned())
        );
    }

    /// Verifies: M22.33's idle runs, said where unmeasured; one that may
    /// have slept invalid. Technique: error guessing. Oracle: decision
    /// 0263's verdicts.
    #[test]
    fn a_machine_without_control_groups_or_a_suspend_count_says_what_it_did_not_measure() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        std::fs::remove_dir_all(machine.path("/sys/fs/cgroup")).expect("removed");
        std::fs::remove_dir_all(machine.path("/sys/power")).expect("removed");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(value(&record, "session-processor-time-per-hour"), None);
        assert_eq!(
            value(&record, "kernel-processor-time-per-hour"),
            Some((0, Unit::Milliseconds))
        );
        assert!(record.evidence.contains(&"the session's processor time was not measured: no control group's account could be read under /sys/fs/cgroup".to_owned()));
        assert!(record.evidence.contains(&"/sys/power/suspend_stats/success could not be read: whether the machine slept is not known".to_owned()));
    }

    #[test]
    fn the_desktop_is_named_by_its_compositor_s_program() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), LIT, "500\n");
        std::os::unix::fs::symlink("/usr/bin/gnome-shell", machine.path("/proc/2000/exe"))
            .expect("linked");
        let record = asked(Panel::Lit, &machine, &mut Rest::new(&machine));
        assert_eq!(
            record.evidence[0],
            "the desktop: GNOME (/usr/bin/gnome-shell)"
        );
    }
}
