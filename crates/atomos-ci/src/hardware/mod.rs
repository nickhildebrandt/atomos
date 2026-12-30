// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask hardware`: the hardware test harness driven from the
//! developer's machine (roadmap M22.33, decision 0263) -- every tool of the
//! project lives in the CI folder.
//!
//! `run` asks the machine under test one claim. It copies the harness's
//! program -- `atomos-hardware-harness`, which links the product the
//! driver does not, built on a build machine and named with `--program`:
//! the driver builds nothing, as nothing is built where it runs -- over
//! SSH into the machine's `/run/atomos-hardware-harness/`, where it stays
//! until the machine's next boot empties that memory file system; starts it
//! there as a transient unit of root's whose output goes to files beside
//! it, so that no connection carries a claim that sleeps the machine; looks
//! at the unit with short, fresh connections until it ended, a look the
//! machine does not answer -- asleep, its link coming back -- tolerated
//! until the claim's time is up; reads the record it said ([`record`]),
//! takes the unit and its two files away, and keeps the record in the
//! machine's trend file with when, on which boot of which image, by which
//! harness and with which status the program ended, and what drew the
//! machine's frames: the renderer the session's compositor last named in
//! that boot's journal, or `unknown`. A claim that judges a GPU's frames --
//! a pointer's or a touchpad's way to the screen -- fails where they were
//! drawn in software, and a figure of one is invalid where nothing named
//! the renderer ([`record::judged`]).
//!
//! `reboot` is the claim the driver asks itself, because the harness does
//! not outlive it: the machine restarted -- the reason written to its
//! journal first -- comes back within its time, answers with the same host
//! key (decisions 0033 and 0065: sealed to its TPM, so that it survives a
//! reboot) and runs
//! the same image, which it can prove only where both boots name their
//! verity root hash; runtime files under `/run/` named with `--restore`,
//! which a reboot takes away, are written back after it, and each unit a
//! drop-in among them belongs to restarted once. A machine that came back
//! with another host key is asked nothing more, and the record says which
//! files were not written back.
//!
//! `reboot --rollback` is the rollback through the machine's own boot
//! counting (Q-320, M9.19): before the restart the harness arms a trial --
//! the running UKI under a counted entry with one parameter more, which
//! atomos-init refuses (decision 0102), so the machine starts again by
//! itself and systemd-boot falls back to the version it ran -- and after
//! it the harness judges that the trial was started once and the machine
//! came back, uncounted, on that version, and takes the trial away. A
//! trial the harness does not arm -- Secure Boot on, a boot already
//! counted, the loader's ESP not on the disk the machine runs from -- is
//! the record, and nothing restarts.
//!
//! `capture` asks the harness's `capture <topic>` ([`capture`]): what the
//! machine's hardware is, written into an archive the harness's privacy
//! check passed, pulled into the developer's private archive and taken
//! away on the machine.
//!
//! `compare` holds one desktop's trend against another's ([`compare`]):
//! atomos against GNOME's frozen records, figure by figure, by the rule
//! measurement 0337 fixed before the first run.
//!
//! Exit: 0 the claim held or was recorded, 1 it failed, 2 it was unmet --
//! a skip, as the CI's 2 is -- 3 a usage error, and 75 (`EX_TEMPFAIL`) the
//! machine could not be reached or the measure was invalid: run it again.

pub mod capture;
pub mod combined;
pub mod compare;
pub mod headless;
pub mod record;
pub mod remote;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_output::Output;

use self::record::{Measure, Record, Row, Unit, Verdict};
use self::remote::{CONNECT, HOST_KEY_REFUSED, Identity, Remote, UNREACHED};
use crate::continuous::tables::Second;
use crate::process::{self, Said};

/// What `cargo xtask hardware help` says.
pub const USAGE: &str = "\
usage: cargo xtask hardware <command> ...

commands:
  run --machine <user@host> --program <file> [--known-hosts <file>] [--trend <file>]
      [--within <seconds>] <claim> [--cycles <n>] [--seconds <n>] [--samples <n>]
      [--app <app>]
                     one claim asked of the machine under test: the harness's program
                     (built on a build machine, named with --program) copied into the
                     machine's /run, started there as a unit of root's, looked at until
                     it ended -- within what its numbers size unless --within says --
                     and its record kept in the trend
  reboot --machine <user@host> --reason <text> [--known-hosts <file>] [--trend <file>]
      [--within <seconds>] [--restore <path>]... [--rollback --program <file>]
                     the machine restarted, the reason in its journal: back within its
                     time (600 s unless --within says), with the same host key and image;
                     each runtime file named with --restore written back after it, and
                     the unit a drop-in among them belongs to restarted; with --rollback,
                     a version that cannot start put on trial first through the machine's
                     own boot counting, and the machine back on the version it ran (900 s)
  capture --machine <user@host> --program <file> [--known-hosts <file>] [--trend <file>]
      [--archive <directory>] [--within <seconds>] <topic> [--samples <n>] [--cycles <n>]
      [--seconds <n>]
                     what the machine's hardware is, captured by the harness into an
                     archive its privacy check found no identifier of the machine in,
                     pulled into the private archive (--archive, or the machine's state:
                     a directory of yours alone, never inside a Git repository) as a file
                     of mode 0600, and taken away on the machine
  compare --reference <trend> --candidate <trend> [--again <trend>]
                     one desktop's records held against another's -- atomos against
                     GNOME's frozen ones -- figure by figure: the Hodges-Lehmann estimate
                     and its exact 99 % interval against each figure's least change
                     (raised to the candidate's own noise, from a second trend of its
                     image, --again): better, equal within noise, worse or undecided;
                     a figure one trend lacks is said not comparable
  headless --machine <user@host> [--known-hosts <file>] [--trend <file>]
                     the compositor started headless on the machine, a unit of root's
                     until it serves: held where it names the GPU's render node it draws
                     on and serves DMA-BUF buffers at version 5 on that node; then stopped,
                     and its record kept in the trend
  help               this

claims: suspend, power, thermal, gpu, renderer, cursor-plane, pointer-latency,
        touchpad-latency, gestures, clicks, overview, window-switcher, files-resize,
        files-resize-reference (GNOME Files, opened by its operator over the folder
        the claim lays out; --samples: their runs, given 70 s each and fifteen
        minutes besides unless --within says), typed-at-once and clicked-at-once
        (Super, then the app's name and Return at a fast typist's pace, or its dock
        item clicked, with no pause: run once after each start; --app: files or
        weather, files where none is), app-motion, click-after-drag, lid, camera,
        camera-path (the Camera opened in the person's session, its first picture
        and frames, its modes switched; --seconds watched, 10 unless said),
        camera-record (a video of --seconds, 20 unless said, recorded and removed;
        its playing waits for a player), sound, wifi, idle-memory, idle-lit,
        idle-blanked, attack-surface,
        app-memory (each app's memory alone on the GPU against its budget,
        --samples: the most starts of each app cold and warm, 15 to 45),
        app-starts (each app's start alone on the GPU, phase by phase, recorded;
        --samples: the starts counted of each app cold and warm, 15, at most 45),
        app-starts-uncached (the same with Mesa's shader cache off, set in the
        person's manager for the run alone), app-searches (five apps opened by
        name through the search, what it started before Return; --samples: the
        starts counted of each, 5, at most 15), storm, seal-opening (how this
        start opened what the TPM seals: run once after each start), restore-rate
        (a scratch file of /srv/work written for --seconds, at most --samples MiB,
        and read back past the cache), undriven-graphics (an NVIDIA card no driver
        takes asleep and cut from its power), typing and scrolling (the desktop's
        energy while prose is typed into the text editor, or a folder of Files
        scrolled with two fingers, for --seconds, 300 by default), and rollback,
        which judges a trial reboot --rollback left on the machine and takes it
        away; the firmware's and the TPM's: boot-authority, unlock-policy,
        tpm-parameters
topics: firmware, display, frames (--samples: each latency claim's motions,
        --cycles: each animation's and each app step's runs), input, power, kms,
        suspend (--cycles, --seconds: the suspend claim's), gestures (--seconds
        recorded while a person at the machine follows the script, said here
        before it starts, then as the recording starts and ends), tpm, variables,
        sound, camera, wifi, bluetooth, devices, kdf
a test machine alone: app-motion, click-after-drag and capture frames start the
        person's apps anew, and are refused (2) on a machine without the mark
        /var/lib/atomos-hardware-harness/test-machine; a claim that acts in the
        session first waits for 30 minutes without a person's input, which its
        time, named or sized, has on top
the trend: --trend, or $XDG_STATE_HOME/atomos-ci/hardware/<host>/trend.jsonl
the captures: --archive, or $XDG_STATE_HOME/atomos-ci/hardware/<host>/captures/

exit: 0 held or recorded, 1 failed, 2 not applicable (a skip), 3 usage,
      75 the machine unreachable or the measure invalid: run again;
      compare: 0 no figure worse, 1 a figure worse, 65 a trend of mixed images,
      74 a trend unreadable
";

/// A usage error's status, as every task of the driver's.
pub const USAGE_STATUS: u8 = crate::task::USAGE;

/// The status of a run the machine could not be reached for: to be run
/// again.
pub const AGAIN: u8 = 75;

/// The claims the harness asks, by the words it takes them by.
pub const CLAIMS: [&str; 42] = [
    "suspend",
    "power",
    "thermal",
    "gpu",
    "renderer",
    "cursor-plane",
    "pointer-latency",
    "touchpad-latency",
    "gestures",
    "clicks",
    "overview",
    "window-switcher",
    "files-resize",
    "files-resize-reference",
    "typed-at-once",
    "clicked-at-once",
    "app-motion",
    "click-after-drag",
    "lid",
    "camera",
    "camera-path",
    "camera-record",
    "sound",
    "wifi",
    "idle-memory",
    "rollback",
    "boot-authority",
    "unlock-policy",
    "tpm-parameters",
    "idle-lit",
    "idle-blanked",
    "attack-surface",
    "app-memory",
    "app-starts",
    "app-starts-uncached",
    "app-searches",
    "storm",
    "seal-opening",
    "restore-rate",
    "undriven-graphics",
    "typing",
    "scrolling",
];

/// The claims that take `--app`: the app they open at once after Super.
pub const AT_ONCE: [&str; 2] = ["typed-at-once", "clicked-at-once"];

/// The apps [`AT_ONCE`]'s claims open, by the words `--app` names them by
/// (the harness's `claims::at_once::App::ALL`, whose words the harness
/// refuses where they differ).
pub const APPS: [&str; 2] = ["files", "weather"];

/// The claim that starts each app of the kit, cold and warm, up to its
/// most starts.
const APP_MEMORY: &str = "app-memory";

/// The series `app-memory` takes: the kit's nine apps, each started cold
/// and warm (the harness's own count is atomos's table of programs, which
/// the driver does not link).
const APP_SERIES: u64 = 18;

/// The most starts of one of `app-memory`'s series: rule 45's forty-five,
/// the harness's own bound of `--samples` for it.
const MOST_STARTS: u32 = 45;

/// The fewest starts one of `app-memory`'s series may take at the most:
/// rule 45's first look, below which the harness raises `--samples`.
const FIRST_STARTS: u32 = 15;

/// How long one start of `app-memory` is given, the run's starts taken
/// together: its unit started and stopped, its first work on the GPU and
/// its settling -- seconds on the test laptop, so three times the ten
/// expected. A single start that hangs is ended by the harness's own
/// bounds (100 s a job, 90 s to draw and settle).
const START: u64 = 30;

/// The claims that start each app of the kit, cold and warm, until each
/// series counted its starts or took twice as many.
const APP_STARTS: [&str; 2] = ["app-starts", "app-starts-uncached"];

/// The starts `app-starts` counts of each series where `--samples` says
/// none, and the most it counts: the harness's own default and bound.
const COUNTED_STARTS: (u32, u32) = (15, 45);

/// How long one start of `app-starts` is given, the run's starts taken
/// together: its unit started and stopped, its first window shown and its
/// trace read -- seconds on the test laptop, so ten times the one or two
/// expected. A single start that hangs is ended by the harness's own
/// bounds (100 s a job, 30 s to show its first window).
const TIMED_START: u64 = 20;

/// The claim that opens five apps by name through the search.
const APP_SEARCHES: &str = "app-searches";

/// The apps `app-searches` opens.
const SEARCHED_APPS: u64 = 5;

/// The starts `app-searches` counts of each app where `--samples` says
/// none, and the most it counts: the harness's own default and bound.
const COUNTED_SEARCHES: (u32, u32) = (5, 15);

/// The claims that resize Files' window a step a refresh: theirs is
/// [`resize_within`].
pub const RESIZE_CLAIMS: [&str; 2] = ["files-resize", "files-resize-reference"];

/// The runs a resize claim makes where `--samples` says nothing: the
/// harness's own default.
const RESIZE_RUNS: u32 = 10;

/// How long one run of a resize claim is given: a step a refresh across
/// twice the half screen -- 3,832 steps, 64 s, on a 3,840-pixel-wide
/// logical space at 60 Hz -- its grant, its tail and the rest after it.
const RESIZE_RUN: Duration = Duration::from_secs(70);

/// What a resize claim is given besides its runs: the ten minutes every
/// claim is, and the five the reference's operator has to open the folder.
const RESIZE_BESIDES: Duration = Duration::from_mins(15);

/// The claim whose sleep is held to [`LEAST_SLEEP`].
const SUSPEND: &str = "suspend";

/// The file whose presence marks a test machine, as the harness reads it
/// (its `guard::MARK`): laid by the machine's keeper, kept across reboots.
pub const MARK: &str = "/var/lib/atomos-hardware-harness/test-machine";

/// How long the harness waits for no person's input before a claim that
/// acts in the person's session (its `guard::QUIET`): thirty minutes.
pub const QUIET: Duration = Duration::from_mins(30);

/// Whether what is `asked` -- a claim, or `capture` and its topic --
/// starts the person's apps anew, which loses what is unsaved in them: a
/// question for a marked test machine alone (decision 0263, amended
/// 2026-12-24), as the harness's `Claim::starts_apps_anew` and
/// `Topic::acts_in_the_session` say it.
#[must_use]
pub fn starts_apps_anew(asked: &[&str]) -> bool {
    matches!(
        asked,
        ["app-motion"
            | "click-after-drag"
            | "app-memory"
            | "app-starts"
            | "app-starts-uncached"
            | "app-searches"]
            | ["capture", "frames"]
    )
}

/// Whether what is `asked` acts in the person's session -- presses keys,
/// moves the pointer, starts their apps --, so that the harness first
/// waits for [`QUIET`], as its `Claim::acts_in_the_session` says it.
#[must_use]
pub fn acts_in_the_session(asked: &[&str]) -> bool {
    matches!(
        asked,
        ["gpu"
            | "pointer-latency"
            | "touchpad-latency"
            | "overview"
            | "window-switcher"
            | "app-motion"
            | "click-after-drag"
            | "lid"
            | "app-memory"
            | "app-starts"
            | "app-starts-uncached"
            | "app-searches"]
            | ["capture", "frames"]
    )
}

/// How long what is `asked` is given to end, `within` the time named or
/// sized for it: that, and on top of it the harness's wait for a quiet seat
/// where it acts in the session, which no time named for the claim itself
/// could hold.
#[must_use]
pub fn given(asked: &[&str], within: Duration) -> Duration {
    let quiet = if acts_in_the_session(asked) {
        QUIET
    } else {
        Duration::ZERO
    };
    within.saturating_add(quiet)
}

/// Where the program is put on the machine: a memory file system, emptied
/// at every boot.
pub const DIRECTORY: &str = "/run/atomos-hardware-harness";

/// The program on the machine.
pub const PROGRAM: &str = "/run/atomos-hardware-harness/atomos-hardware-harness";

/// The harness's name: the tag of what it writes to a machine's journal.
pub const PACKAGE: &str = "atomos-hardware-harness";

/// How long a small step on the machine may take.
const STEP: Duration = Duration::from_secs(120);

/// How long a look at a unit or a rebooting machine may take, its
/// connection included: a look that hangs -- the machine went to sleep
/// under it -- is ended and counted as one the machine did not answer.
const LOOK_WITHIN: Duration = Duration::from_secs(15);

/// How long the program's copy may take.
const COPY: Duration = Duration::from_secs(300);

/// How long a reboot is given to come back where `--within` says nothing.
const REBOOTING: Duration = Duration::from_secs(600);

/// How long a rollback is given where `--within` says nothing: the trial's
/// start, its minute before atomos-init starts the machine again, and the
/// version before's start after it.
const ROLLING_BACK: Duration = Duration::from_mins(15);

/// The harness's claim that arms the trial, and the one that judges it.
const TRIAL: &str = "rollback-trial";

/// The harness's judgement of the trial, the rollback's claim.
const ROLLBACK: &str = "rollback";

/// How often a rebooting machine is looked for.
const POLL: Duration = Duration::from_secs(2);

/// The claims that measure a machine left alone, whose looks would be
/// measured with it: the first waits until the rest has passed however
/// late it began, and the later ones come once a [`RESTING_POLL`]
/// (measurement 0337).
const RESTING: [&str; 2] = ["idle-lit", "idle-blanked"];

/// The claims that measure the machine under a workload the harness
/// plays, whose looks would be measured with it as a resting claim's
/// would: looked at as [`RESTING`] are, after the workload and
/// [`WORKLOAD_OPENING`].
const WORKING: [&str; 2] = ["typing", "scrolling"];

/// The measured workloads' time where none is given, in seconds: the
/// harness's `data/bounds`.
pub const WORKLOAD_SECONDS: u32 = 300;

/// What a measured workload is given besides its time and the touch's
/// settling, in seconds, for its scene: the scratch laid out, its devices
/// taken by the compositor (ten seconds each at most), the overview's
/// search, the program's reading of the scratch (ten seconds at most) and
/// the readings.
pub const WORKLOAD_OPENING: u32 = 120;

/// How often a resting claim's unit is looked at once its rest has passed.
const RESTING_POLL: Duration = Duration::from_mins(1);

/// How long a resting claim's unit is given past its first look.
const RESTING_GRACE: Duration = Duration::from_mins(10);

/// The idle claims' rest where none is given, in seconds: the harness's
/// `data/bounds`, as a test holds it.
pub const IDLE_SECONDS: u32 = 600;

/// The longest the idle claims wait for a desktop's own blanking, in
/// seconds: the harness's `data/bounds`.
pub const IDLE_BLANKING: u32 = 600;

/// How long a lit idle claim lets its touch settle, in seconds: the
/// harness's `data/bounds`.
pub const IDLE_SETTLING: u32 = 10;

/// How long a look for a rebooting machine may take to connect.
const LOOK: Duration = Duration::from_secs(5);

/// The most sleep cycles a run takes: the harness program's own bound, as
/// its `data/bounds` says (a test holds both to it), refused here before
/// anything is asked of a machine.
pub const MOST_CYCLES: u32 = 10_000;

/// The longest a claim measures, in seconds: the harness's `MOST_SECONDS`.
pub const MOST_SECONDS: u32 = 86_400;

/// The most inputs a run injects: the harness's `MOST_SAMPLES`.
pub const MOST_SAMPLES: u32 = 100_000;

/// The shortest sleep `suspend` takes, in seconds: the harness's
/// `LEAST_SLEEP` -- an alarm that fires before the sleep is entered leaves
/// the machine asleep with nothing to wake it.
pub const LEAST_SLEEP: u32 = 10;

/// The longest `--within` a run or a reboot is given, in seconds: a week,
/// past a day's measure and its cycles.
const MOST_WITHIN: u32 = 604_800;

/// The requirements the rollback traces to: the harness's own.
const ROLLBACK_REQUIREMENTS: [&str; 5] = ["Q-320", "M9.19", "0102", "M22.33", "0263"];

/// The requirements the reboot claim traces to.
const REBOOT_REQUIREMENTS: [&str; 4] = ["0033", "0065", "M22.33", "0263"];

/// The numbers a claim was given; the harness takes its own default for
/// one it was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Numbers {
    /// `--cycles`.
    pub cycles: Option<u32>,
    /// `--seconds`.
    pub seconds: Option<u32>,
    /// `--samples`.
    pub samples: Option<u32>,
    /// `--app`: one of [`APPS`].
    pub app: Option<&'static str>,
}

impl Numbers {
    /// The numbers as the harness's options.
    #[must_use]
    pub fn options(&self) -> Vec<String> {
        [
            ("--cycles", self.cycles),
            ("--seconds", self.seconds),
            ("--samples", self.samples),
        ]
        .into_iter()
        .filter_map(|(option, value)| value.map(|value| [option.to_owned(), value.to_string()]))
        .flatten()
        .chain(
            self.app
                .into_iter()
                .flat_map(|app| ["--app".to_owned(), app.to_owned()]),
        )
        .collect()
    }

    /// How long `claim` given these numbers may run: `app-memory` ten
    /// minutes and thirty seconds for each start its series may take,
    /// `app-starts` ten minutes and twenty seconds for each, twice the
    /// starts it counts; every other claim [`Numbers::within`].
    #[must_use]
    pub fn within_for(&self, claim: &str) -> Duration {
        if claim == APP_MEMORY {
            let most = u64::from(
                self.samples
                    .unwrap_or(MOST_STARTS)
                    .clamp(FIRST_STARTS, MOST_STARTS),
            );
            Duration::from_secs(600 + APP_SERIES * most * START)
        } else if APP_STARTS.contains(&claim) {
            let (counted, most) = COUNTED_STARTS;
            let counted = u64::from(self.samples.unwrap_or(counted).clamp(1, most));
            Duration::from_secs(600 + APP_SERIES * 2 * counted * TIMED_START)
        } else if claim == APP_SEARCHES {
            let (counted, most) = COUNTED_SEARCHES;
            let counted = u64::from(self.samples.unwrap_or(counted).clamp(1, most));
            Duration::from_secs(600 + SEARCHED_APPS * 2 * counted * TIMED_START)
        } else {
            self.within()
        }
    }

    /// How long a claim given these numbers may run: ten minutes, and
    /// each cycle its seconds and a minute more, and two seconds a
    /// sample -- an hour of suspend cycles is given its hour. Cycles and
    /// seconds not given count as the most any claim of the harness takes
    /// by default: three cycles of sixty seconds (the suspend claim's),
    /// sixteen minutes, which also cover the longest single wait any claim
    /// makes by default, `idle-memory`'s 300 seconds at rest, with the ten
    /// minutes every claim is given beside it. Samples not given count as
    /// none: the latency claims' default most, 1,000 motions, takes about a
    /// minute, well within the ten minutes. Counted saturating, so that no
    /// number overflows it.
    #[must_use]
    pub fn within(&self) -> Duration {
        let cycles = u64::from(self.cycles.unwrap_or(3));
        let seconds = u64::from(self.seconds.unwrap_or(60));
        let samples = u64::from(self.samples.unwrap_or(0));
        Duration::from_secs(
            cycles
                .saturating_mul(seconds.saturating_add(60))
                .saturating_add(samples.saturating_mul(2))
                .saturating_add(600),
        )
    }
}

/// `run`: one claim asked of the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The machine.
    pub remote: Remote,
    /// The harness's program, built on a build machine.
    pub program: PathBuf,
    /// The trend file, where not the machine's default.
    pub trend: Option<PathBuf>,
    /// The claim, as the harness takes it.
    pub claim: &'static str,
    /// Its numbers.
    pub numbers: Numbers,
    /// How long it is given to end, where not what its numbers size.
    pub within: Option<Duration>,
}

/// `reboot`: the machine restarted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reboot {
    /// The machine.
    pub remote: Remote,
    /// Why, written to the machine's journal first.
    pub reason: String,
    /// The trend file, where not the machine's default.
    pub trend: Option<PathBuf>,
    /// How long it is given to come back.
    pub within: Duration,
    /// The runtime files written back after it, absolute paths of the
    /// machine's.
    pub restore: Vec<String>,
    /// For `--rollback`, the harness's program, which arms the trial
    /// before the restart and judges it after.
    pub rollback: Option<PathBuf>,
}

/// A command line of `cargo xtask hardware`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// The usage.
    Help,
    /// One claim asked.
    Run(Run),
    /// The machine restarted.
    Reboot(Reboot),
    /// A topic captured.
    Capture(capture::Capture),
    /// Two trends compared.
    Compare(compare::Comparison),
    /// The compositor started headless names the render node it draws on.
    Headless(headless::Headless),
}

/// Why a command line does not read: a usage error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No command.
    #[error("hardware names no command (run, reboot, capture, compare, headless or help)")]
    NoCommand,
    /// A command that is none.
    #[error("unknown hardware command: {0}")]
    Command(String),
    /// A word the command does not take, or takes once.
    #[error("hardware {command} does not take {word}")]
    Word {
        /// The command.
        command: &'static str,
        /// The word.
        word: String,
    },
    /// An option with nothing after it.
    #[error("{0} names nothing")]
    NoValue(String),
    /// An option whose value is no whole number from 1 to its most.
    #[error("{option} takes a whole number from 1 to {most}, not {value}")]
    Number {
        /// The option.
        option: String,
        /// The most it takes.
        most: u32,
        /// What it was given.
        value: String,
    },
    /// A sleep shorter than its alarm can be trusted to wake.
    #[error(
        "suspend takes --seconds of at least {LEAST_SLEEP}, not {0}: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
    )]
    Short(u32),
    /// What the command must be given, missing.
    #[error("hardware {command} needs {what}")]
    Missing {
        /// The command.
        command: &'static str,
        /// What it needs.
        what: &'static str,
    },
    /// An app the at-once claims do not open.
    #[error("--app takes files or weather, and was given {0:?}")]
    App(String),
    /// `--app` given to a claim that opens no app.
    #[error("--app is taken by typed-at-once and clicked-at-once alone, not by {0}")]
    AppUntaken(&'static str),
    /// A claim the harness does not ask.
    #[error(
        "no claim is called {0:?} (suspend, power, thermal, gpu, renderer, cursor-plane, pointer-latency, touchpad-latency, gestures, clicks, overview, window-switcher, files-resize, files-resize-reference, typed-at-once, clicked-at-once, app-motion, click-after-drag, lid, camera, camera-path, camera-record, sound, wifi, idle-memory, rollback, idle-lit, idle-blanked, attack-surface, app-memory, app-starts, app-starts-uncached, app-searches, boot-authority, unlock-policy, tpm-parameters, storm, seal-opening, restore-rate, undriven-graphics, typing or scrolling)"
    )]
    Claim(String),
    /// A topic the harness does not capture.
    #[error(
        "no capture is called {0:?} (firmware, display, frames, input, power, kms, suspend, gestures, tpm, variables, sound, camera, wifi, bluetooth, devices or kdf)"
    )]
    Topic(String),
    /// A number a capture's topic does not take: `frames` and `suspend`
    /// take the numbers of the claims they run, `gestures` the seconds it
    /// records.
    #[error(
        "capture {topic} takes no {option} (frames takes --samples and --cycles, suspend --cycles and --seconds, gestures --seconds, the other captures none)"
    )]
    Untaken {
        /// The topic.
        topic: &'static str,
        /// The option.
        option: &'static str,
    },
    /// A machine SSH could take for an option, or one no file can be
    /// named by.
    #[error("{0:?} is no machine: a user@host or a host, not beginning with -, without / or space")]
    Machine(String),
    /// A file to restore that is no runtime file of the machine's.
    #[error("{0:?} is no file to restore: a runtime file under /run/, without .. or a line end")]
    Restore(String),
}

/// The options of `command` with a value, and the option each value goes
/// to: the words read in order.
struct Options<'a> {
    command: &'static str,
    words: std::slice::Iter<'a, String>,
}

impl<'a> Options<'a> {
    /// The value after `option`.
    fn value(&mut self, option: &str) -> Result<&'a String, Error> {
        self.words
            .next()
            .ok_or_else(|| Error::NoValue(option.to_owned()))
    }

    /// The whole number from 1 to `most` after `option`, set once.
    fn number(&mut self, option: &str, most: u32, slot: &mut Option<u32>) -> Result<(), Error> {
        let value = self.value(option)?;
        let number = value
            .parse::<u32>()
            .ok()
            .filter(|number| (1..=most).contains(number))
            .ok_or_else(|| Error::Number {
                option: option.to_owned(),
                most,
                value: value.clone(),
            })?;
        self.once(option, slot, number)
    }

    /// `value` put in `slot`, which `option` sets once.
    fn once<T>(&self, option: &str, slot: &mut Option<T>, value: T) -> Result<(), Error> {
        if slot.replace(value).is_some() {
            return Err(Error::Word {
                command: self.command,
                word: option.to_owned(),
            });
        }
        Ok(())
    }
}

/// `destination` as a machine SSH reaches: refused where SSH would take it
/// for an option, or where it could not name the trend's directory.
fn machine(destination: &str) -> Result<String, Error> {
    let host = destination
        .rsplit_once('@')
        .map_or(destination, |(_, host)| host);
    if destination.starts_with('-')
        || host.is_empty()
        || host == "."
        || host == ".."
        || destination
            .chars()
            .any(|character| character == '/' || character.is_whitespace())
    {
        return Err(Error::Machine(destination.to_owned()));
    }
    Ok(destination.to_owned())
}

/// Whether `path` is a file `--restore` may write back: a runtime file,
/// under `/run/`, which a reboot takes away -- never a file the image or
/// the machine's disks hold -- named without `..` or a line end.
fn restorable(path: &str) -> bool {
    path.strip_prefix("/run/").is_some_and(|rest| {
        !rest.is_empty() && !rest.contains('\n') && rest.split('/').all(|part| part != "..")
    })
}

/// The words after `hardware` read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(arguments: &[String]) -> Result<Task, Error> {
    let Some((command, rest)) = arguments.split_first() else {
        return Err(Error::NoCommand);
    };
    match command.as_str() {
        "help" | "--help" | "-h" => match rest.first() {
            None => Ok(Task::Help),
            Some(word) => Err(Error::Word {
                command: "help",
                word: word.clone(),
            }),
        },
        "run" => read_run(rest).map(Task::Run),
        "reboot" => read_reboot(rest).map(Task::Reboot),
        "capture" => capture::read(rest).map(Task::Capture),
        "compare" => compare::read(rest).map(Task::Compare),
        "headless" => headless::read(rest).map(Task::Headless),
        other => Err(Error::Command(other.to_owned())),
    }
}

/// `run`'s words read.
fn read_run(rest: &[String]) -> Result<Run, Error> {
    let mut options = Options {
        command: "run",
        words: rest.iter(),
    };
    let (mut destination, mut known_hosts, mut program, mut trend) = (None, None, None, None);
    let mut claim: Option<&'static str> = None;
    let mut numbers = Numbers::default();
    let mut within: Option<u32> = None;
    while let Some(word) = options.words.next() {
        match word.as_str() {
            "--machine" => {
                let value = machine(options.value(word)?)?;
                options.once(word, &mut destination, value)?;
            }
            "--known-hosts" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut known_hosts, value)?;
            }
            "--program" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut program, value)?;
            }
            "--trend" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut trend, value)?;
            }
            "--cycles" => options.number(word, MOST_CYCLES, &mut numbers.cycles)?,
            "--seconds" => options.number(word, MOST_SECONDS, &mut numbers.seconds)?,
            "--samples" => options.number(word, MOST_SAMPLES, &mut numbers.samples)?,
            "--app" => {
                let value = options.value(word)?;
                let app = APPS
                    .into_iter()
                    .find(|known| *known == value.as_str())
                    .ok_or_else(|| Error::App(value.clone()))?;
                options.once(word, &mut numbers.app, app)?;
            }
            "--within" => options.number(word, MOST_WITHIN, &mut within)?,
            other if other.starts_with('-') || claim.is_some() => {
                return Err(Error::Word {
                    command: "run",
                    word: other.to_owned(),
                });
            }
            other => {
                claim = Some(
                    CLAIMS
                        .into_iter()
                        .find(|known| *known == other)
                        .ok_or_else(|| Error::Claim(other.to_owned()))?,
                );
            }
        }
    }
    let destination = destination.ok_or(Error::Missing {
        command: "run",
        what: "--machine",
    })?;
    let program = program.ok_or(Error::Missing {
        command: "run",
        what: "--program, the harness's program built on a build machine",
    })?;
    let claim = claim.ok_or(Error::Missing {
        command: "run",
        what: "a claim",
    })?;
    if let (SUSPEND, Some(given)) = (claim, numbers.seconds)
        && given < LEAST_SLEEP
    {
        return Err(Error::Short(given));
    }
    if numbers.app.is_some() && !AT_ONCE.contains(&claim) {
        return Err(Error::AppUntaken(claim));
    }
    Ok(Run {
        remote: Remote {
            destination,
            known_hosts,
        },
        program,
        trend,
        claim,
        numbers,
        within: within.map(|seconds| Duration::from_secs(seconds.into())),
    })
}

/// `reboot`'s words read.
fn read_reboot(rest: &[String]) -> Result<Reboot, Error> {
    let mut options = Options {
        command: "reboot",
        words: rest.iter(),
    };
    let (mut destination, mut known_hosts, mut trend, mut reason) = (None, None, None, None);
    let mut within: Option<u32> = None;
    let mut restore = Vec::new();
    let (mut rollback, mut program) = (false, None);
    while let Some(word) = options.words.next() {
        match word.as_str() {
            "--machine" => {
                let value = machine(options.value(word)?)?;
                options.once(word, &mut destination, value)?;
            }
            "--known-hosts" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut known_hosts, value)?;
            }
            "--trend" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut trend, value)?;
            }
            "--reason" => {
                let value = options.value(word)?.clone();
                options.once(word, &mut reason, value)?;
            }
            "--within" => options.number(word, MOST_WITHIN, &mut within)?,
            "--rollback" if !rollback => rollback = true,
            "--program" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut program, value)?;
            }
            "--restore" => {
                let value = options.value(word)?;
                if !restorable(value) {
                    return Err(Error::Restore(value.clone()));
                }
                restore.push(value.clone());
            }
            other => {
                return Err(Error::Word {
                    command: "reboot",
                    word: other.to_owned(),
                });
            }
        }
    }
    let rollback = match (rollback, program) {
        (true, Some(program)) => Some(program),
        (true, None) => {
            return Err(Error::Missing {
                command: "reboot",
                what: "--program with --rollback, the harness's program built on a build machine",
            });
        }
        (false, Some(_)) => {
            return Err(Error::Word {
                command: "reboot",
                word: "--program without --rollback".to_owned(),
            });
        }
        (false, None) => None,
    };
    let rolling = if rollback.is_some() {
        ROLLING_BACK
    } else {
        REBOOTING
    };
    Ok(Reboot {
        remote: Remote {
            destination: destination.ok_or(Error::Missing {
                command: "reboot",
                what: "--machine",
            })?,
            known_hosts,
        },
        reason: reason
            .filter(|reason| !reason.trim().is_empty())
            .ok_or(Error::Missing {
                command: "reboot",
                what: "--reason, a reason that is not blank",
            })?,
        trend,
        within: within.map_or(rolling, |seconds| Duration::from_secs(seconds.into())),
        restore,
        rollback,
    })
}

/// Why a run stopped before its claim had a record.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    /// The machine did not answer.
    #[error("{machine} could not be reached: {said}")]
    Unreachable {
        /// The machine.
        machine: String,
        /// What SSH said.
        said: String,
    },
    /// The machine answered with a host key other than the one known.
    #[error("{machine} answered with a host key other than the one it is known by: {said}")]
    HostKey {
        /// The machine.
        machine: String,
        /// What SSH said.
        said: String,
    },
    /// A command on the machine failed.
    #[error("`{command}` failed on {machine} with status {status}: {said}")]
    Refused {
        /// The machine.
        machine: String,
        /// The command.
        command: String,
        /// Its status.
        status: i32,
        /// What it said on its standard error.
        said: String,
    },
    /// A program could not be started, or ran past its time.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// The claim's unit did not end within its time.
    #[error("{unit} did not end within {} s; it was stopped where the machine still answered", within.as_secs())]
    Overdue {
        /// The unit.
        unit: String,
        /// Its time.
        within: Duration,
    },
    /// What is asked starts the person's apps anew, and the machine carries
    /// no test machine's mark.
    #[error(
        "{machine} carries no test machine's mark, {MARK}: {asked} starts its person's apps anew, which loses what is unsaved in them, and is asked of a test machine alone"
    )]
    Unmarked {
        /// The machine.
        machine: String,
        /// What was asked.
        asked: String,
    },
    /// The machine's boot and image could not be read.
    #[error(transparent)]
    Unidentified(#[from] remote::Unidentified),
    /// The harness said no record.
    #[error("{claim} said no record (status {status}; it said {errors:?})")]
    Unrecorded {
        /// The claim.
        claim: String,
        /// The harness's status.
        status: i32,
        /// What it said on its standard error.
        errors: String,
        /// Why its output is no record.
        #[source]
        source: record::Error,
    },
    /// The harness's program could not be read to be copied.
    #[error("the harness's program {} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Nothing says where the user's state is, and no `--trend` was named.
    #[error("no place for the trend: name one with --trend")]
    Homeless(#[source] atomos_directories::Error),
    /// The trend file could not be written.
    #[error("the trend {} could not be written", path.display())]
    Trend {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The trend file could not be read, to combine a claim's runs.
    #[error("the trend {} could not be read", path.display())]
    TrendUnread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line of the trend file is no row.
    #[error("line {line} of the trend {} is no row", path.display())]
    TrendMalformed {
        /// The file.
        path: PathBuf,
        /// The line, from one.
        line: usize,
    },
}

impl Fault {
    /// What the run ends with: 75 where the machine could not be reached,
    /// to be run again, and 1 for every other fault.
    #[must_use]
    pub const fn status(&self) -> u8 {
        match self {
            Self::Unreachable { .. } | Self::Overdue { .. } => AGAIN,
            Self::Unmarked { .. } => 2,
            _ => 1,
        }
    }
}

/// What the program said, as text.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// What `said` of `remote`'s `command` means: its output where it ended
/// well, or why not.
fn answered(remote: &Remote, command: &str, said: Said) -> Result<Vec<u8>, Fault> {
    let errors = text(&said.errors);
    match said.exit.status() {
        0 => Ok(said.output),
        UNREACHED if errors.contains(HOST_KEY_REFUSED) => Err(Fault::HostKey {
            machine: remote.destination.clone(),
            said: errors,
        }),
        UNREACHED => Err(Fault::Unreachable {
            machine: remote.destination.clone(),
            said: errors,
        }),
        status => Err(Fault::Refused {
            machine: remote.destination.clone(),
            command: command.to_owned(),
            status,
            said: errors,
        }),
    }
}

/// `words` run on `remote` to their end within `within`, the connection
/// given `connect`, handed `input`: their output.
fn step(
    remote: &Remote,
    connect: Duration,
    words: &[&str],
    input: Option<&[u8]>,
    within: Duration,
) -> Result<Vec<u8>, Fault> {
    let mut program = remote.ssh(connect, words);
    if let Some(input) = input {
        program = program.input(input);
    }
    let said = program.output(within)?;
    answered(remote, &remote::command(words), said)
}

/// What is `asked` of `machine`, which starts the apps anew, held to the
/// test machine's mark as `looked` -- `test -e` of the mark there -- found
/// it: refused, by the machine's own file, where the machine carries none;
/// a look that failed otherwise is said as it failed. The harness refuses
/// too; this spares the copy.
fn held_to_the_mark(
    asked: &[&str],
    machine: &str,
    looked: Result<Vec<u8>, Fault>,
) -> Result<(), Fault> {
    match looked {
        Err(Fault::Refused { status: 1, .. }) => Err(Fault::Unmarked {
            machine: machine.to_owned(),
            asked: asked.join(" "),
        }),
        looked => looked.map(drop),
    }
}

/// Whether `fault` is a look the machine did not answer -- no connection,
/// or one that hung until its time was up, as a machine that went to sleep
/// under it leaves it -- which a poll tolerates until its own time is up.
const fn lost(fault: &Fault) -> bool {
    matches!(
        fault,
        Fault::Unreachable { .. } | Fault::Program(process::Error::Overran { .. })
    )
}

/// The machine's boot and image, the connection given `connect` and the
/// look `within`.
fn identity(remote: &Remote, connect: Duration, within: Duration) -> Result<Identity, Fault> {
    let said = step(
        remote,
        connect,
        &["cat", remote::BOOT, remote::COMMAND_LINE],
        None,
        within,
    )?;
    Ok(remote::read(&text(&said))?)
}

/// What drew the machine's frames in its boot `boot`, as the session's
/// compositor last said it in that boot's journal ([`record::renderer`]):
/// [`record::UNKNOWN`] where the journal cannot be read -- the boot gone,
/// or the machine not answering -- never another boot's word.
fn renderer_of(remote: &Remote, boot: &str) -> String {
    let boot = format!("--boot={boot}");
    let unit = format!("--unit={}", record::SESSION_UNIT);
    let fields = format!("--output-fields={}", record::FIELDS);
    step(
        remote,
        CONNECT,
        &[
            "journalctl",
            "--quiet",
            &boot,
            &unit,
            "--output=export",
            &fields,
        ],
        None,
        STEP,
    )
    .map_or_else(
        |_| record::UNKNOWN.to_owned(),
        |said| record::renderer(&said),
    )
}

/// The trend file `named`, or the machine `host`'s default.
fn trend_of(named: Option<&Path>, host: &str) -> Result<PathBuf, Fault> {
    if let Some(named) = named {
        return Ok(named.to_path_buf());
    }
    let directories = atomos_directories::Directories::of_this_process();
    let state_home = directories
        .base(atomos_directories::Base::State)
        .map_err(Fault::Homeless)?;
    Ok(record::trend(state_home, host))
}

/// The time now, as the trend writes it: the second it is in, held within
/// what RFC 3339 writes ([`Second::now`]).
fn now() -> String {
    Second::now().to_string()
}

/// `words` run on `remote` where a refusal is no fault -- a unit to stop
/// that is not there, a file to remove that is not -- and only a machine
/// that cannot be asked is.
fn tolerated(remote: &Remote, words: &[&str]) -> Result<(), Fault> {
    match step(remote, CONNECT, words, None, STEP) {
        Ok(_) | Err(Fault::Refused { .. }) => Ok(()),
        Err(fault) => Err(fault),
    }
}

/// A run's unit and its two files, taken away: the unit stopped and its
/// failure forgotten, its output and errors removed.
fn cleared(remote: &Remote, unit: &str, files: [&str; 2]) -> Result<(), Fault> {
    tolerated(remote, &["systemctl", "stop", unit])?;
    tolerated(remote, &["systemctl", "reset-failed", unit])?;
    tolerated(remote, &["rm", "-f", "--", files[0], files[1]])
}

/// How a claim's unit is looked at: first after `quiet`, then every
/// `every`, until `within` of its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Looks {
    quiet: Duration,
    every: Duration,
    within: Duration,
}

/// The looks at the unit of `label` -- a claim or a topic -- run with
/// `numbers` and given `within` where said. A resting claim's or a
/// measured workload's first comes once its rest has passed however late
/// it began -- after the touch's settling, a blanked run's longest wait for
/// blanking or a workload's [`WORKLOAD_OPENING`], its rest and a
/// [`RESTING_POLL`] for its start and its readings -- then one a minute,
/// and its time is that and [`RESTING_GRACE`]; every other's at once and every
/// [`POLL`], in what its numbers size.
fn looks(label: &str, numbers: &Numbers, within: Option<Duration>) -> Looks {
    if RESTING.contains(&label) || WORKING.contains(&label) {
        let before = match label {
            "idle-blanked" => IDLE_BLANKING,
            "typing" | "scrolling" => WORKLOAD_OPENING,
            _ => 0,
        };
        let rest = numbers.seconds.unwrap_or(if WORKING.contains(&label) {
            WORKLOAD_SECONDS
        } else {
            IDLE_SECONDS
        });
        let quiet =
            Duration::from_secs(u64::from(rest) + u64::from(IDLE_SETTLING + before)) + RESTING_POLL;
        Looks {
            quiet,
            every: RESTING_POLL,
            within: within.unwrap_or(quiet + RESTING_GRACE),
        }
    } else {
        Looks {
            quiet: Duration::ZERO,
            every: POLL,
            within: within.unwrap_or_else(|| numbers.within_for(label)),
        }
    }
}

/// The unit of `remote` looked at with fresh connections as `looks` say
/// until it ended: the program's own status. A machine that does not
/// answer -- asleep, its link coming back -- is looked at again; one that
/// answers with another host key is not the machine. Its `within` bounds
/// the wait and never judges the claim: a unit seen ended gives its status
/// however late the look, and one not seen ended by then is
/// [`Fault::Overdue`], to be run again.
fn waited(remote: &Remote, unit: &str, started: Instant, looks: Looks) -> Result<i32, Fault> {
    // A resting claim's machine is first looked at once its rest has
    // passed, since a look over ssh would wake what the claim measures at
    // rest; every other's at once.
    let mut pause = looks.quiet;
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the remote unit's end over ssh every POLL; the event would be one ssh session waiting on the unit (systemctl --wait), started again only where the machine was lost"
        )]
        std::thread::sleep(pause);
        let show = [
            "systemctl",
            "show",
            "--property=ActiveState,SubState,ExecMainStatus",
            unit,
        ];
        match step(remote, LOOK, &show, None, LOOK_WITHIN) {
            Ok(said) => {
                if let Some(status) = remote::ended(&text(&said)) {
                    return Ok(status);
                }
            }
            Err(fault) if lost(&fault) => {}
            Err(fault) => return Err(fault),
        }
        if started.elapsed() >= looks.within {
            return Err(Fault::Overdue {
                unit: unit.to_owned(),
                within: looks.within,
            });
        }
        pause = looks.every;
    }
}

/// How long `run` may take where its numbers do not size it: what
/// `--within` says, or for a resize claim, where it says nothing, its runs
/// at their cost ([`resize_within`]).
#[must_use]
pub fn within(run: &Run) -> Option<Duration> {
    if RESIZE_CLAIMS.contains(&run.claim) {
        run.within.or(Some(resize_within(run.numbers.samples)))
    } else {
        run.within
    }
}

/// How long a resize claim of `samples` runs -- the harness's ten where
/// none are named -- is given where `--within` says nothing: its runs at
/// their cost, and what it needs besides them. Two seconds a sample, as
/// the latency claims' motions are counted, would stop it half-way.
#[must_use]
pub fn resize_within(samples: Option<u32>) -> Duration {
    RESIZE_RUN
        .saturating_mul(samples.unwrap_or(RESIZE_RUNS))
        .saturating_add(RESIZE_BESIDES)
}

/// `run`'s claim asked of the machine: the trend's row.
fn asked(run: &Run) -> Result<Row, Fault> {
    asked_of(
        &run.remote,
        &run.program,
        &[run.claim],
        run.claim,
        &run.numbers,
        within(run),
        &mut |_| Ok(()),
    )
}

/// A moment of a run the asker is told of as it comes, to say what a
/// person at the machine needs to know then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Moment {
    /// The program is on the machine, and nothing started yet.
    Installed,
    /// The program's unit started.
    Started,
    /// The program's unit ended.
    Ended,
}

/// The words the harness's program is started with to ask `asked` -- a
/// claim, `capture` and its topic, or `script` -- with `numbers`: what its
/// tree reads after the program's name.
pub(super) fn started_with(asked: &[&str], numbers: &Numbers) -> Vec<String> {
    asked
        .iter()
        .map(|word| (*word).to_owned())
        .chain(numbers.options())
        .collect()
}

/// `starts`, the words of each the harness's program is started with,
/// held to this crate's golden of `place` for the harness's own tests to
/// read by its tree (REQ-ARG-17, `atomos_testkit::command_line::held_starts`):
/// this crate links no program's library (C-DEPS-3).
#[cfg(test)]
fn held_by_the_harness(place: &str, starts: &[Vec<String>]) {
    atomos_testkit::command_line::held_starts(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        atomos_programs::HARDWARE_HARNESS.name,
        place,
        starts,
    );
}

/// The harness's program asked `asked` -- a claim, or `capture` and its
/// topic -- of `remote` with `numbers`, its unit and files named for
/// `label`: the trend's row.
///
/// The program runs detached, as a transient unit of the machine's own
/// whose output and errors go to files beside the program: a claim that
/// sleeps the machine for minutes outlives any connection, so none carries
/// it. The unit is looked at with fresh connections until it ended -- within
/// `within`, or what `numbers` size -- its files read, and then the unit and
/// the files taken away. `told` is told each [`Moment`] as it comes; what
/// it fails with, the run fails with.
fn asked_of(
    remote: &Remote,
    program: &Path,
    asked: &[&str],
    label: &str,
    numbers: &Numbers,
    within: Option<Duration>,
    told: &mut dyn FnMut(Moment) -> Result<(), Fault>,
) -> Result<Row, Fault> {
    let before = identity(remote, CONNECT, STEP)?;
    if starts_apps_anew(asked) {
        let looked = step(remote, CONNECT, &["test", "-e", MARK], None, STEP);
        held_to_the_mark(asked, &remote.destination, looked)?;
    }
    step(
        remote,
        CONNECT,
        &["install", "-d", "-m", "0700", DIRECTORY],
        None,
        STEP,
    )?;
    let bytes = std::fs::read(program).map_err(|source| Fault::Unread {
        path: program.to_path_buf(),
        source,
    })?;
    step(
        remote,
        CONNECT,
        &["install", "-m", "0700", "/dev/stdin", PROGRAM],
        Some(&bytes),
        COPY,
    )?;
    let version = text(&step(remote, CONNECT, &[PROGRAM, "--version"], None, STEP)?);
    told(Moment::Installed)?;
    let unit = format!("atomos-hardware-harness-{label}");
    let standard_output = format!("{DIRECTORY}/{label}.out");
    let standard_error = format!("{DIRECTORY}/{label}.err");
    cleared(remote, &unit, [&standard_output, &standard_error])?;
    let named = format!("--unit={unit}");
    let output = format!("--property=StandardOutput=file:{standard_output}");
    let errors = format!("--property=StandardError=file:{standard_error}");
    // What a claim sets up in tracefs is bound to its unit's life, not to
    // the claim's orderly end: once the unit stopped, whatever stopped it
    // -- a kill among them --, the harness takes away what its run left.
    let swept = format!("--property=ExecStopPost={PROGRAM} sweep");
    let harnessed = started_with(asked, numbers);
    let mut words = vec![
        "systemd-run",
        "--quiet",
        named.as_str(),
        "--property=RemainAfterExit=yes",
        swept.as_str(),
        output.as_str(),
        errors.as_str(),
        PROGRAM,
    ];
    words.extend(harnessed.iter().map(String::as_str));
    let started = Instant::now();
    step(remote, CONNECT, &words, None, STEP)?;
    told(Moment::Started)?;
    let mut looks = looks(label, numbers, within);
    looks.within = given(asked, looks.within);
    let status = match waited(remote, &unit, started, looks) {
        Ok(status) => status,
        Err(fault) => {
            // A unit overdue is stopped where the machine still answers;
            // the fault is said either way.
            let _ = cleared(remote, &unit, [&standard_output, &standard_error]);
            return Err(fault);
        }
    };
    told(Moment::Ended)?;
    let said = step(
        remote,
        CONNECT,
        &["cat", "--", &standard_output],
        None,
        STEP,
    )?;
    let errors = step(remote, CONNECT, &["cat", "--", &standard_error], None, STEP)?;
    cleared(remote, &unit, [&standard_output, &standard_error])?;
    let record =
        record::read(&String::from_utf8_lossy(&said)).map_err(|source| Fault::Unrecorded {
            claim: label.to_owned(),
            status,
            errors: text(&errors),
            source,
        })?;
    let renderer = renderer_of(remote, &before.boot);
    Ok(Row {
        time: now(),
        machine: remote.destination.clone(),
        boot: before.boot,
        image: before.image,
        harness: Some(version),
        status: Some(status),
        renderer,
        record,
    })
}

/// `row` kept in the trend and said, its record judged by what drew the
/// machine's frames first ([`record::judged`]): the status the run ends
/// with. The harness's status is held to the verdict the harness wrote.
fn kept(row: Row, named: Option<&Path>, host: &str, output: &Output) -> u8 {
    let written = row.record.verdict;
    let row = Row {
        record: record::judged(row.record, &row.renderer),
        ..row
    };
    let path = match trend_of(named, host) {
        Ok(path) => path,
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            return fault.status();
        }
    };
    let record = &row.record;
    let runs = match earlier_runs(&path, &row) {
        Ok(runs) => runs,
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            return fault.status();
        }
    };
    output.outcome(record.verdict.told(), &record.claim, &record.measured());
    for evidence in &record.evidence {
        output.note(evidence);
    }
    if let Err(source) = record::append(&path, &row) {
        let fault = Fault::Trend { path, source };
        output.error(&atomos_error::said(&fault));
        return fault.status();
    }
    output.note(&format!("kept in {}", path.display()));
    match row.status {
        Some(status) if status != i32::from(written.harness_status()) => {
            output.error(&format!(
                "the harness ended with status {status}, which a record {} does not end with",
                written.word()
            ));
            1
        }
        _ => runs.map_or_else(
            || record.verdict.status(),
            |runs| combined_status(&runs, output),
        ),
    }
}

/// `row`'s claim's runs on its machine and image, read from the trend at
/// `path` before `row` is kept in it, combined with `row`'s; none where
/// `row` keeps no evidence to combine.
fn earlier_runs(path: &Path, row: &Row) -> Result<Option<atomos_statistics::Runs>, Fault> {
    if combined::evidence(&row.record).is_none() {
        return Ok(None);
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(source) => {
            return Err(Fault::TrendUnread {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let earlier = combined::rows(&text).map_err(|line| Fault::TrendMalformed {
        path: path.to_path_buf(),
        line,
    })?;
    Ok(combined::combined(&earlier, row))
}

/// What the claim's `runs` combined decided, said: the status the run ends
/// with -- 0 within its budget, 1 above it, and 75 undecided, to be run
/// again, its evidence kept for the next.
fn combined_status(runs: &atomos_statistics::Runs, output: &Output) -> u8 {
    let count = runs.count();
    match (runs.decided(), runs.decided_at()) {
        (Some(atomos_statistics::Standing::Within), Some(at)) => {
            output.note(&format!(
                "its runs on this machine and image, {count}, decided it within its budget at run {at}, at 95 % confidence (decision 0343)"
            ));
            0
        }
        (Some(_), Some(at)) => {
            output.note(&format!(
                "its runs on this machine and image, {count}, decided it above its budget at run {at}, at 95 % confidence (decision 0343)"
            ));
            1
        }
        _ => {
            output.note(&format!(
                "its runs on this machine and image, {count}, decide its budget neither way: undecided, to be run again, this run's evidence kept for the next (decision 0343)"
            ));
            AGAIN
        }
    }
}

/// `run` asked: its status.
fn ran(run: &Run, output: &Output) -> u8 {
    match asked(run) {
        Ok(row) => kept(row, run.trend.as_deref(), run.remote.host(), output),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

/// The reboot's record -- `rollback`'s where it rolled back -- of
/// `verdict`, its time where it came back, and why.
fn rebooted_record(
    reboot: &Reboot,
    verdict: Verdict,
    back: Option<Duration>,
    evidence: Vec<String>,
) -> Record {
    Record {
        claim: if reboot.rollback.is_some() {
            ROLLBACK
        } else {
            "reboot"
        }
        .to_owned(),
        requirements: if reboot.rollback.is_some() {
            ROLLBACK_REQUIREMENTS.map(str::to_owned).to_vec()
        } else {
            REBOOT_REQUIREMENTS.map(str::to_owned).to_vec()
        },
        verdict,
        measures: back
            .map(|back| Measure {
                name: "reboot-to-ssh".to_owned(),
                value: i64::try_from(back.as_millis()).unwrap_or(i64::MAX),
                unit: Unit::Milliseconds,
            })
            .into_iter()
            .collect(),
        evidence,
    }
}

/// The harness's `claim` asked of the machine of `reboot` with `program`:
/// its record.
fn harnessed(reboot: &Reboot, program: &Path, claim: &'static str) -> Result<Record, Fault> {
    asked(&Run {
        remote: reboot.remote.clone(),
        program: program.to_path_buf(),
        trend: None,
        claim,
        numbers: Numbers::default(),
        within: Some(STEP),
    })
    .map(|row| row.record)
}

/// `verdict` and the trial's judgement `judged` together: failed where
/// either failed, invalid where the judgement is, else held.
const fn joined(verdict: Verdict, judged: Verdict) -> Verdict {
    match (verdict, judged) {
        (Verdict::Failed, _) | (_, Verdict::Failed | Verdict::Unmet) => Verdict::Failed,
        (_, Verdict::Invalid) => Verdict::Invalid,
        _ => verdict,
    }
}

/// The machine of `reboot` waited for until it answers in another boot
/// than `before`, within its time of `started`: its identity then, and how
/// long after `started` its answer came. It is back in time by the moment
/// its answer came, never by when the look that heard it began
/// (REQ-CI-785): an answer that came past its time, however soon its look
/// began, is not back within it -- a close case, a machine back just
/// before its time but heard only after it, goes against the claim, as a
/// program's end does ([`crate::process::Started::overran`]).
fn returned(
    reboot: &Reboot,
    before: &Identity,
    started: Instant,
) -> Result<(Identity, Duration), Fault> {
    loop {
        match identity(&reboot.remote, LOOK, LOOK_WITHIN) {
            Ok(after) if after.boot != before.boot => {
                let back = started.elapsed();
                if back > reboot.within {
                    return Err(Fault::Unreachable {
                        machine: reboot.remote.destination.clone(),
                        said: format!(
                            "it did not come back in another boot within {} s: it answered in \
                             one only after {} ms",
                            reboot.within.as_secs(),
                            back.as_millis()
                        ),
                    });
                }
                return Ok((after, back));
            }
            Ok(_) => {}
            Err(fault) if lost(&fault) => {}
            Err(fault) => return Err(fault),
        }
        if started.elapsed() >= reboot.within {
            return Err(Fault::Unreachable {
                machine: reboot.remote.destination.clone(),
                said: format!(
                    "it did not come back in another boot within {} s",
                    reboot.within.as_secs()
                ),
            });
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a product's pacing: a rebooting machine says nothing to the host when it is back, so a connection is tried again every POLL until the reboot's bound"
        )]
        std::thread::sleep(POLL);
    }
}

/// The files `kept` written back to the machine of `reboot`, systemd told,
/// and the unit each drop-in among them belongs to restarted.
fn restored(reboot: &Reboot, kept: &[(String, Vec<u8>)]) -> Result<Vec<String>, Fault> {
    let remote = &reboot.remote;
    let mut evidence = Vec::new();
    for (path, contents) in kept {
        step(
            remote,
            CONNECT,
            &["install", "-D", "-m", "0644", "/dev/stdin", path],
            Some(contents),
            STEP,
        )?;
        evidence.push(format!("{path} written back"));
    }
    if kept.is_empty() {
        return Ok(evidence);
    }
    step(remote, CONNECT, &["systemctl", "daemon-reload"], None, STEP)?;
    let mut units: Vec<&str> = kept
        .iter()
        .filter_map(|(path, _)| remote::unit_of(path))
        .collect();
    units.sort_unstable();
    units.dedup();
    for unit in units {
        step(remote, CONNECT, &["systemctl", "restart", unit], None, STEP)?;
        evidence.push(format!("{unit} restarted"));
    }
    Ok(evidence)
}

/// The rollback of `reboot` stopped by `fault` before the restart, the
/// trial perhaps armed: the harness's `program` asked to judge it, which
/// takes it away, so that no later restart starts it unasked. Invalid,
/// to be made again, with what became of the trial.
fn withdrawn(reboot: &Reboot, program: &Path, fault: &Fault) -> Record {
    let mut evidence = vec![format!(
        "the rollback stopped before the restart: {}",
        atomos_error::said(fault)
    )];
    match harnessed(reboot, program, ROLLBACK) {
        Ok(judged) => {
            let verdict = judged.verdict;
            evidence.push(format!(
                "the trial judged, {}, which takes away every trial it finds:",
                verdict.told()
            ));
            evidence.extend(judged.evidence);
            if verdict == Verdict::Invalid {
                evidence.push(
                    "the trial's entry may still be on the machine's ESP \
                     (loader/entries/atomos-rollback-trial+*.conf): `run rollback` judges it \
                     and takes it away"
                        .to_owned(),
                );
            }
        }
        Err(again) => evidence.push(format!(
            "the trial's entry may still be on the machine's ESP \
             (loader/entries/atomos-rollback-trial+*.conf): `run rollback` judges it and \
             takes it away once the machine is reached: {}",
            atomos_error::said(&again)
        )),
    }
    rebooted_record(reboot, Verdict::Invalid, None, evidence)
}

/// `reboot` made: the trend's row, or why the machine could not be asked
/// before it. With `--rollback`, the harness arms the trial first -- a
/// trial it does not arm is the record, and nothing restarts -- and judges
/// it once the machine is back; a fault between the two takes the trial
/// away again.
fn rebooting(reboot: &Reboot) -> Result<Row, Fault> {
    let remote = &reboot.remote;
    let before = identity(remote, CONNECT, STEP)?;
    let mut kept = Vec::new();
    for path in &reboot.restore {
        kept.push((
            path.clone(),
            step(remote, CONNECT, &["cat", path], None, STEP)?,
        ));
    }
    let row = |record: Record, boot: String, image: Option<String>| Row {
        time: now(),
        machine: remote.destination.clone(),
        renderer: renderer_of(remote, &boot),
        boot,
        image,
        harness: None,
        status: None,
        record,
    };
    let mut evidence = Vec::new();
    if let Some(program) = &reboot.rollback {
        let armed = match harnessed(reboot, program, TRIAL) {
            Ok(armed) => armed,
            Err(fault) => {
                let record = withdrawn(reboot, program, &fault);
                return Ok(row(record, before.boot, before.image));
            }
        };
        if armed.verdict != Verdict::Held {
            let mut record = rebooted_record(
                reboot,
                armed.verdict,
                None,
                vec!["nothing restarted".to_owned()],
            );
            record.evidence.extend(armed.evidence);
            return Ok(row(record, before.boot, before.image));
        }
        evidence.extend(armed.evidence);
    }
    let (word, did) = if reboot.rollback.is_some() {
        ("rollback", "asked to roll back")
    } else {
        ("reboot", "asked to reboot")
    };
    let reason = format!("{word}: {}", reboot.reason);
    if let Err(fault) = step(
        remote,
        CONNECT,
        &["logger", "-t", PACKAGE, "--", &reason],
        None,
        STEP,
    ) {
        return match &reboot.rollback {
            Some(program) => Ok(row(
                withdrawn(reboot, program, &fault),
                before.boot,
                before.image,
            )),
            None => Err(fault),
        };
    }
    let started = Instant::now();
    // The connection ends with the machine, which ssh says as it pleases;
    // whether it went is what the next boot's identity says.
    let _ = remote.ssh(CONNECT, &["systemctl", "reboot"]).output(STEP);
    evidence.push(format!("{did}: {}", reboot.reason));
    let (after, back) = match returned(reboot, &before, started) {
        Ok(returned) => returned,
        Err(fault) => {
            let record = not_back(reboot, &before, &kept, &fault, evidence);
            return Ok(row(record, before.boot, before.image));
        }
    };
    evidence.push(format!(
        "back in boot {} after {} ms, with the host key it is known by",
        after.boot,
        back.as_millis()
    ));
    let (verdict, judged_measures) = came_back(reboot, (&before, &after), &kept, &mut evidence);
    let mut record = rebooted_record(reboot, verdict, Some(back), evidence);
    record.measures.extend(judged_measures);
    Ok(row(record, after.boot, after.image))
}

/// The machine of `reboot` not back in another boot within its time, as
/// `fault` says, `evidence` told so far: failed, with what was not written
/// back and the trial perhaps left. Where it still answers in the boot it
/// went down from, `before`, the restart never happened, and a rollback's
/// trial is taken away as before a restart.
fn not_back(
    reboot: &Reboot,
    before: &Identity,
    kept: &[(String, Vec<u8>)],
    fault: &Fault,
    mut evidence: Vec<String>,
) -> Record {
    if let Some(program) = &reboot.rollback
        && identity(&reboot.remote, CONNECT, STEP).is_ok_and(|now| now.boot == before.boot)
    {
        let mut record = withdrawn(reboot, program, fault);
        evidence.append(&mut record.evidence);
        record.evidence = evidence;
        return record;
    }
    evidence.push(atomos_error::said(fault));
    if !kept.is_empty() {
        let paths: Vec<&str> = kept.iter().map(|(path, _)| path.as_str()).collect();
        evidence.push(format!(
            "not written back, as the machine was asked nothing more: {}",
            paths.join(", ")
        ));
    }
    if reboot.rollback.is_some() {
        evidence.push(
            "the trial's entry may still be on the machine's ESP \
             (loader/entries/atomos-rollback-trial+*.conf): `run rollback` judges it \
             and takes it away once the machine is reached"
                .to_owned(),
        );
    }
    rebooted_record(reboot, Verdict::Failed, None, evidence)
}

/// The machine of `reboot` back, `before` and `after` its restart: the
/// image held the same, the files `kept` written back, and with
/// `--rollback` the trial judged -- the verdict and the judgement's
/// measures, `evidence` told why.
fn came_back(
    reboot: &Reboot,
    (before, after): (&Identity, &Identity),
    kept: &[(String, Vec<u8>)],
    evidence: &mut Vec<String>,
) -> (Verdict, Vec<Measure>) {
    let mut verdict = match (&before.image, &after.image) {
        (Some(went), Some(came)) if went == came => Verdict::Held,
        (Some(went), Some(came)) => {
            evidence.push(format!("it came back with image {came}, not {went}"));
            Verdict::Failed
        }
        _ => {
            evidence.push(format!(
                "the image is not proven the same: a boot named no verity root hash \
                 (before {:?}, after {:?})",
                before.image, after.image
            ));
            Verdict::Failed
        }
    };
    match restored(reboot, kept) {
        Ok(written) => evidence.extend(written),
        Err(fault) => {
            evidence.push(format!(
                "the runtime files were not restored: {}",
                atomos_error::said(&fault)
            ));
            verdict = Verdict::Failed;
        }
    }
    let mut judged_measures = Vec::new();
    if let Some(program) = &reboot.rollback {
        match harnessed(reboot, program, ROLLBACK) {
            Ok(judged) => {
                verdict = joined(verdict, judged.verdict);
                evidence.extend(judged.evidence);
                judged_measures = judged.measures;
            }
            Err(fault) => {
                verdict = Verdict::Failed;
                evidence.push(format!(
                    "the trial was not judged, and its entry may still be on the machine's ESP (`run rollback` judges it and takes it away): {}",
                    atomos_error::said(&fault)
                ));
            }
        }
    }
    (verdict, judged_measures)
}

/// `reboot` made: its status.
fn rebooted(reboot: &Reboot, output: &Output) -> u8 {
    match rebooting(reboot) {
        Ok(row) => kept(row, reboot.trend.as_deref(), reboot.remote.host(), output),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

/// `cargo xtask hardware`, given the words after `hardware`: its status.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    ExitCode::from(match read(arguments) {
        Ok(Task::Help) => {
            output.answer(USAGE);
            0
        }
        Ok(Task::Run(run)) => ran(&run, output),
        Ok(Task::Reboot(reboot)) => rebooted(&reboot, output),
        Ok(Task::Capture(capture)) => capture::made(&capture, output),
        Ok(Task::Compare(comparison)) => compare::made(&comparison, output),
        Ok(Task::Headless(headless)) => headless::made(&headless, output),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            output.relayed(USAGE);
            USAGE_STATUS
        }
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::remote::Remote;
    use super::{
        CLAIMS, Error, Fault, MARK, Numbers, QUIET, RESIZE_CLAIMS, Reboot, Run, Task, now, read,
        resize_within, within,
    };
    use crate::continuous::tables::Second;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    fn laptop() -> Remote {
        Remote {
            destination: "root@192.0.2.7".to_owned(),
            known_hosts: None,
        }
    }

    /// A row of a latency claim on `image`, undecided, keeping the
    /// evidence `against_within` and `against_above`.
    fn latency_row(image: &str, against_within: i64, against_above: i64) -> super::Row {
        use super::record::{Measure, Record, Unit, Verdict};
        let measure = |name: &str, value| Measure {
            name: name.to_owned(),
            value,
            unit: Unit::PerMille,
        };
        super::Row {
            time: "2026-12-24T17:00:00Z".to_owned(),
            machine: "root@192.0.2.7".to_owned(),
            boot: "boot".to_owned(),
            image: Some(image.to_owned()),
            harness: Some("atomos-hardware-harness 0.1.0".to_owned()),
            status: Some(75),
            renderer: "Mesa Intel(R) Graphics (ADL GT2) on /dev/dri/card0, on the GPU".to_owned(),
            record: Record {
                claim: "pointer-latency".to_owned(),
                requirements: Vec::new(),
                verdict: Verdict::Undecided,
                measures: vec![
                    measure(super::combined::EVIDENCE_AGAINST_WITHIN, against_within),
                    measure(super::combined::EVIDENCE_AGAINST_ABOVE, against_above),
                ],
                evidence: Vec::new(),
            },
        }
    }

    /// Verifies: REQ-CI-661. Technique: scenario (a first run, a second
    /// on the same image, one on another, a trend that does not read).
    /// Oracle: specification -- an undecided run ends 75, to be run again;
    /// its evidence and the run's before it on the image decide together;
    /// a broken trend is said, not read in part.
    #[test]
    fn a_claim_s_runs_kept_in_the_trend_are_combined_on_their_image() {
        let directory = tempfile::tempdir().expect("a directory");
        let trend = directory.path().join("trend.jsonl");
        let (output, _kept) = atomos_output::Output::kept(false);
        let keep = |row: super::Row| super::kept(row, Some(&trend), "192.0.2.7", &output);
        assert_eq!(keep(latency_row("aaaa", -500, 2_000)), 75);
        assert_eq!(keep(latency_row("bbbb", -500, 2_000)), 75);
        assert_eq!(keep(latency_row("aaaa", -500, 2_000)), 0);
        assert_eq!(keep(latency_row("bbbb", 5_000, -4_000)), 1);
        let rows = std::fs::read_to_string(&trend).expect("the trend");
        assert_eq!(rows.lines().count(), 4);
        std::fs::write(&trend, "not a row\n").expect("written");
        assert_eq!(keep(latency_row("aaaa", 0, 0)), 1);
        assert_eq!(
            std::fs::read_to_string(&trend).expect("the trend"),
            "not a row\n",
            "nothing kept over a trend that does not read"
        );
        assert_eq!(
            Fault::TrendMalformed {
                path: trend.clone(),
                line: 1
            }
            .to_string(),
            format!("line 1 of the trend {} is no row", trend.display())
        );
        let unreadable = directory.path().join("a-directory");
        std::fs::create_dir(&unreadable).expect("made");
        assert_eq!(
            super::kept(
                latency_row("aaaa", 0, 0),
                Some(&unreadable),
                "192.0.2.7",
                &output
            ),
            1
        );
    }

    #[test]
    fn help_is_asked_three_ways_and_takes_nothing_after_it() {
        for asked in ["help", "--help", "-h"] {
            assert_eq!(read(&words(asked)), Ok(Task::Help));
        }
        assert_eq!(
            read(&words("help run")),
            Err(Error::Word {
                command: "help",
                word: "run".to_owned()
            })
        );
        assert_eq!(read(&[]), Err(Error::NoCommand));
        assert_eq!(
            read(&words("rollback")),
            Err(Error::Command("rollback".to_owned()))
        );
    }

    /// Verifies: M22.738. Technique: decision-table. Oracle: specification.
    ///
    /// `--app` names the app the at-once claims open, one of the
    /// harness's, and is handed to it; no other claim takes it.
    #[test]
    fn an_at_once_claim_takes_its_app_and_hands_it_on() {
        let Ok(Task::Run(run)) = read(&words(
            "run typed-at-once --machine root@192.0.2.7 --program /p --app weather",
        )) else {
            panic!("the run reads");
        };
        assert_eq!(run.claim, "typed-at-once");
        assert_eq!(run.numbers.app, Some("weather"));
        assert_eq!(run.numbers.options(), ["--app", "weather"]);
        assert_eq!(
            read(&words(
                "run clicked-at-once --machine root@192.0.2.7 --program /p --app clocks"
            )),
            Err(Error::App("clocks".to_owned()))
        );
        assert_eq!(
            read(&words(
                "run overview --machine root@192.0.2.7 --program /p --app files"
            )),
            Err(Error::AppUntaken("overview"))
        );
    }

    #[test]
    fn a_run_names_its_machine_and_one_claim_with_its_numbers() {
        assert_eq!(
            read(&words(
                "run suspend --machine root@192.0.2.7 --cycles 5 --seconds 20 --known-hosts /k \
                 --program /p --trend /t --within 90"
            )),
            Ok(Task::Run(Run {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("/k")),
                },
                program: PathBuf::from("/p"),
                trend: Some(PathBuf::from("/t")),
                claim: "suspend",
                numbers: Numbers {
                    cycles: Some(5),
                    seconds: Some(20),
                    samples: None,
                    app: None,
                },
                within: Some(Duration::from_secs(90)),
            }))
        );
        for claim in CLAIMS {
            let read_back = read(&words(&format!(
                "run --machine laptop --program /p {claim}"
            )));
            assert!(
                matches!(read_back, Ok(Task::Run(Run { claim: read, .. })) if read == claim),
                "{claim}"
            );
        }
    }

    /// A resize claim is given its runs at their cost, not two seconds a
    /// sample: seventy seconds a run, ten where `--samples` says nothing,
    /// and fifteen minutes besides; `--within` still says it alone.
    #[test]
    fn a_resize_claim_is_given_its_runs_at_their_cost() {
        for claim in RESIZE_CLAIMS {
            assert!(CLAIMS.contains(&claim), "{claim}");
            let resize = |line: &str| match read(&words(line)) {
                Ok(Task::Run(run)) => within(&run),
                other => panic!("{other:?}"),
            };
            // Ten runs of 70 s and fifteen minutes besides.
            assert_eq!(
                resize(&format!("run --machine laptop --program /p {claim}"))
                    .map(|within| within.as_secs()),
                Some(15 * 60 + 10 * 70)
            );
            assert_eq!(
                resize(&format!(
                    "run --machine laptop --program /p {claim} --samples 30"
                ))
                .map(|within| within.as_secs()),
                Some(15 * 60 + 30 * 70)
            );
            assert_eq!(
                resize(&format!(
                    "run --machine laptop --program /p {claim} --within 90"
                ))
                .map(|within| within.as_secs()),
                Some(90)
            );
        }
        let plain = read(&words("run --machine laptop --program /p camera"));
        let Ok(Task::Run(plain)) = plain else {
            panic!("{plain:?}");
        };
        assert_eq!(within(&plain), None);
        assert_eq!(
            resize_within(Some(u32::MAX)).as_secs(),
            70 * u64::from(u32::MAX) + 15 * 60
        );
    }

    #[test]
    fn a_run_that_does_not_read_is_said_why() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("run camera"),
            Error::Missing {
                command: "run",
                what: "--machine"
            }
        );
        assert_eq!(
            refused("run --machine laptop camera"),
            Error::Missing {
                command: "run",
                what: "--program, the harness's program built on a build machine"
            }
        );
        assert_eq!(
            refused("run --machine laptop --program /p"),
            Error::Missing {
                command: "run",
                what: "a claim"
            }
        );
        assert_eq!(
            refused("run --machine laptop hibernate"),
            Error::Claim("hibernate".to_owned())
        );
        assert_eq!(
            refused("run --machine laptop camera gpu"),
            Error::Word {
                command: "run",
                word: "gpu".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine laptop camera --verbose"),
            Error::Word {
                command: "run",
                word: "--verbose".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine laptop --machine other camera"),
            Error::Word {
                command: "run",
                word: "--machine".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine"),
            Error::NoValue("--machine".to_owned())
        );
        assert_eq!(
            refused("run --machine laptop camera --cycles 0"),
            Error::Number {
                option: "--cycles".to_owned(),
                most: 10_000,
                value: "0".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine laptop camera --seconds 2 --seconds 3"),
            Error::Word {
                command: "run",
                word: "--seconds".to_owned()
            }
        );
        for wrong in ["-oProxyCommand=x", "root@", "a/b", "root@..", "."] {
            assert_eq!(
                read(&["run".to_owned(), "--machine".to_owned(), wrong.to_owned()]),
                Err(Error::Machine(wrong.to_owned())),
                "{wrong}"
            );
        }
        assert_eq!(
            refused("run --machine laptop camera --samples x").to_string(),
            "--samples takes a whole number from 1 to 100000, not x"
        );
    }

    /// The harness's own bounds and the suspend claim's least sleep,
    /// refused before a machine is asked: a number the program would refuse
    /// is a usage error here, not a run that fails on the machine.
    #[test]
    fn a_run_is_held_to_the_harness_s_bounds_before_a_machine_is_asked() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        for (option, most) in [
            ("--cycles", 10_000),
            ("--seconds", 86_400),
            ("--samples", 100_000),
            ("--within", 604_800),
        ] {
            let over = most + 1;
            assert_eq!(
                refused(&format!("run --machine laptop camera {option} {over}")),
                Error::Number {
                    option: option.to_owned(),
                    most,
                    value: over.to_string()
                }
            );
        }
        for (claim, option, most) in [
            ("suspend", "--cycles", 10_000),
            ("power", "--seconds", 86_400),
            ("gpu", "--samples", 100_000),
            ("camera", "--within", 604_800),
        ] {
            assert!(
                read(&words(&format!(
                    "run --machine laptop --program /p {claim} {option} {most}"
                )))
                .is_ok()
            );
        }
        assert_eq!(
            refused("run --machine laptop --program /p suspend --seconds 9"),
            Error::Short(9)
        );
        assert_eq!(
            Error::Short(2).to_string(),
            "suspend takes --seconds of at least 10, not 2: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
        );
        assert!(
            read(&words(
                "run --machine laptop --program /p suspend --seconds 10"
            ))
            .is_ok()
        );
        assert!(read(&words("run --machine laptop --program /p lid --seconds 2")).is_ok());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every claim the
    /// controller asks, the rollback's trial among them, plain and, for the
    /// claims that open an app, with each app, and the gestures' script.
    /// Oracle: specification (the words the controller writes; the
    /// harness's own tests read the golden by its tree).
    #[test]
    fn every_start_line_of_the_harness_is_held_for_its_tree() {
        let mut starts = Vec::new();
        let apps = |claim: &str| {
            let mut each = vec![None];
            if super::AT_ONCE.contains(&claim) {
                each.extend(super::APPS.map(Some));
            }
            each
        };
        for claim in CLAIMS.into_iter().chain([super::TRIAL]) {
            for app in apps(claim) {
                let numbers = Numbers {
                    app,
                    ..Numbers::default()
                };
                starts.push(super::started_with(&[claim], &numbers));
            }
        }
        starts.push(super::started_with(
            &["script"],
            &Numbers {
                seconds: Some(60),
                ..Numbers::default()
            },
        ));
        super::held_by_the_harness("claims", &starts);
    }

    #[test]
    fn a_reboot_names_its_machine_and_why_and_what_it_restores() {
        let mut line = words(
            "reboot --machine root@192.0.2.7 --within 90 --trend /t --known-hosts /k \
             --restore /run/a.conf --restore /run/b.conf --reason",
        );
        line.push("the GPU's hand fix, a second time".to_owned());
        assert_eq!(
            read(&line),
            Ok(Task::Reboot(Reboot {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("/k")),
                },
                reason: "the GPU's hand fix, a second time".to_owned(),
                trend: Some(PathBuf::from("/t")),
                within: Duration::from_secs(90),
                restore: vec!["/run/a.conf".to_owned(), "/run/b.conf".to_owned()],
                rollback: None,
            }))
        );
        let plain = read(&words("reboot --machine laptop --reason test")).expect("read");
        assert!(
            matches!(plain, Task::Reboot(Reboot { within, .. }) if within == Duration::from_mins(10))
        );
    }

    #[test]
    fn a_reboot_that_does_not_read_is_said_why() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("reboot --machine laptop"),
            Error::Missing {
                command: "reboot",
                what: "--reason, a reason that is not blank"
            }
        );
        assert_eq!(
            read(&["reboot", "--machine", "laptop", "--reason", " "].map(str::to_owned)),
            Err(Error::Missing {
                command: "reboot",
                what: "--reason, a reason that is not blank"
            })
        );
        assert_eq!(
            refused("reboot --reason test"),
            Error::Missing {
                command: "reboot",
                what: "--machine"
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason a camera"),
            Error::Word {
                command: "reboot",
                word: "camera".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason a --reason b"),
            Error::Word {
                command: "reboot",
                word: "--reason".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine a --machine b --reason a"),
            Error::Word {
                command: "reboot",
                word: "--machine".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine a --known-hosts /k --known-hosts /l --reason a"),
            Error::Word {
                command: "reboot",
                word: "--known-hosts".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine a --trend /t --trend /u --reason a"),
            Error::Word {
                command: "reboot",
                word: "--trend".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine a --trend /t --trend /u camera"),
            Error::Word {
                command: "run",
                word: "--trend".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine a --program /t --program /u camera"),
            Error::Word {
                command: "run",
                word: "--program".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine a --known-hosts /t --known-hosts /u camera"),
            Error::Word {
                command: "run",
                word: "--known-hosts".to_owned()
            }
        );
    }

    /// The controller's bounds are the harness program's own, as the
    /// harness keeps them in its `data/bounds`.
    #[test]
    fn the_bounds_are_the_harness_program_s() {
        let written = include_str!("../../../atomos-hardware-harness/data/bounds");
        let bound = |name: &str| {
            written
                .lines()
                .filter(|line| !line.starts_with('#'))
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
                .and_then(|value| value.parse::<u32>().ok())
        };
        assert_eq!(bound("most-cycles"), Some(super::MOST_CYCLES));
        assert_eq!(bound("most-seconds"), Some(super::MOST_SECONDS));
        assert_eq!(bound("most-samples"), Some(super::MOST_SAMPLES));
        assert_eq!(bound("least-sleep"), Some(super::LEAST_SLEEP));
        assert_eq!(bound("idle-seconds"), Some(super::IDLE_SECONDS));
        assert_eq!(bound("idle-blanking"), Some(super::IDLE_BLANKING));
        assert_eq!(bound("idle-settling"), Some(super::IDLE_SETTLING));
        assert_eq!(bound("workload-seconds"), Some(super::WORKLOAD_SECONDS));
    }

    /// Technique: equivalence classes. Oracle: measurement 0337 -- no look
    /// at a resting machine while it rests, and its time its longest wait
    /// for blanking with its rest.
    #[test]
    fn a_resting_claim_is_looked_at_after_its_rest_and_once_a_minute() {
        use super::{
            IDLE_BLANKING, IDLE_SECONDS, IDLE_SETTLING, Looks, POLL, RESTING_GRACE, RESTING_POLL,
            looks,
        };
        let seconds = |count: u32| Duration::from_secs(u64::from(count));
        let lit = seconds(IDLE_SECONDS + IDLE_SETTLING) + RESTING_POLL;
        assert_eq!(
            looks("idle-lit", &Numbers::default(), None),
            Looks {
                quiet: lit,
                every: RESTING_POLL,
                within: lit + RESTING_GRACE,
            }
        );
        // A blanked run waits for blanking first: no look before the
        // longest wait and its rest have passed.
        let blanked = lit + seconds(IDLE_BLANKING);
        assert_eq!(
            looks("idle-blanked", &Numbers::default(), None).quiet,
            blanked
        );
        let short = Numbers {
            seconds: Some(1),
            ..Numbers::default()
        };
        let given = RESTING_GRACE;
        assert_eq!(
            looks("idle-lit", &short, Some(given)),
            Looks {
                quiet: seconds(1 + IDLE_SETTLING) + RESTING_POLL,
                every: RESTING_POLL,
                within: given,
            }
        );
        // A measured workload is looked at after its time, the settling
        // and its scene's opening: never while it plays.
        let working = seconds(super::WORKLOAD_SECONDS + IDLE_SETTLING + super::WORKLOAD_OPENING)
            + RESTING_POLL;
        for workload in ["typing", "scrolling"] {
            assert_eq!(
                looks(workload, &Numbers::default(), None),
                Looks {
                    quiet: working,
                    every: RESTING_POLL,
                    within: working + RESTING_GRACE,
                }
            );
        }
        assert_eq!(
            looks("power", &short, None),
            Looks {
                quiet: Duration::ZERO,
                every: POLL,
                within: short.within(),
            }
        );
    }

    #[test]
    fn compare_is_read_and_made_through_the_command() {
        assert_eq!(
            read(&words("compare --reference g.jsonl --candidate a.jsonl")),
            Ok(Task::Compare(super::compare::Comparison {
                reference: PathBuf::from("g.jsonl"),
                candidate: PathBuf::from("a.jsonl"),
                again: None,
            }))
        );
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("none.jsonl");
        let line = format!(
            "compare --reference {} --candidate {}",
            missing.display(),
            missing.display()
        );
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            format!("{:?}", super::main(&words(&line), &output)),
            format!("{:?}", std::process::ExitCode::from(super::compare::UNREAD))
        );
        assert!(
            kept.status().contains(&format!(
                "error: {} could not be read: No such file or directory (os error 2)\n",
                missing.display()
            )),
            "{}",
            kept.status()
        );
    }

    #[test]
    fn a_rollback_names_the_program_that_arms_and_judges_its_trial() {
        let read_back = read(&words(
            "reboot --machine laptop --reason trial --rollback --program /p",
        ))
        .expect("read");
        assert!(matches!(
            read_back,
            Task::Reboot(Reboot { rollback: Some(ref program), within, .. })
                if *program == std::path::Path::new("/p") && within == Duration::from_mins(15)
        ));
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("reboot --machine laptop --reason trial --rollback"),
            Error::Missing {
                command: "reboot",
                what: "--program with --rollback, the harness's program built on a build machine"
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason trial --program /p"),
            Error::Word {
                command: "reboot",
                word: "--program without --rollback".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason trial --rollback --rollback --program /p"),
            Error::Word {
                command: "reboot",
                word: "--rollback".to_owned()
            }
        );
    }

    #[test]
    fn a_rollback_holds_only_where_the_machine_came_back_and_its_trial_was_judged_held() {
        use super::joined;
        use super::record::Verdict;
        assert_eq!(joined(Verdict::Held, Verdict::Held), Verdict::Held);
        assert_eq!(joined(Verdict::Failed, Verdict::Held), Verdict::Failed);
        assert_eq!(joined(Verdict::Held, Verdict::Failed), Verdict::Failed);
        assert_eq!(joined(Verdict::Held, Verdict::Unmet), Verdict::Failed);
        assert_eq!(joined(Verdict::Held, Verdict::Invalid), Verdict::Invalid);
        assert_eq!(joined(Verdict::Failed, Verdict::Invalid), Verdict::Failed);
    }

    #[test]
    fn only_a_runtime_file_is_restored() {
        for wrong in [
            "run/a.conf",
            "/boot/efi/EFI/a.efi",
            "/run/",
            "/run/../etc/a",
            "/run/a/../../b",
        ] {
            assert_eq!(
                read(
                    &[
                        "reboot",
                        "--machine",
                        "laptop",
                        "--reason",
                        "a",
                        "--restore",
                        wrong
                    ]
                    .map(str::to_owned)
                ),
                Err(Error::Restore(wrong.to_owned())),
                "{wrong}"
            );
        }
        assert_eq!(
            Error::Restore("/etc/a".to_owned()).to_string(),
            "\"/etc/a\" is no file to restore: a runtime file under /run/, without .. or a line end"
        );
    }

    #[test]
    fn a_claim_s_numbers_go_on_as_the_harness_s_options_and_size_its_time() {
        let numbers = Numbers {
            cycles: Some(200),
            seconds: Some(15),
            samples: None,
            app: None,
        };
        assert_eq!(numbers.options(), ["--cycles", "200", "--seconds", "15"]);
        assert_eq!(numbers.within(), Duration::from_mins(10 + 200 * 75 / 60));
        assert_eq!(Numbers::default().options(), Vec::<String>::new());
        // Three cycles of sixty seconds where none are named: the suspend
        // claim's own default, which covers idle-memory's 300 s at rest
        // and the ten minutes every claim is given beside it.
        assert_eq!(Numbers::default().within(), Duration::from_mins(16));
        let sampled = Numbers {
            samples: Some(100),
            ..Numbers::default()
        };
        assert_eq!(sampled.within(), Duration::from_secs(1160));
        // `run suspend --seconds 600`: three cycles of ten minutes and more.
        let long = Numbers {
            seconds: Some(600),
            ..Numbers::default()
        };
        assert_eq!(long.within(), Duration::from_mins(43));
        let most = Numbers {
            cycles: Some(u32::MAX),
            seconds: Some(u32::MAX),
            samples: Some(u32::MAX),
            app: None,
        };
        assert_eq!(most.within(), Duration::from_secs(u64::MAX));
        // Every start app-memory's series may take, and no more than its
        // most; another claim as it was.
        // 600 s, and 30 s for each of eighteen series' forty-five starts.
        assert_eq!(
            Numbers::default().within_for("app-memory").as_secs(),
            600 + 18 * 45 * 30
        );
        assert_eq!(sampled.within_for("app-memory").as_secs(), 24_900);
        let few = Numbers {
            samples: Some(3),
            ..Numbers::default()
        };
        // Fewer than rule 45's first look are raised to it.
        assert_eq!(few.within_for("app-memory").as_secs(), 600 + 18 * 15 * 30);
        // app-starts: 600 s, and 20 s for each of eighteen series' starts,
        // twice the fifteen it counts by default or the three asked, never
        // more than forty-five.
        assert_eq!(
            Numbers::default().within_for("app-starts").as_secs(),
            600 + 18 * 2 * 15 * 20
        );
        assert_eq!(
            few.within_for("app-starts").as_secs(),
            600 + 18 * 2 * 3 * 20
        );
        assert_eq!(
            sampled.within_for("app-starts").as_secs(),
            600 + 18 * 2 * 45 * 20
        );
        assert_eq!(
            sampled.within_for("app-starts-uncached"),
            sampled.within_for("app-starts")
        );
        // app-searches: 600 s, and 20 s for each of five apps' starts, twice
        // the five it counts by default or the three asked, never more than
        // fifteen.
        assert_eq!(
            Numbers::default().within_for("app-searches").as_secs(),
            600 + 5 * 2 * 5 * 20
        );
        assert_eq!(
            few.within_for("app-searches").as_secs(),
            600 + 5 * 2 * 3 * 20
        );
        assert_eq!(
            sampled.within_for("app-searches").as_secs(),
            600 + 5 * 2 * 15 * 20
        );
        assert_eq!(long.within_for("suspend"), long.within());
    }

    /// The mark, the wait and which claims act in the session or start the
    /// apps anew are the harness program's own, as its `data/guards` says
    /// them; what starts the apps anew is asked of a test machine alone,
    /// and what acts in the session is given the wait for a quiet seat on
    /// top of its time, named or sized.
    #[test]
    fn what_starts_the_apps_is_for_a_marked_machine_and_what_acts_waits_for_quiet() {
        let written = include_str!("../../../atomos-hardware-harness/data/guards");
        let value = |name: &str| {
            written
                .lines()
                .filter(|line| !line.starts_with('#'))
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
        };
        assert_eq!(value("mark"), Some(MARK));
        assert_eq!(
            value("quiet-minutes").and_then(|minutes| minutes.parse::<u64>().ok()),
            Some(QUIET.as_secs() / 60)
        );
        // Each claim by its word, and `capture frames` as its record names
        // it.
        let words = |held: fn(&[&str]) -> bool| {
            CLAIMS
                .into_iter()
                .filter(|claim| held(&[claim]))
                .map(str::to_owned)
                .chain(
                    super::capture::TOPICS
                        .into_iter()
                        .filter(|topic| held(&["capture", topic]))
                        .map(|topic| format!("capture-{topic}")),
                )
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            value("acting").map(str::to_owned),
            Some(words(super::acts_in_the_session))
        );
        assert_eq!(
            value("restarting").map(str::to_owned),
            Some(words(super::starts_apps_anew))
        );
        // Sixteen minutes of no numbers, and the thirty of a quiet seat.
        let sized = Numbers::default().within();
        assert_eq!(
            super::given(&["app-motion"], sized),
            Duration::from_mins(46)
        );
        assert_eq!(super::given(&["power"], sized), Duration::from_mins(16));
        let named = Duration::from_secs(90);
        assert_eq!(super::given(&["app-motion"], named), named + QUIET);
        assert_eq!(super::given(&["power"], named), named);
        let unmarked = Fault::Unmarked {
            machine: laptop().destination,
            asked: "capture frames".to_owned(),
        };
        assert_eq!(unmarked.status(), 2);
        // The look at the mark: held where it is there, refused where
        // `test` says it is not, and a look that failed said as it failed;
        // the claims that start no app are not looked for (the run's own
        // test, atomos-xtask's tests/hardware.rs).
        let refused = |status| Fault::Refused {
            machine: laptop().destination,
            command: format!("test -e {MARK}"),
            status,
            said: String::new(),
        };
        let machine = laptop().destination;
        assert!(super::held_to_the_mark(&["app-motion"], &machine, Ok(Vec::new())).is_ok());
        assert!(matches!(
            super::held_to_the_mark(&["capture", "frames"], &machine, Err(refused(1))),
            Err(Fault::Unmarked { .. })
        ));
        assert!(matches!(
            super::held_to_the_mark(&["click-after-drag"], &machine, Err(refused(255))),
            Err(Fault::Refused { status: 255, .. })
        ));

        assert_eq!(
            atomos_error::said(&unmarked),
            "root@192.0.2.7 carries no test machine's mark, /var/lib/atomos-hardware-harness/test-machine: capture frames starts its person's apps anew, which loses what is unsaved in them, and is asked of a test machine alone"
        );
    }

    #[test]
    fn only_an_unreachable_machine_is_run_again() {
        let unreachable = Fault::Unreachable {
            machine: laptop().destination,
            said: "Connection timed out".to_owned(),
        };
        assert_eq!(unreachable.status(), 75);
        let homeless = Fault::Homeless(atomos_directories::Error::Homeless(
            atomos_directories::Base::State,
        ));
        assert_eq!(homeless.status(), 1);
        assert_eq!(
            unreachable.to_string(),
            "root@192.0.2.7 could not be reached: Connection timed out"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_run_read_from_any_words_names_a_claim_the_harness_asks(
            line in proptest::collection::vec("[a-z0-9@./-]{0,14}", 0..8)
        ) {
            if let Ok(Task::Run(run)) = read(&line) {
                prop_assert!(CLAIMS.contains(&run.claim));
                prop_assert!(!run.remote.destination.starts_with('-'));
            }
        }
    }

    /// Verifies: REQ-CI-6090. Technique: property. Oracle: relation (the
    /// clock read before and after). The time a trend's row is written with
    /// is a second of UTC as the CI writes one, read back as itself, no
    /// earlier than the second the clock was in before and no later than
    /// the one after.
    #[test]
    fn a_row_s_time_is_the_second_the_clock_is_in() {
        let before = Second::now();
        let written = now();
        let after = Second::now();
        let read = Second::read(&written).expect("a second as the CI writes one");
        assert!(before <= read && read <= after, "{written}");
    }
}
