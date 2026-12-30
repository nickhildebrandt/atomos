// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask machine`: the hardware test harness driven from the
//! developer's machine (roadmap M22.33, decision 0263) -- every tool of the
//! project lives in the CI folder. Its commands are declared here in the
//! tree of `cargo xtask` ([`crate::task::grammar`]).
//!
//! `machine verify` asks the machine under test one claim. It copies the
//! harness's program -- `atomos-hardware-harness`, which links the product
//! the driver does not, built on a build machine and named with
//! `--harness`: the driver builds nothing, as nothing is built where it
//! runs -- over SSH into the machine's `/run/atomos-hardware-harness/`,
//! where it stays until the machine's next boot empties that memory file
//! system; starts it there as a transient unit of root's whose output goes
//! to files beside it, so that no connection carries a claim that sleeps
//! the machine; looks at the unit with short, fresh connections until it
//! ended, a look the machine does not answer -- asleep, its link coming
//! back -- tolerated until the claim's time is up; reads the record it said
//! ([`record`]), takes the unit and its two files away, and keeps the
//! record in the machine's trend file with when, on which boot of which
//! image, by which harness and with which status the program ended, and
//! what drew the machine's frames: the renderer the session's compositor
//! last named in that boot's journal, or `unknown`. A claim that judges a
//! GPU's frames -- a pointer's or a touchpad's way to the screen -- fails
//! where they were drawn in software, and a figure of one is invalid where
//! nothing named the renderer ([`record::judged`]).
//!
//! `machine restart` is the claim the driver asks itself, because the
//! harness does not outlive it: the machine restarted -- the reason written
//! to its journal first -- comes back within its time, answers with the
//! same host key (decisions 0033 and 0065: sealed to its TPM, so that it
//! survives a reboot) and runs the same image, which it can prove only
//! where both boots name their verity root hash; runtime files under
//! `/run/` named with `--restore`, which a reboot takes away, are written
//! back after it, and each unit a drop-in among them belongs to restarted
//! once. A machine that came back with another host key is asked nothing
//! more, and the record says which files were not written back.
//!
//! `machine restart --rollback` is the rollback through the machine's own
//! boot counting (Q-320, M9.19): before the restart the harness arms a
//! trial -- the running UKI under a counted entry with one parameter more,
//! which atomos-init refuses (decision 0102), so the machine starts again
//! by itself and systemd-boot falls back to the version it ran -- and after
//! it the harness judges that the trial was started once and the machine
//! came back, uncounted, on that version, and takes the trial away. A trial
//! the harness does not arm -- Secure Boot on, a boot already counted, the
//! loader's ESP not on the disk the machine runs from -- is the record, and
//! nothing restarts.
//!
//! `machine show` asks the harness's `capture <topic>` ([`capture`]): what
//! the machine's hardware is, written into an archive the harness's privacy
//! check passed, pulled into the developer's private archive and taken away
//! on the machine.
//!
//! `trend verify` holds one desktop's trend against another's ([`compare`]):
//! atomos against GNOME's frozen records, figure by figure, by the rule
//! measurement 0337 fixed before the first run.
//!
//! Exit: 0 the claim held or was recorded, 1 it failed, 2 it was not
//! applicable -- a skip, as the CI's 2 is -- 3 a usage error, and 75
//! (`EX_TEMPFAIL`) the machine could not be reached or the measure was
//! invalid: run it again.

pub mod capture;
pub mod combined;
pub mod compare;
pub mod record;
pub mod remote;

use std::ffi::OsStr;
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, FromArgument, Invocation, Kind, Operand, Relation,
    Unreadable,
};
use atomos_output::Output;

use self::capture::Topic;
use self::record::{Measure, Record, Row, Unit, Verdict};
use self::remote::{CONNECT, HOST_KEY_REFUSED, Identity, Remote, UNREACHED};
use crate::continuous::tables::Second;
use crate::process::{self, Said};
use crate::task::grammar::{DONE, DRY_RUN, FAILED, PARTLY, USAGE, WITHIN};
use crate::task::{self, Misread};

/// What every command of `machine` exits with: 0 held or recorded, 1
/// failed, 2 not applicable (a skip), 3 the command line refused, 75 the machine
/// unreachable or the measure invalid.
static EXITS: &[&Exit] = &[
    &DONE,
    &FAILED,
    &PARTLY,
    &USAGE,
    &crate::task::grammar::AGAIN,
];

/// `--host`: the machine under test, as SSH reaches it -- no machine of a
/// project, which the common table's `-m/--machine` names (CLI-036).
static HOST: Flag = Flag::long("host", "the machine under test, as SSH names it: USER@HOST")
    .takes(Argument::new("DESTINATION", Kind::Text).read_as::<Destination>());

/// `--harness`: the harness's program, built on a build machine.
static HARNESS: Flag = Flag::long(
    "harness",
    "the harness's program, built on a build machine, copied to the machine",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--known-hosts`: the file SSH holds the machine's host key to.
static KNOWN_HOSTS: Flag = Flag::long(
    "known-hosts",
    "the known hosts file SSH holds the machine's host key to",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--trend`: the file the record is kept in.
static TREND: Flag = Flag::long(
    "trend",
    "the trend the record is kept in, where not $XDG_STATE_HOME/atomos-ci/hardware/HOST/trend.jsonl",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--cycles`: the cycles a claim runs.
static CYCLES: Flag = Flag::long("cycles", "the cycles a claim runs, at most 10000")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroU32>());

/// `--seconds`: how long each cycle or recording measures.
static SECONDS: Flag = Flag::long(
    "seconds",
    "how long each cycle or recording measures, in seconds, at most 86400",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroU32>());

/// `--samples`: the inputs a claim injects.
static SAMPLES: Flag = Flag::long("samples", "the inputs a claim injects, at most 100000")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroU32>());

/// `--app`: the app the at-once claims open.
static APP: Flag = Flag::long(
    "app",
    "the app typed-at-once and clicked-at-once open at once after Super, files where none is",
)
.takes(Argument::new("APP", Kind::Choice(&APP_CHOICES)).read_as::<App>());

/// `--reason`: why the machine restarts.
static REASON: Flag = Flag::long(
    "reason",
    "why the machine restarts, written to its journal first",
)
.takes(Argument::new("TEXT", Kind::Text).read_as::<String>());

/// `--restore`: a runtime file written back after the restart.
static RESTORE: Flag = Flag::long(
    "restore",
    "a runtime file under /run/ written back after the restart, the unit a drop-in belongs to \
     restarted",
)
.takes(Argument::new("PATH", Kind::Path).read_as::<Restorable>())
.repeated();

/// `--rollback`: the restart a rollback through the machine's own boot
/// counting.
static ROLLBACK_FLAG: Flag = Flag::long(
    "rollback",
    "put a version that cannot start on trial first, and judge the machine back on the version \
     it ran",
);

/// `--archive`: the private archive's directory.
static ARCHIVE: Flag = Flag::long(
    "archive",
    "the private archive, a directory of yours alone outside every Git repository, where not \
     $XDG_STATE_HOME/atomos-ci/hardware/HOST/captures/",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// The claims as the command line chooses among them: the words of
/// [`CLAIMS`], the one list of the claims the controller asks, so that a
/// new claim needs no line of the grammar's.
static CLAIM_CHOICES: [&[&str]; CLAIMS.len()] = crate::task::grammar::choices(&CLAIMS);

/// The apps as the command line chooses among them: the words of
/// [`APPS`].
static APP_CHOICES: [&[&str]; APPS.len()] = crate::task::grammar::choices(&APPS);

/// The topics as the command line chooses among them: the words of
/// [`capture::TOPICS`].
static TOPIC_CHOICES: [&[&str]; capture::TOPICS.len()] =
    crate::task::grammar::choices(&capture::TOPICS);

/// `machine verify`: one claim asked of the machine under test.
pub static MACHINE_VERIFY: Command = Command {
    description: "The harness's program is copied into the machine's /run, started there as a \
                  unit of root's, looked at until it ended -- within what its numbers size \
                  unless --within says -- and its record kept in the trend. For app-memory, \
                  which holds each app's memory alone on the GPU against its budget, --samples \
                  is the most starts of each app cold and warm, 15 to 45; files-resize resizes \
                  Files' window a step a refresh, and files-resize-reference GNOME Files', \
                  opened by its operator over the folder the claim lays out, and for both \
                  --samples is their runs, given 70 seconds each and fifteen minutes besides \
                  unless --within says. typed-at-once and clicked-at-once press Super, then \
                  type the app's name and Return at a fast typist's pace, or click its dock \
                  item, with no pause: ask them once after each start; --app names the app, \
                  files or weather, files where none is. app-motion and click-after-drag \
                  measure the apps' own motions. camera-path opens the Camera in the \
                  person's session, takes its first picture and frames and switches its \
                  modes, watched for --seconds, 10 unless said; camera-record records a \
                  video of --seconds, 20 unless said, and removes it, its playing waiting \
                  for a player. A claim that starts the person's apps anew \
                  -- app-motion, click-after-drag -- is refused (2) on a machine without the \
                  mark /var/lib/atomos-hardware-harness/test-machine, and one that acts in \
                  the session first waits for 30 minutes without a person's input, on top \
                  of its time. seal-opening says how this start opened what the TPM \
                  seals: ask it once after each start. restore-rate writes a scratch file of \
                  /srv/work for --seconds, at most --samples MiB, and reads it back past the \
                  cache. undriven-graphics holds an NVIDIA card no driver takes asleep and \
                  cut from its power. boot-authority, unlock-policy and tpm-parameters are \
                  the firmware's and the TPM's. The claim rollback judges a trial machine restart --rollback left on the machine and \
                  takes it away.",
    flags: &[
        &HOST,
        &HARNESS,
        &KNOWN_HOSTS,
        &TREND,
        &WITHIN,
        &CYCLES,
        &SECONDS,
        &SAMPLES,
        &APP,
    ],
    operands: &[Operand::new(
        Argument::new("CLAIM", Kind::Choice(&CLAIM_CHOICES)).read_as::<Claim>(),
        Arity::One,
        "the claim asked",
    )],
    relations: &[
        Relation::AtLeastOne(&[&HOST]),
        Relation::AtLeastOne(&[&HARNESS]),
    ],
    exits: EXITS,
    ..Command::named("verify", "Ask one claim of the machine under test")
};

/// `machine restart`: the machine restarted, the reason in its journal.
pub static MACHINE_RESTART: Command = Command {
    description: "The machine is back within its time (600 seconds unless --within says), \
                  with the same host key and image; each runtime file named with --restore is \
                  written back after it. With --rollback, a version that cannot start is put \
                  on trial first through the machine's own boot counting, and the machine is \
                  judged back on the version it ran (900 seconds). With -n the machine is \
                  looked at and each runtime file read, and every step said, none done.",
    flags: &[
        &DRY_RUN,
        &HOST,
        &REASON,
        &KNOWN_HOSTS,
        &TREND,
        &WITHIN,
        &RESTORE,
        &ROLLBACK_FLAG,
        &HARNESS,
    ],
    relations: &[
        Relation::AtLeastOne(&[&HOST]),
        Relation::AtLeastOne(&[&REASON]),
        Relation::Requires(&ROLLBACK_FLAG, &HARNESS),
        Relation::Requires(&HARNESS, &ROLLBACK_FLAG),
    ],
    exits: EXITS,
    reach: atomos_arguments::Reach::Beyond,
    ..Command::named(
        "restart",
        "Restart the machine under test, the reason in its journal",
    )
};

/// `machine show`: what the machine's hardware is, captured.
pub static MACHINE_SHOW: Command = Command {
    description: "The harness captures the topic into an archive its privacy check found no \
                  identifier of the machine in; it is pulled into the private archive as a file \
                  of mode 0600 and taken away on the machine. frames takes --samples (each \
                  latency claim's motions) and --cycles (each animation's and each app \
                  step's runs), suspend \
                  --cycles and --seconds, gestures the --seconds recorded while a person at the \
                  machine follows the script said before it starts; the other topics none. \
                  frames starts the person's apps anew, and is refused (2) on a machine \
                  without the mark /var/lib/atomos-hardware-harness/test-machine.",
    flags: &[
        &HOST,
        &HARNESS,
        &KNOWN_HOSTS,
        &TREND,
        &ARCHIVE,
        &WITHIN,
        &SAMPLES,
        &CYCLES,
        &SECONDS,
    ],
    operands: &[Operand::new(
        Argument::new("TOPIC", Kind::Choice(&TOPIC_CHOICES)).read_as::<Topic>(),
        Arity::One,
        "what of the machine's hardware is captured",
    )],
    relations: &[
        Relation::AtLeastOne(&[&HOST]),
        Relation::AtLeastOne(&[&HARNESS]),
    ],
    exits: EXITS,
    ..Command::named(
        "show",
        "Capture what the machine's hardware is into a private archive",
    )
};

/// The noun `machine`.
pub static MACHINE: Command = Command {
    commands: &[&MACHINE_VERIFY, &MACHINE_RESTART, &MACHINE_SHOW],
    ..Command::named("machine", "A machine under test, asked over SSH")
};

/// The status of a run the machine could not be reached for: to be run
/// again.
pub const AGAIN: u8 = 75;

/// The claims the harness asks, by the words it takes them by.
pub const CLAIMS: [&str; 37] = [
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
    "storm",
    "seal-opening",
    "restore-rate",
    "undriven-graphics",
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

/// The series `app-memory` takes: the kit's ten apps, each started cold
/// and warm (the harness's own count is atomos's table of programs, which
/// the driver does not link).
const APP_SERIES: u64 = 20;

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
        ["app-motion" | "click-after-drag"] | ["capture", "frames"]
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
            | "lid"]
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
    /// minutes and thirty seconds for each start its series may take, every
    /// other claim [`Numbers::within`].
    #[must_use]
    pub fn within_for(&self, claim: &str) -> Duration {
        if claim == APP_MEMORY {
            let most = u64::from(
                self.samples
                    .unwrap_or(MOST_STARTS)
                    .clamp(FIRST_STARTS, MOST_STARTS),
            );
            Duration::from_secs(600 + APP_SERIES * most * START)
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

/// `machine verify`: one claim asked of the machine.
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

/// `machine restart`: the machine restarted.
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
    /// With `--dry-run`: rehearsed, every look made and nothing done.
    pub rehearsal: bool,
}

/// A command of `cargo xtask machine`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// One claim asked.
    Run(Run),
    /// The machine restarted.
    Reboot(Reboot),
    /// A topic captured.
    Capture(capture::Capture),
    /// Two trends compared.
    Compare(compare::Comparison),
}

/// Why a command line the tree took is refused all the same: what the
/// harness's bounds and a claim's or a topic's numbers say, which the tree
/// cannot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A number above the most the harness takes.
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
    /// `--app` given to a claim that opens no app.
    #[error("--app is taken by typed-at-once and clicked-at-once alone, not by {0}")]
    AppUntaken(&'static str),
    /// A number a topic does not take: `frames` and `suspend` take the
    /// numbers of the claims they run, `gestures` the seconds it records.
    #[error(
        "the topic {topic} takes no {option} (frames takes --samples and --cycles, suspend --cycles and --seconds, gestures --seconds, the other topics none)"
    )]
    Untaken {
        /// The topic.
        topic: &'static str,
        /// The option.
        option: &'static str,
    },
    /// A reason of white space alone.
    #[error("--reason is blank: the machine's journal is given a reason that is not")]
    Blank,
    /// The tree and the reading disagree: a fault of the program.
    #[error(transparent)]
    Misread(#[from] Misread),
}

/// A machine as SSH reaches it, held where the command line is read: none
/// SSH would take for an option, and none that could not name the trend's
/// directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination(pub String);

impl FromArgument for Destination {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let destination = String::from_argument(word)?;
        let host = destination
            .rsplit_once('@')
            .map_or(destination.as_str(), |(_, host)| host);
        if destination.starts_with('-')
            || host.is_empty()
            || host == "."
            || host == ".."
            || destination
                .chars()
                .any(|character| character == '/' || character.is_whitespace())
        {
            return Err(Unreadable::because(
                "no machine: a user@host or a host, not beginning with -, without / or space",
            ));
        }
        Ok(Self(destination))
    }
}

/// A file `--restore` may write back, held where the command line is read:
/// a runtime file, under `/run/`, which a reboot takes away -- never a file
/// the image or the machine's disks hold -- named without `..` or a line
/// end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restorable(pub String);

impl FromArgument for Restorable {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let path = String::from_argument(word)?;
        let restorable = path.strip_prefix("/run/").is_some_and(|rest| {
            !rest.is_empty() && !rest.contains('\n') && rest.split('/').all(|part| part != "..")
        });
        if !restorable {
            return Err(Unreadable::because(
                "no file to restore: a runtime file under /run/, without .. or a line end",
            ));
        }
        Ok(Self(path))
    }
}

/// A claim the harness asks, by its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim(pub &'static str);

impl FromArgument for Claim {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        whole(word, &CLAIMS).map(Self)
    }
}

/// An app the at-once claims open, by its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App(pub &'static str);

impl FromArgument for App {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        whole(word, &APPS).map(Self)
    }
}

/// The whole word of `words` that `word` is, as it stands in the list.
///
/// # Errors
///
/// [`Unreadable`] where it is none of them: the reader made a prefix whole
/// already, so a word it took is always one.
fn whole(word: &OsStr, words: &'static [&'static str]) -> Result<&'static str, Unreadable> {
    words
        .iter()
        .find(|known| known.as_bytes() == word.as_bytes())
        .copied()
        .ok_or_else(|| Unreadable::because("not one of the words"))
}

/// The number `flag` was given, held to `most`.
///
/// # Errors
///
/// [`Error::Number`] above it; [`Error::Misread`], a fault of the tree.
fn bounded(invocation: &Invocation, flag: &'static Flag, most: u32) -> Result<Option<u32>, Error> {
    match task::optional::<NonZeroU32>(invocation, flag)? {
        Some(number) if number.get() > most => Err(Error::Number {
            option: flag.spelled(),
            most,
            value: number.to_string(),
        }),
        given => Ok(given.map(NonZeroU32::get)),
    }
}

/// The numbers of a claim or a topic, each held to the harness's bound.
///
/// # Errors
///
/// [`Error::Number`], [`Error::Misread`].
fn numbers_of(invocation: &Invocation) -> Result<Numbers, Error> {
    Ok(Numbers {
        cycles: bounded(invocation, &CYCLES, MOST_CYCLES)?,
        seconds: bounded(invocation, &SECONDS, MOST_SECONDS)?,
        samples: bounded(invocation, &SAMPLES, MOST_SAMPLES)?,
        app: None,
    })
}

/// The sleep of `asked` -- the claim or the topic `suspend` -- held to
/// [`LEAST_SLEEP`].
///
/// # Errors
///
/// [`Error::Short`].
fn slept(asked: &str, numbers: &Numbers) -> Result<(), Error> {
    match numbers.seconds {
        Some(given) if asked == SUSPEND && given < LEAST_SLEEP => Err(Error::Short(given)),
        _ => Ok(()),
    }
}

/// The task `invocation` names, one of `machine`'s commands.
///
/// # Errors
///
/// [`Error`]: a number above the harness's bound, a sleep too short, a
/// number the topic does not take, a blank reason, or a fault of the tree.
pub fn task_of(invocation: &Invocation) -> Result<Task, Error> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const compare::VERIFY) {
        return Ok(Task::Compare(compare::asked(invocation)?));
    }
    let remote = Remote {
        destination: task::required::<Destination>(invocation, &HOST)?.0,
        known_hosts: task::optional(invocation, &KNOWN_HOSTS)?,
    };
    let trend = task::optional(invocation, &TREND)?;
    let within = bounded(invocation, &WITHIN, MOST_WITHIN)?
        .map(|seconds| Duration::from_secs(seconds.into()));
    if std::ptr::eq(command, &raw const MACHINE_RESTART) {
        let reason: String = task::required(invocation, &REASON)?;
        if reason.trim().is_empty() {
            return Err(Error::Blank);
        }
        let rollback = if invocation.flag(&ROLLBACK_FLAG) {
            Some(task::required::<PathBuf>(invocation, &HARNESS)?)
        } else {
            None
        };
        let rolling = if rollback.is_some() {
            ROLLING_BACK
        } else {
            REBOOTING
        };
        return Ok(Task::Reboot(Reboot {
            remote,
            reason,
            trend,
            within: within.unwrap_or(rolling),
            restore: task::every::<Restorable>(invocation, &RESTORE)?
                .into_iter()
                .map(|restorable| restorable.0)
                .collect(),
            rollback,
            rehearsal: invocation.flag(&DRY_RUN),
        }));
    }
    let program: PathBuf = task::required(invocation, &HARNESS)?;
    let numbers = numbers_of(invocation)?;
    if std::ptr::eq(command, &raw const MACHINE_SHOW) {
        let Topic(topic) = task::operand(invocation, 0)?;
        capture::held(topic, &numbers)?;
        return Ok(Task::Capture(capture::Capture {
            remote,
            program,
            trend,
            archive: task::optional(invocation, &ARCHIVE)?,
            topic,
            numbers,
            within,
        }));
    }
    let Claim(claim) = task::operand(invocation, 0)?;
    slept(claim, &numbers)?;
    let app = task::optional::<App>(invocation, &APP)?.map(|App(app)| app);
    if app.is_some() && !AT_ONCE.contains(&claim) {
        return Err(Error::AppUntaken(claim));
    }
    Ok(Task::Run(Run {
        remote,
        program,
        trend,
        claim,
        numbers: Numbers { app, ..numbers },
        within,
    }))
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
        |said| record::renderer(&text(&said)),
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
/// `numbers` and given `within` where said. A resting claim's first comes
/// once its rest has passed however late it began -- after the touch's
/// settling, a blanked run's longest wait for blanking, its rest and a
/// [`RESTING_POLL`] for its start and its readings -- then one a minute,
/// and its time is that and [`RESTING_GRACE`]; every other's at once and every
/// [`POLL`], in what its numbers size.
fn looks(label: &str, numbers: &Numbers, within: Option<Duration>) -> Looks {
    if RESTING.contains(&label) {
        let blanking = if label == "idle-blanked" {
            IDLE_BLANKING
        } else {
            0
        };
        let rest = numbers.seconds.unwrap_or(IDLE_SECONDS);
        let quiet = Duration::from_secs(u64::from(rest) + u64::from(IDLE_SETTLING + blanking))
            + RESTING_POLL;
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

/// The claim of `run` (`machine verify`) asked of the machine: the trend's row.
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
    let options = numbers.options();
    let mut words = vec![
        "systemd-run",
        "--quiet",
        named.as_str(),
        "--property=RemainAfterExit=yes",
        output.as_str(),
        errors.as_str(),
        PROGRAM,
    ];
    words.extend(asked);
    words.extend(options.iter().map(String::as_str));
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

/// `run` (`machine verify`) asked: its status.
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
                     (loader/entries/atomos-rollback-trial+*.conf): `machine verify rollback` judges it \
                     and takes it away"
                        .to_owned(),
                );
            }
        }
        Err(again) => evidence.push(format!(
            "the trial's entry may still be on the machine's ESP \
             (loader/entries/atomos-rollback-trial+*.conf): `machine verify rollback` judges it and \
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
             (loader/entries/atomos-rollback-trial+*.conf): `machine verify rollback` judges it \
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
                    "the trial was not judged, and its entry may still be on the machine's ESP (`machine verify rollback` judges it and takes it away): {}",
                    atomos_error::said(&fault)
                ));
            }
        }
    }
    (verdict, judged_measures)
}

/// What `reboot` would do, said and not done (`machine restart
/// --dry-run`, CLI-060): every look it makes made -- the machine asked who
/// it is, each runtime file it writes back read -- then each step it would
/// take ([`rehearsal`]). Nothing is written to the machine, armed or
/// restarted, and no record is kept.
///
/// # Errors
///
/// What a look met: the machine unreachable, its key refused, a file not
/// read.
fn rehearsing(reboot: &Reboot) -> Result<Vec<String>, Fault> {
    let remote = &reboot.remote;
    let before = identity(remote, CONNECT, STEP)?;
    for path in &reboot.restore {
        step(remote, CONNECT, &["cat", path], None, STEP)?;
    }
    Ok(rehearsal(reboot, &before))
}

/// The steps of `reboot` of the machine found in `before`, a line each, in
/// the order it takes them.
fn rehearsal(reboot: &Reboot, before: &Identity) -> Vec<String> {
    let machine = &reboot.remote.destination;
    let mut said = vec![format!(
        "{machine} answers in boot {}, image {}",
        before.boot,
        before.image.as_deref().unwrap_or("unnamed")
    )];
    let word = if let Some(program) = &reboot.rollback {
        said.push(format!(
            "would arm a trial of a version that cannot start, by {}",
            program.display()
        ));
        "rollback"
    } else {
        "reboot"
    };
    said.push(format!(
        "would write to its journal: {word}: {}",
        reboot.reason
    ));
    said.push(format!(
        "would restart it and wait {} seconds for it to answer in another boot",
        reboot.within.as_secs()
    ));
    for path in &reboot.restore {
        said.push(format!("would write {path} back"));
    }
    if reboot.rollback.is_some() {
        said.push("would judge the trial by the version it came back on".to_owned());
    }
    said.push("would keep the restart's record in its trend".to_owned());
    said
}

/// `reboot` (`machine restart`) made, or with `--dry-run` rehearsed: its
/// status.
fn rebooted(reboot: &Reboot, output: &Output) -> u8 {
    if reboot.rehearsal {
        return match rehearsing(reboot) {
            Ok(said) => {
                for line in said {
                    output.answer(&format!("{line}\n"));
                }
                0
            }
            Err(fault) => {
                output.error(&atomos_error::said(&fault));
                fault.status()
            }
        };
    }
    match rebooting(reboot) {
        Ok(row) => kept(row, reboot.trend.as_deref(), reboot.remote.host(), output),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

/// A command of `machine`, as the tree read it, said on `output`, the
/// program's one display: its status. What the tree cannot say -- the
/// harness's bounds, a claim's or a topic's numbers, a blank reason -- is
/// refused here with the usage status, before anything is asked of a
/// machine.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let asked = match task_of(invocation) {
        Ok(asked) => asked,
        Err(Error::Misread(error)) => return Err(error),
        Err(error) => {
            output.error(&format!(
                "{}: {}",
                task::path_of(invocation),
                atomos_error::said(&error)
            ));
            return Ok(ExitCode::from(task::USAGE));
        }
    };
    Ok(ExitCode::from(match asked {
        Task::Run(run) => ran(&run, output),
        Task::Reboot(reboot) => rebooted(&reboot, output),
        Task::Capture(capture) => capture::made(&capture, output),
        Task::Compare(comparison) => compare::made(&comparison, output),
    }))
}

#[cfg(test)]
pub(super) mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::time::Duration;

    use atomos_arguments::{Asked, Environment, Refusal, Why};
    use proptest::prelude::*;

    use super::remote::Remote;
    use super::{
        CLAIMS, Claim, Error, Fault, MARK, Numbers, QUIET, RESIZE_CLAIMS, Reboot, Run, Task, now,
        resize_within, task_of, within,
    };
    use crate::continuous::tables::Second;
    use crate::task::grammar::PROGRAM;

    /// Verifies: CLI-021. Technique: partition -- a claim's whole word, a
    /// word of none. Oracle: specification (the claims' list, `CLAIMS`: the
    /// reader makes a prefix whole, so a word the handler reads is one of
    /// them, and any other is refused rather than taken).
    #[test]
    fn a_claim_is_read_by_its_whole_word_alone() {
        use atomos_arguments::FromArgument;
        let first = CLAIMS[0];
        assert_eq!(
            Claim::from_argument(std::ffi::OsStr::new(first)),
            Ok(Claim(first))
        );
        assert!(Claim::from_argument(std::ffi::OsStr::new("no-claim-of-the-harness")).is_err());
    }

    /// What words after `cargo xtask` come to for a command of `machine`:
    /// the task, the module's own refusal, or the tree's.
    #[derive(Debug, PartialEq)]
    pub(in crate::hardware) enum Read {
        /// The task the handler reads.
        Task(Task),
        /// What the module refuses that the tree cannot say.
        Usage(Error),
        /// What the tree refuses, with the usage status.
        Refused(Refusal),
        /// Help or the version asked: nothing run.
        Answered,
    }

    /// `words` after `cargo xtask` read by its tree, then by `machine`'s
    /// handler.
    pub(in crate::hardware) fn read(words: &[&str]) -> Read {
        let given: Vec<OsString> = words.iter().map(OsString::from).collect();
        match atomos_arguments::read(&PROGRAM, &given, &Environment::default()) {
            Ok(Asked::Run(invocation)) => match task_of(&invocation) {
                Ok(task) => Read::Task(task),
                Err(error) => Read::Usage(error),
            },
            Ok(Asked::Help(_) | Asked::Version) => Read::Answered,
            Err(error) => {
                assert_eq!(error.status, 3, "{words:?}");
                Read::Refused(error.refusal)
            }
        }
    }

    /// `machine verb` with the words of `rest` after them.
    fn line(verb: &str, rest: &str) -> Read {
        let mut words = vec!["machine", verb];
        words.extend(rest.split_whitespace());
        read(&words)
    }

    /// `machine verify` with `words` after it.
    fn verify(words: &str) -> Read {
        line("verify", words)
    }

    /// `machine restart` with `words` after it.
    fn restart(words: &str) -> Read {
        line("restart", words)
    }

    /// Whether `read` is the tree's refusal of an argument.
    fn invalid(read: &Read, flag: &str) -> bool {
        matches!(read, Read::Refused(Refusal::InvalidArgument { of, .. }) if of == flag)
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

    /// Verifies: REQ-ARG-3 (decision 0285: no help word, --help every
    /// command's). Technique: partition. Oracle: specification.
    #[test]
    fn help_is_every_commands_and_a_verb_that_is_none_is_refused() {
        for words in [
            &["machine", "--help"][..],
            &["machine", "verify", "--help"][..],
            &["machine", "restart", "--host", "x", "--help"][..],
        ] {
            assert_eq!(read(words), Read::Answered, "{words:?}");
        }
        assert!(matches!(
            read(&["machine", "run"]),
            Read::Refused(Refusal::UnknownCommand { .. })
        ));
        assert_eq!(read(&["machine"]), Read::Refused(Refusal::MissingCommand));
    }

    /// Verifies: M22.738. Technique: decision-table. Oracle: specification.
    ///
    /// `--app` names the app the at-once claims open, one of the
    /// harness's, and is handed to it; no other claim takes it.
    #[test]
    fn an_at_once_claim_takes_its_app_and_hands_it_on() {
        let Read::Task(Task::Run(run)) =
            verify("typed-at-once --host root@192.0.2.7 --harness /p --app weather")
        else {
            panic!("the run reads");
        };
        assert_eq!(run.claim, "typed-at-once");
        assert_eq!(run.numbers.app, Some("weather"));
        assert_eq!(run.numbers.options(), ["--app", "weather"]);
        assert!(matches!(
            verify("clicked-at-once --host root@192.0.2.7 --harness /p --app clocks"),
            Read::Refused(Refusal::InvalidArgument {
                why: Why::Choices { .. },
                ..
            })
        ));
        assert_eq!(
            verify("overview --host root@192.0.2.7 --harness /p --app files"),
            Read::Usage(Error::AppUntaken("overview"))
        );
    }

    /// Verifies: REQ-ARG-6, the tree of `cargo xtask machine verify`.
    /// Technique: partition (every flag given, every claim, the machine
    /// by --host). Oracle: specification (the run as the
    /// harness is asked it).
    #[test]
    fn a_run_names_its_machine_and_one_claim_with_its_numbers() {
        assert_eq!(
            verify(
                "suspend --host root@192.0.2.7 --cycles 5 --seconds 20 --samples 7 \
                 --known-hosts /k --harness /p --trend /t --within 90"
            ),
            Read::Task(Task::Run(Run {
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
                    samples: Some(7),
                    app: None,
                },
                within: Some(Duration::from_secs(90)),
            }))
        );
        // Every claim of the one list, and only those: the command line's
        // choice is written from it.
        for claim in CLAIMS {
            assert!(
                matches!(
                    verify(&format!("--host laptop --harness /p {claim}")),
                    Read::Task(Task::Run(Run { claim: read, .. })) if read == claim
                ),
                "{claim}"
            );
        }
        // A prefix that names one claim alone is the claim (gnulib's
        // argmatch).
        assert!(matches!(
            verify("--host laptop --harness /p touch"),
            Read::Task(Task::Run(Run {
                claim: "touchpad-latency",
                ..
            }))
        ));
    }

    /// A resize claim is given its runs at their cost, not two seconds a
    /// sample: seventy seconds a run, ten where `--samples` says nothing,
    /// and fifteen minutes besides; `--within` still says it alone.
    #[test]
    fn a_resize_claim_is_given_its_runs_at_their_cost() {
        let given = |words: &str| match verify(words) {
            Read::Task(Task::Run(run)) => run,
            other => panic!("{other:?}"),
        };
        for claim in RESIZE_CLAIMS {
            assert!(CLAIMS.contains(&claim), "{claim}");
            let resize = |words: &str| within(&given(words)).map(|within| within.as_secs());
            // Ten runs of 70 s and fifteen minutes besides.
            assert_eq!(
                resize(&format!("--host laptop --harness /p {claim}")),
                Some(15 * 60 + 10 * 70)
            );
            assert_eq!(
                resize(&format!("--host laptop --harness /p {claim} --samples 30")),
                Some(15 * 60 + 30 * 70)
            );
            assert_eq!(
                resize(&format!("--host laptop --harness /p {claim} --within 90")),
                Some(90)
            );
        }
        let plain = given("--host laptop --harness /p camera");
        assert_eq!(within(&plain), None);
        assert_eq!(
            resize_within(Some(u32::MAX)).as_secs(),
            70 * u64::from(u32::MAX) + 15 * 60
        );
    }

    /// Verifies: REQ-ARG-6. Technique: partition (a refusal of each kind:
    /// a flag missing, an operand missing, extra or of no claim, a flag
    /// the command does not take, a number out of its type, a machine SSH
    /// would misread). Oracle: specification (GNU's refusals, status 3).
    #[test]
    fn a_run_that_does_not_read_is_said_why() {
        assert_eq!(
            verify("camera"),
            Read::Refused(Refusal::Missing(vec!["--host".to_owned()]))
        );
        assert_eq!(
            verify("--host laptop camera"),
            Read::Refused(Refusal::Missing(vec!["--harness".to_owned()]))
        );
        assert_eq!(
            verify("--host laptop --harness /p"),
            Read::Refused(Refusal::MissingOperand("CLAIM"))
        );
        assert!(matches!(
            verify("--host laptop --harness /p hibernate"),
            Read::Refused(Refusal::InvalidArgument {
                why: Why::Choices { .. },
                ..
            })
        ));
        assert!(matches!(
            verify("--host laptop --harness /p camera gpu"),
            Read::Refused(Refusal::ExtraOperand(_))
        ));
        assert!(matches!(
            verify("--host laptop --harness /p camera --reason x"),
            Read::Refused(Refusal::Scan(_))
        ));
        assert!(matches!(verify("--host"), Read::Refused(Refusal::Scan(_))));
        assert!(invalid(
            &verify("--host laptop --harness /p camera --cycles 0"),
            "--cycles"
        ));
        assert!(invalid(
            &verify("--host laptop --harness /p camera --samples x"),
            "--samples"
        ));
        for wrong in ["-oProxyCommand=x", "root@", "a/b", "root@..", ".", "a b"] {
            assert!(
                invalid(
                    &read(&[
                        "machine",
                        "verify",
                        "--host",
                        wrong,
                        "--harness",
                        "/p",
                        "lid"
                    ]),
                    "--host"
                ),
                "{wrong}"
            );
        }
    }

    /// The harness's own bounds and the suspend claim's least sleep,
    /// refused before a machine is asked: a number the program would refuse
    /// is a usage error here, not a run that fails on the machine.
    ///
    /// Verifies: decision 0263 (the harness's bounds). Technique: boundary
    /// values (each most and one above it, the least sleep and one below).
    /// Oracle: specification (the harness's `data/bounds`).
    #[test]
    fn a_run_is_held_to_the_harness_s_bounds_before_a_machine_is_asked() {
        for (option, most) in [
            ("--cycles", 10_000),
            ("--seconds", 86_400),
            ("--samples", 100_000),
            ("--within", 604_800),
        ] {
            let over = most + 1;
            assert_eq!(
                verify(&format!(
                    "--host laptop --harness /p camera {option} {over}"
                )),
                Read::Usage(Error::Number {
                    option: option.to_owned(),
                    most,
                    value: over.to_string()
                })
            );
            assert!(matches!(
                verify(&format!(
                    "--host laptop --harness /p camera {option} {most}"
                )),
                Read::Task(_)
            ));
        }
        assert_eq!(
            verify("--host laptop --harness /p suspend --seconds 9"),
            Read::Usage(Error::Short(9))
        );
        assert_eq!(
            Error::Short(2).to_string(),
            "suspend takes --seconds of at least 10, not 2: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
        );
        assert_eq!(
            Error::Number {
                option: "--samples".to_owned(),
                most: 100_000,
                value: "100001".to_owned()
            }
            .to_string(),
            "--samples takes a whole number from 1 to 100000, not 100001"
        );
        assert!(matches!(
            verify("--host laptop --harness /p suspend --seconds 10"),
            Read::Task(_)
        ));
        assert!(matches!(
            verify("--host laptop --harness /p lid --seconds 2"),
            Read::Task(_)
        ));
    }

    /// Verifies: REQ-ARG-6, the tree of `cargo xtask machine restart`.
    /// Technique: partition (every flag, --restore repeated, --within
    /// given and left to its default). Oracle: specification.
    #[test]
    fn a_reboot_names_its_machine_and_why_and_what_it_restores() {
        let mut words = vec![
            "machine",
            "restart",
            "--host",
            "root@192.0.2.7",
            "--within",
            "90",
            "--trend",
            "/t",
            "--known-hosts",
            "/k",
            "--restore",
            "/run/a.conf",
            "--restore",
            "/run/b.conf",
            "--reason",
        ];
        words.push("the GPU's hand fix, a second time");
        assert_eq!(
            read(&words),
            Read::Task(Task::Reboot(Reboot {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("/k")),
                },
                reason: "the GPU's hand fix, a second time".to_owned(),
                trend: Some(PathBuf::from("/t")),
                within: Duration::from_secs(90),
                restore: vec!["/run/a.conf".to_owned(), "/run/b.conf".to_owned()],
                rollback: None,
                rehearsal: false,
            }))
        );
        assert!(matches!(
            restart("-n --host laptop --reason test"),
            Read::Task(Task::Reboot(Reboot {
                rehearsal: true,
                ..
            }))
        ));
        assert!(matches!(
            restart("--host laptop --reason test"),
            Read::Task(Task::Reboot(Reboot { within, .. })) if within == Duration::from_mins(10)
        ));
    }

    /// Verifies: M3.221 (review of 2026-12-27, finding 1). Technique: error
    /// guessing -- a reason that is no text, handed past the reader.
    /// Oracle: specification (a misreading is the program's fault, handed
    /// to the one dispatch that says it, never a usage error of the line).
    #[test]
    fn a_misread_word_of_a_machine_s_command_goes_to_the_one_dispatch() {
        use std::os::unix::ffi::OsStrExt;
        let words: Vec<OsString> = ["machine", "restart", "--host", "laptop", "--reason", "x"]
            .iter()
            .map(OsString::from)
            .collect();
        let Ok(Asked::Run(mut invocation)) =
            atomos_arguments::read(&PROGRAM, &words, &Environment::default())
        else {
            panic!("{words:?} is a run");
        };
        let reason = invocation
            .given
            .iter_mut()
            .find(|given| given.flag.long == Some("reason"))
            .expect("--reason given");
        reason.argument = Some(std::ffi::OsStr::from_bytes(b"\xff").to_owned());
        let (output, _kept) = atomos_output::Output::kept(false);
        let ran = super::run(&invocation, &output);
        assert!(
            matches!(ran, Err(crate::task::Misread::Unreadable { .. })),
            "{ran:?}"
        );
    }

    /// Verifies: REQ-ARG-6. Technique: partition (each refusal of
    /// `machine restart`). Oracle: specification.
    #[test]
    fn a_reboot_that_does_not_read_is_said_why() {
        assert_eq!(
            restart("--host laptop"),
            Read::Refused(Refusal::Missing(vec!["--reason".to_owned()]))
        );
        assert_eq!(
            read(&["machine", "restart", "--host", "laptop", "--reason", " "]),
            Read::Usage(Error::Blank)
        );
        assert_eq!(
            restart("--reason test"),
            Read::Refused(Refusal::Missing(vec!["--host".to_owned()]))
        );
        assert!(matches!(
            restart("--host laptop --reason a camera"),
            Read::Refused(Refusal::ExtraOperand(_))
        ));
        assert!(matches!(
            restart("--host laptop --reason a --cycles 3"),
            Read::Refused(Refusal::Scan(_))
        ));
        // The last one given counts, as in every GNU program.
        assert!(matches!(
            restart("--host a --host b --reason a --reason c"),
            Read::Task(Task::Reboot(Reboot { ref remote, ref reason, .. }))
                if remote.destination == "b" && reason == "c"
        ));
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
        assert_eq!(
            looks("power", &short, None),
            Looks {
                quiet: Duration::ZERO,
                every: POLL,
                within: short.within(),
            }
        );
    }

    /// Verifies: REQ-CI-661 (`trend verify` read by the tree and made).
    /// Technique: scenario. Oracle: specification -- both trends by name,
    /// and a trend that cannot be read ends the run with its own status.
    #[test]
    fn a_comparison_is_read_and_made_through_the_command() {
        assert_eq!(
            read(&[
                "trend",
                "verify",
                "--reference",
                "g.jsonl",
                "--candidate",
                "a.jsonl"
            ]),
            Read::Task(Task::Compare(super::compare::Comparison {
                reference: PathBuf::from("g.jsonl"),
                candidate: PathBuf::from("a.jsonl"),
                again: None,
            }))
        );
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("none.jsonl");
        let missing = missing.to_str().expect("a UTF-8 path");
        let given: Vec<OsString> = [
            "trend",
            "verify",
            "--reference",
            missing,
            "--candidate",
            missing,
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let Ok(Asked::Run(invocation)) =
            atomos_arguments::read(&PROGRAM, &given, &Environment::default())
        else {
            panic!("trend verify is read");
        };
        let (output, kept) = atomos_output::Output::kept(false);
        assert_eq!(
            super::run(&invocation, &output).map(|status| format!("{status:?}")),
            Ok(format!(
                "{:?}",
                std::process::ExitCode::from(super::compare::UNREAD)
            ))
        );
        assert!(
            kept.status().contains(&format!(
                "error: {missing} could not be read: No such file or directory (os error 2)\n"
            )),
            "{}",
            kept.status()
        );
    }

    /// Verifies: REQ-ARG-6 (a flag only with another, both ways).
    /// Technique: decision table (--rollback by --harness). Oracle:
    /// specification.
    #[test]
    fn a_rollback_names_the_program_that_arms_and_judges_its_trial() {
        assert!(matches!(
            restart("--host laptop --reason trial --rollback --harness /p"),
            Read::Task(Task::Reboot(Reboot { rollback: Some(ref program), within, .. }))
                if *program == std::path::Path::new("/p") && within == Duration::from_mins(15)
        ));
        assert_eq!(
            restart("--host laptop --reason trial --rollback"),
            Read::Refused(Refusal::Requires(
                "--rollback".to_owned(),
                "--harness".to_owned()
            ))
        );
        assert_eq!(
            restart("--host laptop --reason trial --harness /p"),
            Read::Refused(Refusal::Requires(
                "--harness".to_owned(),
                "--rollback".to_owned()
            ))
        );
        assert!(matches!(
            restart("--host laptop --reason trial --rollback --rollback --harness /p"),
            Read::Task(Task::Reboot(Reboot {
                rollback: Some(_),
                ..
            }))
        ));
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

    /// Verifies: decision 0263 (only runtime files restored). Technique:
    /// partition (a relative path, another file system, /run/ itself, a
    /// way out by ..), error guessing. Oracle: specification.
    #[test]
    fn only_a_runtime_file_is_restored() {
        for wrong in [
            "run/a.conf",
            "/boot/efi/EFI/a.efi",
            "/run/",
            "/run/../etc/a",
            "/run/a/../../b",
            "/run/a\nb",
        ] {
            let refused = read(&[
                "machine",
                "restart",
                "--host",
                "laptop",
                "--reason",
                "a",
                "--restore",
                wrong,
            ]);
            assert!(invalid(&refused, "--restore"), "{wrong:?}: {refused:?}");
        }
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
        // `machine verify suspend --seconds 600`: three cycles of ten
        // minutes and more.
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
        // 600 s, and 30 s for each of twenty series' forty-five starts.
        assert_eq!(
            Numbers::default().within_for("app-memory").as_secs(),
            600 + 20 * 45 * 30
        );
        assert_eq!(sampled.within_for("app-memory").as_secs(), 27_600);
        let few = Numbers {
            samples: Some(3),
            ..Numbers::default()
        };
        // Fewer than rule 45's first look are raised to it.
        assert_eq!(few.within_for("app-memory").as_secs(), 600 + 20 * 15 * 30);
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
        /// Verifies: REQ-ARG-6. Technique: property (any words after
        /// `machine verify`). Oracle: specification (a run read names a
        /// claim the harness asks, and a machine SSH takes for none of
        /// its options).
        #[test]
        fn a_run_read_from_any_words_names_a_claim_the_harness_asks(
            line in proptest::collection::vec("[a-z0-9@./-]{0,14}", 0..8)
        ) {
            let mut words = vec!["machine", "verify"];
            words.extend(line.iter().map(String::as_str));
            if let Read::Task(Task::Run(run)) = read(&words) {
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
