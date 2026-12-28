// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask machine`: the hardware test harness driven
//! from the developer's machine, declared for the tree; the driver runs
//! them (`atomos_ci::hardware`).

pub mod compare;
pub mod headless;

use std::ffi::OsStr;
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt as _;

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, FromArgument, Kind, Operand, Relation, Unreadable,
};

use crate::grammar::{AGAIN, DONE, DRY_RUN, FAILED, PARTLY, USAGE, WITHIN, choices};

/// What every command of `machine` exits with: 0 held or recorded, 1 failed, 2
/// not applicable (a skip), 3 the command line refused, 75 the machine
/// unreachable or the measure invalid.
pub static EXITS: &[&Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &AGAIN];

/// `--host`: the machine under test, as SSH reaches it -- no machine of a
/// project, which the common table's `-m/--machine` names (CLI-036).
pub static HOST: Flag = Flag::long("host", "the machine under test, as SSH names it: USER@HOST")
    .takes(Argument::new("DESTINATION", Kind::Text).read_as::<Destination>());

/// `--harness`: the harness's program, built on a build machine.
pub static HARNESS: Flag = Flag::long(
    "harness",
    "the harness's program, built on a build machine, copied to the machine",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--known-hosts`: the file SSH holds the machine's host key to.
pub static KNOWN_HOSTS: Flag = Flag::long(
    "known-hosts",
    "the known hosts file SSH holds the machine's host key to",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--trend`: the file the record is kept in.
pub static TREND: Flag = Flag::long(
    "trend",
    "the trend the record is kept in, where not $XDG_STATE_HOME/atomos-ci/hardware/HOST/trend.jsonl",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--cycles`: the cycles a claim runs.
pub static CYCLES: Flag = Flag::long("cycles", "the cycles a claim runs, at most 10000")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroU32>());

/// `--seconds`: how long each cycle or recording measures.
pub static SECONDS: Flag = Flag::long(
    "seconds",
    "how long each cycle or recording measures, in seconds, at most 86400",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroU32>());

/// `--samples`: the inputs a claim injects.
pub static SAMPLES: Flag = Flag::long("samples", "the inputs a claim injects, at most 100000")
    .takes(Argument::new("COUNT", Kind::Number).read_as::<NonZeroU32>());

/// `--app`: the app the at-once claims open.
pub static APP: Flag = Flag::long(
    "app",
    "the app typed-at-once and clicked-at-once open at once after Super, files where none is",
)
.takes(Argument::new("APP", Kind::Choice(&APP_CHOICES)).read_as::<App>());

/// `--reason`: why the machine restarts.
pub static REASON: Flag = Flag::long(
    "reason",
    "why the machine restarts, written to its journal first",
)
.takes(Argument::new("TEXT", Kind::Text).read_as::<String>());

/// `--restore`: a runtime file written back after the restart.
pub static RESTORE: Flag = Flag::long(
    "restore",
    "a runtime file under /run/ written back after the restart, the unit a drop-in belongs to \
     restarted",
)
.takes(Argument::new("PATH", Kind::Path).read_as::<Restorable>())
.repeated();

/// `--rollback`: the restart a rollback through the machine's own boot
/// counting.
pub static ROLLBACK_FLAG: Flag = Flag::long(
    "rollback",
    "put a version that cannot start on trial first, and judge the machine back on the version \
     it ran",
);

/// `--archive`: the private archive's directory.
pub static ARCHIVE: Flag = Flag::long(
    "archive",
    "the private archive, a directory of yours alone outside every Git repository, where not \
     $XDG_STATE_HOME/atomos-ci/hardware/HOST/captures/",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// The claims as the command line chooses among them: the words of
/// [`CLAIMS`], the one list of the claims the controller asks, so that a
/// new claim needs no line of the grammar's.
pub static CLAIM_CHOICES: [&[&str]; CLAIMS.len()] = choices(&CLAIMS);

/// The apps as the command line chooses among them: the words of
/// [`APPS`].
pub static APP_CHOICES: [&[&str]; APPS.len()] = choices(&APPS);

/// The topics as the command line chooses among them: the words of
/// [`TOPICS`].
pub static TOPIC_CHOICES: [&[&str]; TOPICS.len()] = choices(&TOPICS);

/// `machine verify`: one claim asked of the machine under test.
pub static MACHINE_VERIFY: Command = Command {
    description: "The harness's program is copied into the machine's /run, started there as a \
                  unit of root's, looked at until it ended -- within what its numbers size \
                  unless --within says -- and its record kept in the trend. For app-memory, \
                  which holds each app's memory alone on the GPU against its budget, --samples \
                  is the most starts of each app cold and warm, 15 to 45. app-starts records \
                  each app's start alone on the GPU, phase by phase, and --samples is the \
                  starts counted of each app cold and warm, 15, at most 45; \
                  app-starts-uncached does the same with Mesa's shader cache off, set in the \
                  person's manager for the run alone; app-searches opens five apps by name \
                  through the search and records what it started before Return, --samples \
                  the starts counted of each, 5, at most 15. files-resize resizes \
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
                  seals: ask it once after each start. memory-overwrite says how long this \
                  start's firmware took before the boot loader, beside the Memory Overwrite \
                  Request: ask it once after each start. restore-rate writes a scratch file of \
                  /srv/work for --seconds, at most --samples MiB, and reads it back past the \
                  cache. undriven-graphics holds an NVIDIA card no driver takes asleep and \
                  cut from its power. overview-shaders starts the overview anew twice: the \
                  second start compiles none of the shaders the first kept. delay-accounting \
                  measures the scheduler's cost of kernel.task_delayacct, written 0 and 1 in \
                  turn and written back, --cycles the rounds of each, 15 to 60. dmabuf reads \
                  the Calculator as the person opened it, drawing on the GPU into buffers \
                  it shares as DMA-BUFs: it starts nothing. \
                  boot-authority, unlock-policy and tpm-parameters are \
                  the firmware's and the TPM's. typing and scrolling measure the desktop's \
                  energy while prose is typed into the text editor, or a folder of Files is \
                  scrolled with two fingers, for --seconds, 300 unless said. The claim \
                  rollback judges a trial machine restart --rollback left on the machine and \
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

/// The claims the harness asks, by the words it takes them by.
pub const CLAIMS: [&str; 49] = [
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
    "overview-pointer",
    "window-switcher",
    "workspace-switch",
    "workspace-swipe",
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
    "memory-overwrite",
    "restore-rate",
    "undriven-graphics",
    "dmabuf",
    "typing",
    "scrolling",
    "overview-shaders",
    "delay-accounting",
];

/// The apps the at-once claims open (the driver's `AT_ONCE`), by the words
/// `--app` names them by
/// (the harness's `claims::at_once::App::ALL`, whose words the harness
/// refuses where they differ).
pub const APPS: [&str; 2] = ["files", "weather"];

/// The topics the harness captures, by the words it takes them by.
pub const TOPICS: [&str; 15] = [
    "firmware",
    "display",
    FRAMES,
    "input",
    "power",
    "kms",
    SUSPEND,
    GESTURES,
    "tpm",
    "variables",
    "sound",
    "camera",
    "wifi",
    "devices",
    "kdf",
];

/// The topic that runs the latency and animation claims, and so takes
/// their numbers, `--samples` and `--cycles`.
pub const FRAMES: &str = "frames";

/// The topic that runs the suspend claim, and so takes its numbers,
/// `--cycles` and `--seconds`.
pub const SUSPEND: &str = "suspend";

/// The topic a person at the machine follows a script for, and that takes
/// the `--seconds` it records.
pub const GESTURES: &str = "gestures";

/// A topic the harness captures, by its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topic(pub &'static str);

impl FromArgument for Topic {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        whole(word, &TOPICS).map(Self)
    }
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

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_arguments::FromArgument;

    use super::{CLAIMS, Claim};

    /// Verifies: CLI-021. Technique: partition -- a claim's whole word, a
    /// word of none. Oracle: specification (the claims' list, `CLAIMS`: the
    /// reader makes a prefix whole, so a word the handler reads is one of
    /// them, and any other is refused rather than taken).
    #[test]
    fn a_claim_is_read_by_its_whole_word_alone() {
        let first = CLAIMS[0];
        assert_eq!(Claim::from_argument(OsStr::new(first)), Ok(Claim(first)));
        assert!(Claim::from_argument(OsStr::new("no-claim-of-the-harness")).is_err());
    }
}
