// SPDX-License-Identifier: Apache-2.0

//! A test step's programs, run side by side (decision 0144; Q-334,
//! measurement 0133): the runner of the stages' test steps, `cargo xtask
//! programs`, which slice CI-6 of decision 0200 ported from
//! `ci/test-programs.py`, deleted with the port.
//!
//! `cargo test` starts a step's test programs one after another, each when
//! the one before it has ended: a program whose last test waits on a
//! server, or whose tests are fewer than the cores, leaves the machine idle
//! until it ends, and the next waits for it. Every step that runs cargo's
//! tests therefore asks cargo only how it starts each program, and the
//! programs are run here, several at a time, the slowest first. The parts:
//!
//! - `record <file> <program> [<argument>...]`: cargo's runner for a step's
//!   recording pass (`target.<host>.runner`), which notes how cargo starts
//!   `<program>` and runs nothing ([`recorded`]);
//! - `targets <recorded> <messages>`: each program of `<recorded>` given the
//!   target of its crate cargo built it from, as `<messages>`, cargo's
//!   artifact messages of the step's build, say it ([`targets`]);
//!   refused, writing nothing, where they name no target of a program;
//! - `stale <recorded>...`: each recording with a program whose binaries
//!   another build has replaced since, a line each;
//! - `again <recorded> <handed> <to> <handing>`: the programs of
//!   `<recorded>`, which cargo handed the arguments of the file `<handed>`,
//!   written to `<to>` as cargo starts them handed those of `<handing>`;
//!   refused, writing nothing, where one was not handed exactly those or a
//!   binary it starts was built again since;
//! - `run --jobs <count> --floor <seconds> --ceiling <seconds> --history
//!   <file> --times <file> --tier <tier> --commit <commit> --results
//!   <directory> --machine-bound <file> --jobserver environment|none
//!   --division <stage>/<batch> --divided-by <file>`, each named once, in
//!   any order: every program of the steps its standard input names, side
//!   by side ([`schedule`]), each admitted from the run's jobserver its
//!   environment names ([`pool`]) -- `none` where it is started outside a
//!   run, by a test -- and run in the network [`bound`] says, made as
//!   [`network`] makes it; in a run of a part (`ATOMOS_CI_PART`), the
//!   part's share of them alone, divided by the tree's times the file
//!   `--divided-by` names, the division named `--division` and written to
//!   the job's divisions (`ATOMOS_CI_DIVISION`; [`schedule::Share`]);
//! - `archived <archive> <stage>/<set>-<batch> [<also>...]`: the steps its
//!   standard input names, as `run` takes them, written into the archive
//!   at `<archive>` as that batch, with every file below each `<also>` and
//!   the job's environment, nothing run ([`archive::archived`]); and
//!   `batches <archive> <stage> <set>`: the batches of a stage's set of
//!   steps the archive holds, a line each in the order they ran. A `run`
//!   whose environment names an archive to take ([`archive::TAKEN`]) lays
//!   its batch out first and runs its steps from it, building nothing
//!   ([`archive::laid`]);
//! - `enter <runner> own|machine <low>-<high>|- -- <program>...`: the stage
//!   of the driver's own every program is started through, in its network
//!   ([`network`]), which fails the program that leaves a process running
//!   ([`stage`]);
//! - `bond <stage> -- <program>...`: the program bound to its stage, which
//!   it turns into ([`stage::bond`]).

pub mod archive;
pub mod bound;
pub mod kept;
pub mod network;
pub mod pool;
pub mod recorded;
pub mod schedule;
pub mod stage;
pub mod targets;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

/// The status of a part that could not do its work: a file it could not
/// read or write.
const FAILED: u8 = 1;

/// Why a part could not do its work.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A recording could not be made, read or written.
    #[error(transparent)]
    Recorded(#[from] recorded::Error),
    /// Cargo's artifact messages name no target of a program, or one no
    /// test identity names.
    #[error(transparent)]
    Targets(#[from] targets::Error),
    /// Cargo's artifact messages could not be read.
    #[error("{} could not be read", path.display())]
    Messages {
        /// The file of the messages.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A program was not handed what its step handed it, or a binary it
    /// starts was built again since.
    #[error(
        "a program was not handed the arguments the step it was recorded for handed it, or a \
         binary it starts was built again since"
    )]
    Unhanded,
    /// A count is none.
    #[error("{what} is {word:?}, not a count of at least {least}")]
    Count {
        /// What it counts.
        what: &'static str,
        /// The word given.
        word: String,
        /// The least it may be.
        least: u64,
    },
    /// The steps could not be read from standard input.
    #[error("the steps could not be read")]
    Input(#[source] std::io::Error),
    /// The driver's own program, the namespace's stage, cannot be named.
    #[error("the driver's own program cannot be named")]
    Driver(#[source] std::io::Error),
    /// The list of the tests that need the machine could not be read.
    #[error(transparent)]
    Bound(#[from] bound::Error),
    /// The steps could not be run.
    #[error(transparent)]
    Schedule(#[from] schedule::Error),
    /// The jobserver it was told to draw on is none it can.
    #[error(transparent)]
    Pool(#[from] pool::Error),
    /// It was told to draw on the jobserver its environment names, and
    /// none names one.
    #[error(
        "told to draw on the run's jobserver, and none of {} names one",
        pool::VARIABLES.join(", ")
    )]
    Unpooled,
    /// What `--jobserver` says is neither of its words.
    #[error("--jobserver is {0:?}, neither environment nor none")]
    Jobserver(String),
    /// The descriptors the runner was started with could not be kept from
    /// its programs.
    #[error("the descriptors the runner was started with could not be kept from its programs")]
    Descriptors(#[source] atomos_syscall_process::Errno),
    /// The part the run names is none.
    #[error(transparent)]
    Part(#[from] crate::partition::Unparted),
    /// A run of a part names no file for its job's divisions.
    #[error(
        "a run of part {0} names no file for its job's divisions ({DIVISION}): a part's share is \
         said where the run reads it"
    )]
    Undivided(String),
    /// The tree's times could not be read, or are out of their form.
    #[error("the tree's times {} could not be read: {why}", path.display())]
    Times {
        /// The file.
        path: PathBuf,
        /// Why, said.
        why: String,
    },
    /// The archive could not be written, read or laid out.
    #[error(transparent)]
    Archive(#[from] archive::Error),
    /// What this run is cannot be said for an archive's key.
    #[error("the key of this run's archive cannot be said: {0}")]
    Unkeyed(String),
    /// The batch of the archive runs a step the part did not record.
    #[error(
        "the archive's batch {batch} runs step {step}, which this part's stage did not record: the \
         parts recorded other steps"
    )]
    Unrecorded {
        /// The batch.
        batch: String,
        /// The step's number.
        step: String,
    },
}

/// The variable a run names its part by, `<index>/<count>`, empty in a
/// run of the whole.
pub const PART: &str = "ATOMOS_CI_PART";

/// The variable a run names the file of a job's divisions by.
const DIVISION: &str = crate::partition::DIVISION;

/// The names `programs run` takes, in the order [`run`] reads them: each
/// named once, with its value.
const RUN: [&str; 12] = [
    "--jobs",
    "--floor",
    "--ceiling",
    "--history",
    "--times",
    "--tier",
    "--commit",
    "--results",
    "--machine-bound",
    "--jobserver",
    "--division",
    "--divided-by",
];

/// How `cargo xtask programs` is used.
const USAGE: &str = "usage: cargo xtask programs record <file> <program> [<argument>...]\n\
                     \x20      cargo xtask programs targets <recorded> <messages>\n\
                     \x20      cargo xtask programs stale <recorded>...\n\
                     \x20      cargo xtask programs again <recorded> <handed> <to> <handing>\n\
                     \x20      cargo xtask programs run --jobs <count> --floor <seconds> \
                     --ceiling <seconds> --history <file> --times <file> --tier <tier> \
                     --commit <commit> --results <directory> --machine-bound <file> \
                     --jobserver environment|none --division <stage>/<set>-<batch> --divided-by \
                     <file> < steps\n\
                     \x20      cargo xtask programs archived <archive> <stage>/<set>-<batch> \
                     [<also>...] < steps\n\
                     \x20      cargo xtask programs batches <archive> <stage> <set>\n\
                     \x20      cargo xtask programs enter <runner> own|machine <low>-<high>|- -- \
                     <program> [<argument>...]\n\
                     \x20      cargo xtask programs bond <stage> -- <program> [<argument>...]";

/// The values of `names` in `words`, in the order of `names`: none where a
/// word is no name of them, a name has no value, or a name is given twice
/// or not at all.
fn named<'a, const N: usize>(words: &'a [String], names: &[&str; N]) -> Option<[&'a String; N]> {
    let mut values: [Option<&String>; N] = [None; N];
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let at = names.iter().position(|name| name == word)?;
        if values[at].replace(words.next()?).is_some() {
            return None;
        }
    }
    values
        .into_iter()
        .collect::<Option<Vec<&String>>>()?
        .try_into()
        .ok()
}

/// `cargo xtask programs`.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    let result = match arguments {
        [part, file, program, handed @ ..] if part == "record" => {
            recorded::of_this_process(program.clone(), handed.to_vec())
                .and_then(|recorded| recorded::noted(Path::new(file), &recorded))
                .map(|()| ExitCode::SUCCESS)
                .map_err(Error::from)
        }
        [part, recorded, messages] if part == "targets" => {
            targeted(Path::new(recorded), Path::new(messages))
        }
        [part, paths @ ..] if part == "stale" => {
            let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
            recorded::stale(&paths)
                .map(|stale| {
                    let mut said = String::new();
                    for path in stale {
                        said.push_str(&path.display().to_string());
                        said.push('\n');
                    }
                    output.answer(&said);
                    ExitCode::SUCCESS
                })
                .map_err(Error::from)
        }
        [part, recorded, handed, to, handing] if part == "again" => again(
            Path::new(recorded),
            Path::new(handed),
            Path::new(to),
            Path::new(handing),
        ),
        [part, rest @ ..] if part == "run" => match named(rest, &RUN) {
            Some(values) => run(values, output),
            None => return usage(output),
        },
        [part, into, batch, also @ ..] if part == "archived" => {
            archived(Path::new(into), batch, also)
        }
        [part, from, stage, set] if part == "batches" => {
            archive::batches(Path::new(from), stage, set)
                .map(|batches| {
                    output.answer(&batches.iter().fold(String::new(), |mut said, batch| {
                        said.push_str(batch);
                        said.push('\n');
                        said
                    }));
                    ExitCode::SUCCESS
                })
                .map_err(Error::from)
        }
        [part, rest @ ..] if part == "enter" => return stage::enter(rest, output),
        [part, rest @ ..] if part == "bond" => return stage::bond(rest, output),
        _ => return usage(output),
    };
    result.unwrap_or_else(|error| {
        output.error(&format!("programs: {}", atomos_error::said(&error)));
        ExitCode::from(FAILED)
    })
}

/// The usage said, and the status of a misuse.
fn usage(output: &Output) -> ExitCode {
    output.error(USAGE);
    ExitCode::from(crate::task::USAGE)
}

/// The `targets` part: the recording at `recorded` written again, each
/// program with its target as cargo's artifact messages at `messages` say
/// it; left as it was where they name no target of one.
fn targeted(recorded: &Path, messages: &Path) -> Result<ExitCode, Error> {
    let programs = recorded::read(recorded)?;
    let said = std::fs::read_to_string(messages).map_err(|source| Error::Messages {
        path: messages.to_owned(),
        source,
    })?;
    recorded::write(recorded, &targets::targeted(&programs, &said)?)?;
    Ok(ExitCode::SUCCESS)
}

/// The `archived` part: the steps on standard input written into the
/// archive at `into` as `batch`, for this run's key ([`own_key`]), with
/// every file below the paths `also` and this job's environment.
fn archived(into: &Path, batch: &str, also: &[String]) -> Result<ExitCode, Error> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(Error::Input)?;
    let steps = schedule::steps(&input)?;
    let also: Vec<PathBuf> = also.iter().map(PathBuf::from).collect();
    archive::archived(
        into,
        batch,
        &steps,
        &own_key()?,
        &also,
        &recorded::environment()?,
    )?;
    Ok(ExitCode::SUCCESS)
}

/// The key of the archive this run writes or takes ([`key_of`]): the
/// tree the driver names (`ATOMOS_CI_TREE`), and the target directory cargo
/// builds in here (`CARGO_TARGET_DIR`), in the directory this program runs
/// in.
///
/// # Errors
///
/// [`key_of`]'s, and a directory this program runs in that cannot be read.
pub fn own_key() -> Result<archive::Key, Error> {
    let here =
        std::env::current_dir().map_err(|error| Error::Unkeyed(atomos_error::said(&error)))?;
    key_of(
        std::env::var(crate::inputs::TREE).ok(),
        std::env::var_os("CARGO_TARGET_DIR"),
        &here,
    )
}

/// The key of an archive of the tree `tree`, built at `here`: that tree,
/// the toolchain `rustc -vV` says in the work tree `here` is in, the work
/// tree's root, and the target directory `target` -- the root's `target`
/// where it is none or empty, below the root where it is relative.
///
/// # Errors
///
/// No tree named -- none, empty, or the one a run that could not name its
/// tree names -- no toolchain said, or no work tree here.
pub fn key_of(
    tree: Option<String>,
    target: Option<std::ffi::OsString>,
    here: &Path,
) -> Result<archive::Key, Error> {
    // A tree the run could not name is no key: two such runs would take
    // each other's archives.
    let tree = tree
        .filter(|tree| !tree.is_empty() && tree != crate::history::UNSAID)
        .ok_or_else(|| Error::Unkeyed(format!("{} names no tree", crate::inputs::TREE)))?;
    let root = crate::repository::root(here)
        .map_err(|error| Error::Unkeyed(atomos_error::said(&error)))?;
    let toolchain = toolchain_here(&root)?;
    let target = target
        .filter(|target| !target.is_empty())
        .map_or_else(|| PathBuf::from("target"), PathBuf::from);
    Ok(archive::Key {
        tree,
        toolchain,
        target: root.join(target).display().to_string(),
        root: root.display().to_string(),
    })
}

/// The toolchain the work tree at `root` builds with, as `rustc -vV` says
/// it there (`toolchain_by`).
///
/// # Errors
///
/// rustc could not be started, or said no release, commit and host.
pub fn toolchain_here(root: &Path) -> Result<String, Error> {
    toolchain_by("rustc", root)
}

/// The toolchain the program `rustc`, asked `-vV` in `root`, says
/// ([`archive::toolchain_of`]).
///
/// # Errors
///
/// It could not be started, or said no release, commit and host.
fn toolchain_by(rustc: &str, root: &Path) -> Result<String, Error> {
    let asked = crate::process::Program::new(rustc)
        .arg("-vV")
        .current_dir(root);
    let said = asked
        .output(std::time::Duration::from_secs(120))
        .map_err(|error| Error::Unkeyed(atomos_error::said(&error)))?;
    archive::toolchain_of(&String::from_utf8_lossy(&said.output))
        .filter(|_| said.exit.success())
        .ok_or_else(|| Error::Unkeyed(format!("{rustc} -vV says no release, commit and host")))
}

/// The steps a run takes from the archive at `from`: the batch `batch`
/// laid out ([`archive::laid`]), its recordings written into `results`,
/// each step given the deadline `handed` -- the stage's own steps, as it
/// recorded them -- names for it.
///
/// # Errors
///
/// The archive could not be laid out, or its batch runs a step the stage
/// did not hand.
fn taken(
    from: &Path,
    batch: &str,
    handed: &[schedule::StepLine],
    results: &Path,
) -> Result<Vec<schedule::StepLine>, Error> {
    let mut steps = archive::laid(from, batch, results, &own_key()?, &recorded::environment()?)?;
    for step in &mut steps {
        let own = handed
            .iter()
            .find(|line| line.number == step.number)
            .ok_or_else(|| Error::Unrecorded {
                batch: batch.to_owned(),
                step: step.number.clone(),
            })?;
        step.deadline = own.deadline;
    }
    Ok(steps)
}

/// The `again` part.
fn again(recorded: &Path, handed: &Path, to: &Path, handing: &Path) -> Result<ExitCode, Error> {
    let programs = recorded::read(recorded)?;
    let before = recorded::handed(handed)?;
    let after = recorded::handed(handing)?;
    let taken = recorded::again(&programs, &before, &after).ok_or(Error::Unhanded)?;
    recorded::write(to, &taken)?;
    Ok(ExitCode::SUCCESS)
}

/// `word`, a count of `what` of at least `least`.
fn counted(what: &'static str, word: &str, least: u64) -> Result<u64, Error> {
    word.parse::<u64>()
        .ok()
        .filter(|count| *count >= least && word.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| Error::Count {
            what,
            word: word.to_owned(),
            least,
        })
}

/// The `run` part, its values in the order of [`RUN`], saying what it
/// does through `output`.
fn run(
    [
        jobs,
        floor,
        ceiling,
        history,
        times,
        tier,
        commit,
        results,
        bound,
        jobserver,
        division,
        divided_by,
    ]: [&String; 12],
    output: &Output,
) -> Result<ExitCode, Error> {
    // What its starter left open across the exec that started it -- the
    // CI's jobserver, which ci/legacy.sh is handed (decision 0200) -- is
    // no test program's: each starts with its standard streams alone. The
    // runner draws on the jobserver itself, by ends of its own.
    atomos_syscall_process::process::close_on_exec_from(3).map_err(Error::Descriptors)?;
    // The run's jobserver, which every cargo of the run draws on too, where
    // the stage says the runner's is one: never silently none.
    let pool = match jobserver.as_str() {
        "environment" => Some(pool::Pool::of_environment()?.ok_or(Error::Unpooled)?),
        "none" => None,
        other => return Err(Error::Jobserver(other.to_owned())),
    };
    let jobs = counted("the programs at once", jobs, 1)?;
    let floor = counted("the least deadline", floor, 0)?;
    let ceiling = counted(
        "the most a hang raises a deadline to, and the bound of a program never measured",
        ceiling,
        0,
    )?;
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(Error::Input)?;
    let steps = schedule::steps(&input)?;
    // A part that takes the archive builds nothing: its batch's programs
    // are laid out from it, and run as the archive recorded them.
    let steps = match std::env::var_os(archive::TAKEN).filter(|from| !from.is_empty()) {
        Some(from) => taken(Path::new(&from), division, &steps, Path::new(results))?,
        None => steps,
    };
    let setting = schedule::Setting {
        jobs: usize::try_from(jobs).unwrap_or(usize::MAX),
        floor: Duration::from_secs(floor),
        ceiling: Duration::from_secs(ceiling),
        history: PathBuf::from(history),
        times: PathBuf::from(times),
        tier: tier.clone(),
        kept_with: Some(commit.clone()),
        results: PathBuf::from(results),
        driver: std::env::current_exe().map_err(Error::Driver)?,
        bound: bound::MachineBound::read(Path::new(bound))?,
        order: schedule::Order::Slowest,
        ends_at_red: false,
        share: share(
            std::env::var(PART).ok().as_deref(),
            std::env::var_os(DIVISION).map(PathBuf::from),
            division,
            Path::new(divided_by),
        )?,
    };
    Ok(ExitCode::from(schedule::run(
        &setting,
        &steps,
        &mut pool::Admission::new(pool),
        output,
    )?))
}

/// The share of the programs of the part `part` names, `<index>/<count>`
/// -- none where it is empty or unset, a run of the whole -- its division
/// named `division`, weighed by the times in the file `times` and written
/// to the file `into`.
///
/// # Errors
///
/// A part that is none, a part's run that names no file for its
/// divisions, or times that cannot be read.
fn share(
    part: Option<&str>,
    into: Option<PathBuf>,
    division: &str,
    times: &Path,
) -> Result<Option<schedule::Share>, Error> {
    let Some(part) = part.filter(|part| !part.is_empty()) else {
        return Ok(None);
    };
    let part: crate::partition::Part = part.parse()?;
    let into = into
        .filter(|into| !into.as_os_str().is_empty())
        .ok_or_else(|| Error::Undivided(part.to_string()))?;
    let unread = |why: String| Error::Times {
        path: times.to_owned(),
        why,
    };
    let text =
        std::fs::read_to_string(times).map_err(|error| unread(atomos_error::said(&error)))?;
    let times =
        crate::partition::Times::read(&text).map_err(|error| unread(atomos_error::said(&error)))?;
    Ok(Some(schedule::Share {
        part,
        division: division.to_owned(),
        times,
        into,
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::process::ExitCode;

    use super::{Error, RUN, counted, key_of, main, named, recorded, share, toolchain_by};

    /// Verifies: REQ-CI-6166. Technique: partition of the key's inputs --
    /// no tree, the unnamed tree, a directory outside any work tree, and a
    /// work tree with a relative target directory -- and of the toolchain's
    /// answer: a program not there, one that says nothing. Oracle: the
    /// refusal's reason, and the key's places below the work tree's root.
    #[test]
    fn a_key_names_a_tree_a_toolchain_and_the_work_tree_s_places() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let here = directory.path();
        let refused = |tree: Option<&str>, at: &std::path::Path| match key_of(
            tree.map(str::to_owned),
            None,
            at,
        ) {
            Err(Error::Unkeyed(why)) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(refused(None, here), "ATOMOS_CI_TREE names no tree");
        assert_eq!(refused(Some(""), here), "ATOMOS_CI_TREE names no tree");
        assert_eq!(
            refused(Some(crate::history::UNSAID), here),
            "ATOMOS_CI_TREE names no tree"
        );
        // The root of the file system is in no work tree.
        assert_ne!(refused(Some("t1"), std::path::Path::new("/")), "");
        let said = crate::process::Program::new("git")
            .args(["init", "-q"])
            .current_dir(here)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("git ran");
        assert!(said.exit.success(), "{said:?}");
        let root = crate::repository::root(here).expect("the work tree's root");
        let key = key_of(Some("t1".to_owned()), Some("built".into()), &root).expect("a key");
        assert_eq!(
            (key.tree.as_str(), key.target, key.root),
            (
                "t1",
                root.join("built").display().to_string(),
                root.display().to_string()
            )
        );
        assert_ne!(key.toolchain, "");
        for rustc in ["/nonexistent/rustc", "true"] {
            assert!(
                matches!(toolchain_by(rustc, here), Err(Error::Unkeyed(_))),
                "{rustc}"
            );
        }
    }

    /// Verifies: REQ-CI-6164. Technique: error guessing -- a part's run
    /// that names no file for its divisions, and times that are not there.
    /// Oracle: the error names the part, and the times' file.
    #[test]
    fn a_part_without_its_divisions_or_its_times_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let times = directory.path().join("test-times.tsv");
        let into = Some(directory.path().join("divisions"));
        assert!(matches!(
            share(Some("1/2"), None, "affected/1", &times),
            Err(Error::Undivided(part)) if part == "1/2"
        ));
        assert!(matches!(
            share(Some("1/2"), into, "affected/1", &times),
            Err(Error::Times { path, .. }) if path == times
        ));
    }

    /// Verifies: REQ-CI-673. Technique: state transition. Oracle:
    /// specification -- the recording written again with each program's
    /// target where cargo's messages name them all, and left as it was,
    /// the part failing, where they name none or cannot be read.
    #[test]
    fn the_targets_part_writes_each_program_s_target_into_its_recording() {
        let directory = tempfile::tempdir().expect("the test's own files");
        let path = directory.path().join("0.recorded");
        let messages = directory.path().join("0.messages");
        let program = recorded::Recorded::new(
            "/t/linked-3".to_owned(),
            Vec::new(),
            "/t".to_owned(),
            BTreeMap::new(),
        );
        recorded::write(&path, std::slice::from_ref(&program)).expect("recorded");
        let (output, _kept) = atomos_output::Output::kept(false);
        let part = |messages: &std::path::Path| {
            main(
                &[
                    "targets".to_owned(),
                    path.display().to_string(),
                    messages.display().to_string(),
                ],
                &output,
            )
        };
        // Unread, and naming no target: the recording as it was.
        assert_eq!(part(&directory.path().join("none")), ExitCode::from(1));
        std::fs::write(&messages, "").expect("the messages");
        assert_eq!(part(&messages), ExitCode::from(1));
        assert_eq!(recorded::read(&path).expect("read"), vec![program.clone()]);
        std::fs::write(
            &messages,
            "{\"reason\":\"compiler-artifact\",\"target\":{\"kind\":[\"test\"],\"name\":\
             \"linked\"},\"executable\":\"/t/linked-3\"}\n",
        )
        .expect("the messages");
        assert_eq!(part(&messages), ExitCode::SUCCESS);
        let read = recorded::read(&path).expect("read");
        assert_eq!(
            read[0].target.as_ref().map(ToString::to_string),
            Some("test/linked".to_owned())
        );
    }

    /// Verifies: REQ-CI-611. Technique: boundary. Oracle: specification.
    /// A count, its least, and words that are none.
    #[test]
    fn a_count_that_is_none_is_refused_saying_so() {
        assert_eq!(counted("the programs at once", "4", 1).ok(), Some(4));
        assert_eq!(counted("the least deadline", "0", 0).ok(), Some(0));
        for word in ["many", "0", "+3", "-1", ""] {
            assert_eq!(
                counted("the programs at once", word, 1).map_err(|error| error.to_string()),
                Err(format!(
                    "the programs at once is {word:?}, not a count of at least 1"
                ))
            );
        }
    }

    /// Verifies: REQ-CI-611. Technique: syntax. Oracle: specification.
    /// The names `programs run` takes: in any order, and none unknown,
    /// without its value, twice or missing.
    #[test]
    fn the_run_s_values_are_named_each_once() {
        let given = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        let mut whole: Vec<&str> = Vec::new();
        for (name, value) in RUN.iter().zip([
            "4",
            "1",
            "1800",
            "h",
            "t",
            "feature",
            "c",
            "r",
            "b",
            "none",
            "affected/1",
            "ci/test-times.tsv",
        ]) {
            whole.extend([name, value]);
        }
        let words = given(&whole);
        let values = named(&words, &RUN).map(|values| values.map(String::as_str));
        assert_eq!(
            values,
            Some([
                "4",
                "1",
                "1800",
                "h",
                "t",
                "feature",
                "c",
                "r",
                "b",
                "none",
                "affected/1",
                "ci/test-times.tsv",
            ])
        );
        // In another order.
        let mut turned = whole.clone();
        turned.rotate_left(4);
        assert_eq!(
            named(&given(&turned), &RUN).map(|values| values[0].clone()),
            Some("4".to_owned())
        );
        for refused in [
            &whole[2..],
            &[&whole[..], &["--jobs", "2"]].concat(),
            &[&whole[..], &["--world", "2"]].concat(),
            &[&whole[..], &["--jobs"]].concat(),
        ] {
            assert_eq!(named(&given(refused), &RUN), None, "{refused:?}");
        }
    }
}
