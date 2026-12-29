// SPDX-License-Identifier: Apache-2.0

//! The fuzz targets as the `fuzz` stage builds and holds them, run on the
//! router's inputs by an import ([`super::import::Judge`]):
//!
//! - **Whether an input crashes its target**: a run of the program AFL
//!   runs, on the input, bounded by the clock -- Rust's panic, or the
//!   status it ended with, said.
//! - **Whether an input is a seed**: the stage's own measurement,
//!   `ci/fuzz-seeds.py measure` (CONTRIBUTING §7) -- the processor time a
//!   run takes, and how long it waits, each held to the seed's budget, and
//!   a run that fails -- so that the import and the stage take one input
//!   for a seed alike, until the stage's port to Rust gives both one
//!   function. It says by its status whether it refused any seed: the
//!   inputs that passed are measured together, and only where it refuses
//!   one, each alone.
//! - **Which inputs add coverage**: AFL's own minimisation, as
//!   `afl-cmin.bash -e` makes it -- the edges each input reaches
//!   (`cargo afl showmap` in `afl-cmin`'s mode, `-Z`, its counts left out,
//!   `-e`), none for an input that crashes or hangs the target, which is
//!   set apart -- against the edges the committed corpus's files reach,
//!   mapped alike: an input that reaches no edge beyond them adds nothing,
//!   and the rest are taken smallest first, each only where it reaches an
//!   edge those before it did not. An edge is a shape of the code, as
//!   fuzz/README asks of a seed; the class of an edge's count, which AFL
//!   also tells apart, is how often, and took 40,656 of the router's
//!   49,755 new inputs (2026-12-22) -- its queue, nearly whole. Not
//!   `cargo afl cmin` itself: the Python `afl-cmin` of AFL++ 4.40c, which
//!   it runs, finds no edge at all on most targets and sets every input
//!   apart as a crash (measured on the router's corpora, 2026-12-22).
//!
//! Its scratch is `target/continuous-import/` of the checkout, emptied at
//! each start.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cargo::configuration::{self, Processor};

use super::import::{Error, Judge, Selection, Verdict};
use super::results;
use super::tables::crashes::SAYS;
use super::tables::field;
use crate::process::{self, Program};

/// The clock's bound on one run of a target: a ceiling past which an input
/// crashes the target by hanging it -- a run that ended later than it, by
/// the time of its end, however late the judge looked
/// ([`process::Started::overran`]).
pub const RUN_CEILING: Duration = Duration::from_secs(60);

/// Cargo's configuration of a checkout, which names the processor the
/// targets are built for.
const CONFIGURATION: &str = ".cargo/config.toml";

/// The flags the targets of the checkout at `root` are built with besides
/// cargo-afl's: its configuration's `rustflags` -- the baseline (decision
/// 0301) --, read by the workspace's one reader of the file. cargo-afl
/// (0.18.2) sets `RUSTFLAGS` itself, which makes Cargo leave
/// `.cargo/config.toml`'s out, with `-C target-cpu=native` -- the build
/// machine's processor -- and the environment's `RUSTFLAGS` after it, whose
/// later `-C target-cpu` rustc takes (measurement 0474; a build for the
/// machine's own processor is refused by `atomos-hardware`,
/// C-PROCESSOR-2); as the `fuzz` stage builds them. Read to its keys and
/// forms alone (`Processor::Any`): the driver links nothing of the product
/// to know the baseline (decision 0200), and the file's own rule holds it
/// there (C-PROCESSOR-1).
fn configured(root: &Path) -> Result<String, Error> {
    let path = root.join(CONFIGURATION);
    let text = std::fs::read_to_string(&path).map_err(wrong(&path))?;
    let settings =
        configuration::read(&text, Processor::Any).map_err(|source| Error::Configured {
            path: path.clone(),
            source,
        })?;
    Ok(settings.rustflags.join(" "))
}

/// The clock's bound on one run of a target as AFL maps its edges: past
/// it, an input is set apart as a hang, and run as a crash is, within
/// [`RUN_CEILING`] -- `afl-cmin`'s own bound, five seconds, so that a
/// target that hangs on many inputs keeps its map within
/// [`TOOL_CEILING`].
pub const MAP_CEILING_MS: &str = "5000";

/// The clock's bound on one of AFL's tools, or the stage's measurement,
/// over one target's inputs.
pub const TOOL_CEILING: Duration = Duration::from_mins(30);

/// The fuzz targets as AFL runs them, built from the checkout.
#[derive(Debug)]
pub struct Programs {
    /// The checkout.
    root: PathBuf,
    /// The cargo that runs AFL's tools.
    cargo: OsString,
    /// Where the targets' programs are.
    directory: PathBuf,
    /// The scratch the tools work in.
    scratch: PathBuf,
    /// The clock's bound on one run of a target.
    ceiling: Duration,
}

/// What a file system call failed on, as an import's error.
fn wrong(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::File {
        path: path.to_owned(),
        source,
    }
}

impl Programs {
    /// The targets of the checkout at `root` built as the `fuzz` stage
    /// builds them for AFL -- instrumented, into `fuzz/target-afl` -- with
    /// `cargo` within `within`.
    ///
    /// # Errors
    ///
    /// The checkout's `.cargo/config.toml` could not be read, or is out of
    /// its form; the build could not run, or failed; the scratch could not
    /// be made.
    pub fn built(root: &Path, cargo: &OsStr, within: Duration) -> Result<Self, Error> {
        let build = Program::new(cargo)
            .args(["afl", "build", "--locked", "--manifest-path"])
            .arg(root.join("fuzz/Cargo.toml"))
            .arg("--target-dir")
            .arg(root.join("fuzz/target-afl"))
            .env("RUSTFLAGS", configured(root)?)
            .current_dir(root);
        let said = build.output(within)?;
        if !said.exit.success() {
            return Err(Error::Failed {
                said: build.said(),
                why: last_line(&said.errors),
            });
        }
        Self::at(root, cargo, root.join("fuzz/target-afl/debug"), RUN_CEILING)
    }

    /// The programs already built in `directory` for the checkout at
    /// `root`, AFL's tools run by `cargo`, each run of a target bounded by
    /// `ceiling` of the clock.
    ///
    /// # Errors
    ///
    /// The scratch could not be emptied or made.
    pub fn at(
        root: &Path,
        cargo: &OsStr,
        directory: PathBuf,
        ceiling: Duration,
    ) -> Result<Self, Error> {
        let scratch = root.join("target/continuous-import");
        match std::fs::remove_dir_all(&scratch) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(wrong(&scratch)(error));
            }
            Ok(()) | Err(_) => {}
        }
        std::fs::create_dir_all(&scratch).map_err(wrong(&scratch))?;
        Ok(Self {
            root: root.to_owned(),
            cargo: cargo.to_owned(),
            directory,
            scratch,
            ceiling,
        })
    }

    /// `target` run once on `input`, within the run's ceiling: what it
    /// said, or none where it ran past it.
    fn run(&self, target: &str, input: Vec<u8>) -> Result<Option<process::Said>, Error> {
        match Program::new(self.directory.join(target))
            .input(input)
            .output(self.ceiling)
        {
            Ok(said) => Ok(Some(said)),
            Err(process::Error::Overran { .. }) => Ok(None),
            Err(error) => Err(Error::Program(error)),
        }
    }

    /// A directory of the scratch, made empty: `name` under it.
    fn fresh(&self, name: &str) -> Result<PathBuf, Error> {
        let directory = self.scratch.join(name);
        if directory.exists() {
            std::fs::remove_dir_all(&directory).map_err(wrong(&directory))?;
        }
        std::fs::create_dir_all(&directory).map_err(wrong(&directory))?;
        Ok(directory)
    }

    /// `files` copied into `directory`, each named by its index, none read
    /// through a link ([`results::plain`]).
    fn laid(directory: &Path, files: &[&PathBuf]) -> Result<(), Error> {
        for (index, file) in files.iter().enumerate() {
            let copy = directory.join(name_of(index));
            std::fs::write(&copy, results::plain(file)?).map_err(wrong(&copy))?;
        }
        Ok(())
    }

    /// `program` run to its end within [`TOOL_CEILING`]: what it said,
    /// or its failure.
    fn tool(program: &Program) -> Result<process::Said, Error> {
        let said = program.output(TOOL_CEILING)?;
        if said.exit.success() {
            Ok(said)
        } else {
            Err(Error::Failed {
                said: program.said(),
                why: last_line(&said.errors),
            })
        }
    }

    /// AFL's tool `tool`, as `cargo afl` runs it, in the scratch: what it
    /// leaves where it is ended, it leaves there.
    fn afl(&self, tool: &str) -> Program {
        Program::new(&self.cargo)
            .args(["afl", tool])
            .current_dir(&self.scratch)
    }

    /// Whether the `fuzz` stage's measurement, `ci/fuzz-seeds.py measure`,
    /// takes each of `inputs` for a seed of `target`: it says so by its
    /// status, once it wrote its table. Each run it waits for no longer
    /// than the run's ceiling, a second at least.
    fn seeds(&self, target: &str, inputs: &[&PathBuf]) -> Result<bool, Error> {
        let measured = self.fresh("measured")?;
        let corpus = measured.join("corpus");
        let seeds = corpus.join(target);
        std::fs::create_dir_all(&seeds).map_err(wrong(&seeds))?;
        Self::laid(&seeds, inputs)?;
        let table = measured.join("table.tsv");
        let measure = Program::new("python3")
            .arg("-I")
            .arg(self.root.join("ci/fuzz-seeds.py"))
            .args(["measure", "--corpus"])
            .arg(&corpus)
            .arg("--programs")
            .arg(&self.directory)
            .arg("--table")
            .arg(&table)
            .arg("--deadline")
            .arg(self.ceiling.as_secs().max(1).to_string())
            .arg(target)
            .current_dir(&self.root);
        let said = measure.output(TOOL_CEILING)?;
        if table.is_file() {
            Ok(said.exit.success())
        } else {
            Err(Error::Failed {
                said: measure.said(),
                why: last_line(&said.errors),
            })
        }
    }

    /// The map AFL's `showmap` makes of each file of `directory`, by the
    /// file's name, in the scratch's directory `name`: the edges it
    /// reaches, a line each -- none for a file that crashes the target or
    /// hangs it past [`MAP_CEILING_MS`], as `showmap` writes for `afl-cmin`
    /// (`-Z`), and none for an empty file, which `showmap` passes over:
    /// one adds no coverage. Each file is run by a
    /// process of its own (`AFL_NO_FORKSRV`): in the forkserver's
    /// persistent loop only the first run reaches the code that runs once,
    /// so that a map would depend on the file's place among the others.
    fn maps(
        &self,
        target: &str,
        directory: &Path,
        name: &str,
    ) -> Result<BTreeMap<OsString, BTreeSet<String>>, Error> {
        let maps = self.fresh(name)?;
        Self::tool(
            &self
                .afl("showmap")
                .args(["-Z", "-e", "-q", "-t", MAP_CEILING_MS])
                .arg("-i")
                .arg(directory)
                .arg("-o")
                .arg(&maps)
                .env("AFL_NO_FORKSRV", "1")
                .arg("--")
                .arg(self.directory.join(target)),
        )?;
        let mut found = BTreeMap::new();
        for entry in std::fs::read_dir(&maps).map_err(wrong(&maps))? {
            let path = entry.map_err(wrong(&maps))?.path();
            let text = std::fs::read_to_string(&path).map_err(wrong(&path))?;
            found.insert(
                path.file_name().unwrap_or_default().to_owned(),
                text.lines().map(str::to_owned).collect(),
            );
        }
        Ok(found)
    }
}

/// A file's name in the scratch for the input of index `index`.
fn name_of(index: usize) -> String {
    format!("{index:06}")
}

/// The last line of `bytes` that says something.
#[must_use]
pub fn last_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    field(
        text.lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("nothing"),
        SAYS,
    )
}

/// What a crashed program's errors say of why: Rust's panic -- its place,
/// and its message, which Rust writes on the line after it -- or else its
/// status and its last line.
fn why_crashed(said: &process::Said) -> String {
    let text = String::from_utf8_lossy(&said.errors);
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(start) = line.find("panicked at") {
            let place = &line[start..];
            return match lines.next() {
                Some(message) if place.ends_with(':') => format!("{place} {}", message.trim()),
                _ => place.to_owned(),
            };
        }
    }
    format!(
        "ended with status {}: {}",
        said.exit.status(),
        last_line(&said.errors)
    )
}

impl Judge for Programs {
    /// A run that fails, or runs past the ceiling, crashes the target; of
    /// those that pass, the stage's measurement says which are no seed.
    fn judge(&mut self, target: &str, inputs: &[PathBuf]) -> Result<Vec<Verdict>, Error> {
        let mut verdicts = Vec::new();
        let mut passing = Vec::new();
        for (index, input) in inputs.iter().enumerate() {
            verdicts.push(match self.run(target, results::plain(input)?)? {
                None => Verdict::Crashes(format!(
                    "ran past {} s of the clock: a hang",
                    self.ceiling.as_secs()
                )),
                Some(said) if !said.exit.success() => Verdict::Crashes(why_crashed(&said)),
                Some(_) => {
                    passing.push(index);
                    Verdict::Passes
                }
            });
        }
        // The stage's measurement of all at once, and only where it refuses
        // one, of each alone: its status says whether it refused any seed.
        let all: Vec<&PathBuf> = passing.iter().map(|&index| &inputs[index]).collect();
        if all.is_empty() || self.seeds(target, &all)? {
            return Ok(verdicts);
        }
        for index in passing {
            if !self.seeds(target, &[&inputs[index]])? {
                verdicts[index] = Verdict::NoSeed;
            }
        }
        Ok(verdicts)
    }

    /// AFL's minimisation of the candidates, those it sets apart as
    /// crashing among them; then of what is left, by size, each that
    /// reaches what the committed corpus and those before it do not.
    fn select(&mut self, target: &str, candidates: &[PathBuf]) -> Result<Selection, Error> {
        let mut selection = Selection::default();
        if candidates.is_empty() {
            return Ok(selection);
        }
        let given = self.fresh("candidates")?;
        Self::laid(&given, &candidates.iter().collect::<Vec<_>>())?;
        let committed = self.root.join("fuzz/corpus").join(target);
        let mut reached: BTreeSet<String> = if holds_files(&committed)? {
            self.maps(target, &committed, "committed")?
                .into_values()
                .flatten()
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut maps = self.maps(target, &given, "maps")?;
        let mut by_size = Vec::new();
        for index in 0..candidates.len() {
            let mine = maps.remove(OsStr::new(&name_of(index))).unwrap_or_default();
            let file = given.join(name_of(index));
            let size = std::fs::metadata(&file).map_err(wrong(&file))?.len();
            if mine.is_empty() && size > 0 {
                selection.crashing.insert(index);
            } else {
                by_size.push((size, index, mine));
            }
        }
        by_size.sort_by_key(|&(size, index, _)| (size, index));
        for (_, index, mine) in by_size {
            if !mine.is_subset(&reached) {
                reached.extend(mine);
                selection.adding.push(index);
            }
        }
        Ok(selection)
    }
}

/// Whether `directory` holds a file: none where it is not there.
fn holds_files(directory: &Path) -> Result<bool, Error> {
    match std::fs::read_dir(directory) {
        Ok(mut listing) => Ok(listing.next().is_some()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(wrong(directory)(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{Programs, RUN_CEILING, last_line};
    use crate::continuous::import::{Judge, Selection, Verdict};

    /// The stage's own measurement, as the repository holds it.
    const MEASURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/fuzz-seeds.py");

    /// A cargo whose `afl showmap` acts on its inputs' text, as AFL's runs
    /// each input apart: an input that says `crash` crashes the target, and
    /// its map is empty, as `-Z` writes it; each line of another is an edge
    /// it reaches; and it leaves a file where it runs, as `afl-showmap`
    /// leaves its temporary input where it is ended.
    const CARGO: &str = r#"#!/bin/sh
[ "$1" = afl ] || exit 9
tool=$2; shift 2
case "$tool" in
build) exit 0 ;;
showmap)
    [ "$AFL_NO_FORKSRV $1 $2 $3 $4 $5 $6 $8" = '1 -Z -e -q -t 5000 -i -o' ] || exit 9
    : > .afl-showmap-temp
    mkdir -p "$9"
    for f in "$7"/*; do
        if grep -q crash "$f"; then : > "$9/$(basename "$f")"
        else sort -u "$f" > "$9/$(basename "$f")"; fi
    done ;;
*) exit 9 ;;
esac
"#;

    /// A checkout of the tests' own: the stage's measurement in it, and
    /// the cargo above beside it.
    fn checkout() -> (
        atomos_syscall_process::temporary::TemporaryDirectory,
        PathBuf,
        PathBuf,
    ) {
        let directory = atomos_testkit::directory!();
        let root = directory.path().join("checkout");
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::copy(MEASURE, root.join("ci/fuzz-seeds.py")).expect("copied");
        let cargo = directory.path().join("cargo");
        atomos_testkit::executable::write(&cargo, CARGO, 0o755);
        (directory, root, cargo)
    }

    fn input(directory: &Path, name: &str, text: &str) -> PathBuf {
        let path = directory.join(name);
        std::fs::write(&path, text).expect("written");
        path
    }

    /// Requirement (CONTRIBUTING §7: an import and the `fuzz` stage hold a
    /// seed alike, by the stage's measurement): a target written as a
    /// script that panics -- as Rust writes a panic, its message on the
    /// line after its place, or on the same line -- aborts, keeps the
    /// processor busy, or passes, by what its input says. Oracle: each
    /// script's own behaviour -- a fixed count of a shell's loop, seconds
    /// of the processor on any machine, which no load makes fewer: an
    /// input the measurement refuses is no seed here. Which inputs the
    /// measurement refuses is its own to prove, by its breakers
    /// (`ci/fuzz-seeds.py breakers`): one that waits is among them, proven
    /// there by a sleep in ten pieces and by one that waits for good,
    /// ended at its deadline. A single sleep, as this test once had, is
    /// missed now and then (the kernel's account of a wait for a
    /// processor at times holds a whole sleep, measurement 0170): it was
    /// judged `Passes` in the coverage stage of train K's 449e8a82a7 and in
    /// train O's affected stage of 2026-12-27, a proof by chance.
    #[test]
    fn the_built_programs_judge_by_how_each_run_ended() {
        let (directory, root, cargo) = checkout();
        let programs = directory.path().join("programs");
        std::fs::create_dir_all(&programs).expect("made");
        atomos_testkit::executable::write(
            programs.join("target"),
            "#!/bin/sh\n\
             input=$(cat)\n\
             case \"$input\" in\n\
             *crash*) printf \"thread 'main' (7) panicked at x.rs:1:1:\\nboom\\n\" >&2; exit 101 ;;\n\
             *inline*) echo \"thread 'main' panicked at x.rs:2:2: old\" >&2; exit 101 ;;\n\
             *abort*) echo 'first' >&2; echo 'killed it' >&2; kill -ABRT $$ ;;\n\
             *busy*) i=0; while [ $i -lt 1000000 ]; do i=$((i + 1)); done ;;\n\
             esac\n",
            0o755,
        );
        let mut judge = Programs::at(
            &root,
            cargo.as_os_str(),
            programs.clone(),
            Timeout::Answer.duration(),
        )
        .expect("a scratch");
        let inputs: Vec<PathBuf> = ["fine", "crash", "inline", "abort", "busy"]
            .iter()
            .map(|text| input(directory.path(), text, text))
            .collect();
        assert_eq!(
            judge.judge("target", &inputs).expect("judged"),
            [
                Verdict::Passes,
                Verdict::Crashes("panicked at x.rs:1:1: boom".to_owned()),
                Verdict::Crashes("panicked at x.rs:2:2: old".to_owned()),
                Verdict::Crashes("ended with status 134: killed it".to_owned()),
                Verdict::NoSeed,
            ]
        );
        assert!(judge.judge("absent", &inputs[..1]).is_err());
        assert_eq!(
            judge.judge("target", &inputs[1..2]).expect("judged"),
            [Verdict::Crashes("panicked at x.rs:1:1: boom".to_owned())],
            "none to measure"
        );
        // The ceiling's verdict, by the time each run ended: with a ceiling
        // no run is within, any input hangs the target, the one that passes
        // above too, however soon it ended before the judge looked.
        let mut bounded = Programs::at(&root, cargo.as_os_str(), programs.clone(), Duration::ZERO)
            .expect("a scratch");
        assert_eq!(
            bounded.judge("target", &inputs[..1]).expect("judged"),
            [Verdict::Crashes(
                "ran past 0 s of the clock: a hang".to_owned()
            )]
        );
        // No measurement to run: its failure, said.
        std::fs::remove_file(root.join("ci/fuzz-seeds.py")).expect("removed");
        let error = judge
            .judge("target", &inputs[..1])
            .expect_err("no measurement");
        assert!(
            atomos_error::said(&error).contains("fuzz-seeds.py measure"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Requirement (fuzz/README: promote only what found something; the
    /// coordinator 2026-12-22: only inputs that add coverage over the
    /// committed corpus): of the candidates, those AFL sets apart as
    /// crashing, and of the rest, by size, each that reaches an edge the
    /// committed corpus and the smaller ones taken before it do not -- an
    /// empty one, which `showmap` passes over, neither. Oracle: the edges
    /// each input's text names.
    #[test]
    fn of_the_candidates_those_that_add_coverage_are_taken_smallest_first() {
        let (directory, root, cargo) = checkout();
        let corpus = root.join("fuzz/corpus/target");
        std::fs::create_dir_all(&corpus).expect("made");
        input(&corpus, "committed", "e1\ne2\n");
        let given = directory.path().join("given");
        std::fs::create_dir_all(&given).expect("made");
        let candidates = vec![
            input(&given, "a", "e1\n"),
            input(&given, "b", "e3\ne1\n"),
            input(&given, "c", "e3\n"),
            input(&given, "d", "crash\n"),
            input(&given, "e", "e4\ne5\n"),
            input(&given, "f", ""),
        ];
        let mut judge =
            Programs::at(&root, cargo.as_os_str(), root.clone(), RUN_CEILING).expect("a scratch");
        let expected = Selection {
            adding: vec![2, 4],
            crashing: [3].into(),
        };
        assert_eq!(
            judge.select("target", &candidates).expect("selected"),
            expected
        );
        // What the tool leaves where it runs, it leaves in the scratch.
        assert!(!root.join(".afl-showmap-temp").exists());
        assert!(
            root.join("target/continuous-import/.afl-showmap-temp")
                .exists()
        );
        // Again, its scratch made anew; and with no committed corpus, the
        // smallest of each edge.
        std::fs::remove_dir_all(&corpus).expect("removed");
        assert_eq!(
            judge.select("target", &candidates).expect("selected"),
            Selection {
                adding: vec![0, 2, 4],
                crashing: [3].into(),
            }
        );
        assert_eq!(
            judge.select("target", &[]).expect("selected"),
            Selection::default()
        );
        assert_eq!(
            judge.select("target", &candidates[3..4]).expect("selected"),
            Selection {
                adding: Vec::new(),
                crashing: [0].into(),
            }
        );
    }

    /// Partition of what keeps a selection from being made: a candidate
    /// gone, a committed corpus that is no directory, a tool that fails,
    /// a scratch that cannot be emptied.
    #[test]
    fn what_keeps_a_selection_from_being_made_is_said() {
        let (directory, root, cargo) = checkout();
        let mut judge =
            Programs::at(&root, cargo.as_os_str(), root.clone(), RUN_CEILING).expect("a scratch");
        let said = |error: super::Error| atomos_error::said(&error);
        let gone = directory.path().join("gone");
        assert!(
            said(judge.select("target", &[gone]).expect_err("gone"))
                .contains("gone could not be read")
        );
        let candidate = input(directory.path(), "a", "e1\n");
        std::fs::create_dir_all(root.join("fuzz/corpus")).expect("made");
        std::fs::write(root.join("fuzz/corpus/target"), "a file").expect("written");
        assert!(
            said(
                judge
                    .select("target", std::slice::from_ref(&candidate))
                    .expect_err("a file")
            )
            .contains("fuzz/corpus/target could not be read or written")
        );
        std::fs::remove_file(root.join("fuzz/corpus/target")).expect("removed");
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\necho 'showmap: no' >&2\nexit 1\n",
            0o755,
        );
        assert!(
            said(judge.select("target", &[candidate]).expect_err("failed"))
                .ends_with("failed: showmap: no")
        );
        std::fs::remove_dir_all(root.join("target/continuous-import")).expect("removed");
        std::fs::write(root.join("target/continuous-import"), "a file").expect("written");
        assert!(
            said(
                Programs::at(&root, cargo.as_os_str(), root.clone(), RUN_CEILING)
                    .expect_err("a file")
            )
            .contains("continuous-import could not be read or written")
        );
    }

    /// The build: the checkout's configuration not there, or out of its
    /// form, is said before any build; a cargo that fails is said by its
    /// last line, and is handed the configuration's own processor -- here
    /// another than the baseline, so that a level written anywhere but the
    /// file would show; one that builds hands the programs' directory, each
    /// run bounded by the ceiling.
    #[test]
    fn the_targets_are_built_as_the_fuzz_stage_builds_them() {
        let (directory, root, cargo) = checkout();
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\n[ \"$1 $2 $3 $RUSTFLAGS\" = 'afl build --locked -C target-cpu=x86-64-v4' ] \
             || exit 9\necho 'error: nothing to build' >&2\nexit 1\n",
            0o755,
        );
        let within = Timeout::Start.duration();
        let configuration = root.join(".cargo/config.toml");
        assert!(
            atomos_error::said(
                &Programs::built(&root, cargo.as_os_str(), within).expect_err("no configuration")
            )
            .starts_with(&format!(
                "{} could not be read or written",
                configuration.display()
            ))
        );
        std::fs::create_dir_all(root.join(".cargo")).expect("made");
        std::fs::write(&configuration, "[build]\nrustflags = []\n").expect("written");
        assert!(
            atomos_error::said(
                &Programs::built(&root, cargo.as_os_str(), within).expect_err("out of its form")
            )
            .starts_with(&format!("{} is out of its form", configuration.display()))
        );
        std::fs::write(
            &configuration,
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\"]\n",
        )
        .expect("written");
        let error = Programs::built(&root, cargo.as_os_str(), within).expect_err("failed");
        assert!(atomos_error::said(&error).ends_with("failed: error: nothing to build"));
        atomos_testkit::executable::write(&cargo, CARGO, 0o755);
        let programs = Programs::built(&root, cargo.as_os_str(), within).expect("built");
        assert_eq!(programs.directory, root.join("fuzz/target-afl/debug"));
        assert_eq!(programs.ceiling, RUN_CEILING);
        assert!(root.join("target/continuous-import").is_dir());
        assert_eq!(last_line(b""), "nothing");
        drop(directory);
    }
}
