// SPDX-License-Identifier: Apache-2.0

//! The shared store of histories (roadmap M0.235; decision 0200 as amended
//! on 2026-12-25 and 2026-12-30): every kind of machine's history in one
//! directory, `<store>/<kind>/` ([`crate::machine::Kind::key`]), kept where
//! no build VM's eviction reaches it -- a gate VM is a Spot VM, whose disks
//! an eviction or a deletion takes -- by the machine that starts the gates.
//!
//! Its **carrier** -- the program that hands a gate machine its run and
//! brings the run's evidence back (the coordination's gate tools) -- hands
//! each run a copy of the store and merges what the run kept back into it,
//! through this module's three tasks, `cargo xtask history copy|merge` and
//! the manifest every run writes at its end:
//!
//! - [`copied`]: the store's histories copied, byte for byte, into a
//!   directory of the run's -- a copy shares nothing with the store, so
//!   that no writer of either reaches the other -- which the carrier keeps
//!   as what the run was handed;
//! - [`manifested`]: at a run's end, the driver writes into the store it
//!   ran with ([`VARIABLE`]) what it kept, each file's lines and SHA-256
//!   and, as its last line, how many files it lists ([`MANIFEST`],
//!   [`END`]), last, under a temporary name given its name whole;
//! - [`merged`]: what came back merged into the store, but only where it
//!   is what its manifest says, each file of it, whole: a return cut short
//!   on its way back -- at a line's end or within one -- or another run's
//!   manifest takes nothing, leaves the store byte for byte as it was, and
//!   is said, its file and why. That run's own lines are lost to the store,
//!   and no other's: the next run's return brings its own.
//!
//! **A line leaves the store only where a run names it.** What a run added
//! is what its return holds beyond its copy, each line counted, so that two
//! runs' lines of the same bytes both stay. A line its return lacks is
//! never taken for one taken out: a writer that keeps its file short --
//! the test programs' runner compacts `programs.tsv`
//! ([`crate::programs::kept::compacted`]) -- writes what it took out into a
//! record of its own beside the file ([`record_of`], `<file>.taken-out`),
//! and the merge takes those lines out of the store alone, and of them
//! only those the compaction's own rule allows: a program's line with
//! [`crate::programs::kept::KEPT_RUNS`] of its runs in its tier after it
//! ([`Merge`]). So a fault of a manifest, or of a carrier, never deletes a
//! store: at worst it leaves a run's lines out.
//!
//! The store's own lines are kept as they are, those that are no run's
//! among them, and counted, never repaired (detect and warn, never
//! self-repair). The lines are ordered by when each run ended -- the first
//! field of every history's lines, whole seconds since the epoch -- and
//! the lines of one second by their bytes, a history's header first, so
//! that a merge is the same whichever of two runs side by side comes back
//! first. What came back is merged once: marked ([`MERGED`]) before the
//! store is written, and refused when marked. One lock of the store's
//! ([`LOCK`]) holds a copy and a merge apart.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;
use atomos_syscall_process::locked::{Locked, opened};
use atomos_syscall_process::replacement::{Attributes, Existing, Name, moved, replace};

use crate::process::Program;
use crate::programs::kept;
use crate::release::sums::Sums;

/// The task's word: `cargo xtask history`.
pub const TASK: &str = "history";

/// The variable that names the shared store a gate's carrier brought to the
/// machine: the run keeps its kind's history in it ([`super::Places`]) and
/// writes its manifest into it at its end ([`manifested`]).
pub const VARIABLE: &str = "ATOMOS_CI_HISTORY_STORE";

/// The lock a store's copy and merge hold, in the store's own directory:
/// one at a time, each file of it replaced whole.
pub const LOCK: &str = ".merge.lock";

/// The mark a merge leaves in what came back from a run, before it writes:
/// what came back is merged once.
pub const MERGED: &str = ".merged";

/// The manifest a run writes at its end into the store it ran with: each
/// file it kept, its lines and its SHA-256 ([`MANIFEST_FORM`]).
pub const MANIFEST: &str = ".manifest";

/// What a record of the lines a writer took out of a history is named
/// after: the history's own name, and this.
pub const TAKEN_OUT: &str = ".taken-out";

/// What a history's file is named with: `stages.tsv`, `programs.tsv`.
const HISTORY: &str = ".tsv";

/// The program that digests a store's files: coreutils' (decision 0200 as
/// amended 2026-12-26, no SHA-2 of the driver's own).
const DIGESTER: &str = "sha256sum";

/// The last line of a [`MANIFEST`], before how many files it lists: so that
/// a manifest cut short at a line's end is no manifest.
pub const END: &str = "# files: ";

/// The columns of a manifest: a file, by its kind's key and its name, its
/// lines, and its SHA-256 as `sha256sum` writes one; ended by [`END`].
pub const MANIFEST_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["file", "lines", "sha256"]);

/// How long `sha256sum` may take over a kind's files: some megabytes.
const DIGEST_DEADLINE: Duration = Duration::from_mins(1);

/// The record of what a writer took out of the history at `history`, where
/// the history lies in the store `store` names -- the store a run was
/// handed, whose merge reads it -- and none elsewhere: a history kept on a
/// machine of its own is its own, and what a writer takes out of it is
/// gone.
#[must_use]
pub fn record_in(store: Option<&Path>, history: &Path) -> Option<PathBuf> {
    let store = store.filter(|store| !store.as_os_str().is_empty())?;
    history.starts_with(store).then(|| {
        let mut name = history.as_os_str().to_owned();
        name.push(TAKEN_OUT);
        PathBuf::from(name)
    })
}

/// [`record_in`] the store this process's environment names
/// ([`VARIABLE`]).
#[must_use]
pub fn record_of(history: &Path) -> Option<PathBuf> {
    record_in(
        std::env::var_os(VARIABLE).map(PathBuf::from).as_deref(),
        history,
    )
}

/// A history's lines after a run came back ([`merge`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merge {
    /// The lines, in order.
    pub bytes: Vec<u8>,
    /// The lines the run added.
    pub added: usize,
    /// The lines the run named taken out that the store held and gave up.
    pub removed: usize,
    /// The lines the run named taken out that the store keeps: no line it
    /// holds, or one the compaction's rule keeps.
    pub kept_named: usize,
    /// The run's lines that are no run's -- cut off by its writer, or of no
    /// history -- not carried.
    pub left_out: usize,
    /// The store's own lines that are no run's, kept as they were.
    pub unread: usize,
}

/// What a merge did to one file of one kind's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    /// The kind's key.
    pub kind: String,
    /// The file's name.
    pub file: String,
    /// What the merge of it did.
    pub merge: Merge,
    /// The name the store's own history was left behind under, where the
    /// run's was of another form ([`merged`]).
    pub left_behind: Option<String>,
}

impl Merged {
    /// What is said of it: what was added and taken out, and each count of
    /// lines passed over that is not nought.
    #[must_use]
    pub fn said(&self) -> String {
        let merge = &self.merge;
        let mut said = format!(
            "{}/{}: {} line(s) added, {} taken out",
            self.kind, self.file, merge.added, merge.removed
        );
        if merge.kept_named > 0 {
            let _ = write!(
                said,
                ", {} named taken out kept -- the store holds none of them, or the \
                 compaction's rule keeps them",
                merge.kept_named
            );
        }
        if merge.left_out > 0 {
            let _ = write!(
                said,
                ", {} line(s) of the run's no run's -- cut off or of no history -- left out",
                merge.left_out
            );
        }
        if let Some(aside) = &self.left_behind {
            let _ = write!(
                said,
                ", begun anew in the run's form -- the store's of another form left behind as {aside}"
            );
        }
        if merge.unread > 0 {
            let _ = write!(
                said,
                ", {} line(s) of the store's no run's, kept as they were",
                merge.unread
            );
        }
        said
    }
}

/// How a line stands among a history's: a header or a remark first, then
/// the runs by when they ended, then lines of no run, the one a writer cut
/// off last of all, so that the bytes of each are kept as they were.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Place {
    /// A line that begins with `#`: a history's header.
    Remark,
    /// A run, which ended at the seconds since the epoch its first field
    /// says.
    Run(u64),
    /// A whole line of no run.
    Unread,
    /// A line ended by no line feed: a write cut off.
    Cut,
}

impl Place {
    /// Where the line `line`, its line feed where it has one, stands.
    fn of(line: &[u8]) -> Self {
        let Some(whole) = line.strip_suffix(b"\n") else {
            return Self::Cut;
        };
        if whole.starts_with(b"#") {
            return Self::Remark;
        }
        let first = whole.split(|byte| *byte == b'\t').next().unwrap_or(whole);
        if first.is_empty() || !first.iter().all(u8::is_ascii_digit) {
            return Self::Unread;
        }
        std::str::from_utf8(first)
            .ok()
            .and_then(|first| first.parse().ok())
            .map_or(Self::Unread, Self::Run)
    }

    /// Whether a run may carry a line of this place into the store: a run's
    /// or a header, whole.
    fn carried(self) -> bool {
        matches!(self, Self::Remark | Self::Run(_))
    }
}

/// The lines of `bytes`, each with its line feed where it has one.
fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split_inclusive(|byte| *byte == b'\n')
}

/// Each line of `bytes`, counted.
fn counted(bytes: &[u8]) -> HashMap<&[u8], usize> {
    let mut counts = HashMap::new();
    for line in lines(bytes) {
        *counts.entry(line).or_default() += 1;
    }
    counts
}

/// The program and its tier a line of `programs.tsv` is a run of
/// ([`kept::RUN_FORM`]): what the compaction keeps the last
/// [`kept::KEPT_RUNS`] of.
fn program_of(line: &[u8]) -> Option<(&str, &str)> {
    let line = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let [_, tier, _, _, _, _, key] = kept::RUN_FORM.row(line).ok()?;
    Some((tier, key))
}

/// A history's lines after a run came back, `file` being its name: the
/// store's `store`, every line of it kept, with what the run's `returned`
/// holds beyond its `copy`, and less what it named taken out in its record
/// `taken` -- in `programs.tsv` alone, and there a line only where the
/// store holds it and [`kept::KEPT_RUNS`] of its program's runs in its tier
/// stand after it, the compaction's own rule. Ordered: a header first, the
/// runs by when they ended, then the lines of no run, a cut one last.
#[must_use]
pub fn merge(file: &str, store: &[u8], copy: &[u8], returned: &[u8], taken: &[u8]) -> Merge {
    let mut kept_lines = counted(store);
    let unread = lines(store)
        .filter(|line| !Place::of(line).carried())
        .count();
    let handed = counted(copy);
    let (mut added, mut left_out) = (0, 0);
    for (line, count) in counted(returned) {
        let new = count.saturating_sub(handed.get(line).copied().unwrap_or(0));
        if new == 0 {
            continue;
        }
        let place = Place::of(line);
        if place.carried() {
            // A header is a form, not a run: held once.
            let new = if place == Place::Remark {
                usize::from(!kept_lines.contains_key(line))
            } else {
                new
            };
            *kept_lines.entry(line).or_default() += new;
            added += new;
        } else {
            left_out += new;
        }
    }
    let mut ordered: Vec<(Place, &[u8], usize)> = kept_lines
        .into_iter()
        .map(|(line, count)| (Place::of(line), line, count))
        .collect();
    ordered.sort_unstable();
    let (removed, kept_named) = taken_out(file, &mut ordered, taken);
    Merge {
        bytes: ordered
            .into_iter()
            .flat_map(|(_, line, count)| std::iter::repeat_n(line, count).flatten().copied())
            .collect(),
        added,
        removed,
        kept_named,
        left_out,
        unread,
    }
}

/// The lines the record `taken` names taken out of `ordered` -- a
/// history's lines, each counted, in order -- where the compaction's rule
/// lets them go ([`merge`]): how many went and how many named stay.
fn taken_out(file: &str, ordered: &mut [(Place, &[u8], usize)], taken: &[u8]) -> (usize, usize) {
    let (mut removed, mut kept_named) = (0, 0);
    // How many runs of each program in its tier stand at and after each
    // line, counted from the last.
    let mut after: HashMap<(&str, &str), usize> = HashMap::new();
    let mut standing = vec![0; ordered.len()];
    for (index, (_, line, count)) in ordered.iter().enumerate().rev() {
        if let Some(program) = program_of(line) {
            let seen = after.entry(program).or_default();
            standing[index] = *seen;
            *seen += count;
        }
    }
    let at: HashMap<&[u8], usize> = ordered
        .iter()
        .enumerate()
        .map(|(index, (_, line, _))| (*line, index))
        .collect();
    for (line, named) in counted(taken) {
        let found = at
            .get(line)
            .copied()
            .filter(|_| file == crate::flakes::admission::PROGRAM_TIMES);
        let Some(index) = found else {
            kept_named += named;
            continue;
        };
        let (_, _, count) = &mut ordered[index];
        // The line's own later copies count among those after it.
        let mut gone = 0;
        while gone < named && *count > 0 && standing[index] + *count > kept::KEPT_RUNS {
            *count -= 1;
            gone += 1;
        }
        removed += gone;
        kept_named += named - gone;
    }
    (removed, kept_named)
}

/// The store `store`'s histories copied into `copy`, a directory not there
/// yet, as a run is handed them: each kind's directory made and each
/// history's bytes copied into a file of the copy's own, under the store's
/// [`LOCK`] -- what the store held at that moment, a last line its writer
/// cut off ended in the copy, so that the run's first line is one of its
/// own -- and the copy's manifest written into it last ([`manifested`]),
/// which the merge holds the copy to. The carrier sends `copy` with the
/// run, and keeps it to merge what comes back ([`merged`]).
///
/// # Errors
///
/// A store that cannot be made, locked or read, a copy that cannot be made
/// or is there already, and an entry of the store that is no kind's history
/// ([`Error::NoHistory`]).
pub fn copied(store: &Path, copy: &Path) -> Result<Vec<String>, Error> {
    made(store)?;
    let _held = locked(store)?;
    let histories = histories(store)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(copy)
        .map_err(unwritten(copy))?;
    let mut copied = Vec::new();
    for (kind, files) in histories {
        made(&copy.join(&kind))?;
        for file in files.into_iter().filter(|file| file.ends_with(HISTORY)) {
            let to = copy.join(&kind).join(&file);
            let mut held = bytes(&store.join(&kind).join(&file))?;
            if held.last().is_some_and(|last| *last != b'\n') {
                held.push(b'\n');
            }
            std::fs::write(&to, held).map_err(|source| Error::Write { path: to, source })?;
            copied.push(format!("{kind}/{file}"));
        }
    }
    manifested(copy)?;
    Ok(copied)
}

/// What a kind's file holds, as a manifest lists it: its lines and its
/// SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listed {
    /// Its line feeds.
    lines: usize,
    /// Its SHA-256, as `sha256sum` writes one.
    sha256: String,
}

/// What the store `store` holds as a manifest lists it: each kind's file,
/// `<kind>/<file>`, its lines and its SHA-256, in order.
fn listed(store: &Path) -> Result<Vec<(String, Listed)>, Error> {
    listed_by(store, DIGESTER)
}

/// What the store `store` holds as [`listed`] has it, each kind's files
/// digested by the program `digester`.
fn listed_by(store: &Path, digester: &str) -> Result<Vec<(String, Listed)>, Error> {
    let mut listed = Vec::new();
    for (kind, files) in histories(store)? {
        // `sha256sum` handed no name would digest its standard input.
        if files.is_empty() {
            continue;
        }
        let directory = store.join(&kind);
        let said = Program::new(digester)
            .arg("--")
            .args(&files)
            .current_dir(&directory)
            .output(DIGEST_DEADLINE)
            .map_err(|source| Error::Undigested {
                path: directory.clone(),
                why: atomos_error::said(&source),
            })?;
        // Each file digested, in the order it was named: the files are in
        // order, and so is a list of sums.
        let sums = Sums::read(&said.output)
            .ok()
            .filter(|sums| {
                said.exit.success()
                    && sums
                        .entries()
                        .iter()
                        .map(|entry| entry.name.as_str())
                        .eq(files.iter().map(String::as_str))
            })
            .ok_or_else(|| Error::Undigested {
                path: directory.clone(),
                why: format!(
                    "{digester} did not say a digest of each of its files: {}",
                    String::from_utf8_lossy(&said.errors).trim()
                ),
            })?;
        for (file, entry) in files.iter().zip(sums.entries()) {
            let held = bytes(&directory.join(file))?;
            listed.push((
                format!("{kind}/{file}"),
                Listed {
                    lines: lines(&held).filter(|line| line.ends_with(b"\n")).count(),
                    sha256: entry.digest.as_str().to_owned(),
                },
            ));
        }
    }
    Ok(listed)
}

/// The manifest of the store `store` written into it ([`MANIFEST`]), what
/// a run kept, at its end: each kind's file, its lines and its SHA-256, the
/// file given its name whole once written. How many files it lists.
///
/// # Errors
///
/// A store that cannot be read, a file `sha256sum` could not digest, or a
/// manifest that cannot be written.
pub fn manifested(store: &Path) -> Result<usize, Error> {
    let listed = listed(store)?;
    let mut text = format!(
        "# kind: data\n# columns:\t{}\n",
        MANIFEST_FORM.names().join("\t")
    );
    // Each name is a kind's key and a file's name of the one alphabet
    // ([`histories`]), each column of its own.
    for (file, Listed { lines, sha256 }) in &listed {
        let _ = writeln!(text, "{file}\t{lines}\t{sha256}");
    }
    let _ = writeln!(text, "{END}{}", listed.len());
    let path = store.join(MANIFEST);
    replace(
        &path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| std::io::Write::write_all(&mut file, text.as_bytes()),
    )
    .map_err(|source| Error::Write { path, source })?;
    Ok(listed.len())
}

/// Whether the directory `returned` -- what came back of a run, or the
/// copy it was handed -- is what its manifest says: each file it lists
/// there, of its lines and its SHA-256, and no file it does not list; where
/// not, the file and why, as `refused` has them.
fn checked(returned: &Path, refused: fn(PathBuf, String) -> Error) -> Result<(), Error> {
    let path = returned.join(MANIFEST);
    let unmatched = |file: &str, why: String| refused(returned.join(file), why);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(unmatched(
                MANIFEST,
                "no manifest of what it holds was written, or it was lost on its way".to_owned(),
            ));
        }
        Err(source) => return Err(Error::Read { path, source }),
    };
    MANIFEST_FORM
        .declared(&text)
        .map_err(|error| unmatched(MANIFEST, atomos_error::said(&error)))?;
    let rows = MANIFEST_FORM.rows(&text).count();
    let ended = text
        .strip_suffix('\n')
        .and_then(|text| text.rsplit('\n').next())
        .and_then(|last| last.strip_prefix(END))
        .and_then(|count| count.parse::<usize>().ok());
    if ended != Some(rows) {
        return Err(unmatched(
            MANIFEST,
            format!("its last line does not count its {rows} file(s): cut short on its way back"),
        ));
    }
    let mut said: HashMap<String, Listed> = HashMap::new();
    for row in MANIFEST_FORM.rows(&text) {
        let row = row.map_err(|error| unmatched(MANIFEST, atomos_error::said(&error)))?;
        let [file, lines, sha256] = row.values;
        let lines = lines.parse().map_err(|_| {
            unmatched(
                MANIFEST,
                format!("line {} counts no lines: {lines}", row.line),
            )
        })?;
        said.insert(
            file.to_owned(),
            Listed {
                lines,
                sha256: sha256.to_owned(),
            },
        );
    }
    for (file, found) in listed(returned)? {
        match said.remove(&file) {
            None => {
                return Err(unmatched(
                    &file,
                    "it came back, and the manifest does not list it".to_owned(),
                ));
            }
            Some(listed) if listed != found => {
                return Err(unmatched(
                    &file,
                    format!(
                        "the manifest lists {} line(s) of SHA-256 {}, and it holds {} of {}: \
                         cut short on its way back, or another run's",
                        listed.lines, listed.sha256, found.lines, found.sha256
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    let mut missing: Vec<String> = said.into_keys().collect();
    missing.sort();
    match missing.first() {
        Some(file) => Err(unmatched(
            file,
            "the manifest lists it, and it did not come back".to_owned(),
        )),
        None => Ok(()),
    }
}

/// The bytes of the file `path`: none where it is not there.
fn bytes(path: &Path) -> Result<Vec<u8>, Error> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(source) => Err(Error::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// The histories a run kept in `returned` -- the store's `copy` it was
/// handed ([`copied`]), as it came back from the gate machine -- merged
/// into the store `store`: each of its files' lines as [`merge`] has them,
/// the file replaced whole, under the store's [`LOCK`]. Nothing is taken
/// unless all of it is what its manifest says ([`MANIFEST`]); a kind or a
/// file the run did not bring back is left as the store holds it. Every
/// entry of `returned` is judged before anything is written: a store's own
/// entries (a name that begins with a dot) passed over, and anything else
/// that is no kind's history refused. What came back is merged once:
/// marked ([`MERGED`]) before the store is written, and refused when
/// marked.
///
/// # Errors
///
/// A store that cannot be made, locked, read or written, an entry of
/// `returned` that is no kind's history ([`Error::NoHistory`]), a return
/// that is not what its manifest says ([`Error::Unmatched`]), and what came
/// back merged already ([`Error::Remerged`]).
pub fn merged(store: &Path, copy: &Path, returned: &Path) -> Result<Vec<Merged>, Error> {
    made(store)?;
    let _held = locked(store)?;
    let histories = histories(returned)?;
    checked(returned, |path, why| Error::Unmatched { path, why })?;
    checked(copy, |path, why| Error::Unhanded { path, why })?;
    // Marked merged before the first file is written, so that a carrier
    // that asks again never adds a run's lines twice: a merge cut short
    // loses that run's lines, and no other's.
    let mark = returned.join(MERGED);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&mark)
        .map_err(|source| match source.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Remerged { path: mark.clone() },
            _ => Error::Write {
                path: mark.clone(),
                source,
            },
        })?;
    let mut done = Vec::new();
    for (kind, files) in histories {
        let into = store.join(&kind);
        made(&into)?;
        for file in files.into_iter().filter(|file| file.ends_with(HISTORY)) {
            let to = into.join(&file);
            let mut before = bytes(&to)?;
            let back = bytes(&returned.join(&kind).join(&file))?;
            let mut handed = bytes(&copy.join(&kind).join(&file))?;
            // The run's history of another form than the store's: the run
            // began it anew, and so does the store, its own left behind.
            let left_behind = if of_another_form(&before, &back) {
                let aside = left_aside(&to)?;
                before.clear();
                handed.clear();
                Some(aside)
            } else {
                None
            };
            let merge = merge(
                &file,
                &before,
                &handed,
                &back,
                &bytes(&returned.join(&kind).join(format!("{file}{TAKEN_OUT}")))?,
            );
            if merge.bytes != before || left_behind.is_some() {
                let written =
                    |mut file: &std::fs::File| std::io::Write::write_all(&mut file, &merge.bytes);
                replace(&to, Attributes::mode(0o600), Existing::Replaced, written)
                    .map_err(|source| Error::Write { path: to, source })?;
            }
            done.push(Merged {
                kind: kind.clone(),
                file,
                merge,
                left_behind,
            });
        }
    }
    Ok(done)
}

/// Whether the history `back` a run brought back is of another form than
/// the store's `held`: each begins with a header ([`Place::Remark`]), and
/// they differ -- the run's driver found the copy of a form it does not
/// read, left it behind and began anew ([`super::append`]).
fn of_another_form(held: &[u8], back: &[u8]) -> bool {
    let header = |bytes: &[u8]| {
        lines(bytes)
            .next()
            .filter(|line| Place::of(line) == Place::Remark)
            .map(<[u8]>::to_vec)
    };
    matches!((header(held), header(back)), (Some(held), Some(back)) if held != back)
}

/// The store's history `path` left behind under a name of its own, as the
/// driver leaves one of another form behind ([`super::append`]): every line
/// of it kept, none read again. The name it was given.
fn left_aside(path: &Path) -> Result<String, Error> {
    let aside = std::fs::File::open(path)
        .and_then(|file| super::left_behind_as(path, &file))
        .and_then(|aside| {
            moved(Name::path(path), Name::path(&aside), Existing::Refused).map(|()| aside)
        })
        .map_err(unwritten(path))?;
    Ok(aside
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned())
}

/// What the file `path` that could not be written, or moved, makes.
fn unwritten(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Write {
        path: path.to_owned(),
        source,
    }
}

/// The directory `directory` made where it is not yet, at `0700`.
fn made(directory: &Path) -> Result<(), Error> {
    super::made(directory).map_err(Error::History)
}

/// The store `store` locked for a copy or a merge, until the lock is
/// dropped.
fn locked(store: &Path) -> Result<Locked, Error> {
    let lock = store.join(LOCK);
    opened(&lock, true)
        .and_then(Locked::exclusive)
        .map_err(|source| Error::Unlocked { path: lock, source })
}

/// The kinds' histories in the directory `directory` -- a store, or a copy
/// of one -- each kind's key and its files' names, in order: every entry
/// but one whose name begins with a dot a directory named by a kind's key,
/// and in it every history (`*.tsv`) and every record of what was taken
/// out of one beside it (`*.tsv.taken-out`) a file named in the one
/// alphabet a list of sums names files in
/// ([`crate::release::sums::valid_name`]); anything else of either is
/// refused, and what is neither (a lock, a file left behind) passed over.
fn histories(directory: &Path) -> Result<Vec<(String, Vec<String>)>, Error> {
    let mut histories = Vec::new();
    for (kind, kept) in entries(directory)? {
        let path = directory.join(&kind);
        if !crate::machine::is_key(&kind) || !kept.is_dir() {
            return Err(Error::NoHistory { path });
        }
        let mut files = Vec::new();
        for (file, kept) in entries(&path)? {
            let record = file
                .strip_suffix(TAKEN_OUT)
                .is_some_and(|history| history.ends_with(HISTORY));
            if !file.ends_with(HISTORY) && !record {
                continue;
            }
            if !kept.is_file() || !crate::release::sums::valid_name(&file) {
                return Err(Error::NoHistory {
                    path: path.join(&file),
                });
            }
            files.push(file);
        }
        histories.push((kind, files));
    }
    Ok(histories)
}

/// The entries of the directory `directory` but those whose name begins
/// with a dot, in order, each with its type as the entry says it -- a link
/// a link, never what it points to.
fn entries(directory: &Path) -> Result<Vec<(String, std::fs::FileType)>, Error> {
    let unread = |source| Error::Read {
        path: directory.to_owned(),
        source,
    };
    let mut names = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(unread)? {
        let entry = entry.map_err(unread)?;
        let Ok(name) = entry.file_name().into_string() else {
            return Err(Error::NoHistory { path: entry.path() });
        };
        if !name.starts_with('.') {
            names.push((name, entry.file_type().map_err(unread)?));
        }
    }
    names.sort_by(|(one, _), (other, _)| one.cmp(other));
    Ok(names)
}

/// What `cargo xtask history help` says.
pub const USAGE: &str = "usage: cargo xtask history kind | copy <store> <copy> | merge <store> <copy> <returned>\n\n\
    \x20 kind                              this machine's kind, the key its history is kept under\n\
    \x20 copy <store> <copy>               the store's histories copied for a run\n\
    \x20 merge <store> <copy> <returned>   the run's histories, its copy as it came back, merged\n\
    \x20                                   into the store where they are what its manifest\n\
    \x20                                   says: what it added, less what it named taken out\n";

/// `cargo xtask history`, showing what it does through `output`: what the
/// process exits with.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    task(arguments, &crate::machine::Kernel::this(), output)
}

/// `cargo xtask history` on the machine whose kernel's files `kernel`
/// names.
fn task(arguments: &[String], kernel: &crate::machine::Kernel, output: &Output) -> ExitCode {
    let failed = |error: &dyn std::error::Error| {
        output.error(&atomos_error::said(error));
        ExitCode::FAILURE
    };
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["kind"] => match crate::machine::kind(kernel) {
            Ok(kind) => {
                output.answer(&format!("{}\n", kind.key()));
                ExitCode::SUCCESS
            }
            Err(error) => failed(&error),
        },
        ["copy", store, copy] => match copied(Path::new(store), Path::new(copy)) {
            Ok(copied) => {
                output.note(&format!("{} histories copied into {copy}", copied.len()));
                ExitCode::SUCCESS
            }
            Err(error) => failed(&error),
        },
        ["merge", store, copy, returned] => {
            match merged(Path::new(store), Path::new(copy), Path::new(returned)) {
                Ok(done) => {
                    for merged in &done {
                        output.note(&merged.said());
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => failed(&error),
            }
        }
        ["help"] => {
            output.answer(USAGE);
            ExitCode::SUCCESS
        }
        _ => {
            crate::task::usage_error(
                output,
                &format!("history takes kind, copy or merge: {}", arguments.join(" ")),
            );
            ExitCode::from(crate::task::USAGE)
        }
    }
}

/// Why a store could not be copied, written down or merged.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A directory of it could not be made.
    #[error(transparent)]
    History(super::Error),
    /// A file or directory could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file could not be written.
    #[error("{} could not be written", path.display())]
    Write {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The store's lock could not be taken.
    #[error("the store's lock {} could not be taken", path.display())]
    Unlocked {
        /// The lock.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// An entry is no kind's history.
    #[error(
        "{} is no kind's history: a directory named by a kind's key, its histories files, no link",
        path.display()
    )]
    NoHistory {
        /// The entry.
        path: PathBuf,
    },
    /// What came back was merged before.
    #[error("{} says what came back was merged already: a run's lines are merged once", path.display())]
    Remerged {
        /// The mark.
        path: PathBuf,
    },
    /// What came back is not what its manifest says: nothing of it is
    /// taken, and the store is as it was.
    #[error("{} is not what the run's manifest says, and nothing of the run is merged: {why}", path.display())]
    Unmatched {
        /// The file.
        path: PathBuf,
        /// How it differs.
        why: String,
    },
    /// The copy a run was handed is not what its manifest said when it was
    /// handed ([`copied`]): gone, or changed since. Nothing is taken.
    #[error(
        "{} is not the copy the run was handed, as the copy's manifest says, and nothing of \
         the run is merged: {why}",
        path.display()
    )]
    Unhanded {
        /// The copy's file, or its manifest.
        path: PathBuf,
        /// How it differs.
        why: String,
    },
    /// `sha256sum` could not digest a kind's files.
    #[error("the files of {} could not be digested: {why}", path.display())]
    Undigested {
        /// The kind's directory.
        path: PathBuf,
        /// What was said.
        why: String,
    },
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use proptest::prelude::*;

    use super::{
        END, Error, LOCK, MANIFEST, MERGED, Merge, Merged, TAKEN_OUT, copied, manifested, merge,
        merged, record_in,
    };

    /// The kind of the build VMs of 2026-12, and the first one's, of half
    /// the memory.
    const KIND: &str = "amd-epyc-9v45-96-core-processor-64-processors-256-gib";
    const OTHER: &str = "amd-epyc-9v45-96-core-processor-64-processors-128-gib";

    /// A history's header, as the stages' history writes it first.
    const HEADER: &str = "# columns:\twhen\ttier\ttree\tseconds\tresult\tname\n";

    /// A stage's line of a run that ended at `when`.
    fn ran(when: u64, name: &str) -> String {
        format!("{when}\tfeature\tt\t2.0\tok\t{name}\n")
    }

    /// A test program's line of a run that ended at `when`, of the program
    /// `key` ([`crate::programs::kept::RUN_FORM`]).
    fn program(when: u64, key: &str) -> String {
        format!("{when}\tfeature\tc\t1.0\tok\t0.10\t{key}\n")
    }

    /// A store under `root` named `name`, each `(kind, file, text)` its
    /// file's bytes.
    fn stored(root: &Path, name: &str, files: &[(&str, &str, &str)]) -> PathBuf {
        let store = root.join(name);
        std::fs::create_dir_all(&store).expect("made");
        for (kind, file, text) in files {
            std::fs::create_dir_all(store.join(kind)).expect("made");
            std::fs::write(store.join(kind).join(file), text).expect("written");
        }
        store
    }

    /// The run a gate machine made of the store's `copy`, as it came back:
    /// a directory of its own under `root` named `name`, the copy's files
    /// with `added` appended to each `(kind, file)`, its manifest written.
    fn returned(root: &Path, copy: &Path, name: &str, added: &[(&str, &str, &str)]) -> PathBuf {
        let back = root.join(name);
        for entry in std::fs::read_dir(copy).expect("read") {
            let kind = entry.expect("an entry").file_name();
            if kind.to_string_lossy().starts_with('.') {
                continue;
            }
            std::fs::create_dir_all(back.join(&kind)).expect("made");
            for file in std::fs::read_dir(copy.join(&kind)).expect("read") {
                let file = file.expect("an entry").file_name();
                std::fs::copy(copy.join(&kind).join(&file), back.join(&kind).join(&file))
                    .expect("copied");
            }
        }
        for (kind, file, text) in added {
            std::fs::create_dir_all(back.join(kind)).expect("made");
            let mut kept = std::fs::read(back.join(kind).join(file)).unwrap_or_default();
            kept.extend_from_slice(text.as_bytes());
            std::fs::write(back.join(kind).join(file), kept).expect("written");
        }
        manifested(&back).expect("written down");
        back
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).expect("read")
    }

    /// Verifies: REQ-CI-387. Technique: equivalence partition -- what a run
    /// adds, lines of the same bytes as the store's, a header, a line cut
    /// off by its writer and one of no run in the return, the store's own
    /// lines of no run. Oracle: specification ([`merge`]: added counted,
    /// the store's every line kept and counted, the run's that are no
    /// run's left out, a header first, the runs by when they ended).
    #[test]
    fn a_merge_keeps_every_line_of_the_store_and_adds_what_a_run_added() {
        let store = format!("{}{}", ran(5, "lint"), ran(9, "docs"));
        let copy = store.clone();
        let back = format!(
            "{HEADER}{store}{}{}garbage\n{}cut",
            ran(5, "lint"),
            ran(7, "clippy"),
            ran(8, "x").trim_end()
        );
        let whole = merge(
            "stages.tsv",
            store.as_bytes(),
            copy.as_bytes(),
            back.as_bytes(),
            b"",
        );
        assert_eq!(
            String::from_utf8(whole.bytes.clone()).expect("text"),
            format!(
                "{HEADER}{}{}{}{}",
                ran(5, "lint"),
                ran(5, "lint"),
                ran(7, "clippy"),
                ran(9, "docs")
            )
        );
        assert_eq!(
            (whole.added, whole.removed, whole.left_out, whole.unread),
            (3, 0, 2, 0)
        );
        // A line the run no longer holds stays: no line is taken for one
        // taken out because it is missing.
        let lost = merge("stages.tsv", store.as_bytes(), copy.as_bytes(), b"", b"");
        assert_eq!(lost.bytes, store.as_bytes());
        assert_eq!((lost.added, lost.removed), (0, 0));
        // The store's own lines of no run, a cut one among them, kept as
        // they were, last, and counted.
        let torn = format!("{}not a run\n{}", ran(5, "lint"), ran(6, "y").trim_end());
        let kept = merge(
            "stages.tsv",
            torn.as_bytes(),
            torn.as_bytes(),
            format!("{}{torn}", ran(1, "z")).as_bytes(),
            b"",
        );
        assert_eq!(
            String::from_utf8(kept.bytes.clone()).expect("text"),
            format!(
                "{}{}not a run\n{}",
                ran(1, "z"),
                ran(5, "lint"),
                ran(6, "y").trim_end()
            )
        );
        assert_eq!((kept.unread, kept.added, kept.left_out), (2, 1, 0));
    }

    /// Verifies: REQ-CI-387. Technique: boundary -- a program's line with
    /// as many of its runs after it as the compaction keeps, and one fewer;
    /// a line named twice that the store holds once; one the store does
    /// not hold; one named in another history than the programs'. Oracle:
    /// specification ([`merge`]: a line leaves the store only where the run
    /// names it and the compaction's rule lets it go).
    #[test]
    fn a_line_leaves_the_store_only_where_a_run_names_it_and_the_rule_allows() {
        let runs = crate::programs::kept::KEPT_RUNS;
        let after: String = (0..runs)
            .map(|offset| program(10 + u64::try_from(offset).expect("small"), "a"))
            .collect();
        let store = format!("{}{}{after}", program(1, "a"), program(2, "b"));
        let taken = format!(
            "{}{}{}{}",
            program(1, "a"),
            program(1, "a"),
            program(2, "b"),
            program(3, "c")
        );
        let merge = merge(
            "programs.tsv",
            store.as_bytes(),
            store.as_bytes(),
            store.as_bytes(),
            taken.as_bytes(),
        );
        assert_eq!(
            String::from_utf8(merge.bytes).expect("text"),
            format!("{}{after}", program(2, "b")),
            "a's old run goes, b's last run stays"
        );
        assert_eq!((merge.removed, merge.kept_named), (1, 3));
        // One run fewer after it: the rule keeps it.
        let fewer: String = after
            .lines()
            .skip(1)
            .flat_map(|line| [line, "\n"])
            .collect();
        let store = format!("{}{fewer}", program(1, "a"));
        let kept = super::merge(
            "programs.tsv",
            store.as_bytes(),
            store.as_bytes(),
            b"",
            program(1, "a").as_bytes(),
        );
        assert_eq!(kept.bytes, store.as_bytes());
        assert_eq!((kept.removed, kept.kept_named), (0, 1));
        // A history no compaction keeps short takes nothing out.
        let stages = format!("{}{}", ran(1, "lint"), ran(2, "lint"));
        let named = super::merge(
            "stages.tsv",
            stages.as_bytes(),
            stages.as_bytes(),
            b"",
            ran(1, "lint").as_bytes(),
        );
        assert_eq!(named.bytes, stages.as_bytes());
        assert_eq!(named.kept_named, 1);
        assert_eq!(
            Merged {
                kind: KIND.to_owned(),
                file: "programs.tsv".to_owned(),
                merge: Merge {
                    kept_named: 2,
                    left_out: 3,
                    unread: 4,
                    ..named
                },
                left_behind: Some("programs.tsv.left-behind-7".to_owned()),
            }
            .said(),
            format!(
                "{KIND}/programs.tsv: 0 line(s) added, 0 taken out, 2 named taken out kept -- \
                 the store holds none of them, or the compaction's rule keeps them, 3 line(s) of \
                 the run's no run's -- cut off or of no history -- left out, begun anew in the \
                 run's form -- the store's of another form left behind as \
                 programs.tsv.left-behind-7, 4 line(s) of the store's no run's, kept as they were"
            )
        );
    }

    /// Verifies: REQ-CI-387. Technique: state transition -- a store copied
    /// for two runs, one of each kind; the first back, then the second;
    /// then the first asked again; a store appended to in place after the
    /// copy. Oracle: specification ([`copied`]: the copy shares no file
    /// with the store; [`merged`]: each run's lines in, once).
    #[test]
    fn a_run_s_histories_come_back_into_the_store_kind_by_kind() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let store = stored(
            root.path(),
            "store",
            &[
                (KIND, "stages.tsv", &ran(1, "lint")),
                (OTHER, "stages.tsv", &ran(1, "lint")),
                (KIND, "programs.tsv.lock", ""),
            ],
        );
        let copy = root.path().join("copy");
        assert_eq!(
            copied(&store, &copy).expect("copied"),
            [format!("{OTHER}/stages.tsv"), format!("{KIND}/stages.tsv")]
        );
        assert!(!copy.join(KIND).join("programs.tsv.lock").exists());
        assert_eq!(
            std::fs::metadata(copy.join(KIND))
                .expect("made")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // A copy of the bytes: a writer of the store's file in place never
        // reaches the copy.
        let inode = |path: &Path| std::fs::metadata(path).expect("there").ino();
        assert_ne!(
            inode(&store.join(KIND).join("stages.tsv")),
            inode(&copy.join(KIND).join("stages.tsv"))
        );
        let first = returned(
            root.path(),
            &copy,
            "first",
            &[(KIND, "stages.tsv", &ran(3, "docs"))],
        );
        let second = returned(
            root.path(),
            &copy,
            "second",
            &[(KIND, "stages.tsv", &ran(2, "lint"))],
        );
        std::fs::write(first.join(LOCK), "").expect("a store's own entry, passed over");
        let done = merged(&store, &copy, &first).expect("merged");
        assert_eq!(
            done.iter().map(Merged::said).collect::<Vec<_>>(),
            [
                format!("{OTHER}/stages.tsv: 0 line(s) added, 0 taken out"),
                format!("{KIND}/stages.tsv: 1 line(s) added, 0 taken out")
            ]
        );
        merged(&store, &copy, &second).expect("merged");
        assert_eq!(
            read(&store.join(KIND).join("stages.tsv")),
            format!("{}{}{}", ran(1, "lint"), ran(2, "lint"), ran(3, "docs"))
        );
        assert_eq!(read(&store.join(OTHER).join("stages.tsv")), ran(1, "lint"));
        assert_eq!(read(&copy.join(KIND).join("stages.tsv")), ran(1, "lint"));
        // What came back is merged once.
        let error = merged(&store, &copy, &first).expect_err("merged already");
        assert!(
            matches!(error, Error::Remerged { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            read(&store.join(KIND).join("stages.tsv")).lines().count(),
            3
        );
        // A run that added nothing leaves the store's file as it was, not
        // written.
        let before = inode(&store.join(KIND).join("stages.tsv"));
        let quiet = returned(root.path(), &copy, "quiet", &[]);
        merged(&store, &copy, &quiet).expect("merged");
        assert_eq!(inode(&store.join(KIND).join("stages.tsv")), before);
    }

    /// Verifies: REQ-CI-387. Technique: fault insertion -- the return of a
    /// run cut short on its way back at every line's end and within every
    /// line, the manifest of another run, a return with no manifest, a file
    /// the manifest does not list, one it lists that did not come back, and
    /// a manifest of no form. Oracle: specification ([`merged`]: nothing of
    /// a return that is not what its manifest says is taken; the store is
    /// byte for byte as it was, and what differs is said).
    #[test]
    fn a_return_cut_short_or_of_another_run_changes_nothing() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let held = format!("{HEADER}{}{}", ran(1, "lint"), ran(2, "docs"));
        let store = stored(root.path(), "store", &[(KIND, "stages.tsv", &held)]);
        let copy = root.path().join("copy");
        copied(&store, &copy).expect("copied");
        let added = format!("{}{}{}", ran(3, "a"), ran(4, "b"), ran(5, "c"));
        let whole = returned(root.path(), &copy, "whole", &[(KIND, "stages.tsv", &added)]);
        let file = whole.join(KIND).join("stages.tsv");
        let bytes = std::fs::read(&file).expect("read");
        let unchanged = |back: &Path, why: &str| {
            let error = merged(&store, &copy, back).expect_err(why);
            assert!(
                matches!(error, Error::Unmatched { .. }),
                "{why}: {}",
                atomos_error::said(&error)
            );
            assert_eq!(read(&store.join(KIND).join("stages.tsv")), held, "{why}");
            assert!(
                !back.join(MERGED).exists(),
                "{why}: not marked, to be asked again"
            );
        };
        // Cut at every byte: at each line's end, and within each line.
        for cut in 0..bytes.len() {
            let back = root.path().join(format!("cut-{cut}"));
            std::fs::create_dir_all(back.join(KIND)).expect("made");
            std::fs::copy(whole.join(MANIFEST), back.join(MANIFEST)).expect("copied");
            std::fs::write(back.join(KIND).join("stages.tsv"), &bytes[..cut]).expect("written");
            unchanged(&back, &format!("cut at byte {cut}"));
        }
        // The manifest cut at every byte, a stream that ended there: the
        // files of its whole rows came back, and no other.
        let both = returned(
            root.path(),
            &copy,
            "both",
            &[(KIND, "stages.tsv", &added), (OTHER, "stages.tsv", &added)],
        );
        let manifest = read(&both.join(MANIFEST));
        for cut in 0..manifest.len() {
            let back = root.path().join(format!("manifest-cut-{cut}"));
            std::fs::create_dir_all(&back).expect("made");
            std::fs::write(back.join(MANIFEST), &manifest[..cut]).expect("written");
            let whole_rows = manifest[..cut]
                .split_inclusive('\n')
                .filter(|line| line.ends_with('\n') && !line.starts_with('#'));
            for row in whole_rows {
                let named = row.split('\t').next().expect("a file");
                let (kind, _) = named.split_once('/').expect("a kind's file");
                std::fs::create_dir_all(back.join(kind)).expect("made");
                std::fs::copy(both.join(named), back.join(named)).expect("copied");
            }
            unchanged(&back, &format!("manifest cut at byte {cut}"));
        }
        // Another run's manifest beside this run's files.
        let other = returned(
            root.path(),
            &copy,
            "other",
            &[(KIND, "stages.tsv", &ran(9, "z"))],
        );
        std::fs::copy(other.join(MANIFEST), whole.join(MANIFEST)).expect("copied");
        unchanged(&whole, "another run's manifest");
        // No manifest at all.
        std::fs::remove_file(whole.join(MANIFEST)).expect("removed");
        let error = merged(&store, &copy, &whole).expect_err("no manifest");
        assert_eq!(
            atomos_error::said(&error),
            format!(
                "{} is not what the run's manifest says, and nothing of the run is merged: no \
                 manifest of what it holds was written, or it was lost on its way",
                whole.join(MANIFEST).display()
            )
        );
        // A file the manifest does not list; one it lists that is gone.
        manifested(&whole).expect("written down");
        std::fs::write(whole.join(KIND).join("extra.tsv"), ran(6, "x")).expect("written");
        unchanged(&whole, "a file not listed");
        std::fs::remove_file(whole.join(KIND).join("extra.tsv")).expect("removed");
        std::fs::remove_file(&file).expect("removed");
        unchanged(&whole, "a file listed and gone");
        // A manifest of no form, or of a line that counts nothing.
        std::fs::write(&file, &bytes).expect("written");
        std::fs::write(whole.join(MANIFEST), "no manifest\n").expect("written");
        unchanged(&whole, "no form");
        std::fs::write(
            whole.join(MANIFEST),
            format!("# kind: data\n# columns:\tfile\tlines\tsha256\n{KIND}/stages.tsv\tmany\tx\n{END}1\n"),
        )
        .expect("written");
        unchanged(&whole, "no count");
        std::fs::write(
            whole.join(MANIFEST),
            format!("# kind: data\n# columns:\tfile\tlines\tsha256\n{KIND}/stages.tsv\n{END}1\n"),
        )
        .expect("written");
        unchanged(&whole, "no row");
        // Its own manifest again: taken whole.
        manifested(&whole).expect("written down");
        let done = merged(&store, &copy, &whole).expect("merged");
        assert_eq!(done[0].merge.added, 3);
        assert_eq!(
            read(&store.join(KIND).join("stages.tsv")),
            format!("{held}{added}")
        );
    }

    /// Verifies: REQ-CI-387. Technique: state transition -- a run that found
    /// the store's history of a form its driver does not read and began it
    /// anew; two runs handed a store with no history yet, each bringing a
    /// header back; a store whose last line its writer cut off. Oracle:
    /// specification ([`merged`]: the store's of another form left behind
    /// whole and the run's taken as it is; a header held once; [`copied`]: a
    /// cut line ended in the copy, never glued to a run's).
    #[test]
    fn a_history_of_another_form_begins_anew_and_a_header_is_held_once() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let older = format!("# columns:\twhen\tname\n{}", ran(1, "lint"));
        let store = stored(root.path(), "store", &[(KIND, "stages.tsv", &older)]);
        let copy = root.path().join("copy");
        copied(&store, &copy).expect("copied");
        // The run's driver left the copy's behind and began anew.
        let back = root.path().join("back");
        std::fs::create_dir_all(back.join(KIND)).expect("made");
        let anew = format!("{HEADER}{}", ran(2, "lint"));
        std::fs::write(back.join(KIND).join("stages.tsv"), &anew).expect("written");
        std::fs::write(back.join(KIND).join("stages.tsv.left-behind-1"), &older).expect("written");
        manifested(&back).expect("written down");
        let done = merged(&store, &copy, &back).expect("merged");
        assert_eq!(done.len(), 1, "what the run left behind is no history");
        let aside = done[0].left_behind.clone().expect("left behind");
        assert!(aside.starts_with("stages.tsv.left-behind-"), "{aside}");
        assert_eq!(read(&store.join(KIND).join(&aside)), older);
        assert_eq!(read(&store.join(KIND).join("stages.tsv")), anew);
        // Two runs handed a store with no history yet.
        let empty = stored(root.path(), "empty", &[]);
        std::fs::create_dir_all(empty.join(KIND)).expect("made");
        let handed = root.path().join("handed");
        copied(&empty, &handed).expect("copied");
        for (name, when) in [("first", 3), ("second", 4)] {
            let added = format!("{HEADER}{}", ran(when, name));
            let back = returned(root.path(), &handed, name, &[(KIND, "stages.tsv", &added)]);
            merged(&empty, &handed, &back).expect("merged");
        }
        assert_eq!(
            read(&empty.join(KIND).join("stages.tsv")),
            format!("{HEADER}{}{}", ran(3, "first"), ran(4, "second"))
        );
        // A last line the store's writer cut off: ended in the copy, so that
        // the run's line is one of its own, and kept in the store as it was.
        let torn = format!("{}1799", ran(1, "lint"));
        let cut = stored(root.path(), "cut", &[(KIND, "stages.tsv", &torn)]);
        let given = root.path().join("given");
        copied(&cut, &given).expect("copied");
        assert_eq!(
            read(&given.join(KIND).join("stages.tsv")),
            format!("{torn}\n")
        );
        let back = returned(
            root.path(),
            &given,
            "after-cut",
            &[(KIND, "stages.tsv", &ran(5, "docs"))],
        );
        let done = merged(&cut, &given, &back).expect("merged");
        assert_eq!((done[0].merge.added, done[0].merge.left_out), (1, 0));
        assert_eq!(
            read(&cut.join(KIND).join("stages.tsv")),
            format!("{}{}1799", ran(1, "lint"), ran(5, "docs"))
        );
    }

    /// Verifies: REQ-CI-387. Technique: fault insertion -- a file of the
    /// copy a run was handed changed since, the copy's manifest gone, the
    /// copy gone, a copy never made. Oracle: specification ([`merged`]: a
    /// return is merged only against the copy it was handed, as the copy's
    /// manifest says, and else nothing of it).
    #[test]
    fn a_copy_gone_or_changed_since_it_was_handed_merges_nothing() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let held = ran(1, "lint");
        let store = stored(root.path(), "store", &[(KIND, "stages.tsv", &held)]);
        let copy = root.path().join("copy");
        copied(&store, &copy).expect("copied");
        let back = returned(
            root.path(),
            &copy,
            "back",
            &[(KIND, "stages.tsv", &ran(2, "docs"))],
        );
        let refused = |copy: &Path, why: &str| {
            let error = merged(&store, copy, &back).expect_err(why);
            assert!(
                matches!(error, Error::Unhanded { .. }),
                "{why}: {}",
                atomos_error::said(&error)
            );
            assert_eq!(read(&store.join(KIND).join("stages.tsv")), held, "{why}");
            assert!(!back.join(MERGED).exists(), "{why}: not marked");
            atomos_error::said(&error)
        };
        std::fs::write(copy.join(KIND).join("stages.tsv"), "").expect("emptied");
        refused(&copy, "a file of the copy changed");
        std::fs::write(copy.join(KIND).join("stages.tsv"), &held).expect("written");
        std::fs::remove_file(copy.join(MANIFEST)).expect("removed");
        refused(&copy, "the copy's manifest gone");
        std::fs::remove_dir_all(&copy).expect("removed");
        refused(&copy, "the copy gone");
        let nowhere = root.path().join("nowhere");
        assert_eq!(
            refused(&nowhere, "a copy never made"),
            format!(
                "{} is not the copy the run was handed, as the copy's manifest says, and nothing \
                 of the run is merged: no manifest of what it holds was written, or it was lost \
                 on its way",
                nowhere.join(MANIFEST).display()
            )
        );
    }

    /// Verifies: REQ-CI-387. Technique: fault insertion -- a digester that
    /// cannot be started, one that fails, one that says nothing; a history
    /// that is no file to read, and one that is not there. Oracle:
    /// specification ([`listed`]: refused, said; [`bytes`]: a file not there
    /// holds nothing, one that cannot be read is refused).
    #[test]
    fn what_cannot_be_digested_or_read_is_refused() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let store = stored(
            root.path(),
            "store",
            &[(KIND, "stages.tsv", &ran(1, "lint"))],
        );
        for digester in ["/nonexistent/sha256sum", "false", "true"] {
            let error = super::listed_by(&store, digester).expect_err(digester);
            assert!(
                matches!(error, Error::Undigested { .. }),
                "{digester}: {}",
                atomos_error::said(&error)
            );
        }
        assert_eq!(
            super::listed(&store)
                .map(|listed| listed.len())
                .map_err(|error| atomos_error::said(&error)),
            Ok(1)
        );
        let error = super::bytes(&store.join(KIND)).expect_err("a directory");
        assert!(
            matches!(error, Error::Read { .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            super::bytes(&store.join("nowhere")).map_err(|error| atomos_error::said(&error)),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-CI-387. Technique: state transition -- a run whose
    /// runner compacted the programs' history and named what it took out.
    /// Oracle: specification ([`merged`]: the record's lines alone taken
    /// out, by the compaction's rule).
    #[test]
    fn what_a_run_s_compaction_named_leaves_the_store() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let runs = crate::programs::kept::KEPT_RUNS;
        let old = program(1, "a");
        let newer: String = (0..runs)
            .map(|offset| program(10 + u64::try_from(offset).expect("small"), "a"))
            .collect();
        let store = stored(
            root.path(),
            "store",
            &[(KIND, "programs.tsv", &format!("{old}{newer}"))],
        );
        let copy = root.path().join("copy");
        copied(&store, &copy).expect("copied");
        let back = root.path().join("back");
        std::fs::create_dir_all(back.join(KIND)).expect("made");
        let added = program(30, "a");
        std::fs::write(
            back.join(KIND).join("programs.tsv"),
            format!("{newer}{added}"),
        )
        .expect("written");
        std::fs::write(
            back.join(KIND).join(format!("programs.tsv{TAKEN_OUT}")),
            &old,
        )
        .expect("written");
        manifested(&back).expect("written down");
        let done = merged(&store, &copy, &back).expect("merged");
        assert_eq!(done.len(), 1, "the record is no history of its own");
        assert_eq!((done[0].merge.added, done[0].merge.removed), (1, 1));
        assert_eq!(
            read(&store.join(KIND).join("programs.tsv")),
            format!("{newer}{added}")
        );
    }

    /// Verifies: REQ-CI-387. Technique: partition of what is no kind's
    /// history -- an entry not named by a kind's key, a file where a kind
    /// is, a link and a directory where a history is, a history of a name
    /// out of the alphabet, a name of no UTF-8. Oracle: specification
    /// ([`copied`], [`merged`]: refused before anything is written).
    #[test]
    fn what_is_no_kind_s_history_is_refused_by_a_copy_and_a_merge() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let store = stored(
            root.path(),
            "store",
            &[(KIND, "stages.tsv", &ran(1, "lint"))],
        );
        let copy = root.path().join("copy");
        copied(&store, &copy).expect("copied");
        let refused = |back: &Path, why: &str| {
            let error = merged(&store, &copy, back).expect_err(why);
            assert!(
                matches!(error, Error::NoHistory { .. }),
                "{why}: {}",
                atomos_error::said(&error)
            );
            assert!(
                !back.join(MERGED).exists(),
                "{why}: refused before it is marked"
            );
            assert_eq!(
                copied(back, &root.path().join(format!("copy of {why}")))
                    .map(|_| ())
                    .map_err(|error| matches!(error, Error::NoHistory { .. })),
                Err(true),
                "{why}"
            );
        };
        let back = |name: &str| {
            let back = root.path().join(name);
            std::fs::create_dir_all(&back).expect("made");
            back
        };
        let named = back("named");
        std::fs::create_dir_all(named.join("Not-A-Key")).expect("made");
        refused(&named, "no key");
        let filed = back("filed");
        std::fs::write(filed.join(KIND), "").expect("written");
        refused(&filed, "a file for a kind");
        let linked = back("linked");
        std::fs::create_dir_all(linked.join(KIND)).expect("made");
        std::os::unix::fs::symlink("/etc/passwd", linked.join(KIND).join("stages.tsv"))
            .expect("linked");
        refused(&linked, "a link");
        let nested = back("nested");
        std::fs::create_dir_all(nested.join(KIND).join("stages.tsv")).expect("made");
        refused(&nested, "a directory for a history");
        let spaced = back("spaced");
        std::fs::create_dir_all(spaced.join(KIND)).expect("made");
        std::fs::write(spaced.join(KIND).join("a b.tsv"), "").expect("written");
        refused(&spaced, "a name out of the alphabet");
        let raw = back("raw");
        std::fs::create_dir_all(raw.join(KIND)).expect("made");
        std::fs::write(
            raw.join(KIND)
                .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff.tsv")),
            "",
        )
        .expect("written");
        refused(&raw, "a name of no UTF-8");
        assert_eq!(
            atomos_error::said(&merged(&store, &copy, &named).expect_err("refused")),
            format!(
                "{} is no kind's history: a directory named by a kind's key, its histories files, \
                 no link",
                named.join("Not-A-Key").display()
            )
        );
    }

    /// Verifies: REQ-CI-387. Technique: fault insertion -- a store that
    /// cannot be made, one whose lock is in the way, a copy there already,
    /// a return that is not there, a history that cannot be read or
    /// copied, a store whose kind takes no new file, a return that cannot
    /// be marked, a store `sha256sum` cannot read. Oracle: specification
    /// (each refused, said by its path).
    #[test]
    fn a_store_or_a_copy_that_cannot_be_taken_is_refused() {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let store = stored(
            root.path(),
            "store",
            &[(KIND, "stages.tsv", &ran(1, "lint"))],
        );
        let copy = root.path().join("copy");
        copied(&store, &copy).expect("copied");
        let kind = |error: &Error| match error {
            Error::History(_) => "made",
            Error::Read { .. } => "read",
            Error::Write { .. } => "written",
            Error::Unlocked { .. } => "locked",
            Error::NoHistory { .. } => "no history",
            Error::Remerged { .. } => "remerged",
            Error::Unmatched { .. } => "unmatched",
            Error::Unhanded { .. } => "unhanded",
            Error::Undigested { .. } => "undigested",
        };
        let blocked = root.path().join("blocked");
        std::fs::write(&blocked, "").expect("written");
        assert_eq!(
            copied(&blocked, &copy).as_ref().map_err(kind).err(),
            Some("made")
        );
        let locked = stored(root.path(), "locked", &[]);
        std::fs::create_dir_all(locked.join(LOCK)).expect("in the lock's way");
        assert_eq!(
            copied(&locked, &root.path().join("c1"))
                .as_ref()
                .map_err(kind)
                .err(),
            Some("locked")
        );
        assert_eq!(
            copied(&store, &copy).as_ref().map_err(kind).err(),
            Some("written"),
            "there already"
        );
        assert_eq!(
            merged(&store, &copy, &root.path().join("none"))
                .as_ref()
                .map_err(kind)
                .err(),
            Some("read")
        );
        // A history that cannot be copied, or read for its merge.
        let closed = stored(
            root.path(),
            "closed",
            &[(KIND, "stages.tsv", &ran(1, "lint"))],
        );
        let closed_file = closed.join(KIND).join("stages.tsv");
        std::fs::set_permissions(&closed_file, std::fs::Permissions::from_mode(0o000))
            .expect("closed");
        let uncopied = copied(&closed, &root.path().join("c2"));
        let digested = manifested(&closed);
        std::fs::set_permissions(&closed_file, std::fs::Permissions::from_mode(0o600))
            .expect("opened");
        assert_eq!(uncopied.as_ref().map_err(kind).err(), Some("read"));
        assert_eq!(digested.as_ref().map_err(kind).err(), Some("undigested"));
        // A store whose kind takes no new file: not written, and said.
        let again = returned(
            root.path(),
            &copy,
            "again",
            &[(KIND, "stages.tsv", &ran(4, "x"))],
        );
        std::fs::set_permissions(store.join(KIND), std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let unwritten = merged(&store, &copy, &again);
        std::fs::set_permissions(store.join(KIND), std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert!(
            matches!(&unwritten, Err(Error::Write { path, .. }) if path.ends_with("stages.tsv")),
            "{:?}",
            unwritten.map_err(|error| atomos_error::said(&error))
        );
        // What came back that cannot be marked is not merged.
        let unmarked = returned(root.path(), &copy, "unmarked", &[]);
        std::fs::set_permissions(&unmarked, std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let error = merged(&store, &copy, &unmarked);
        std::fs::set_permissions(&unmarked, std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert_eq!(error.as_ref().map_err(kind).err(), Some("written"));
        // A manifest that cannot be written, or read.
        std::fs::set_permissions(&unmarked, std::fs::Permissions::from_mode(0o500))
            .expect("closed");
        let unwritten = manifested(&unmarked);
        std::fs::set_permissions(&unmarked, std::fs::Permissions::from_mode(0o700))
            .expect("opened");
        assert_eq!(unwritten.as_ref().map_err(kind).err(), Some("written"));
        std::fs::remove_file(unmarked.join(MANIFEST)).expect("removed");
        std::fs::create_dir_all(unmarked.join(MANIFEST)).expect("in the manifest's way");
        assert_eq!(
            merged(&store, &copy, &unmarked)
                .as_ref()
                .map_err(kind)
                .err(),
            Some("read")
        );
    }

    /// Verifies: REQ-CI-387. Technique: partition -- a history in the
    /// store, one outside it, no store, an empty one. Oracle: specification
    /// ([`record_in`]: a record beside a history of the store alone).
    #[test]
    fn a_history_of_the_store_alone_names_what_is_taken_out() {
        let history = Path::new("/store/kind/programs.tsv");
        assert_eq!(
            record_in(Some(Path::new("/store")), history),
            Some(PathBuf::from("/store/kind/programs.tsv.taken-out"))
        );
        assert_eq!(record_in(Some(Path::new("/elsewhere")), history), None);
        assert_eq!(record_in(None, history), None);
        assert_eq!(record_in(Some(Path::new("")), history), None);
        assert_eq!(
            super::record_of(Path::new("/nowhere/kind/programs.tsv")),
            None
        );
    }

    /// Verifies: REQ-CI-387, REQ-CI-389. Technique: partition of the
    /// command lines `cargo xtask history` takes and refuses. Oracle:
    /// specification ([`super::USAGE`]: 0 done, 1 what failed, 3 a usage
    /// error).
    #[test]
    fn the_history_task_says_the_kind_copies_and_merges() {
        use std::process::ExitCode;
        let (output, kept) = atomos_output::Output::kept(false);
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            crate::task::dispatch(
                ["xtask", "history", "kind"].map(Into::into).to_vec(),
                &output
            ),
            ExitCode::SUCCESS
        );
        let kind = crate::machine::kind(&crate::machine::Kernel::this()).expect("its kind");
        assert_eq!(kept.answered(), format!("{}\n", kind.key()));
        let nowhere = crate::machine::Kernel {
            cpuinfo: "/nonexistent/cpuinfo".into(),
            ..crate::machine::Kernel::this()
        };
        assert_eq!(
            super::task(&words(&["kind"]), &nowhere, &output),
            ExitCode::FAILURE
        );
        assert_eq!(super::main(&words(&["help"]), &output), ExitCode::SUCCESS);
        let root = tempfile::tempdir().expect("a directory of the test's own");
        let store = stored(
            root.path(),
            "store",
            &[(KIND, "stages.tsv", &ran(1, "lint"))],
        );
        let copy = root.path().join("copy");
        let at = |path: &Path| path.display().to_string();
        assert_eq!(
            super::main(&words(&["copy", &at(&store), &at(&copy)]), &output),
            ExitCode::SUCCESS
        );
        assert_eq!(
            super::main(&words(&["copy", &at(&store), &at(&copy)]), &output),
            ExitCode::FAILURE
        );
        let back = returned(
            root.path(),
            &copy,
            "back",
            &[(KIND, "stages.tsv", &ran(2, "lint"))],
        );
        let merge = ["merge", &at(&store), &at(&copy), &at(&back)];
        assert_eq!(super::main(&words(&merge), &output), ExitCode::SUCCESS);
        assert_eq!(
            read(&store.join(KIND).join("stages.tsv")),
            format!("{}{}", ran(1, "lint"), ran(2, "lint"))
        );
        assert_eq!(super::main(&words(&merge), &output), ExitCode::FAILURE);
        assert!(
            kept.status()
                .contains(&format!("{KIND}/stages.tsv: 1 line(s) added, 0 taken out"))
        );
        for wrong in [&[][..], &["merge", "a", "b"][..], &["kinds"][..]] {
            assert_eq!(
                super::main(&words(wrong), &output),
                ExitCode::from(crate::task::USAGE),
                "{wrong:?}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-387. Technique: property. Oracle: invariant --
        /// two runs handed the same store and each adding lines of its own
        /// leave the same store whichever comes back first, and a store of
        /// whole lines no run touched is left as it was.
        #[test]
        fn a_store_is_the_same_whichever_run_comes_back_first(
            held in prop::collection::vec((0u64..50, "[a-c]"), 0..8),
            first in prop::collection::vec((0u64..50, "[a-c]"), 0..8),
            second in prop::collection::vec((0u64..50, "[a-c]"), 0..8),
        ) {
            let text = |lines: &[(u64, String)]| -> String {
                lines.iter().map(|(when, name)| ran(*when, name)).collect()
            };
            let held = {
                let mut held = held;
                held.sort();
                text(&held)
            };
            let one = format!("{held}{}", text(&first));
            let two = format!("{held}{}", text(&second));
            let merged = |back: &[&str]| {
                back.iter().fold(held.clone().into_bytes(), |store, returned| {
                    merge("stages.tsv", &store, held.as_bytes(), returned.as_bytes(), b"").bytes
                })
            };
            prop_assert_eq!(merged(&[&one, &two]), merged(&[&two, &one]));
            prop_assert_eq!(merged(&[&held]), held.into_bytes());
        }
    }
}
