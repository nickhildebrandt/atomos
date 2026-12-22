// SPDX-License-Identifier: Apache-2.0

//! `atomos journal verify` (M4.46, decisions 0093 and 0095): a copy of a
//! machine's sealed journal verified off the machine, where the
//! administrators' keys are ([sealed
//! journals](../../../manual/src/concepts/sealed-journals.md)).
//!
//! - **The key.** The escrow beside the journal is held to the SHA-256 the
//!   machine's console said as it wrote it, then opened with the
//!   administrator's key ([`atomos_vault::sealing::opened`]): an escrow an
//!   intruder wrote of a key pair of their own is refused before anything
//!   in it is read. The key stays the secret it is, in this process alone:
//!   no other program is started, and no command line holds it.
//! - **The verifier.** atomos's own, in Rust (decision 0095): each file read
//!   as systemd 257's journal file format lays it out, every object walked
//!   as `journalctl --verify` walks it and every seal held to the
//!   HMAC-SHA-256 the key of its epoch gives -- systemd's FSPRG, ported onto
//!   OpenSSL ([`atomos_vault::sealing::Verifier`]). No `journalctl` runs,
//!   of this computer or of the machine, and nothing is laid or fetched.
//! - **The verdict.** Strict, per file ([`atomos_vault::sealing::Verdict`]),
//!   every file's seals verified whatever its name and state: a file passes
//!   sealed without a gap from its first entry to its last, each verdict
//!   saying the entries it proves by their sequence numbers and times. The
//!   file journald still writes, under its stream's own name, is proved up
//!   to its last seal and its entries after it are said apart -- sealed as
//!   their epoch ends -- and any other file with entries after its last
//!   seal is not proved to its end, since nothing tells journald's missed
//!   final seal from seals cut away. A file journald wrote with no seal --
//!   a boot's start before its clock was trusted, its shutdown after the
//!   key was withdrawn -- proves nothing, and is held to the copy's sealed
//!   files ([`atomos_vault::sealing::SealedSpans`]): at a boot's edge it is
//!   what every boot leaves; inside the span a boot's sealed files cover,
//!   or of a boot no sealed file holds, sealing paused there.
//!   The summary counts each kind of outcome apart and names every run of
//!   sequence numbers no file of the copy holds -- where a file cut back or
//!   taken away shows.
//! - **The exit.** One [`Conclusion`] for the copy, its worst file's: 0
//!   where every sealed file is proved and every file with no seal lies at
//!   a boot's edge; [`INCOMPLETE`], 3, where every seal holds
//!   and a file is not proved to its end, sealing paused, or no entry was
//!   proved at all;
//!   1 where a file could not be read; [`FAILED`], 4, where a file failed
//!   -- the codes `atomos scan` gives no verdict and a subject that is
//!   wrong (decision 0075, roadmap M3.42).
//! - **The copy is untrusted.** Every file is read only as the regular file
//!   it is, never through a link, and never beyond the most a file of
//!   journald's holds: whoever was root on the machine wrote it.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Result};
use atomos_cli::arguments::Journals;
use atomos_output::{Ended, Outcome, Output, Summary};
use atomos_vault::sealing::{
    self, Entries, Marker, Pause, Proof, SealedSpans, Unmarked, Unverified, Verdict,
    VerificationKey, Verifier,
};

use crate::reading::{self, Place};
use crate::vault::Asking;

/// What the files of a journal end in: a file journald wrote, and one it
/// found damaged and set aside as it started.
const JOURNAL_FILES: [&str; 2] = [".journal", ".journal~"];

/// The most a file of a journal is read to: 4 GiB, all that journald's
/// compact format addresses (`JOURNAL_COMPACT_SIZE_MAX`) and far above the
/// 128 MiB journald makes a file at the most by itself. A larger file in a
/// copy is none journald wrote here, and is not read into memory.
const MOST_OF_A_FILE: u64 = 4 << 30;

/// The most an escrow is read to: a vault of one entry for a few
/// administrators is a few kilobytes.
const MOST_OF_AN_ESCROW: u64 = 1 << 20;

/// What `atomos journal verify` exits with where no file failed and not
/// all of the journal is proved: a file with entries after its last seal
/// that journald no longer writes -- its final seal missed, the machine
/// stopped, a file set aside as `.journal~` -- a file with no seal holding
/// entries inside the span a boot's sealed files cover, where sealing
/// paused, or no entry proved at all. Never a pass and never a failure:
/// what is proved holds, and the rest is proved neither way. The code
/// `atomos scan` exits with where it holds no verdict (decision 0075).
pub(crate) const INCOMPLETE: u8 = 3;

/// What `atomos journal verify` exits with where a file failed: a seal
/// that does not hold, an object not as the format says, a file not
/// sealed continuously, a file that is no journal file. What
/// is wrong with the subject -- the code roadmap M3.42 gives every command
/// for it -- above every other outcome.
pub(crate) const FAILED: u8 = 4;

/// `atomos journal <verb>`, as the command line asks it: what it exits
/// with.
///
/// # Errors
///
/// As [`verified`], and a configuration that is not one machine of a
/// project.
pub(crate) fn command(what: &Journals, yes: bool, output: &Output) -> Result<ExitCode> {
    let Journals::Verify(arguments) = what;
    let machine = Machine::of(arguments.config.as_deref())?;
    verified(
        &Asked {
            machine: &machine,
            from: &arguments.from,
            recorded: &arguments.escrow_sha256,
        },
        &Asking::new(yes),
        output,
    )
}

/// The machine whose journal is verified, by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Machine {
    /// The machine's name.
    pub(crate) name: String,
}

impl Machine {
    /// The machine `config` names.
    ///
    /// # Errors
    ///
    /// A configuration that is not one machine of a project.
    pub(crate) fn of(config: Option<&Path>) -> Result<Self> {
        let places = reading::places(config)?;
        let [place] = places.as_slice() else {
            anyhow::bail!(
                "a journal is one machine's, and this names {}: name the machine",
                places.len()
            );
        };
        let Place::Machine { name, .. } = place else {
            anyhow::bail!("a journal is a machine's of a project: name the machine's file");
        };
        Ok(Self { name: name.clone() })
    }
}

/// What the command line asked.
pub(crate) struct Asked<'a> {
    /// The machine.
    pub(crate) machine: &'a Machine,
    /// The copy of its journal.
    pub(crate) from: &'a Path,
    /// The escrow's SHA-256, as the machine's console said it.
    pub(crate) recorded: &'a str,
}

/// A copy of a machine's journal: its directory, the escrow in it, and
/// every file of the journal, in the order of their names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Copy {
    /// The escrow.
    pub(crate) escrow: PathBuf,
    /// The journal's files.
    pub(crate) files: Vec<PathBuf>,
}
impl Copy {
    /// The copy at `from`: the machine's journal directory, which holds the
    /// escrow, or the one directory under it that does -- a copy of
    /// `/var/log/journal` of one machine.
    ///
    /// # Errors
    ///
    /// No escrow there, escrows of several machines, no file of a journal,
    /// or a directory that cannot be read.
    pub(crate) fn found(from: &Path) -> Result<Self> {
        let holds_escrow =
            |directory: &Path| directory.join(sealing::ESCROW).symlink_metadata().is_ok();
        let directory = if holds_escrow(from) {
            from.to_owned()
        } else {
            let mut beneath: Vec<PathBuf> = listed(from)?
                .into_iter()
                .filter(|path| holds_escrow(path))
                .collect();
            match beneath.len() {
                1 => beneath.remove(0),
                0 => anyhow::bail!(
                    "{} holds no escrow, {}, nor does a directory in it: copy the machine's \
                     journal directory, /var/log/journal/<machine-id>/, whole",
                    from.display(),
                    sealing::ESCROW
                ),
                _ => anyhow::bail!(
                    "{} holds the journals of {} machines: name the directory of one",
                    from.display(),
                    beneath.len()
                ),
            }
        };
        // A link of a journal's name is listed, and refused as it is read.
        let files: Vec<PathBuf> = listed(&directory)?
            .into_iter()
            .filter(|path| {
                path.symlink_metadata().is_ok_and(|found| !found.is_dir())
                    && path.file_name().is_some_and(|name| {
                        JOURNAL_FILES
                            .iter()
                            .any(|ending| name.to_string_lossy().ends_with(ending))
                    })
            })
            .collect();
        if files.is_empty() {
            anyhow::bail!(
                "{} holds the escrow and no file of a journal: copy the machine's journal \
                 directory whole",
                directory.display()
            );
        }
        Ok(Self {
            escrow: directory.join(sealing::ESCROW),
            files,
        })
    }
}

/// Every entry of `directory`, in the order of their names.
fn listed(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = std::fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .with_context(|| format!("reading {}", directory.display()))?;
    entries.sort();
    Ok(entries)
}

/// What one file came to: its verdict, or why it could not be verified --
/// a file that could not be read.
type Judgement = std::result::Result<Verdict, String>;

/// `atomos journal verify`: the copy `asked` names verified with the key
/// its escrow holds, each file's verdict said, and what the command exits
/// with -- its [`Conclusion`]'s code.
///
/// # Errors
///
/// A copy that is none, an escrow that is not the one recorded or does not
/// open, or a key whose epochs OpenSSL could not derive.
pub(crate) fn verified(asked: &Asked<'_>, asking: &Asking, output: &Output) -> Result<ExitCode> {
    let Machine { name } = asked.machine;
    let copy = Copy::found(asked.from)?;
    let route = output.route(format!("Verify the journal of {name}"));
    let key = route.step("Open the escrow", || {
        opened(&copy.escrow, asked.recorded, asking)
    })?;
    let verifier = route.step("Derive the master key from the seed", || {
        key.verifier()
            .context("deriving the master key from the seed")
    })?;
    drop(key);
    let steps: Vec<usize> = copy
        .files
        .iter()
        .map(|file| route.add(format!("Verify {}", named(file))))
        .collect();
    route.plan();
    let mut judgements = Vec::new();
    for (file, step) in copy.files.iter().zip(steps) {
        route.begin(step);
        let judgement = judged(&verifier, file);
        match Conclusion::of(&judgement) {
            Conclusion::Proved | Conclusion::Incomplete => route.end(step, Ended::Done),
            Conclusion::Unread | Conclusion::Failed => route.fail(step),
        }
        told(output, file, &judgement);
        judgements.push((named(file), judgement));
    }
    output.summary(&summary(name, asked.recorded, &judgements));
    let (conclusion, why) = concluded(&judgements);
    output.note(&why);
    Ok(conclusion.exit())
}

/// The verification key in the escrow at `escrow`, held to `recorded` and
/// opened with the administrator's key `asking` holds or asks for.
fn opened(escrow: &Path, recorded: &str, asking: &Asking) -> Result<VerificationKey> {
    let written = read_regular(escrow, MOST_OF_AN_ESCROW)
        .and_then(|bytes| {
            String::from_utf8(bytes).map_err(|_| "it is not text, as an escrow is".to_owned())
        })
        .map_err(|why| anyhow::anyhow!("reading the escrow {}: {why}", escrow.display()))?;
    let holder = crate::vault::administrator_key(asking)?;
    sealing::opened(&written, recorded, &holder)
        .with_context(|| format!("opening the escrow {}", escrow.display()))
}

/// The verdict on `file`, read whole and verified by `verifier`; a file
/// that cannot be read is no verdict, and why.
fn judged(verifier: &Verifier, file: &Path) -> Judgement {
    let bytes = read_regular(file, MOST_OF_A_FILE)
        .map_err(|why| format!("reading {}: {why}", escaped(&file.display().to_string())))?;
    Ok(verifier.judged(file, &bytes))
}

/// The regular file `path`, read whole where it holds at most `most` bytes:
/// never through a link, never a device, never more than that -- the copy
/// is whatever whoever was root on the machine left in it. Why not, said.
fn read_regular(path: &Path, most: u64) -> std::result::Result<Vec<u8>, String> {
    use atomos_syscall::fs::{Mode, OFlags};

    let said = |error: std::io::Error| atomos_error::said(&error);
    let refused = || {
        "it is a link or no regular file, and a copy of a machine's journal holds only files"
            .to_owned()
    };
    // Opened without following a link, and without waiting on a pipe or a
    // device, then looked at by what was opened: whatever takes the name's
    // place in between is what is checked, never something read beside it.
    let file = match atomos_syscall::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(descriptor) => std::fs::File::from(descriptor),
        Err(atomos_syscall_process::Errno::LOOP) => return Err(refused()),
        Err(error) => return Err(said(std::io::Error::from(error))),
    };
    let found = file.metadata().map_err(said)?;
    if !found.is_file() {
        return Err(refused());
    }
    let length = found.len();
    let too_long = || format!("it holds more than the {most} bytes the most of its kind holds");
    if length > most {
        return Err(too_long());
    }
    let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or_default());
    file.take(most + 1).read_to_end(&mut bytes).map_err(said)?;
    if bytes.len() as u64 > most {
        return Err(too_long());
    }
    Ok(bytes)
}

/// The name of `file`, as a step and a verdict say it.
fn named(file: &Path) -> String {
    escaped(&file.file_name().unwrap_or_default().to_string_lossy())
}

/// `text` -- a name from the copy, which whoever was root on the machine
/// chose -- as it may be shown on a terminal: every control character
/// written as its escape, so that no name moves the cursor, recolours what
/// is said or rewrites a verdict.
fn escaped(text: &str) -> String {
    text.chars()
        .flat_map(|character| {
            let escaped: Vec<char> = if character.is_control() {
                character.escape_default().collect()
            } else {
                vec![character]
            };
            escaped
        })
        .collect()
}

/// `entries`, as a verdict says them: their sequence numbers and the times
/// they span, in UTC as RFC 3339 writes it.
fn spanned(entries: &Entries) -> String {
    let time = |mark: &sealing::Mark| atomos_engine::moment::recorded(mark.realtime);
    let counted = if entries.count == 1 {
        "1 entry".to_owned()
    } else {
        format!("{} entries", entries.count)
    };
    format!(
        "{counted}, numbers {} to {}, from {} to {}",
        entries.first.seqnum,
        entries.last.seqnum,
        time(&entries.first),
        time(&entries.last)
    )
}

/// What `proof`'s seals cover, as a verdict says it.
fn sealed_part(proof: &Proof) -> String {
    proof.sealed.as_ref().map_or_else(
        || "no entry sealed yet".to_owned(),
        |sealed| format!("sealed: {}", spanned(sealed)),
    )
}

/// What `proof` holds after its last seal, as a verdict says it.
fn unsealed_part(proof: &Proof) -> String {
    proof.unsealed.as_ref().map_or_else(
        || "nothing after its last seal".to_owned(),
        |unsealed| format!("after its last seal: {}", spanned(unsealed)),
    )
}

/// What a file with no seal holds, boot by boot, as a verdict says it.
fn booted(proof: &Proof) -> String {
    if proof.boots.is_empty() {
        return "no entry".to_owned();
    }
    proof
        .boots
        .iter()
        .map(|held| {
            format!(
                "{} of boot {}",
                spanned(&held.entries),
                hex::encode(held.boot)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// What is said of a file journald wrote with no seal, as it is verified:
/// why journald writes one, and where whether this one is such is said.
const WITHOUT_SEAL: &str = "nothing proves these entries. journald writes a file so before a boot's \
                            clock is trusted and after its sealing key is withdrawn at the stop; \
                            the summary says whether they lie outside the span the boot's sealed \
                            files cover";

/// What is said of the entries after the last seal of the file journald
/// still writes: why they are not proved yet, and how they are.
const STILL_WRITTEN: &str = "journald seals them as their epoch ends; `journalctl --rotate` on the \
                             machine puts the file away, and a copy taken after that proves them";

/// What is said of entries after the last seal of any other file.
const UNPROVED: &str = "nothing proves them unchanged. journald leaves a file so where it could not \
                        write its final seal -- the file at its size limit, the pool at its floor \
                        of free space, the machine stopped -- and an intruder who cut seals away \
                        leaves one the same: the times say which is likelier, the entries say \
                        nothing either way";

/// Say what `file` came to.
fn told(output: &Output, file: &Path, judgement: &Judgement) {
    let what = named(file);
    match judgement {
        Ok(Verdict::Sealed(proof)) => output.outcome(
            Outcome::Held,
            &what,
            &format!(
                "sealed without a gap from its first entry to its last: {}",
                proof.sealed.as_ref().map_or_else(String::new, spanned)
            ),
        ),
        Ok(Verdict::Empty) => output.outcome(
            Outcome::Held,
            &what,
            "put away holding no entry: sealed, with nothing in it to prove",
        ),
        Ok(Verdict::Active(proof)) => output.outcome(
            Outcome::Unchecked,
            &what,
            &format!(
                "still being written; {}; {}{}",
                sealed_part(proof),
                unsealed_part(proof),
                if proof.unsealed.is_some() {
                    format!(" -- {STILL_WRITTEN}")
                } else {
                    String::new()
                }
            ),
        ),
        Ok(Verdict::Unsealed(proof)) => output.outcome(
            Outcome::Unchecked,
            &what,
            &format!(
                "not proved to its end; every seal holds, {}; {} -- {UNPROVED}",
                sealed_part(proof),
                unsealed_part(proof)
            ),
        ),
        Ok(Verdict::Plain(proof)) => output.outcome(
            Outcome::Unchecked,
            &what,
            &format!("written with no seal: {}; {WITHOUT_SEAL}", booted(proof)),
        ),
        Ok(Verdict::Unverified(why)) => {
            output.outcome(Outcome::Failed, &what, &escaped(&atomos_error::said(why)));
        }
        Err(why) => output.outcome(
            Outcome::Failed,
            &what,
            &format!("could not be verified: {why}"),
        ),
    }
}

/// What a verification ends with: the escrow, the verifier, how many files
/// came out each way, every file still written with what of it is proved,
/// every file with no seal -- at a boot's edge, or where sealing paused --
/// with what it holds, and every run of sequence numbers no file holds.
fn summary(name: &str, recorded: &str, judgements: &[(String, Judgement)]) -> Summary {
    let count = |kind: fn(&Judgement) -> bool| {
        judgements
            .iter()
            .filter(|(_, judgement)| kind(judgement))
            .count()
            .to_string()
    };
    let mut summary = Summary::new(format!("Journal of {name}"));
    summary
        .row(["Escrow", &format!("{recorded}, as the console said it")])
        .row([
            "Verifier",
            "atomos's own, as systemd 257's journalctl --verify checks a file, no journalctl run",
        ])
        .row([
            "Sealed".to_owned(),
            count(|judgement| matches!(judgement, Ok(Verdict::Sealed(_)))),
        ])
        .row([
            "Empty".to_owned(),
            count(|judgement| *judgement == Ok(Verdict::Empty)),
        ]);
    let active: Vec<String> = judgements
        .iter()
        .filter_map(|(file, judgement)| match judgement {
            Ok(Verdict::Active(proof)) => Some(format!(
                "{file}, {}; {}",
                sealed_part(proof),
                unsealed_part(proof)
            )),
            _ => None,
        })
        .collect();
    rows(&mut summary, "Still written", &active);
    summary.row([
        "Not proved to its end".to_owned(),
        count(|judgement| matches!(judgement, Ok(Verdict::Unsealed(_)))),
    ]);
    without_seal(&mut summary, judgements);
    summary
        .row([
            "Not sealed continuously".to_owned(),
            count(|judgement| {
                matches!(
                    judgement,
                    Ok(Verdict::Unverified(Unverified::Discontinuous { .. }))
                )
            }),
        ])
        .row([
            "Failed its verification".to_owned(),
            count(|judgement| {
                matches!(
                    judgement,
                    Ok(Verdict::Unverified(Unverified::Failed { .. }))
                )
            }),
        ])
        .row([
            "No journal file".to_owned(),
            count(|judgement| {
                matches!(
                    judgement,
                    Ok(Verdict::Unverified(Unverified::Unread { .. }))
                )
            }),
        ])
        .row([
            "Could not be read".to_owned(),
            count(|judgement| judgement.as_ref().ok().is_none()),
        ]);
    rows(&mut summary, "Gaps", &gaps(judgements));
    summary
}

/// The rows of `summary` for the files of `judgements` with no seal: each
/// at a boot's edge with what it holds, every pause, and every file beside
/// a span that holds no marker of its side.
fn without_seal(summary: &mut Summary, judgements: &[(String, Judgement)]) {
    let pauses = paused(judgements);
    let unmarked = unmarked(judgements);
    let at_an_edge: Vec<String> = judgements
        .iter()
        .filter_map(|(file, judgement)| match judgement {
            Ok(Verdict::Plain(proof))
                if !pauses.iter().any(|(paused, _)| paused == file)
                    && !unmarked.iter().any(|(unmarked, _)| unmarked == file) =>
            {
                Some(format!(
                    "{file}, written before its boot's clock was trusted or after its key was \
                     withdrawn: {}",
                    booted(proof)
                ))
            }
            _ => None,
        })
        .collect();
    rows(summary, "No seal, at a boot's edge", &at_an_edge);
    let inside: Vec<String> = pauses
        .iter()
        .map(|(file, pause)| match pause.sealed {
            Some((lowest, highest)) => format!(
                "{file}: {} of boot {}, inside the span its sealed files cover, numbers {lowest} \
                 to {highest}",
                spanned(&pause.entries),
                hex::encode(pause.boot)
            ),
            None => format!(
                "{file}: {} of boot {}, which no sealed file of the copy holds",
                spanned(&pause.entries),
                hex::encode(pause.boot)
            ),
        })
        .collect();
    rows(summary, "No seal, sealing paused", &inside);
    let beside: Vec<String> = unmarked
        .iter()
        .map(|(file, unmarked)| {
            let (lowest, highest) = unmarked.sealed;
            let (side, marked) = match unmarked.missing {
                Marker::Presented => ("before", "start"),
                Marker::Withdrawn => ("after", "end"),
            };
            format!(
                "{file}: {} of boot {}, {side} the span its sealed files cover, numbers {lowest} \
                 to {highest}, which holds no {marked} of the boot's sealing",
                spanned(&unmarked.entries),
                hex::encode(unmarked.boot)
            )
        })
        .collect();
    rows(summary, "No seal, unmarked edge", &beside);
}

/// Every run of sequence numbers no file of `judgements` holds, as the
/// summary says it.
fn gaps(judgements: &[(String, Judgement)]) -> Vec<String> {
    // A file with no seal holds its numbers as any other: every boot's
    // edges would read as gaps without it.
    let proofs: Vec<Proof> = judgements
        .iter()
        .filter_map(|(_, judgement)| match judgement {
            Ok(
                Verdict::Sealed(proof)
                | Verdict::Active(proof)
                | Verdict::Unsealed(proof)
                | Verdict::Plain(proof),
            ) => Some(proof.clone()),
            _ => None,
        })
        .collect();
    sealing::gaps(&proofs)
        .into_iter()
        .map(|(sequence, first, last)| {
            format!(
                "numbers {first} to {last} of sequence {}, in no file of the copy",
                hex::encode(sequence)
            )
        })
        .collect()
}

/// `lines` as rows of `summary` under `label`, the label on the first:
/// `none` where there is none.
fn rows(summary: &mut Summary, label: &str, lines: &[String]) {
    if lines.is_empty() {
        summary.row([label, "none"]);
    }
    for (at, line) in lines.iter().enumerate() {
        summary.row([if at == 0 { label } else { "" }, line.as_str()]);
    }
}

/// Every pause the files of `judgements` with no seal show, each beside
/// its file's name: every such file held to the sealed spans of the whole
/// copy.
fn paused(judgements: &[(String, Judgement)]) -> Vec<(String, Pause)> {
    let spans = spans(judgements);
    judgements
        .iter()
        .flat_map(|(file, judgement)| match judgement {
            Ok(Verdict::Plain(proof)) => spans
                .paused(proof)
                .into_iter()
                .map(|pause| (file.clone(), pause))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// Every file of `judgements` with no seal beside a boot's sealed span that
/// holds no marker of its side ([`SealedSpans::unmarked`]), by its file's
/// name: every such file held to the sealed spans and markers of the whole
/// copy.
fn unmarked(judgements: &[(String, Judgement)]) -> Vec<(String, Unmarked)> {
    let spans = spans(judgements);
    judgements
        .iter()
        .flat_map(|(file, judgement)| match judgement {
            Ok(Verdict::Plain(proof)) => spans
                .unmarked(proof)
                .into_iter()
                .map(|unmarked| (file.clone(), unmarked))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// The sealed spans and markers of the files of `judgements` that were read.
fn spans(judgements: &[(String, Judgement)]) -> SealedSpans {
    SealedSpans::of(
        judgements
            .iter()
            .filter_map(|(_, judgement)| judgement.as_ref().ok()),
    )
}

/// What a verification comes to, a file's or the whole copy's: ordered
/// from the best to the worst, and the copy's that of its worst file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Conclusion {
    /// Proved: sealed to its end, empty, or the file journald still writes,
    /// proved to its last seal. A file with no seal comes to it by itself,
    /// and the copy to [`Self::Incomplete`] where it shows sealing paused,
    /// and to [`Self::Failed`] where it stands beside a boot's sealed span
    /// that holds no marker of its side.
    Proved,
    /// Every seal holds, and entries after the last one are proved neither
    /// way: [`INCOMPLETE`]. A copy, also where sealing paused.
    Incomplete,
    /// It could not be read, and nothing is said of it: 1, a verification
    /// that could not be made.
    Unread,
    /// It failed: [`FAILED`].
    Failed,
}

impl Conclusion {
    /// What `judgement` comes to.
    fn of(judgement: &Judgement) -> Self {
        match judgement {
            Ok(Verdict::Sealed(_) | Verdict::Empty | Verdict::Active(_) | Verdict::Plain(_)) => {
                Self::Proved
            }
            Ok(Verdict::Unsealed(_)) => Self::Incomplete,
            Ok(Verdict::Unverified(_)) => Self::Failed,
            Err(_) => Self::Unread,
        }
    }

    /// What the command exits with where the copy comes to this.
    fn exit(self) -> ExitCode {
        match self {
            Self::Proved => ExitCode::SUCCESS,
            Self::Incomplete => ExitCode::from(INCOMPLETE),
            Self::Unread => ExitCode::FAILURE,
            Self::Failed => ExitCode::from(FAILED),
        }
    }
}

/// `count` files, as a conclusion says them.
fn files(count: usize) -> String {
    if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    }
}

/// `count` pauses, as a conclusion says them.
fn times(count: usize) -> String {
    if count == 1 {
        "once".to_owned()
    } else {
        format!("{count} times")
    }
}

/// Why a copy failed, as the command says it last: `failed` files failed
/// their verification, and `beside` files with no seal stand beside a
/// boot's sealed span that holds no marker of their side.
fn failed(failed: usize, beside: usize) -> String {
    let said = [
        (failed > 0).then(|| {
            format!(
                "{} failed: changed, not sealed as journald seals a file, or no journal file at \
                 all",
                files(failed)
            )
        }),
        (beside > 0).then(|| {
            format!(
                "{} with no seal beside a boot's sealed span that holds no start, or no end, of \
                 the boot's sealing on its side, each named under \"No seal, unmarked edge\": \
                 the sealed files that held it are missing -- taken away and written again with \
                 no seal, or left out of the copy",
                files(beside)
            )
        }),
    ];
    format!(
        "{}. Treat each as changed until something outside the copy says otherwise; the command \
         exits with {FAILED}",
        said.into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; and ")
    )
}

/// What the copy of `judgements` comes to -- its worst file's, sealing
/// paused is incomplete, and no entry proved at all is too, since verifying
/// nothing is no pass -- and why, as the command says it last.
fn concluded(judgements: &[(String, Judgement)]) -> (Conclusion, String) {
    let counted = |conclusion: Conclusion| {
        judgements
            .iter()
            .filter(|(_, judgement)| Conclusion::of(judgement) == conclusion)
            .count()
    };
    let pauses = paused(judgements).len();
    let mut beside: Vec<String> = unmarked(judgements)
        .into_iter()
        .map(|(file, _)| file)
        .collect();
    beside.dedup();
    let worst = judgements
        .iter()
        .map(|(_, judgement)| Conclusion::of(judgement))
        .chain((pauses > 0).then_some(Conclusion::Incomplete))
        .chain((!beside.is_empty()).then_some(Conclusion::Failed))
        .max()
        .unwrap_or(Conclusion::Proved);
    let proved_any = judgements.iter().any(|(_, judgement)| {
        matches!(
            judgement,
            Ok(Verdict::Sealed(_)
                | Verdict::Active(Proof {
                    sealed: Some(_),
                    ..
                }))
        )
    });
    match worst {
        Conclusion::Failed => (worst, failed(counted(Conclusion::Failed), beside.len())),
        Conclusion::Unread => (
            worst,
            format!(
                "{} could not be read: nothing is proved where nothing was read. The command exits \
                 with 1",
                files(counted(Conclusion::Unread))
            ),
        ),
        Conclusion::Incomplete => {
            let unproved = match counted(Conclusion::Incomplete) {
                0 => None,
                1 => Some("1 file is".to_owned()),
                count => Some(format!("{count} files are")),
            }
            .map(|files| {
                format!(
                    "{files} not proved to the end: what their seals cover is proved, the \
                     entries after the last seal neither way"
                )
            });
            let pausing = (pauses > 0).then(|| {
                format!(
                    "sealing paused {}: a file with no seal holds entries of a boot inside the \
                     span its sealed files cover, or of a boot no sealed file holds, each named \
                     under \"No seal, sealing paused\" -- nothing proves them, and nothing in \
                     the copy tells journald restarted by an administrator, or a clock never \
                     trusted, from its key withdrawn, or its sealed files taken away, by an \
                     intruder",
                    times(pauses)
                )
            });
            (
                worst,
                format!(
                    "every seal holds, and {}. The command exits with {INCOMPLETE}",
                    [unproved, pausing]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join("; and ")
                ),
            )
        }
        Conclusion::Proved if !proved_any => (
            Conclusion::Incomplete,
            format!(
                "no entry of the journal was proved: each file holds none, or none its seals \
                 cover yet. `journalctl --rotate` on the machine puts them away; copy the \
                 journal again after it. The command exits with {INCOMPLETE}"
            ),
        ),
        Conclusion::Proved => (
            worst,
            "every sealed file is proved, to its end or, still written, to its last seal"
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::{Duration, SystemTime};

    use atomos_cli::arguments::{JournalVerifyArguments, Journals};
    use atomos_output::Output;
    use atomos_testkit::sealed::{
        ACTIVE, ARCHIVED, RESTARTED, UNSEALED, VERIFICATION_KEY, WIDE, final_seal_cut,
    };
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::sealing::{
        self, BootEntries, Entries, Mark, Marked, Marker, Proof, Unverified, Verdict,
        VerificationKey,
    };

    use super::{
        Asked, Conclusion, Copy, FAILED, INCOMPLETE, Judgement, MOST_OF_A_FILE, Machine, command,
        concluded, read_regular, spanned, summary, verified,
    };
    use crate::vault::Asking;

    /// A directory of the test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-cli-journal-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A project of two machines in `at`; the file of the one, `files`.
    fn project(at: &Path) -> PathBuf {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
             - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
             keeper\n    instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for (machine, address) in [("keeper", "10.9.0.2"), ("files", "10.9.0.20")] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!("networks:\n  - network: lab\n    address: {address}\n"),
            )
            .expect("a machine");
        }
        at.join("files.atomos.yaml")
    }

    /// An escrow of the sealed journals' key to `holder` in `journal`; its
    /// SHA-256.
    fn escrowed(journal: &Path, holder: &PrivateKey) -> String {
        let key = VerificationKey::read(VERIFICATION_KEY).expect("the key");
        let written =
            sealing::escrowed(&[holder.public().expect("public")], &key).expect("escrowed");
        std::fs::create_dir_all(journal).expect("a directory");
        std::fs::write(journal.join(sealing::ESCROW), &written).expect("written");
        sealing::digest(&written)
    }

    /// Files of a journal in `journal`, each holding what it says.
    fn journal_of(journal: &Path, files: &[(&str, &[u8])]) {
        for (name, holds) in files {
            std::fs::write(journal.join(name), holds).expect("a file");
        }
    }

    #[test]
    fn a_copy_is_the_journal_directory_or_the_one_machine_directory_in_it() {
        let at = directory();
        let journal = at.path().join("journal/0123abcd");
        std::fs::create_dir_all(&journal).expect("a directory");
        let refused = format!(
            "{:#}",
            Copy::found(&at.path().join("journal")).expect_err("none")
        );
        assert!(refused.contains("holds no escrow"), "{refused}");
        std::fs::write(journal.join(sealing::ESCROW), "escrow").expect("written");
        let refused = format!("{:#}", Copy::found(&journal).expect_err("no file"));
        assert!(
            refused.contains("holds the escrow and no file of a journal"),
            "{refused}"
        );
        journal_of(
            &journal,
            &[
                ("system@1.journal", b""),
                ("system.journal", b""),
                ("user-1000@2.journal~", b""),
                ("fss", b""),
                ("notes.txt", b""),
            ],
        );
        std::fs::create_dir(journal.join("old.journal")).expect("a directory of that name");
        std::os::unix::fs::symlink("/dev/zero", journal.join("system@3.journal")).expect("a link");
        let copy = Copy::found(&journal).expect("the directory itself");
        assert_eq!(
            copy,
            Copy {
                escrow: journal.join(sealing::ESCROW),
                files: [
                    "system.journal",
                    "system@1.journal",
                    "system@3.journal",
                    "user-1000@2.journal~",
                ]
                .into_iter()
                .map(|name| journal.join(name))
                .collect(),
            },
            "every file of the journal, in the order of their names, and nothing else"
        );
        assert_eq!(
            Copy::found(&at.path().join("journal")).expect("the one beneath"),
            copy
        );
        std::fs::create_dir_all(at.path().join("journal/4567efgh")).expect("a directory");
        std::fs::write(at.path().join("journal/4567efgh").join(sealing::ESCROW), "")
            .expect("written");
        let refused = format!(
            "{:#}",
            Copy::found(&at.path().join("journal")).expect_err("two")
        );
        assert!(refused.contains("the journals of 2 machines"), "{refused}");
        let refused = format!(
            "{:#}",
            Copy::found(&at.path().join("nowhere")).expect_err("none")
        );
        assert!(refused.contains("reading "), "{refused}");
    }

    #[test]
    fn a_file_of_the_copy_is_read_only_as_a_regular_file_of_a_journal_s_size() {
        let at = directory();
        let link = at.path().join("system@1.journal");
        std::os::unix::fs::symlink("/dev/zero", &link).expect("a link");
        let why = read_regular(&link, MOST_OF_A_FILE).expect_err("a link");
        assert!(why.contains("is a link or no regular file"), "{why}");
        // A directory, and a pipe nobody writes to: refused as what was
        // opened, the pipe without waiting for a writer.
        let directory = at.path().join("system@4.journal");
        std::fs::create_dir(&directory).expect("a directory");
        let pipe = at.path().join("system@5.journal");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &pipe,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::RUSR | atomos_syscall::fs::Mode::WUSR,
            0,
        )
        .expect("a pipe");
        for neither in [&directory, &pipe] {
            let why = read_regular(neither, MOST_OF_A_FILE).expect_err("no regular file");
            assert!(why.contains("is a link or no regular file"), "{why}");
        }
        // Larger than any file journald writes: refused before a byte is
        // read, a sparse file taking no memory to make.
        let large = at.path().join("system@2.journal");
        std::fs::File::create(&large)
            .and_then(|file| file.set_len(MOST_OF_A_FILE + 1))
            .expect("a sparse file");
        let why = read_regular(&large, MOST_OF_A_FILE).expect_err("too large");
        assert!(why.contains("more than the 4294967296 bytes"), "{why}");
        let small = at.path().join("system@3.journal");
        std::fs::write(&small, b"twelve bytes").expect("a file");
        assert_eq!(read_regular(&small, 12).expect("read"), b"twelve bytes");
        assert!(read_regular(&small, 11).is_err());
        assert!(read_regular(&at.path().join("none"), 12).is_err());
        // A file that grows after its length was read -- here one of the
        // kernel's, whose length says nothing of what it holds -- is held
        // to the bound by what is read, not by what was said.
        let why = read_regular(Path::new("/proc/self/status"), 16).expect_err("grown");
        assert!(why.contains("more than the 16 bytes"), "{why}");
    }

    #[test]
    fn each_file_is_verified_by_atomos_itself_and_the_worst_decides_the_exit() {
        let at = directory();
        let machine = Machine {
            name: "files".to_owned(),
        };
        let holder = PrivateKey::generate().expect("a key");
        let journal = at.path().join("copy");
        let recorded = escrowed(&journal, &holder);
        journal_of(
            &journal,
            &[
                ("system@1.journal", ARCHIVED),
                ("system.journal", ACTIVE),
                // Nobody changed it; journald sealed it wrong (systemd 257).
                ("user-1000@2.journal", RESTARTED),
                ("user-1000@3.journal~", b"no journal"),
                // Put away without its final seal: not proved to its end.
                ("system@4.journal", &final_seal_cut(ARCHIVED)),
            ],
        );
        let unread = journal.join("system@5.journal");
        std::fs::write(&unread, ARCHIVED).expect("a file");
        std::fs::set_permissions(&unread, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let asking = Asking::holding(holder);
        let run = || {
            verified(
                &Asked {
                    machine: &machine,
                    from: &journal,
                    recorded: &recorded,
                },
                &asking,
                &Output::new(false),
            )
        };
        // What each is said as, the binary's test asks (tests/journal.rs).
        // A file that failed, above all else.
        assert_eq!(run().expect("verified"), ExitCode::from(FAILED));
        let removed = |names: &[&str]| {
            for name in names {
                std::fs::remove_file(journal.join(name)).expect("removed");
            }
        };
        // Without the failed: the file that could not be read.
        removed(&["user-1000@2.journal", "user-1000@3.journal~"]);
        assert_eq!(run().expect("verified"), ExitCode::FAILURE);
        // Without it too: the file put away without its final seal.
        removed(&["system@5.journal"]);
        assert_eq!(run().expect("verified"), ExitCode::from(INCOMPLETE));
        // Every file proved: a pass.
        removed(&["system@4.journal"]);
        assert_eq!(run().expect("verified"), ExitCode::SUCCESS);
        // A file journald wrote with no seal, its entries 8 to 10 after the
        // 1 to 5 a sealed file of their sequence and boot holds -- which
        // holds no end of the boot's sealing: the sealed files that did are
        // missing, and the copy fails (decision 0255).
        journal_of(
            &journal,
            &[("system@6.journal", WIDE), ("system@7.journal", UNSEALED)],
        );
        assert_eq!(run().expect("verified"), ExitCode::from(FAILED));
        // The same entries numbered 2 to 4, inside that span: sealing
        // paused, and the copy is incomplete.
        journal_of(&journal, &[("system@7.journal", &renumbered(UNSEALED, 2))]);
        assert_eq!(run().expect("verified"), ExitCode::from(INCOMPLETE));
    }

    /// `bytes`, a file with no seal, its entries numbered again from
    /// `first`, its header's first and last number with them: no seal
    /// covers a number, so the file still verifies.
    fn renumbered(bytes: &[u8], first: u64) -> Vec<u8> {
        // The header's size, its tail object, its last and first entry's
        // number; an object's size; an entry's number. An entry is an
        // object of type 3.
        let (header_size, tail_object, tail_seqnum, head_seqnum) = (88, 136, 160, 168);
        let (size, seqnum) = (8, 16);
        let word = |at: usize| {
            usize::try_from(u64::from_le_bytes(
                bytes[at..at + 8].try_into().expect("eight bytes"),
            ))
            .expect("an offset")
        };
        let mut renumbered = bytes.to_vec();
        let mut next = first;
        let mut at = word(header_size);
        while at <= word(tail_object) {
            if bytes[at] == 3 {
                renumbered[at + seqnum..at + seqnum + 8].copy_from_slice(&next.to_le_bytes());
                next += 1;
            }
            at += (word(at + size) + 7) & !7;
        }
        renumbered[head_seqnum..head_seqnum + 8].copy_from_slice(&first.to_le_bytes());
        renumbered[tail_seqnum..tail_seqnum + 8].copy_from_slice(&(next - 1).to_le_bytes());
        renumbered
    }

    #[test]
    fn a_verification_that_cannot_begin_fails_and_one_that_proves_nothing_is_incomplete() {
        let at = directory();
        let machine = Machine {
            name: "files".to_owned(),
        };
        let holder = PrivateKey::generate().expect("a key");
        let journal = at.path().join("copy");
        let recorded = escrowed(&journal, &holder);
        journal_of(
            &journal,
            &[(
                "system.journal",
                &atomos_testkit::sealed::put_away_empty(ACTIVE),
            )],
        );
        let asking = Asking::holding(holder);
        let run = |recorded: &str| {
            verified(
                &Asked {
                    machine: &machine,
                    from: &journal,
                    recorded,
                },
                &asking,
                &Output::new(false),
            )
        };
        // Only a file holding no entry: nothing proved, which is no pass.
        assert_eq!(
            run(&recorded).expect("verified"),
            ExitCode::from(INCOMPLETE)
        );

        // An escrow that cannot be read: said, nothing verified.
        let escrow = journal.join(sealing::ESCROW);
        std::fs::set_permissions(&escrow, std::fs::Permissions::from_mode(0o000))
            .expect("unreadable");
        let refused = format!("{:#}", run(&recorded).expect_err("unread"));
        assert!(refused.contains("reading the escrow"), "{refused}");
        std::fs::set_permissions(&escrow, std::fs::Permissions::from_mode(0o644))
            .expect("readable");
        let text = std::fs::read(&escrow).expect("the escrow");
        std::fs::write(&escrow, [0xff, 0xfe]).expect("written");
        let refused = format!("{:#}", run(&recorded).expect_err("no text"));
        assert!(refused.contains("it is not text"), "{refused}");
        std::fs::write(&escrow, text).expect("written");
        std::fs::set_permissions(&escrow, std::fs::Permissions::from_mode(0o644))
            .expect("readable");

        // An escrow that is not the one the console said: refused before
        // anything is verified.
        let refused = format!("{:#}", run("SHA256:another").expect_err("replaced"));
        assert!(refused.contains("opening the escrow"), "{refused}");
    }

    #[test]
    fn a_journal_is_verified_of_one_machine_of_a_project() {
        let at = directory();
        let config = project(at.path());
        let journal = at.path().join("copy");
        let run = |config: &Path| {
            command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(config.to_owned()),
                    from: journal.clone(),
                    escrow_sha256: "SHA256:x".to_owned(),
                }),
                true,
                &Output::new(false),
            )
        };
        let refused = format!(
            "{:#}",
            run(&at.path().join("atomos.project.yaml")).expect_err("two machines")
        );
        assert!(
            refused.contains("this names 2: name the machine"),
            "{refused}"
        );
        let image = at.path().join("gw.img");
        std::fs::write(&image, [0; 1024]).expect("an image");
        let refused = format!("{:#}", run(&image).expect_err("an image"));
        assert!(refused.contains("a machine's of a project"), "{refused}");
        // The machine named, and no copy where it is said to be.
        let refused = format!("{:#}", run(&config).expect_err("no copy"));
        assert!(refused.contains("reading "), "{refused}");
        assert_eq!(Machine::of(Some(&config)).expect("a machine").name, "files");
    }

    #[test]
    fn a_name_from_the_copy_is_shown_with_its_control_characters_escaped() {
        assert_eq!(
            super::named(Path::new("/copy/system@\u{1b}[2J\r1.journal")),
            "system@\\u{1b}[2J\\r1.journal"
        );
        assert_eq!(
            super::named(Path::new("/copy/system.journal")),
            "system.journal"
        );
        assert_eq!(super::escaped("a\tb\u{7f}"), "a\\tb\\u{7f}");
    }

    /// `count` entries, numbered from `first`, a second apart from
    /// 2025-12-15T18:41:47Z.
    fn entries(first: u64, count: u64) -> Entries {
        let mark = |seqnum: u64| Mark {
            seqnum,
            realtime: SystemTime::UNIX_EPOCH + Duration::from_secs(1_765_824_107 + seqnum - 1),
        };
        Entries {
            first: mark(first),
            last: mark(first + count - 1),
            count,
        }
    }

    /// A proof of sequence 1, its sealed and unsealed entries as given --
    /// each its first number and how many -- all of them of boot 7.
    fn proof(sealed: Option<(u64, u64)>, unsealed: Option<(u64, u64)>) -> Proof {
        let sealed = sealed.map(|(first, count)| entries(first, count));
        let unsealed = unsealed.map(|(first, count)| entries(first, count));
        let boots = match (sealed, unsealed) {
            (Some(sealed), Some(unsealed)) => vec![Entries {
                last: unsealed.last,
                count: sealed.count + unsealed.count,
                ..sealed
            }],
            (only, None) | (None, only) => only.into_iter().collect(),
        };
        Proof {
            sequence: [1; 16],
            sealed,
            unsealed,
            last_seal: None,
            boots: boots
                .into_iter()
                .map(|entries| BootEntries {
                    boot: [7; 16],
                    entries,
                })
                .collect(),
            marked: Vec::new(),
        }
    }

    /// `proof` with the presenting unit's `markers` sealed in it: each a
    /// boot, its entry's number and what it marks.
    fn marking(proof: Proof, markers: &[(u8, u64, Marker)]) -> Proof {
        Proof {
            marked: markers
                .iter()
                .map(|&(boot, seqnum, marker)| Marked {
                    boot: [boot; 16],
                    seqnum,
                    marker,
                })
                .collect(),
            ..proof
        }
    }

    /// A file of sequence 1 with no seal, its entries `boots`: each a boot,
    /// its first number and how many.
    fn plain(boots: &[(u8, u64, u64)]) -> Verdict {
        Verdict::Plain(held(boots))
    }

    /// What a file of sequence 1 holds, its entries `boots`: each a boot, its
    /// first number and how many.
    fn held(boots: &[(u8, u64, u64)]) -> Proof {
        let all = boots
            .first()
            .zip(boots.last())
            .map(|((_, first, _), (_, start, count))| Entries {
                count: boots.iter().map(|(_, _, count)| count).sum(),
                ..entries(*first, start + count - first)
            });
        Proof {
            sequence: [1; 16],
            sealed: None,
            unsealed: all,
            last_seal: None,
            boots: boots
                .iter()
                .map(|(boot, first, count)| BootEntries {
                    boot: [*boot; 16],
                    entries: entries(*first, *count),
                })
                .collect(),
            marked: Vec::new(),
        }
    }

    #[test]
    fn a_copy_comes_to_its_worst_file_and_exits_with_that_conclusion_s_code() {
        let file = |judgement: Judgement| ("a".to_owned(), judgement);
        let failed = file(Ok(Verdict::Unverified(Unverified::Discontinuous {
            file: "a".to_owned(),
        })));
        let sealed = file(Ok(Verdict::Sealed(proof(Some((1, 2)), None))));
        let active = file(Ok(Verdict::Active(proof(Some((3, 1)), Some((4, 1))))));
        let fresh = file(Ok(Verdict::Active(proof(None, Some((4, 1))))));
        let unsealed = file(Ok(Verdict::Unsealed(proof(Some((3, 1)), Some((4, 1))))));
        let empty = file(Ok(Verdict::Empty));
        let unread = file(Err("unreadable".to_owned()));
        let conclusion = |judgements: &[(String, Judgement)]| concluded(judgements).0;
        assert_eq!(
            concluded(&[sealed.clone(), active.clone(), empty.clone()]),
            (
                Conclusion::Proved,
                "every sealed file is proved, to its end or, still written, to its last seal"
                    .to_owned()
            )
        );
        // The file still written proves its sealed entries alone.
        assert_eq!(conclusion(&[active, empty.clone()]), Conclusion::Proved);
        // Entries after the last seal of a file put away: proved neither
        // way, never a pass and never a failure.
        assert_eq!(
            concluded(&[sealed.clone(), unsealed.clone(), unsealed.clone()]),
            (
                Conclusion::Incomplete,
                "every seal holds, and 2 files are not proved to the end: what their seals cover \
                 is proved, the entries after the last seal neither way. The command exits with 3"
                    .to_owned()
            )
        );
        assert!(
            concluded(std::slice::from_ref(&unsealed))
                .1
                .contains("and 1 file is not proved to the end")
        );
        // A file that could not be read stands above one not proved.
        assert_eq!(
            concluded(&[unsealed.clone(), unread.clone()]),
            (
                Conclusion::Unread,
                "1 file could not be read: nothing is proved where nothing was read. The command \
                 exits with 1"
                    .to_owned()
            )
        );
        // A file that failed stands above everything.
        let (worst, why) = concluded(&[sealed, unread, unsealed, failed.clone(), failed]);
        assert_eq!(worst, Conclusion::Failed);
        assert!(
            why.starts_with("2 files failed: changed, not sealed as journald seals a file")
                && why.ends_with("the command exits with 4"),
            "{why}"
        );
        // Nothing proved at all, and nothing failed: no pass.
        for nothing in [&[fresh, empty][..], &[]] {
            let (worst, why) = concluded(nothing);
            assert_eq!(worst, Conclusion::Incomplete);
            assert!(
                why.starts_with("no entry of the journal was proved")
                    && why.ends_with("The command exits with 3"),
                "{why}"
            );
        }
        // Each conclusion's code, ordered from the best to the worst.
        assert_eq!(
            [
                Conclusion::Proved,
                Conclusion::Incomplete,
                Conclusion::Unread,
                Conclusion::Failed
            ]
            .map(Conclusion::exit),
            [
                ExitCode::SUCCESS,
                ExitCode::from(3),
                ExitCode::FAILURE,
                ExitCode::from(4)
            ]
        );
        assert!(Conclusion::Proved < Conclusion::Incomplete);
        assert!(Conclusion::Incomplete < Conclusion::Unread);
        assert!(Conclusion::Unread < Conclusion::Failed);
    }

    #[test]
    fn a_file_with_no_seal_lowers_the_copy_only_where_sealing_paused() {
        let file = |judgement: Judgement| ("a".to_owned(), judgement);
        let failed = file(Ok(Verdict::Unverified(Unverified::Discontinuous {
            file: "a".to_owned(),
        })));
        let sealed = file(Ok(Verdict::Sealed(marking(
            proof(Some((1, 2)), None),
            &[(7, 1, Marker::Presented), (7, 2, Marker::Withdrawn)],
        ))));
        let unsealed = file(Ok(Verdict::Unsealed(proof(Some((3, 1)), Some((4, 1))))));
        // A file with no seal at its boot's edge -- entries 3 and 4, after
        // the sealed 1 and 2, which hold the end of the boot's sealing --
        // proves nothing and lowers nothing.
        let edge = file(Ok(plain(&[(7, 3, 2)])));
        assert_eq!(
            concluded(&[sealed.clone(), edge.clone()]),
            (
                Conclusion::Proved,
                "every sealed file is proved, to its end or, still written, to its last seal"
                    .to_owned()
            )
        );
        // One that holds the sealed 2 again: sealing paused, incomplete --
        // beside a file not proved to its end, both said.
        let paused = file(Ok(plain(&[(7, 2, 1)])));
        assert_eq!(
            concluded(&[sealed.clone(), paused.clone(), edge.clone()]),
            (
                Conclusion::Incomplete,
                "every seal holds, and sealing paused once: a file with no seal holds entries of a \
                 boot inside the span its sealed files cover, or of a boot no sealed file holds, \
                 each named under \"No seal, sealing paused\" -- nothing proves them, and \
                 nothing in the copy tells journald restarted by an administrator, or a clock \
                 never trusted, from its key withdrawn, or its sealed files taken away, by an \
                 intruder. The command exits with 3"
                    .to_owned()
            )
        );
        let (worst, why) = concluded(&[sealed.clone(), unsealed, paused.clone(), paused.clone()]);
        assert_eq!(worst, Conclusion::Incomplete);
        assert!(
            why.starts_with(
                "every seal holds, and 1 file is not proved to the end: what their seals cover is \
                 proved, the entries after the last seal neither way; and sealing paused 2 times: \
                 a file with no seal"
            ),
            "{why}"
        );
        // A failure stands above a pause; and a file with no seal alone
        // holds a boot no sealed file does: a pause, never a proof.
        assert_eq!(
            concluded(&[sealed, paused, failed.clone()]).0,
            Conclusion::Failed
        );
        let (worst, why) = concluded(std::slice::from_ref(&edge));
        assert_eq!(worst, Conclusion::Incomplete);
        assert!(
            why.starts_with("every seal holds, and sealing paused once"),
            "{why}"
        );
        // Beside a span that holds no end of its boot's sealing: the sealed
        // files after it are missing -- a failure, said beside any other.
        let unmarked = file(Ok(Verdict::Sealed(proof(Some((1, 2)), None))));
        assert_eq!(
            concluded(&[unmarked.clone(), edge.clone()]),
            (
                Conclusion::Failed,
                "1 file with no seal beside a boot's sealed span that holds no start, or no end, \
                 of the boot's sealing on its side, each named under \"No seal, unmarked edge\": \
                 the sealed files that held it are missing -- taken away and written again with \
                 no seal, or left out of the copy. Treat each as changed until something outside \
                 the copy says otherwise; the command exits with 4"
                    .to_owned()
            )
        );
        let (_, why) = concluded(&[unmarked, edge, failed]);
        assert!(
            why.starts_with(
                "1 file failed: changed, not sealed as journald seals a file, or no journal file \
                 at all; and 1 file with no seal beside"
            ),
            "{why}"
        );
    }

    #[test]
    fn a_run_of_entries_is_said_by_its_numbers_and_times_one_entry_singular() {
        assert_eq!(
            spanned(&entries(1, 3)),
            "3 entries, numbers 1 to 3, from 2025-12-15T18:41:47Z to 2025-12-15T18:41:49Z"
        );
        assert_eq!(
            spanned(&entries(7, 1)),
            "1 entry, numbers 7 to 7, from 2025-12-15T18:41:53Z to 2025-12-15T18:41:53Z"
        );
    }

    #[test]
    fn the_summary_tells_each_outcome_apart_and_names_each_gap() {
        let unverified = |which: Unverified| Ok(Verdict::Unverified(which));
        let judgements = [
            (
                "system@1.journal".to_owned(),
                Ok(Verdict::Sealed(marking(
                    proof(Some((1, 3)), None),
                    &[(7, 1, Marker::Presented), (7, 3, Marker::Withdrawn)],
                ))),
            ),
            ("system@2.journal".to_owned(), Ok(Verdict::Empty)),
            (
                "system.journal".to_owned(),
                Ok(Verdict::Active(proof(Some((10, 2)), Some((12, 1))))),
            ),
            (
                "user-1000.journal".to_owned(),
                Ok(Verdict::Active(proof(None, None))),
            ),
            (
                "system@3.journal".to_owned(),
                Ok(Verdict::Unsealed(proof(Some((4, 2)), Some((6, 1))))),
            ),
            // Its boot's shutdown after the sealed 1 to 12, and one inside
            // that span.
            ("system@4.journal".to_owned(), Ok(plain(&[(7, 13, 2)]))),
            ("system@9.journal".to_owned(), Ok(plain(&[(7, 8, 1)]))),
            (
                "system@5.journal".to_owned(),
                unverified(Unverified::Discontinuous {
                    file: "system@5.journal".to_owned(),
                }),
            ),
            (
                "system@6.journal".to_owned(),
                unverified(Unverified::Failed {
                    file: "system@6.journal".to_owned(),
                    said: "Tag failed verification".to_owned(),
                }),
            ),
            (
                "system@7.journal~".to_owned(),
                unverified(Unverified::Unread {
                    file: "system@7.journal~".to_owned(),
                    said: "shorter than a header".to_owned(),
                }),
            ),
            ("system@8.journal".to_owned(), Err("unreadable".to_owned())),
        ];
        let verifier = "atomos's own, as systemd 257's journalctl --verify checks a file, no \
                        journalctl run";
        let mut expected = atomos_output::Summary::new("Journal of files");
        expected
            .row(["Escrow", "SHA256:x, as the console said it"])
            .row(["Verifier", verifier])
            .row(["Sealed", "1"])
            .row(["Empty", "1"])
            .row([
                "Still written",
                "system.journal, sealed: 2 entries, numbers 10 to 11, from 2025-12-15T18:41:56Z \
                 to 2025-12-15T18:41:57Z; after its last seal: 1 entry, numbers 12 to 12, from \
                 2025-12-15T18:41:58Z to 2025-12-15T18:41:58Z",
            ])
            .row([
                "",
                "user-1000.journal, no entry sealed yet; nothing after its last seal",
            ])
            .row(["Not proved to its end", "1"])
            .row([
                "No seal, at a boot's edge",
                "system@4.journal, written before its boot's clock was trusted or after its key \
                 was withdrawn: 2 entries, numbers 13 to 14, from 2025-12-15T18:41:59Z to \
                 2025-12-15T18:42:00Z of boot 07070707070707070707070707070707",
            ])
            .row([
                "No seal, sealing paused",
                "system@9.journal: 1 entry, numbers 8 to 8, from 2025-12-15T18:41:54Z to \
                 2025-12-15T18:41:54Z of boot 07070707070707070707070707070707, inside the span \
                 its sealed files cover, numbers 1 to 12",
            ])
            .row(["No seal, unmarked edge", "none"])
            .row(["Not sealed continuously", "1"])
            .row(["Failed its verification", "1"])
            .row(["No journal file", "1"])
            .row(["Could not be read", "1"])
            .row([
                "Gaps",
                "numbers 7 to 7 of sequence 01010101010101010101010101010101, in no file of the \
                 copy",
            ])
            .row([
                "",
                "numbers 9 to 9 of sequence 01010101010101010101010101010101, in no file of the \
                 copy",
            ]);
        assert_eq!(summary("files", "SHA256:x", &judgements), expected);
    }

    #[test]
    fn a_summary_with_nothing_of_a_kind_says_none() {
        let verifier = "atomos's own, as systemd 257's journalctl --verify checks a file, no \
                        journalctl run";
        let judgements = [(
            "system@1.journal".to_owned(),
            Ok(Verdict::Sealed(proof(Some((1, 3)), None))),
        )];
        // None still written, no gap: said so.
        let mut expected = atomos_output::Summary::new("Journal of files");
        expected
            .row(["Escrow", "SHA256:x, as the console said it"])
            .row(["Verifier", verifier])
            .row(["Sealed", "1"])
            .row(["Empty", "0"])
            .row(["Still written", "none"])
            .row(["Not proved to its end", "0"])
            .row(["No seal, at a boot's edge", "none"])
            .row(["No seal, sealing paused", "none"])
            .row(["No seal, unmarked edge", "none"])
            .row(["Not sealed continuously", "0"])
            .row(["Failed its verification", "0"])
            .row(["No journal file", "0"])
            .row(["Could not be read", "0"])
            .row(["Gaps", "none"]);
        assert_eq!(summary("files", "SHA256:x", &judgements), expected);
    }

    #[test]
    fn a_file_with_no_seal_is_listed_with_its_boots_once_whether_at_an_edge_or_paused() {
        let judgements = [
            (
                "system@1.journal".to_owned(),
                Ok(Verdict::Sealed(marking(
                    proof(Some((5, 3)), None),
                    &[(7, 5, Marker::Presented), (7, 7, Marker::Withdrawn)],
                ))),
            ),
            // The next boot, sealed at 11 and 12, its start and its end.
            (
                "system@7.journal".to_owned(),
                Ok(Verdict::Sealed(marking(
                    held(&[(8, 11, 2)]),
                    &[(8, 11, Marker::Presented), (8, 12, Marker::Withdrawn)],
                ))),
            ),
            // A boot sealed at 20 and 21 with no start said, and a file
            // with no seal before it.
            (
                "system@8.journal".to_owned(),
                Ok(Verdict::Sealed(held(&[(11, 20, 2)]))),
            ),
            ("system@9.journal".to_owned(), Ok(plain(&[(11, 18, 1)]))),
            // The next boot's start beside its boot's shutdown; no entry;
            // a file of an edge and a pause, listed with its pause; and a
            // boot no sealed file holds, in two files with no seal.
            (
                "system@2.journal".to_owned(),
                Ok(plain(&[(7, 8, 2), (8, 10, 1)])),
            ),
            ("system@3.journal".to_owned(), Ok(plain(&[]))),
            (
                "system@4.journal".to_owned(),
                Ok(plain(&[(7, 6, 1), (8, 13, 1)])),
            ),
            ("system@5.journal".to_owned(), Ok(plain(&[(10, 14, 1)]))),
            ("system@6.journal".to_owned(), Ok(plain(&[(10, 16, 1)]))),
        ];
        let mut said = atomos_output::Summary::new("Journal of files");
        super::without_seal(&mut said, &judgements);
        let mut expected = atomos_output::Summary::new("Journal of files");
        expected
            .row([
                "No seal, at a boot's edge",
                "system@2.journal, written before its boot's clock was trusted or after its key \
                 was withdrawn: 2 entries, numbers 8 to 9, from 2025-12-15T18:41:54Z to \
                 2025-12-15T18:41:55Z of boot 07070707070707070707070707070707; 1 entry, numbers \
                 10 to 10, from 2025-12-15T18:41:56Z to 2025-12-15T18:41:56Z of boot \
                 08080808080808080808080808080808",
            ])
            .row([
                "",
                "system@3.journal, written before its boot's clock was trusted or after its key \
                 was withdrawn: no entry",
            ])
            .row([
                "No seal, sealing paused",
                "system@4.journal: 1 entry, numbers 6 to 6, from 2025-12-15T18:41:52Z to \
                 2025-12-15T18:41:52Z of boot 07070707070707070707070707070707, inside the span \
                 its sealed files cover, numbers 5 to 7",
            ])
            .row([
                "",
                "system@5.journal: 1 entry, numbers 14 to 14, from 2025-12-15T18:42:00Z to \
                 2025-12-15T18:42:00Z of boot 0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a, which no sealed \
                 file of the copy holds",
            ])
            .row([
                "",
                "system@6.journal: 1 entry, numbers 16 to 16, from 2025-12-15T18:42:02Z to \
                 2025-12-15T18:42:02Z of boot 0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a, which no sealed \
                 file of the copy holds",
            ])
            .row([
                "No seal, unmarked edge",
                "system@9.journal: 1 entry, numbers 18 to 18, from 2025-12-15T18:42:04Z to \
                 2025-12-15T18:42:04Z of boot 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b, before the span \
                 its sealed files cover, numbers 20 to 21, which holds no start of the boot's \
                 sealing",
            ]);
        assert_eq!(said, expected);
    }
}
