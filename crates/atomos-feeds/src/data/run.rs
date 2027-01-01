// SPDX-License-Identifier: Apache-2.0

//! One run for one program's data: `atomos-feeds data <program>`, which
//! the program's timer is to start hourly, each machine at a moment of its
//! own within the hour -- the unit and its timer are the program's
//! module's (05-webmodule), which does not exist yet.
//!
//! The run asks each list the catalogue takes for the machine
//! ([`catalogue::taken`]) once it is due -- its interval after it was last
//! fetched or confirmed, which the list's `Expires` says and is never under
//! an hour ([`expires::interval`]) -- whether it changed, by a conditional
//! GET ([`fetch::answered`]): of the project's router where the run is
//! given one (`--from <address>`), and of the list's publisher where it is
//! not. Behind a router, the client reaches the router alone: the
//! publishers' hosts are none it may ask
//! (`atomos_http_agent::policy::ROUTED_DATA`).
//!
//! A list that arrives is held to the checks of [`step::checked`]; one
//! that fails keeps its last good version, and the version refused is
//! remembered (`<word>.refused`), so that the next fetch asks whether it is
//! still the one refused and is answered `304` rather than sent it again.
//! Where any list changed, the program's set is staged anew: every list's
//! last good text with what is known of it, and -- on a machine -- what
//! each kind's steps compile them to, each step's gate judging it against
//! the set read now. A red step refuses its kind alone (`after_red`),
//! and says its word and why. A set
//! that passes takes the place of the one before in one step
//! ([`set::Staged::swapped`]).
//!
//! A router runs `--serving`: it keeps every list the catalogue takes, of
//! every language, as published, for its machines, and compiles nothing --
//! no list is changed on its way to the machine that reads it.
//!
//! Until a list is fetched once, the image's baseline is its last good
//! version, where the image carries one ([`Context::baseline`]).
//!
//! What it says goes to the journal: each list's state at `info`; a list
//! that could not be fetched or was refused at `warning`, and at `error`
//! once it is late ([`late`]) or nothing is kept of it. A list that could
//! not be fetched is the world's state, not the machine's fault: the run
//! still exits 0. It exits 2 where it was asked for anything but a program
//! it knows, with its words, or the set could not be written.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use atomos_cryptography::tls::revocation::Checked;
use atomos_journal::Priority;
use atomos_syscall_process::bounded;

use crate::data::catalogue::{self, Kind, Program, Row};
use crate::data::expires;
use crate::data::set::{self, Staged};
use crate::data::signed::{self, Signed};
use crate::data::step::{self, Compiled, List};
use crate::fetch::{self, Answer};
use crate::kept::{self, Kept};
use crate::program::say;

/// Where each program's data is kept: a directory a program, holding its
/// set ([`set::SET`]).
pub const DIRECTORY: &str = "/var/lib/atomos-feeds/data";

/// Where the image carries each program's baseline: a directory a
/// program, holding a set as [`set`] writes one, the lists as published.
pub const BASELINE: &str = "/usr/share/atomos/feeds/data";

/// A day, in seconds.
const DAY: u64 = 24 * 3600;

/// Where a run asks its lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Each list's publisher, at its source.
    Publishers,
    /// The project's router, at this address: each list at
    /// `<address><word>.txt`.
    Router(String),
}

/// What a run is given beside its arguments: on a machine, its places, its
/// clients, each kind's steps and the moment; in a test, what the test
/// stands in for.
pub struct Context {
    /// Where each program's data is kept.
    pub directory: PathBuf,
    /// Where the image carries each program's baseline.
    pub baseline: PathBuf,
    /// The client a run asks `origin` with.
    pub client: Box<dyn Fn(&Origin) -> atomos_https::Client>,
    /// Where a list is fetched from its publisher: its source.
    pub source: Box<dyn Fn(&Row) -> String>,
    /// The rows a run asks: [`catalogue::taken`].
    pub rows: catalogue::Taking,
    /// Each kind's steps.
    pub steps: step::Register,
    /// What the signed collections are judged by and written to
    /// ([`Kind::Changeset`]).
    pub signed: Signed,
    /// Now, in seconds since 1970.
    pub now: u64,
}

impl std::fmt::Debug for Context {
    /// The places and the moment, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Context")
            .field("directory", &self.directory)
            .field("baseline", &self.baseline)
            .field("signed", &self.signed)
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// The context on a machine: its places, the clients of the two
    /// policies, each server's chain judged as `checked` says -- the
    /// machine's revocation source, made once in the program's `main` --,
    /// the steps registered, and now.
    #[must_use]
    pub fn of_the_machine(now: u64, checked: Checked) -> Self {
        Self {
            directory: PathBuf::from(DIRECTORY),
            baseline: PathBuf::from(BASELINE),
            client: Box::new(move |origin| match origin {
                Origin::Publishers => atomos_https::Client::new(
                    atomos_http_agent::policy::PROGRAM_DATA,
                    checked.clone(),
                ),
                Origin::Router(address) => atomos_https::Client::new(
                    atomos_http_agent::policy::ROUTED_DATA,
                    checked.clone(),
                )
                .reaching(address),
            }),
            source: Box::new(|row| row.source.to_owned()),
            rows: catalogue::taken,
            steps: step::of,
            signed: Signed::of_the_machine(),
            now,
        }
    }
}

/// What a run was asked: its program, the languages its people read, where
/// it asks, and whether it serves its machines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// The program.
    pub program: Program,
    /// The languages its people read, as ISO 639 codes: a regional list is
    /// taken for these alone.
    pub languages: Vec<String>,
    /// Where it asks.
    pub origin: Origin,
    /// Whether it is a router's: every list of every language kept as
    /// published, and nothing compiled.
    pub serving: bool,
}

atomos_error::error! {
    /// Why a run's words are none it takes.
    #[error(
        "asked {words:?}: `atomos-feeds data` is started as `data <program>`, then `--language <code>` \
         for each language its people read, `--from <address>` of the project's router -- HTTPS, \
         ending in `/` -- and `--serving` on a router, by its unit: {why}"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unasked {
        /// The words.
        pub words: Vec<String>,
        /// What is wrong with them.
        pub why: String,
    }
}

/// What `words`, those after `data`, ask.
///
/// # Errors
///
/// [`Unasked`] where they name no program, a language that is no ISO 639
/// code, a router's address that is no HTTPS address ending in `/`, a
/// router beside `--serving`, or anything else.
pub fn invoked(words: &[OsString]) -> Result<Invocation, Unasked> {
    let texts: Vec<String> = words
        .iter()
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    let refused = |why: &str| Unasked {
        words: texts.clone(),
        why: why.to_owned(),
    };
    let mut rest = texts.iter();
    let program = rest
        .next()
        .ok_or_else(|| refused("no program"))?
        .parse::<Program>()
        .map_err(|error| refused(&atomos_error::said(&error)))?;
    let mut asked = Invocation {
        program,
        languages: Vec::new(),
        origin: Origin::Publishers,
        serving: false,
    };
    while let Some(word) = rest.next() {
        match word.as_str() {
            "--language" => {
                let code = rest
                    .next()
                    .filter(|code| {
                        (2..=3).contains(&code.len())
                            && code.bytes().all(|byte| byte.is_ascii_lowercase())
                    })
                    .ok_or_else(|| refused("a language is an ISO 639 code: `de`, `fr`"))?;
                asked.languages.push(code.clone());
            }
            "--from" => {
                let address = rest
                    .next()
                    .filter(|address| {
                        address.len() > "https://".len()
                            && address.starts_with("https://")
                            && address.ends_with('/')
                            && address
                                .bytes()
                                .all(|byte| byte.is_ascii_graphic() && !b"@?#".contains(&byte))
                    })
                    .ok_or_else(|| {
                        refused(
                            "the router's address is HTTPS, ending in `/`, with no user, query \
                             or fragment",
                        )
                    })?;
                asked.origin = Origin::Router(address.clone());
            }
            "--serving" => asked.serving = true,
            _ => return Err(refused("an unknown word")),
        }
    }
    if asked.serving && asked.origin != Origin::Publishers {
        return Err(refused(
            "a router that serves fetches from the publishers, never from another router",
        ));
    }
    Ok(asked)
}

/// The run with `words`, those after `data`, in `context`, saying what it
/// does to `journal`: its exit status.
pub fn run(words: &[OsString], context: &Context, journal: &mut dyn atomos_journal::Journal) -> u8 {
    let asked = match invoked(words) {
        Ok(asked) => asked,
        Err(error) => {
            say(journal, Priority::Error, error);
            return 2;
        }
    };
    let program = asked.program;
    let directory = context.directory.join(program.word());
    if let Err(error) = std::fs::create_dir_all(&directory) {
        say(
            journal,
            Priority::Error,
            format_args!(
                "{program}: its directory {}: {}",
                directory.display(),
                atomos_error::said(&error)
            ),
        );
        return 2;
    }
    let rows = (context.rows)(
        program,
        (!asked.serving).then_some(asked.languages.as_slice()),
    );
    // A program's signed collections vouch for themselves by their
    // signatures, not by their form: they are taken by their own kind's
    // run, through this one's origin, directory and set.
    if rows.iter().any(|row| row.kind == Kind::Changeset) {
        return signed::run((program, &directory), &asked, &rows, context, journal);
    }
    let set = set::of(&directory);
    let baseline = context.baseline.join(program.word());
    let mut lists: Vec<Held> = Vec::new();
    let mut changed: Vec<&'static Row> = Vec::new();
    let client = (context.client)(&asked.origin);
    for row in rows {
        let held = held(row, &set, &baseline);
        let (held, fresh) = asked_of(
            row,
            held,
            (&asked.origin, &client),
            &directory,
            context,
            journal,
        );
        if fresh {
            changed.push(row);
        }
        lists.push(held);
    }
    settled(
        program,
        &directory,
        lists,
        changed,
        (!asked.serving).then_some(context.steps),
        journal,
    )
}

/// What follows the lists asked: where a list `changed`, or `lists` hold
/// one the set read does not -- no set is read yet, or it was read of the
/// image's baseline -- each kind compiled by `steps` (none for a router's)
/// and gated, and a set staged in `directory` and swapped; else the
/// confirmations written into the set read: the run's exit status.
///
/// A step that is red refuses its kind alone ([`after_red`]); the other
/// kind's new lists are taken.
fn settled(
    program: Program,
    directory: &Path,
    mut lists: Vec<Held>,
    mut changed: Vec<&'static Row>,
    steps: Option<step::Register>,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let set = set::of(directory);
    // What a confirmation made known is written into the set read, in
    // place, for a list it holds: a set staged below holds it too.
    for held in lists.iter().filter(|held| held.in_set) {
        if let Some(known) = held.confirmed.as_ref()
            && let Err(error) = kept::replaced(
                &set::kept_file(&set, held.row.word),
                known.to_string().as_bytes(),
            )
        {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{program}: {}: {}",
                    held.row.word,
                    atomos_error::said(&error)
                ),
            );
            return 2;
        }
    }
    if !needed(&lists, &changed, &[]) {
        return 0;
    }
    let before = set.exists().then_some(set.as_path());
    let (compiled, carried) = match steps {
        Some(steps) => {
            let at = (program, directory);
            compiled_all(at, (steps, before), &mut lists, &mut changed, journal)
        }
        None => (Vec::new(), Vec::new()),
    };
    if !needed(&lists, &changed, &carried) {
        return 0;
    }
    match staged(directory, &lists, &compiled, &carried, before) {
        Ok(()) => {
            say(
                journal,
                Priority::Info,
                format_args!(
                    "{program}: a new set of {} lists read, {} of them changed",
                    lists.iter().filter(|held| held.text.is_some()).count(),
                    changed.len()
                ),
            );
            for row in changed {
                if let Err(error) = forgotten(directory, row) {
                    say(
                        journal,
                        Priority::Warning,
                        format_args!("{program}: {}: {}", row.word, atomos_error::said(&error)),
                    );
                }
            }
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format_args!(
                    "{program}: its set could not be written: {}",
                    atomos_error::said(&error)
                ),
            );
            2
        }
    }
}

/// What `steps` compile each kind's lists of `lists` to, gated against the
/// set read `before`, and the kinds whose files are carried from it where a
/// step of theirs was red ([`after_red`]).
fn compiled_all(
    (program, directory): (Program, &Path),
    (steps, before): (step::Register, Option<&Path>),
    lists: &mut [Held],
    changed: &mut Vec<&'static Row>,
    journal: &mut dyn atomos_journal::Journal,
) -> (Vec<Compiled>, Vec<catalogue::Kind>) {
    let mut compiled = Vec::new();
    let mut carried = Vec::new();
    for kind in KINDS {
        match compiled_kind(kind, lists, steps, before) {
            Ok(files) => compiled.extend(files),
            Err(red) => {
                let red = RedKind {
                    kind,
                    red,
                    steps,
                    before,
                };
                match after_red(program, &red, lists, changed, directory, journal) {
                    Some(files) => compiled.extend(files),
                    None => carried.push(kind),
                }
            }
        }
    }
    (compiled, carried)
}

/// The kinds, in the order their steps run.
const KINDS: [catalogue::Kind; 2] = [catalogue::Kind::Filter, catalogue::Kind::DangerousSites];

/// Whether a set is to be staged: a list `changed`, or one of `lists` the
/// set read does not hold, of a kind not `carried` whole from it.
fn needed(lists: &[Held], changed: &[&'static Row], carried: &[catalogue::Kind]) -> bool {
    !changed.is_empty()
        || lists
            .iter()
            .any(|held| held.text.is_some() && !held.in_set && !carried.contains(&held.row.kind))
}

/// What `steps` compile `kind`'s lists of `lists` to, each step's files
/// gated against the set read `before`: the step that was red, where one
/// was. A step's files are named for its kind ([`catalogue::Kind::word`]),
/// so that a kind's files can be carried from one set to the next.
fn compiled_kind(
    kind: catalogue::Kind,
    lists: &[Held],
    steps: step::Register,
    before: Option<&Path>,
) -> Result<Vec<Compiled>, step::Red> {
    let of_kind: Vec<List<'_>> = lists
        .iter()
        .filter(|held| held.row.kind == kind)
        .filter_map(|held| {
            held.text.as_deref().map(|text| List {
                row: held.row,
                text,
            })
        })
        .collect();
    let prefix = format!("{}.", kind.word());
    let mut files = Vec::new();
    for step in steps(kind) {
        let red = |failure| step::Red {
            step: step.word(),
            failure,
        };
        let compiled = step.compiled(&of_kind).map_err(red)?;
        if let Some(stray) = compiled.iter().find(|file| !file.name.starts_with(&prefix)) {
            return Err(red(step::Failure::Uncompiled {
                why: format!(
                    "it compiled {:?}, a name outside its kind's, which begin {prefix:?}",
                    stray.name
                ),
            }));
        }
        step.gated(&compiled, before).map_err(red)?;
        files.extend(compiled);
    }
    Ok(files)
}

/// A step of a kind that was red, with what compiled the kind and the set
/// read before.
struct RedKind<'a> {
    /// The kind.
    kind: catalogue::Kind,
    /// The step that was red.
    red: step::Red,
    /// The kinds' steps.
    steps: step::Register,
    /// The set read, where there is one.
    before: Option<&'a Path>,
}

/// What a step of `red.kind` that was red makes of `lists`: the lists of
/// the kind that `changed` fall back to their versions before, and the
/// kind is compiled again. Where it passes then, the new versions were to
/// blame: they are remembered as refused in `directory`, and what was
/// compiled is given. Where it is red again, or no list of the kind
/// changed, the step is -- the engine, the machine -- and nothing is
/// refused: none is given, and the kind's lists and files are carried from
/// the set read before. Either is said at `error`.
fn after_red(
    program: Program,
    red: &RedKind<'_>,
    lists: &mut [Held],
    changed: &mut Vec<&'static Row>,
    directory: &Path,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<Vec<Compiled>> {
    let kind = red.kind;
    let refused: Vec<&'static Row> = changed
        .iter()
        .copied()
        .filter(|row| row.kind == kind)
        .collect();
    changed.retain(|row| row.kind != kind);
    let new = fell_back(lists, &refused);
    let again = if refused.is_empty() {
        None
    } else {
        compiled_kind(kind, lists, red.steps, red.before).ok()
    };
    let words = refused
        .iter()
        .map(|row| row.word)
        .collect::<Vec<_>>()
        .join(", ");
    let Some(files) = again else {
        // Nothing refused: what was asked is remembered as asked, so that
        // the list is not fetched whole again at every run while the step
        // stays red, but at its interval.
        for (row, known) in &new {
            remember(&asked_file(directory, row), &known.fetched, journal);
        }
        say(
            journal,
            Priority::Error,
            format_args!(
                "{program}: {}; the {} keep the versions and the files of the set read before",
                red.red,
                kind.plural()
            ),
        );
        return None;
    };
    say(
        journal,
        Priority::Error,
        format_args!(
            "{program}: {}; the {} that changed keep their versions before, and are remembered \
             as refused: {words}",
            red.red,
            kind.plural()
        ),
    );
    for (row, known) in new {
        remember(&refused_file(directory, row), &known, journal);
    }
    Some(files)
}

/// The lists of `lists` that are `refused` fallen back to their versions
/// before: what is known of each new version.
fn fell_back(lists: &mut [Held], refused: &[&'static Row]) -> Vec<(&'static Row, Kept)> {
    // A list that changed holds what is known of its new version.
    lists
        .iter_mut()
        .filter(|held| refused.contains(&held.row))
        .filter_map(|held| {
            let (text, known) = held.before.take().unwrap_or_default();
            held.text = text;
            std::mem::replace(&mut held.known, known).map(|new| (held.row, new))
        })
        .collect()
}

/// The licence of `row`'s list as the set's [`set::LICENCES`] says it: the
/// list, its publisher and source, and its licence as atomos read it.
pub(crate) fn licence_of(row: &Row) -> String {
    let licence = row.licence;
    format!(
        "{} ({}.txt)\n  published by {} at {}\n  licence: {}, stated at {}\n  it says: {}\n  \
         on condition of: {}\n  read on {}\n\n",
        row.title,
        row.word,
        row.publisher,
        row.source,
        licence.name,
        licence.address,
        licence.clause,
        licence.conditions,
        licence.read
    )
}

/// `text` remembered at `place`, a failure said: what it would have spared
/// is asked again.
fn remember(
    place: &Path,
    text: &impl std::fmt::Display,
    journal: &mut dyn atomos_journal::Journal,
) {
    if let Err(error) = kept::replaced(place, text.to_string().as_bytes()) {
        say(
            journal,
            Priority::Warning,
            format_args!("{}: {}", place.display(), atomos_error::said(&error)),
        );
    }
}

/// A list as the run holds it: its text and what is known of it, and what
/// a confirmation changed.
#[derive(Debug, Clone)]
struct Held {
    /// Its row.
    row: &'static Row,
    /// Its last good text, or the one that arrived: none where nothing is
    /// kept of it.
    text: Option<String>,
    /// What is known of that text.
    known: Option<Kept>,
    /// What a confirmation of the text kept made known: to be written into
    /// the set in place.
    confirmed: Option<Kept>,
    /// Whether the set read holds it: one read from the image's baseline
    /// is not, and is given to the next set staged.
    in_set: bool,
    /// The text and what is known of it before a new version arrived: what
    /// it falls back to where a step of its kind is red.
    before: Option<(Option<String>, Option<Kept>)>,
}

/// What is kept of `row`'s list in `set`, or the `baseline` where the set
/// holds none: its text and what is known of it, each where it reads.
fn held(row: &'static Row, set: &Path, baseline: &Path) -> Held {
    let from = |place: &Path| {
        let text = bounded::read_file_text(&set::list_file(place, row.word), crate::feed::HEAVIEST)
            .ok()?;
        let known = bounded::read_file_text(&set::kept_file(place, row.word), kept::KNOWN_MOST)
            .ok()
            .and_then(|known| kept::read(&known).ok())?;
        Some((text, known))
    };
    let (in_set, (text, known)) = match from(set) {
        Some((text, known)) => (true, (Some(text), Some(known))),
        None => (false, from(baseline).unzip()),
    };
    Held {
        row,
        text,
        known,
        confirmed: None,
        in_set,
        before: None,
    }
}

/// Where the version of `row`'s list refused last is remembered.
#[must_use]
pub fn refused_file(directory: &Path, row: &Row) -> PathBuf {
    directory.join(format!("{}.refused", row.word))
}

/// Where the moment `row`'s list was last asked is remembered where its
/// new version was neither kept nor refused: a step of its kind red on its
/// own.
#[must_use]
pub fn asked_file(directory: &Path, row: &Row) -> PathBuf {
    directory.join(format!("{}.asked", row.word))
}

/// The version refused last of `row`'s list, and the moment it was asked
/// where none was kept, forgotten: one was kept.
fn forgotten(directory: &Path, row: &Row) -> Result<(), std::io::Error> {
    for place in [refused_file(directory, row), asked_file(directory, row)] {
        match std::fs::remove_file(place) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// Whether a list confirmed at `fetched`, whose `interval` is what its
/// text says, is late at `now`: unconfirmed for twice its interval, and
/// for a day at least -- a router that withholds, a publisher gone.
#[must_use]
pub fn late(fetched: u64, interval: u64, now: u64) -> bool {
    now.saturating_sub(fetched) > interval.saturating_mul(2).max(DAY)
}

/// When `row`'s list `held` is asked next, and with what: its interval,
/// what its text says it is, and the version refused last, where one is
/// remembered in `directory`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Due {
    /// Its interval, in seconds.
    interval: u64,
    /// The version refused last.
    refused: Option<Kept>,
    /// When a version was last asked that was neither kept nor refused.
    asked: Option<u64>,
}

impl Due {
    /// When it was last asked: the latest of the version kept, the one
    /// refused, and the moment asked.
    fn last(&self, known: Option<&Kept>) -> Option<u64> {
        known
            .iter()
            .copied()
            .chain(self.refused.iter())
            .map(|known| known.fetched)
            .chain(self.asked)
            .max()
    }

    /// The version asked after: the one refused last where it is newer
    /// than the one kept -- answered unchanged, it is still the one refused
    /// -- else the one kept.
    fn compared<'a>(&'a self, known: Option<&'a Kept>) -> (Option<&'a Kept>, bool) {
        match &self.refused {
            Some(refused) if known.is_none_or(|known| refused.fetched > known.fetched) => {
                (Some(refused), true)
            }
            _ => (known, false),
        }
    }
}

/// `row`'s list `held`, asked of `origin` by `client` where it is due: the
/// list as it is now held, and whether a new version of it arrived.
fn asked_of(
    row: &'static Row,
    held: Held,
    (origin, client): (&Origin, &atomos_https::Client),
    directory: &Path,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> (Held, bool) {
    let (program, word) = (row.program, row.word);
    let said = match held.text.as_deref().map(expires::read).transpose() {
        Ok(said) => said.flatten(),
        Err(error) => {
            say(
                journal,
                Priority::Warning,
                format_args!("{program}: {word}: {error}"),
            );
            None
        }
    };
    let interval = expires::interval(said, row.every);
    // Where the version kept is late, the version refused last is asked
    // again whole: it is judged anew, against no version that bounds it.
    let stale = held
        .known
        .as_ref()
        .is_some_and(|known| late(known.fetched, interval, context.now));
    let due = Due {
        interval,
        refused: bounded::read_file_text(&refused_file(directory, row), kept::KNOWN_MOST)
            .ok()
            .and_then(|text| kept::read(&text).ok())
            .filter(|_| !stale),
        asked: bounded::read_file_text(&asked_file(directory, row), kept::KNOWN_MOST)
            .ok()
            .and_then(|text| text.trim().parse().ok()),
    };
    // A list asked "after" now -- a clock that was ahead -- is asked now:
    // it would else wait for the clock to catch up, never said late.
    if let Some(last) = due
        .last(held.known.as_ref())
        .filter(|last| *last <= context.now && context.now < last.saturating_add(due.interval))
    {
        say(
            journal,
            Priority::Info,
            format_args!(
                "{program}: {word}: asked {} minutes ago, and again {} minutes after that",
                context.now.saturating_sub(last) / 60,
                due.interval / 60
            ),
        );
        return (held, false);
    }
    // A wait past the longest a server is followed for -- one remembered
    // while the clock was ahead -- is no wait.
    if let Some(until) = kept::waiting(directory, word).filter(|until| {
        *until > context.now && *until <= context.now.saturating_add(fetch::LONGEST_WAIT)
    }) {
        say(
            journal,
            Priority::Info,
            format_args!(
                "{program}: {word}: its server asked to be left alone for {} more minutes",
                until.saturating_sub(context.now).div_ceil(60)
            ),
        );
        return (held, false);
    }
    let (url, address) = match origin {
        Origin::Publishers => ((context.source)(row), row.source.to_owned()),
        Origin::Router(base) => {
            let url = format!("{base}{word}.txt");
            (url.clone(), url)
        }
    };
    let (compared, refused) = due.compared(held.known.as_ref());
    let answer = fetch::answered(
        client,
        &fetch::Asked {
            url: &url,
            address,
            key: "",
            packed: false,
        },
        compared,
        context.now,
    );
    taken_in(
        row,
        held,
        (answer, refused),
        (&due, directory),
        context.now,
        journal,
    )
}

/// What `answer` -- to a fetch that asked after the version refused last
/// where `refused` -- makes of `row`'s list `held` at `now`: the list as it
/// is now held, and whether a new version of it arrived.
fn taken_in(
    row: &'static Row,
    mut held: Held,
    (answer, refused): (Result<Answer, fetch::Error>, bool),
    (due, directory): (&Due, &Path),
    now: u64,
    journal: &mut dyn atomos_journal::Journal,
) -> (Held, bool) {
    let (program, word) = (row.program, row.word);
    let why = match answer {
        Ok(Answer::Version {
            text,
            tag,
            modified,
        }) => {
            // A version kept that is late bounds no new one: a list that
            // shrank or grew past its bounds is taken once the version kept
            // has stood unconfirmed for long enough, as the threat feeds'.
            let before = held
                .known
                .as_ref()
                .filter(|known| !late(known.fetched, due.interval, now))
                .map(|known| known.entries);
            let checked = step::checked(row, &text, before);
            let version = Kept {
                fetched: now,
                since: now,
                entries: *checked.as_ref().unwrap_or(&0),
                tag,
                modified,
                until: None,
                ends: Vec::new(),
            };
            match checked {
                Ok(entries) => {
                    say(
                        journal,
                        Priority::Info,
                        format_args!("{program}: {word}: {entries} entries, a new version"),
                    );
                    held.before = Some((held.text.replace(text), held.known.replace(version)));
                    return (held, true);
                }
                Err(unfit) => {
                    // Remembered with one entry at the least: a version of
                    // none would never be asked after.
                    let remembered = Kept {
                        entries: step::entries(row.kind, &text).max(1),
                        ..version
                    };
                    remember(&refused_file(directory, row), &remembered, journal);
                    format!(
                        "the version sent is refused: {}",
                        atomos_error::said(&unfit)
                    )
                }
            }
        }
        Ok(Answer::Unchanged(mut known)) if refused => {
            known.fetched = now;
            remember(&refused_file(directory, row), &known, journal);
            "the version refused last is still its server's".to_owned()
        }
        Ok(Answer::Unchanged(mut known)) => {
            say(
                journal,
                Priority::Info,
                format_args!("{program}: {word}: {} entries, unchanged", known.entries),
            );
            known.fetched = now;
            held.known = Some(known.clone());
            held.confirmed = Some(known);
            return (held, false);
        }
        Ok(Answer::Absent) => "its server has nothing at its address (404)".to_owned(),
        Ok(Answer::Waiting(until)) => {
            remember(&kept::waiting_file(directory, word), &until, journal);
            format!(
                "its server asked to be left alone for {} minutes",
                until.saturating_sub(now).div_ceil(60)
            )
        }
        Err(error) => atomos_error::said(&error),
    };
    let behind = held
        .known
        .as_ref()
        .is_none_or(|known| late(known.fetched, due.interval, now));
    say(
        journal,
        if behind {
            Priority::Error
        } else {
            Priority::Warning
        },
        format_args!(
            "{program}: {word}: {why}; {}",
            match &held.known {
                None => "nothing is kept of it".to_owned(),
                Some(known) if behind => format!(
                    "the version kept is late, confirmed {} hours ago",
                    now.saturating_sub(known.fetched) / 3600
                ),
                Some(_) => "the version kept stays".to_owned(),
            }
        ),
    );
    (held, false)
}

/// A set staged in `directory` of `lists`, each held list's text and what
/// is known of it, their licences, and `compiled`, then each `carried`
/// kind's files of the set read `before` -- its lists as that set holds
/// them -- and swapped.
fn staged(
    directory: &Path,
    lists: &[Held],
    compiled: &[Compiled],
    carried: &[catalogue::Kind],
    before: Option<&Path>,
) -> Result<(), std::io::Error> {
    let staged = Staged::beside(directory)?;
    let mut licences = String::new();
    for held in lists
        .iter()
        .filter(|held| held.in_set || !carried.contains(&held.row.kind))
    {
        if let (Some(text), Some(known)) = (&held.text, &held.known) {
            staged.write(&format!("{}.txt", held.row.word), text.as_bytes())?;
            staged.write(
                &format!("{}.kept", held.row.word),
                known.to_string().as_bytes(),
            )?;
            licences.push_str(&licence_of(held.row));
        }
    }
    staged.write(set::LICENCES, licences.as_bytes())?;
    for file in compiled {
        staged.write(&file.name, &file.bytes)?;
    }
    if let Some(before) = before {
        for kind in carried {
            staged.carried(before, &format!("{}.", kind.word()))?;
        }
    }
    staged.swapped()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
    use atomos_testkit::published::{Document, Published};

    use super::{
        Context, Invocation, Origin, Unasked, compiled_kind, invoked, late, refused_file, run,
    };
    use crate::data::catalogue::{self, Kind, Program, Row};
    use crate::data::set;
    use crate::data::step::{Compiled, Failure, List, Step};
    use crate::kept::{self, Kept};

    /// 2026-12-28, 06:00 UTC.
    const NOW: u64 = 1_798_437_600;

    /// An hour.
    const HOUR: u64 = 3600;

    /// A world of one machine: its directory, the publishers (and the
    /// router) one server stands in for, at `/data/<word>` and
    /// `/router/<word>.txt`.
    struct World {
        directory: tempfile::TempDir,
        published: Published,
    }

    impl World {
        fn new() -> Self {
            Self {
                directory: tempfile::tempdir().expect("a directory"),
                published: Published::start(),
            }
        }

        fn program(&self) -> PathBuf {
            self.directory.path().join("data").join("web")
        }

        fn set(&self) -> PathBuf {
            set::of(&self.program())
        }

        fn baseline(&self) -> PathBuf {
            self.directory.path().join("baseline")
        }

        /// The context at `now`, its steps `steps`.
        fn context(&self, now: u64, steps: crate::data::step::Register) -> Context {
            let pem = self.published.pem().to_owned();
            let base = self.published.url("");
            Context {
                directory: self.directory.path().join("data"),
                baseline: self.baseline(),
                client: Box::new({
                    let base = base.clone();
                    move |origin| match origin {
                        Origin::Publishers => atomos_https::Client::trusting_only(
                            atomos_http_agent::policy::PROGRAM_DATA,
                            &pem,
                            Authority::Project,
                            Checked::Not(Unchecked::TestAuthority),
                        )
                        .expect("a client")
                        .reaching(&base),
                        Origin::Router(address) => atomos_https::Client::trusting_only(
                            atomos_http_agent::policy::ROUTED_DATA,
                            &pem,
                            Authority::Project,
                            Checked::Not(Unchecked::TestAuthority),
                        )
                        .expect("a client")
                        .reaching(address),
                    }
                }),
                source: Box::new(move |row| format!("{base}/data/{}", row.word)),
                rows: with_sites,
                steps,
                signed: crate::data::signed::Signed {
                    list: self.directory.path().join("list"),
                    floor: self.directory.path().join("floor"),
                    ..crate::data::signed::Signed::of_the_machine()
                },
                now,
            }
        }

        /// `row`'s list, as its publisher and the router publish it:
        /// `text`, its tag `tag`.
        fn publish(&self, row: &Row, text: &str, tag: &str) {
            for path in [
                format!("/data/{}", row.word),
                format!("/router/{}.txt", row.word),
            ] {
                self.published.publish(
                    &path,
                    Document {
                        body: text.as_bytes().to_vec(),
                        entity_tag: Some(format!("\"{tag}\"")),
                        ..Document::default()
                    },
                );
            }
        }

        /// Every list the browser takes, published with `tag`.
        fn publish_all(&self, tag: &str) {
            for row in with_sites(Program::Web, None) {
                self.publish(row, &text(row, tag), tag);
            }
        }

        fn ran(
            &self,
            words: &[&str],
            now: u64,
            steps: crate::data::step::Register,
        ) -> (u8, String) {
            let mut journal = Vec::new();
            let words: Vec<OsString> = words.iter().map(OsString::from).collect();
            let status = run(&words, &self.context(now, steps), &mut journal);
            (status, String::from_utf8(journal).expect("text"))
        }

        fn text_of(&self, word: &str) -> String {
            std::fs::read_to_string(set::list_file(&self.set(), word)).expect("a list")
        }

        fn kept_of(&self, word: &str) -> Kept {
            kept::read(&std::fs::read_to_string(set::kept_file(&self.set(), word)).expect("kept"))
                .expect("reads")
        }

        fn heard(&self) -> Vec<(String, bool)> {
            self.published
                .heard()
                .into_iter()
                .map(|heard| (heard.path, heard.conditional))
                .collect()
        }
    }

    /// A list of `row`'s kind, its header as its publisher's says it
    /// (recorded 2026-12-28: EasyList's `Expires: 4 days (update
    /// frequency)`, HaGeZi's `# Expires: 8 hours`), and two entries that
    /// name `tag`.
    fn text(row: &Row, tag: &str) -> String {
        match row.kind {
            Kind::Filter => format!(
                "[Adblock Plus 2.0]\n! Title: {}\n! Expires: 4 days (update frequency)\n\
                 ||{tag}.{}.example^\n##.{tag}\n",
                row.title, row.word
            ),
            Kind::DangerousSites | Kind::Changeset => format!(
                "# Title: {}\n# Expires: 8 hours\n{tag}.{}.test\nsecond.{tag}.test\n",
                row.title, row.word
            ),
        }
    }

    /// The rows the browser takes, and the lists of dangerous sites, which
    /// it takes none of yet (their sources' terms are open): the tests of
    /// the second kind's path.
    fn with_sites(program: Program, languages: Option<&[String]>) -> Vec<&'static Row> {
        let taken = catalogue::taken(program, languages);
        catalogue::ROWS
            .iter()
            .filter(|row| {
                taken.contains(row) || ["phishing-database", "hagezi-threats"].contains(&row.word)
            })
            .collect()
    }

    fn row(word: &str) -> &'static Row {
        catalogue::row(Program::Web, word).expect("a row")
    }

    fn none(_: Kind) -> &'static [&'static dyn Step] {
        &[]
    }

    /// A stand-in of a kind's step: compiles each list's entries into one
    /// file, `<kind>.compiled`, and passes.
    struct Joins;

    impl Step for Joins {
        fn word(&self) -> &'static str {
            "joins"
        }

        fn compiled(&self, lists: &[List<'_>]) -> Result<Vec<Compiled>, Failure> {
            let Some(first) = lists.first() else {
                return Ok(Vec::new());
            };
            let name = format!("{}.compiled", first.row.kind.word());
            Ok(vec![Compiled {
                name,
                bytes: lists
                    .iter()
                    .map(|list| list.row.word)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .into_bytes(),
            }])
        }

        fn gated(&self, _: &[Compiled], _: Option<&Path>) -> Result<(), Failure> {
            Ok(())
        }
    }

    /// A stand-in whose gate is red where a set is read already and a
    /// list of the second version ([`text`]'s tag `2`) is among those
    /// compiled: what it compiled says whether one is.
    struct Refuses;

    impl Step for Refuses {
        fn word(&self) -> &'static str {
            "refuses"
        }

        fn compiled(&self, lists: &[List<'_>]) -> Result<Vec<Compiled>, Failure> {
            let second = lists.iter().any(|list| list.text.contains("||2."));
            Ok(vec![Compiled {
                name: "filter.checked".to_owned(),
                bytes: if second { b"2".to_vec() } else { Vec::new() },
            }])
        }

        fn gated(&self, compiled: &[Compiled], before: Option<&Path>) -> Result<(), Failure> {
            match (before, compiled.first().map(|file| file.bytes.as_slice())) {
                (Some(_), Some(b"2")) => Err(Failure::Refused {
                    why: "the rule counts moved by 30 %".to_owned(),
                }),
                _ => Ok(()),
            }
        }
    }

    /// A stand-in that does not compile.
    struct Broken;

    impl Step for Broken {
        fn word(&self) -> &'static str {
            "broken"
        }

        fn compiled(&self, _: &[List<'_>]) -> Result<Vec<Compiled>, Failure> {
            Err(Failure::Uncompiled {
                why: "an engine that does not load".to_owned(),
            })
        }

        fn gated(&self, _: &[Compiled], _: Option<&Path>) -> Result<(), Failure> {
            Ok(())
        }
    }

    /// Verifies: REQ-PROGDATA-5, REQ-PROGDATA-10. Technique: partition. Oracle: specification.
    /// The stand-ins are what their words say: the one that joins never red,
    /// the broken one red before its gate is asked. Inputs: each stand-in's
    /// every method. Judged by: their statements.
    #[test]
    fn the_stand_in_steps_are_what_their_words_say() {
        assert_eq!(JOINS.word(), "joins");
        assert_eq!(JOINS.gated(&[], Some(Path::new("/"))), Ok(()));
        assert_eq!(BROKEN.word(), "broken");
        assert_eq!(BROKEN.gated(&[], None), Ok(()));
        assert!(BROKEN.compiled(&[]).is_err());
        assert_eq!(JOINS.compiled(&[]), Ok(Vec::new()));
        // A step's file named outside its kind's is a step that is red: the
        // kind's files could not be carried apart from the other kind's.
        let red = compiled_kind(Kind::Filter, &[], straying, None).expect_err("red");
        assert_eq!(red.step, "strays");
        let said = atomos_error::said(&red);
        assert!(
            said.contains("it compiled \"sites.compiled\", a name outside its kind's"),
            "{said}"
        );
        assert_eq!(STRAYS.gated(&[], None), Ok(()));
    }

    /// A stand-in that names its file for the other kind.
    struct Strays;

    impl Step for Strays {
        fn word(&self) -> &'static str {
            "strays"
        }

        fn compiled(&self, _: &[List<'_>]) -> Result<Vec<Compiled>, Failure> {
            Ok(vec![Compiled {
                name: "sites.compiled".to_owned(),
                bytes: Vec::new(),
            }])
        }

        fn gated(&self, _: &[Compiled], _: Option<&Path>) -> Result<(), Failure> {
            Ok(())
        }
    }

    static STRAYS: Strays = Strays;
    static STRAYING: [&dyn Step; 1] = [&STRAYS];

    fn straying(_: Kind) -> &'static [&'static dyn Step] {
        &STRAYING
    }

    static JOINS: Joins = Joins;
    static REFUSES: Refuses = Refuses;
    static BROKEN: Broken = Broken;
    static JOINING: [&dyn Step; 1] = [&JOINS];
    static JOINING_THEN_REFUSING: [&dyn Step; 2] = [&JOINS, &REFUSES];
    static BREAKING: [&dyn Step; 1] = [&BROKEN];

    fn joining(_: Kind) -> &'static [&'static dyn Step] {
        &JOINING
    }

    fn refusing(kind: Kind) -> &'static [&'static dyn Step] {
        match kind {
            Kind::Filter => &JOINING_THEN_REFUSING,
            Kind::DangerousSites | Kind::Changeset => &[],
        }
    }

    fn breaking(_: Kind) -> &'static [&'static dyn Step] {
        &BREAKING
    }

    fn breaking_filters(kind: Kind) -> &'static [&'static dyn Step] {
        match kind {
            Kind::Filter => &BREAKING,
            Kind::DangerousSites | Kind::Changeset => &JOINING,
        }
    }

    /// Verifies: REQ-PROGDATA-2, REQ-PROGDATA-6. Technique: scenario. Oracle: specification.
    /// A machine outside any project fetches each list itself, of its
    /// publisher, by a conditional GET, as often as the list's `Expires` says
    /// and never more often than hourly; each kind's steps compile the set, and
    /// it is swapped whole. Inputs: an integration test over recorded fetches
    /// (the publishers' headers as recorded on 2026-12-28) and the test clock.
    /// Judged by: RFC 9110 13.1 (a conditional request answered 304), the
    /// lists' `Expires`.
    #[test]
    fn a_machine_without_a_router_fetches_each_list_itself_as_often_as_it_expires() {
        let world = World::new();
        world.publish_all("1");
        let (status, said) = world.ran(&["web", "--language", "de"], NOW, joining);
        assert_eq!(status, 0, "{said}");
        let taken = with_sites(Program::Web, Some(&["de".to_owned()]));
        for row in &taken {
            assert_eq!(world.text_of(row.word), text(row, "1"), "{}", row.word);
            let kept = world.kept_of(row.word);
            assert_eq!((kept.fetched, kept.entries), (NOW, 2), "{}", row.word);
            assert_eq!(kept.tag.as_deref(), Some("\"1\""));
        }
        assert!(
            said.contains("web: a new set of 13 lists read, 13 of them changed"),
            "{said}"
        );
        let compiled =
            std::fs::read_to_string(world.set().join("filter.compiled")).expect("compiled");
        assert!(compiled.contains("easylist-germany") && compiled.contains("ublock-quick-fixes"));
        assert!(world.set().join("sites.compiled").exists());
        let heard = world.heard();
        assert_eq!(heard.len(), 13);
        assert!(
            heard
                .iter()
                .all(|(path, conditional)| path.starts_with("/data/") && !conditional)
        );
        // Within its interval nothing is asked: eight hours for a list of
        // dangerous sites, four days for a filter list.
        let (status, said) = world.ran(&["web", "--language", "de"], NOW + 8 * HOUR - 1, joining);
        assert_eq!(status, 0, "{said}");
        assert_eq!(world.heard().len(), 13, "{said}");
        assert!(
            said.contains(
                "hagezi-threats: asked 479 minutes ago, and again 480 minutes after that"
            ),
            "{said}"
        );
        // At its interval a list is asked whether it changed: unchanged, it
        // is confirmed in the set read, which is not staged anew.
        let (status, said) = world.ran(&["web", "--language", "de"], NOW + 8 * HOUR, joining);
        assert_eq!(status, 0, "{said}");
        let heard = world.heard();
        assert_eq!(heard.len(), 15, "{said}");
        assert!(heard[13..].iter().all(|(_, conditional)| *conditional));
        assert!(
            said.contains("phishing-database: 2 entries, unchanged"),
            "{said}"
        );
        assert_eq!(world.kept_of("phishing-database").fetched, NOW + 8 * HOUR);
        assert_eq!(world.kept_of("easylist").fetched, NOW);
        // No set was staged: the one read is the first, and no set swapped
        // out lies beside it.
        assert!(!world.program().join(set::STAGED).exists());
    }

    /// Verifies: REQ-PROGDATA-6. Technique: scenario. Oracle: specification.
    /// Behind a project's router no machine contacts a list's publisher: every
    /// list is asked of the router, at `<router>/<word>.txt`, and a new version
    /// there is taken. Inputs: an integration test over a stand-in router; the
    /// client's reach. Judged by: the brief ("behind a project's router no
    /// person's machine contacts a list publisher") and the policy's register.
    #[test]
    fn a_machine_behind_a_router_takes_its_lists_of_the_router_alone() {
        let world = World::new();
        world.publish_all("1");
        let router = format!("{}/router/", world.published.url(""));
        let (status, said) = world.ran(&["web", "--from", &router], NOW, none);
        assert_eq!(status, 0, "{said}");
        assert!(
            world
                .heard()
                .iter()
                .all(|(path, _)| path.starts_with("/router/"))
        );
        world.publish(
            row("hagezi-threats"),
            &text(row("hagezi-threats"), "2"),
            "2",
        );
        let (status, said) = world.ran(&["web", "--from", &router], NOW + 8 * HOUR, none);
        assert_eq!(status, 0, "{said}");
        assert_eq!(
            world.text_of("hagezi-threats"),
            text(row("hagezi-threats"), "2")
        );
        assert!(
            world
                .heard()
                .iter()
                .all(|(path, _)| path.starts_with("/router/"))
        );
        assert!(
            said.contains("web: a new set of 12 lists read, 1 of them changed"),
            "{said}"
        );
        // The machine's own client behind a router reaches the router
        // alone: a publisher's address is refused before anything is sent.
        let machine = Context::of_the_machine(NOW, Checked::Not(Unchecked::TestAuthority));
        let client = (machine.client)(&Origin::Router("https://gw.example.net/web/".to_owned()));
        let refused = client
            .get(row("easylist").source)
            .call(atomos_http_agent::Bound::new(
                1024,
                atomos_testkit::timeout::Timeout::Answer.duration(),
            ))
            .expect_err("refused");
        assert!(
            matches!(refused, atomos_http_agent::Failure::Unreached { .. }),
            "{refused:?}"
        );
        assert_eq!(
            atomos_http_agent::policy::ROUTED_DATA.reach(),
            atomos_http_agent::policy::Reach::Named(&[])
        );
    }

    /// Verifies: REQ-PROGDATA-6, REQ-PROGDATA-8. Technique: scenario. Oracle: specification.
    /// The router keeps every list the catalogue takes, of every language, as
    /// published, and compiles nothing. Inputs: an integration test with a
    /// register whose steps would leave a file. Judged by: the brief ("serves
    /// the lists as published").
    #[test]
    fn a_router_keeps_every_list_as_published_and_compiles_nothing() {
        let world = World::new();
        world.publish_all("1");
        let (status, said) = world.ran(&["web", "--serving"], NOW, joining);
        assert_eq!(status, 0, "{said}");
        let names: Vec<String> = std::fs::read_dir(world.set())
            .expect("a set")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names.len(), 2 * with_sites(Program::Web, None).len() + 1);
        // The lists' licences beside their texts, readable on the machine.
        let licences =
            std::fs::read_to_string(world.set().join(set::LICENCES)).expect("the licences");
        for row in with_sites(Program::Web, None) {
            assert!(
                licences.contains(&format!("{} ({}.txt)\n", row.title, row.word)),
                "{licences}"
            );
            assert!(licences.contains(row.licence.clause), "{licences}");
        }
        assert!(names.iter().all(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "txt" || extension == "kept")
        }));
        assert_eq!(
            world.text_of("easylist-germany"),
            text(row("easylist-germany"), "1")
        );
    }

    /// Verifies: REQ-PROGDATA-5. Technique: fault-injection, state-transition. Oracle: specification.
    /// A step whose gate is red keeps its kind's lists at their versions before
    /// -- the other kind's new lists are taken -- says the step and why, and
    /// remembers the version refused, so that the next fetch asks after it and
    /// is answered 304 rather than sent it again. A version past it is taken.
    /// Inputs: fault injection (a stand-in gate). Judged by: the brief ("a red
    /// gate keeps the last good set and says why").
    #[test]
    fn a_red_gate_keeps_the_last_good_set_and_says_why() {
        let world = World::new();
        world.publish_all("1");
        assert_eq!(world.ran(&["web"], NOW, refusing).0, 0);
        for word in ["ublock-quick-fixes", "phishing-database"] {
            world.publish(row(word), &text(row(word), "2"), "2");
        }
        let later = NOW + 4 * 24 * HOUR;
        let (status, said) = world.ran(&["web"], later, refusing);
        assert_eq!(status, 0, "{said}");
        assert!(said.contains("<3>"), "{said}");
        assert!(
            said.contains(
                "the step refuses is red: its gate refuses what they compile to: the rule \
                 counts moved by 30 %"
            ),
            "{said}"
        );
        assert!(
            said.contains(
                "the filter lists that changed keep their versions before, and are remembered \
                 as refused: ublock-quick-fixes"
            ),
            "{said}"
        );
        assert_eq!(
            world.text_of("ublock-quick-fixes"),
            text(row("ublock-quick-fixes"), "1")
        );
        // The other kind's new list is taken: a red step refuses its kind
        // alone.
        assert_eq!(
            world.text_of("phishing-database"),
            text(row("phishing-database"), "2")
        );
        assert!(
            said.contains("web: a new set of 12 lists read, 1 of them changed"),
            "{said}"
        );
        assert!(!refused_file(&world.program(), row("phishing-database")).exists());
        let refused = refused_file(&world.program(), row("ublock-quick-fixes"));
        let remembered =
            kept::read(&std::fs::read_to_string(&refused).expect("refused")).expect("reads");
        assert_eq!(remembered.tag.as_deref(), Some("\"2\""));
        // Asked again at its interval, after the version refused: unchanged
        // at its server, the refusal stands and nothing is sent again.
        let heard = world.heard().len();
        let (status, said) = world.ran(&["web"], later + 4 * 24 * HOUR, refusing);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("ublock-quick-fixes: the version refused last is still its server's"),
            "{said}"
        );
        let asked: Vec<(String, bool)> = world.heard().split_off(heard);
        assert!(
            asked.contains(&("/data/ublock-quick-fixes".to_owned(), true)),
            "{asked:?}"
        );
        // A version past it, passing every gate, is taken, and the refusal
        // forgotten.
        world.publish(
            row("ublock-quick-fixes"),
            &text(row("ublock-quick-fixes"), "3"),
            "3",
        );
        let (status, said) = world.ran(&["web"], later + 8 * 24 * HOUR, joining);
        assert_eq!(status, 0, "{said}");
        assert_eq!(
            world.text_of("ublock-quick-fixes"),
            text(row("ublock-quick-fixes"), "3")
        );
        assert!(!refused.exists());
    }

    /// Verifies: REQ-PROGDATA-5. Technique: fault-injection. Oracle: specification.
    /// A step that does not compile keeps the set read; with none read yet,
    /// none is made. Inputs: fault injection. Judged by: the brief (no silent
    /// skip).
    #[test]
    fn a_step_that_does_not_compile_makes_no_set() {
        let world = World::new();
        world.publish_all("1");
        let (status, said) = world.ran(&["web"], NOW, breaking);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains(
                "the step broken is red: they do not compile: an engine that does not load"
            ),
            "{said}"
        );
        assert!(!world.set().exists());
        // With no set, every list asked is remembered as asked: the next
        // run, an hour on, fetches none of them again.
        let heard = world.heard().len();
        let (status, said) = world.ran(&["web"], NOW + HOUR, breaking);
        assert_eq!(status, 0, "{said}");
        assert!(said.contains("easylist: asked 60 minutes ago"), "{said}");
        assert_eq!(world.heard().len(), heard);
    }

    /// Verifies: REQ-PROGDATA-3. Technique: fault-injection. Oracle: specification.
    /// A list cut short on its way, an error page answered with a 200, nothing
    /// at the address, and a server that asks to be left alone each keep the
    /// last good version and are said. Inputs: fault injection at the server.
    /// Judged by: the module's statements.
    #[test]
    fn a_cut_list_an_error_page_and_a_server_that_withholds_keep_the_last_good() {
        let world = World::new();
        world.publish_all("1");
        assert_eq!(world.ran(&["web"], NOW, none).0, 0);
        let sites = row("phishing-database");
        world.published.publish(
            "/data/phishing-database",
            Document {
                body: text(sites, "2").into_bytes(),
                cut: true,
                ..Document::default()
            },
        );
        world.published.publish(
            "/data/hagezi-threats",
            Document {
                body: b"<!DOCTYPE html>\n<title>Rate limited</title>\n".to_vec(),
                entity_tag: Some("\"page\"".to_owned()),
                ..Document::default()
            },
        );
        let later = NOW + 8 * HOUR;
        let (status, said) = world.ran(&["web"], later, none);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("phishing-database:") && said.contains("cut short"),
            "{said}"
        );
        assert!(said.contains("the version kept stays"), "{said}");
        assert_eq!(world.text_of("phishing-database"), text(sites, "1"));
        assert!(
            said.contains("hagezi-threats: the version sent is refused: it is no list of names, one a line: it begins \"<!DOCTYPE html>\""),
            "{said}"
        );
        assert_eq!(
            world.text_of("hagezi-threats"),
            text(row("hagezi-threats"), "1")
        );
        for (word, status, retry) in [
            ("phishing-database", 404, None),
            ("hagezi-threats", 429, Some("7200")),
        ] {
            world.published.publish(
                &format!("/data/{word}"),
                Document {
                    status: Some(status),
                    retry_after: retry.map(str::to_owned),
                    ..Document::default()
                },
            );
        }
        let (status, said) = world.ran(&["web"], later + 8 * HOUR, none);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("phishing-database: its server has nothing at its address (404)"),
            "{said}"
        );
        assert!(
            said.contains("hagezi-threats: its server asked to be left alone for 120 minutes"),
            "{said}"
        );
        assert!(kept::waiting_file(&world.program(), "hagezi-threats").exists());
        let (_, said) = world.ran(&["web"], later + 8 * HOUR + 60, none);
        assert!(
            said.contains("hagezi-threats: its server asked to be left alone for 119 more minutes"),
            "{said}"
        );
    }

    /// Verifies: REQ-PROGDATA-7. Technique: boundary. Oracle: specification.
    /// A router that withholds a list -- or a server that cannot be reached --
    /// leaves the last good version, said late at `error` once twice its
    /// interval, and a day at least, has passed. Inputs: boundary values on the
    /// test clock. Judged by: [`late`]'s statement.
    #[test]
    fn a_list_withheld_past_twice_its_interval_is_said_late() {
        assert!(!late(0, 8 * HOUR, 24 * HOUR));
        assert!(late(0, 8 * HOUR, 24 * HOUR + 1));
        assert!(!late(0, 4 * 24 * HOUR, 8 * 24 * HOUR));
        assert!(late(0, 4 * 24 * HOUR, 8 * 24 * HOUR + 1));
        let world = World::new();
        world.publish_all("1");
        let router = format!("{}/router/", world.published.url(""));
        assert_eq!(world.ran(&["web", "--from", &router], NOW, none).0, 0);
        world.published.publish(
            "/router/hagezi-threats.txt",
            Document {
                status: Some(500),
                ..Document::default()
            },
        );
        let (_, said) = world.ran(&["web", "--from", &router], NOW + 24 * HOUR, none);
        assert!(
            said.lines().any(|line| line.starts_with("<4>")
                && line.contains("web: hagezi-threats: fetching ")
                && line.ends_with("the server answered 500; the version kept stays")),
            "{said}"
        );
        let (_, said) = world.ran(&["web", "--from", &router], NOW + 25 * HOUR, none);
        assert!(
            said.lines().any(|line| line.starts_with("<3>")
                && line.contains("web: hagezi-threats: fetching ")
                && line.ends_with(
                    "the server answered 500; the version kept is late, confirmed 25 hours ago"
                )),
            "{said}"
        );
    }

    /// Verifies: REQ-PROGDATA-7. Technique: state-transition. Oracle: specification.
    /// A list of the image's baseline that the set read does not hold -- a
    /// language taken later, a row the image added -- enters the next set
    /// staged, its confirmation with it, and is then asked as its interval
    /// says, not at every run. Inputs: state transition (a set without the
    /// list, then with it). Judged by: the module's statement of the baseline.
    #[test]
    fn a_list_of_the_baseline_enters_the_set_read() {
        let world = World::new();
        world.publish_all("1");
        assert_eq!(world.ran(&["web"], NOW, joining).0, 0);
        let germany = row("easylist-germany");
        assert!(!set::list_file(&world.set(), germany.word).exists());
        let baseline = world.baseline().join("web");
        std::fs::create_dir_all(&baseline).expect("a baseline");
        let known = Kept {
            fetched: NOW - 24 * HOUR,
            since: NOW - 24 * HOUR,
            entries: 2,
            tag: Some("\"1\"".to_owned()),
            modified: None,
            until: None,
            ends: Vec::new(),
        };
        std::fs::write(set::list_file(&baseline, germany.word), text(germany, "1"))
            .expect("written");
        std::fs::write(set::kept_file(&baseline, germany.word), known.to_string())
            .expect("written");
        world.published.publish(
            "/data/easylist-germany",
            Document {
                status: Some(304),
                ..Document::default()
            },
        );
        let later = NOW + 4 * 24 * HOUR;
        let (status, said) = world.ran(&["web", "--language", "de"], later, joining);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("easylist-germany: 2 entries, unchanged"),
            "{said}"
        );
        assert_eq!(world.text_of(germany.word), text(germany, "1"));
        assert_eq!(world.kept_of(germany.word).fetched, later);
        let (_, said) = world.ran(&["web", "--language", "de"], later + HOUR, joining);
        assert!(
            said.contains("easylist-germany: asked 60 minutes ago"),
            "{said}"
        );
    }

    /// Verifies: REQ-PROGDATA-2. Technique: boundary. Oracle: specification.
    /// A list last asked "after" now -- a clock that was ahead and was set
    /// right -- is asked now, not when the clock catches up. Inputs: boundary
    /// (the moment kept past now). Judged by: the module's statement that a
    /// list is asked as often as it expires.
    #[test]
    fn a_list_asked_after_now_is_asked_now() {
        let world = World::new();
        world.publish_all("1");
        let ahead = NOW + 30 * 24 * HOUR;
        assert_eq!(world.ran(&["web"], ahead, none).0, 0);
        // A server's wait remembered then, past the longest followed, is no
        // wait either.
        kept::wait(&world.program(), "easylist", ahead).expect("remembered");
        let heard = world.heard().len();
        let (status, said) = world.ran(&["web"], NOW, none);
        assert_eq!(status, 0, "{said}");
        assert!(!said.contains("minutes ago"), "{said}");
        assert!(!said.contains("left alone"), "{said}");
        assert_eq!(
            world.heard().len() - heard,
            with_sites(Program::Web, Some(&[][..])).len()
        );
    }

    /// Verifies: REQ-PROGDATA-5. Technique: fault-injection. Oracle: specification.
    /// A step that is red over the versions before too is the step's fault, not
    /// the lists': its kind keeps the lists and the files of the set read,
    /// nothing is remembered as refused, and the other kind's new list is
    /// taken. Inputs: a filter step that never compiles after a set was read.
    /// Judged by: the next set's files.
    #[test]
    fn a_step_red_on_its_own_carries_its_kind_s_files() {
        let world = World::new();
        world.publish_all("1");
        assert_eq!(world.ran(&["web"], NOW, joining).0, 0);
        let filter = std::fs::read(world.set().join("filter.compiled")).expect("compiled");
        // Red with no filter list changed: the step is not asked again, and
        // the other kind's new list is taken all the same.
        let sites = row("phishing-database");
        world.publish(sites, &text(sites, "p"), "p");
        let (status, said) = world.ran(&["web"], NOW + 8 * HOUR, breaking_filters);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("the filter lists keep the versions and the files"),
            "{said}"
        );
        assert_eq!(world.text_of(sites.word), text(sites, "p"));
        assert_eq!(
            std::fs::read(world.set().join("filter.compiled")).expect("carried"),
            filter
        );
        for word in ["ublock-quick-fixes", "phishing-database"] {
            world.publish(row(word), &text(row(word), "2"), "2");
        }
        let later = NOW + 4 * 24 * HOUR;
        let (status, said) = world.ran(&["web"], later, breaking_filters);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains(
                "the step broken is red: they do not compile: an engine that does not load; the \
                 filter lists keep the versions and the files of the set read before"
            ),
            "{said}"
        );
        assert_eq!(
            std::fs::read(world.set().join("filter.compiled")).expect("carried"),
            filter
        );
        assert_eq!(
            world.text_of("ublock-quick-fixes"),
            text(row("ublock-quick-fixes"), "1")
        );
        assert!(!refused_file(&world.program(), row("ublock-quick-fixes")).exists());
        assert_eq!(
            world.text_of("phishing-database"),
            text(row("phishing-database"), "2")
        );
        assert!(
            std::fs::read_to_string(world.set().join("sites.compiled"))
                .expect("compiled")
                .contains("phishing-database")
        );
        // The list asked and carried is asked again at its interval, not at
        // the next run: the step that stays red costs no fetch an hour.
        let heard = world.heard().len();
        let (status, said) = world.ran(&["web"], later + HOUR, breaking_filters);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("ublock-quick-fixes: asked 60 minutes ago"),
            "{said}"
        );
        assert_eq!(world.heard().len(), heard);
        // Taken once the step passes, the ask is forgotten with it.
        let (status, said) = world.ran(&["web"], later + 4 * 24 * HOUR, joining);
        assert_eq!(status, 0, "{said}");
        assert_eq!(
            world.text_of("ublock-quick-fixes"),
            text(row("ublock-quick-fixes"), "2")
        );
        assert!(!super::asked_file(&world.program(), row("ublock-quick-fixes")).exists());
    }

    /// Verifies: REQ-PROGDATA-3, REQ-PROGDATA-7. Technique: boundary. Oracle: specification.
    /// A list that shrank by half at once is refused against the version kept,
    /// and taken once that version is late: a list that really shrank is not
    /// refused for ever. Inputs: a large list halved, asked before and after
    /// the version kept is late. Judged by: the set's text.
    #[test]
    fn a_list_that_shrank_is_taken_once_the_version_kept_is_late() {
        let world = World::new();
        world.publish_all("1");
        let sites = row("phishing-database");
        let names = |count: usize, tag: &str| {
            let entries: Vec<String> = (0..count)
                .map(|index| format!("n{index}.{tag}.test"))
                .collect();
            format!("# Expires: 8 hours\n{}\n", entries.join("\n"))
        };
        world.publish(sites, &names(1_000, "a"), "a");
        assert_eq!(world.ran(&["web"], NOW, none).0, 0);
        world.publish(sites, &names(400, "b"), "b");
        let (_, said) = world.ran(&["web"], NOW + 8 * HOUR, none);
        assert!(
            said.contains("phishing-database: the version sent is refused"),
            "{said}"
        );
        assert_eq!(world.text_of(sites.word), names(1_000, "a"));
        let (_, said) = world.ran(&["web"], NOW + 25 * HOUR, none);
        assert!(
            said.contains("phishing-database: 400 entries, a new version"),
            "{said}"
        );
        assert_eq!(world.text_of(sites.word), names(400, "b"));
    }

    /// Verifies: REQ-PROGDATA-3. Technique: fault-injection. Oracle: specification.
    /// A list of the set whose record of what is known of it does not read
    /// -- written over, cut -- is no list the set holds: it is asked whole,
    /// unconditionally, and the next set holds it with its record again.
    /// Inputs: a record overwritten with what no record says. Judged by:
    /// the request the server heard, and the record read back.
    #[test]
    fn a_list_whose_record_does_not_read_is_asked_whole() {
        let world = World::new();
        world.publish_all("1");
        assert_eq!(world.ran(&["web"], NOW, joining).0, 0);
        std::fs::write(set::kept_file(&world.set(), "easylist"), "no record\n")
            .expect("written over");
        let heard = world.heard().len();
        let (status, said) = world.ran(&["web"], NOW + HOUR, joining);
        assert_eq!(status, 0, "{said}");
        let asked: Vec<(String, bool)> = world.heard().split_off(heard);
        assert_eq!(asked, [("/data/easylist".to_owned(), false)]);
        assert_eq!(world.kept_of("easylist").fetched, NOW + HOUR);
    }

    /// Verifies: REQ-PROGDATA-7. Technique: scenario. Oracle: specification.
    /// Until a list is fetched once, the image's baseline is its last good
    /// version: a machine whose publishers cannot be reached reads the
    /// baseline's set. Inputs: an integration test with no server answering.
    /// Judged by: the brief ("the image carries a baseline").
    #[test]
    fn a_machine_that_reaches_nothing_reads_the_image_s_baseline() {
        let world = World::new();
        let baseline = world.baseline().join("web");
        std::fs::create_dir_all(&baseline).expect("a baseline");
        let easylist = row("easylist");
        let known = Kept {
            fetched: NOW - 24 * HOUR,
            since: NOW - 24 * HOUR,
            entries: 2,
            tag: None,
            modified: Some("Sun, 27 Dec 2026 03:58:00 GMT".to_owned()),
            until: None,
            ends: Vec::new(),
        };
        std::fs::write(set::list_file(&baseline, "easylist"), text(easylist, "0"))
            .expect("written");
        std::fs::write(set::kept_file(&baseline, "easylist"), known.to_string()).expect("written");
        // Nothing is published: every fetch is answered 404.
        let (status, said) = world.ran(&["web"], NOW, none);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("web: easylist: asked 1440 minutes ago"),
            "{said}"
        );
        assert!(
            said.contains(
                "easyprivacy: its server has nothing at its address (404); nothing is kept of it"
            ),
            "{said}"
        );
        assert_eq!(world.text_of("easylist"), text(easylist, "0"));
        assert_eq!(world.kept_of("easylist"), known);
        // A list of the baseline is asked after once due, with its date.
        world.publish(easylist, &text(easylist, "0"), "0");
        world.published.publish(
            "/data/easylist",
            Document {
                status: Some(304),
                ..Document::default()
            },
        );
        let (_, said) = world.ran(&["web"], NOW + 3 * 24 * HOUR, none);
        assert!(said.contains("easylist: 2 entries, unchanged"), "{said}");
        assert_eq!(world.kept_of("easylist").fetched, NOW + 3 * 24 * HOUR);
    }

    /// Verifies: REQ-PROGDATA-2. Technique: partition. Oracle: specification.
    /// A list whose `Expires` does not read is asked as its row says, and the
    /// line is said. Inputs: a line of no period. Judged by: the module's
    /// statement.
    #[test]
    fn a_list_whose_expiry_does_not_read_is_asked_as_its_row_says() {
        let world = World::new();
        world.publish_all("1");
        let quick = row("ublock-quick-fixes");
        world.publish(quick, "! Title: Quick fixes\n! Expires: soon\n##.ad\n", "1");
        assert_eq!(world.ran(&["web"], NOW, none).0, 0);
        let (_, said) = world.ran(&["web"], NOW + HOUR, none);
        assert!(
            said.contains("<4>atomos-feeds: web: ublock-quick-fixes: the list's `Expires` line"),
            "{said}"
        );
        assert!(
            said.contains(
                "ublock-quick-fixes: asked 60 minutes ago, and again 7200 minutes after that"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-PROGDATA-4. Technique: fault-injection. Oracle: specification.
    /// A program's directory that cannot be made, a set that cannot be staged,
    /// and a confirmation that cannot be written each end the run with 2, said.
    /// Inputs: fault injection at the file system. Judged by: the module's exit
    /// statuses.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_set_that_cannot_be_written_ends_the_run_with_two() {
        let world = World::new();
        world.publish_all("1");
        std::fs::write(world.directory.path().join("data"), b"").expect("a file in its place");
        let (status, said) = world.ran(&["web"], NOW, none);
        assert_eq!(status, 2);
        assert!(said.contains("web: its directory"), "{said}");
        std::fs::remove_file(world.directory.path().join("data")).expect("removed");
        std::fs::create_dir_all(world.program().join(set::STAGED).join("held")).expect("made");
        std::fs::set_permissions(
            world.program().join(set::STAGED),
            std::fs::Permissions::from_mode(0o500),
        )
        .expect("read-only");
        let (status, said) = world.ran(&["web"], NOW, none);
        std::fs::set_permissions(
            world.program().join(set::STAGED),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("writable");
        assert_eq!(status, 2, "{said}");
        assert!(said.contains("web: its set could not be written"), "{said}");
        assert_eq!(world.ran(&["web"], NOW, none).0, 0);
        std::fs::set_permissions(world.set(), std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let (status, said) = world.ran(&["web"], NOW + 8 * HOUR, none);
        std::fs::set_permissions(world.set(), std::fs::Permissions::from_mode(0o755))
            .expect("writable");
        assert_eq!(status, 2, "{said}");
        assert!(said.contains("web: phishing-database:"), "{said}");
    }

    /// Verifies: REQ-PROGDATA-3. Technique: fault-injection. Oracle: specification.
    /// A remembrance that cannot be written is said, and the run goes on.
    /// Inputs: fault injection (a directory in a file's place). Judged by: the
    /// module's statement (no silent skip).
    #[test]
    fn a_remembrance_that_cannot_be_written_is_said() {
        let world = World::new();
        world.publish_all("1");
        assert_eq!(world.ran(&["web"], NOW, refusing).0, 0);
        let quick = row("ublock-quick-fixes");
        std::fs::create_dir_all(refused_file(&world.program(), quick).join("held")).expect("made");
        world.publish(quick, &text(quick, "2"), "2");
        let (status, said) = world.ran(&["web"], NOW + 4 * 24 * HOUR, refusing);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("<4>atomos-feeds: ") && said.contains("ublock-quick-fixes.refused"),
            "{said}"
        );
        let (status, said) = world.ran(&["web"], NOW + 8 * 24 * HOUR, joining);
        assert_eq!(status, 0, "{said}");
        assert!(
            said.contains("<4>atomos-feeds: web: ublock-quick-fixes:"),
            "{said}"
        );
        // A server's wait that cannot be remembered is said, and the list
        // is asked again at the next run.
        let hagezi = row("hagezi-threats");
        std::fs::create_dir_all(kept::waiting_file(&world.program(), hagezi.word).join("held"))
            .expect("made");
        world.published.publish(
            "/data/hagezi-threats",
            Document {
                status: Some(429),
                retry_after: Some("7200".to_owned()),
                ..Document::default()
            },
        );
        let (status, said) = world.ran(&["web"], NOW + 9 * 24 * HOUR, joining);
        assert_eq!(status, 0, "{said}");
        assert!(said.contains("hagezi-threats.waiting: "), "{said}");
    }

    /// Verifies: REQ-PROGDATA-9. Technique: partition. Oracle: specification.
    /// The words a unit starts a run with, and each refused with its reason.
    /// Inputs: equivalence classes over the grammar. Judged by: [`Unasked`]'s
    /// statement.
    #[test]
    fn a_run_is_asked_by_its_unit_s_words_and_no_others() {
        let words = |words: &[&str]| invoked(&words.iter().map(OsString::from).collect::<Vec<_>>());
        assert_eq!(
            words(&[
                "web",
                "--language",
                "de",
                "--language",
                "fr",
                "--from",
                "https://gw.lan/web/"
            ]),
            Ok(Invocation {
                program: Program::Web,
                languages: vec!["de".to_owned(), "fr".to_owned()],
                origin: Origin::Router("https://gw.lan/web/".to_owned()),
                serving: false,
            })
        );
        assert_eq!(
            words(&["web", "--serving"]).map(|invocation| invocation.serving),
            Ok(true)
        );
        for (asked, why) in [
            (&[][..], "no program"),
            (&["mail"][..], "is no program"),
            (&["web", "--language", "DE"][..], "ISO 639"),
            (&["web", "--language"][..], "ISO 639"),
            (
                &["web", "--from", "http://gw.lan/web/"][..],
                "HTTPS, ending in",
            ),
            (
                &["web", "--from", "https://gw.lan/web"][..],
                "HTTPS, ending in",
            ),
            (&["web", "--from", "https://"][..], "HTTPS, ending in"),
            (
                &["web", "--from", "https://user:key@gw.lan/web/"][..],
                "no user, query or fragment",
            ),
            (
                &["web", "--from", "https://gw.lan/web/?a=/"][..],
                "no user, query or fragment",
            ),
            (
                &["web", "--from", "https://gw.lan/web#/"][..],
                "no user, query or fragment",
            ),
            (
                &["web", "--serving", "--from", "https://gw.lan/web/"][..],
                "never from another router",
            ),
            (&["web", "--fast"][..], "an unknown word"),
        ] {
            let error: Unasked = words(asked).expect_err("refused");
            assert!(error.why.contains(why), "{asked:?}: {}", error.why);
            assert!(
                error
                    .to_string()
                    .contains("`atomos-feeds data` is started as")
            );
        }
        let world = World::new();
        let (status, said) = world.ran(&["mail"], NOW, none);
        assert_eq!(status, 2);
        assert!(said.contains("\"mail\" is no program"), "{said}");
    }

    /// Verifies: REQ-PROGDATA-6. Technique: partition. Oracle: specification.
    /// The machine's context names the machine's places and the steps
    /// registered, and says them. Judged by: the module's constants.
    #[test]
    fn the_machine_s_context_is_the_machine_s_places() {
        let context = Context::of_the_machine(NOW, Checked::Not(Unchecked::TestAuthority));
        assert_eq!(context.directory, Path::new(super::DIRECTORY));
        assert_eq!(context.baseline, Path::new(super::BASELINE));
        assert_eq!((context.source)(row("easylist")), row("easylist").source);
        assert_eq!(
            (context.steps)(Kind::Filter).len(),
            crate::data::step::of(Kind::Filter).len()
        );
        assert_eq!(
            (context.rows)(Program::Web, None),
            catalogue::taken(Program::Web, None)
        );
        let _publishers = (context.client)(&Origin::Publishers);
        assert!(format!("{context:?}").contains("/var/lib/atomos-feeds/data"));
    }
}
