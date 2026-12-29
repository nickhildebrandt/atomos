// SPDX-License-Identifier: Apache-2.0

//! A QEMU test's record read into the parts its time went to, which add up
//! to it (the module above says what a part is).
//!
//! - Each span of the test's own track is a part by its name -- the test's
//!   own work (its phase `other`) a rest -- and a program's, `<n> <program>
//!   <command>`, by its program and command and by what its own timeline's
//!   routes say they did, the workspace's path written `<workspace>`: its
//!   number among the test's programs is no part of what it was, and moves
//!   when a program is added before it.
//! - A **holder** is the time a console's claims are answered in: for a
//!   machine the harness started -- one its record keeps a console of --
//!   every span the test asked it in (phase `asked-inside`, named `... of
//!   <machine>`), one part, `asked of <machine>`, whether or not its console
//!   could be read; for a console a program kept, that program's part.
//! - Where every console of a holder the record keeps was read, and says
//!   the test daemon's answers -- a line each, `TESTD ... took=<ms>`
//!   (`atomos_test_world::answer`) -- the holder's part is broken within
//!   into a part a claim and the rest beside them ([`Part::within`]). A
//!   claim is a part by its id, who answered it, the machine and its start,
//!   and the boot of that start it was answered in (each kernel's restart
//!   begins the next), its seconds those of every answer to it there.
//! - A holder's claims are held to its spans: taken in the order first
//!   answered, each whole while the holder's time lasts, the one it ends in
//!   cut to what is left, those after it nought. What its claims were
//!   answered in beyond its spans -- while the test did something else --
//!   is said, and in no part, so that no second stands in two parts.
//! - What the test whole took beyond its spans -- a record cut short -- is
//!   a rest of its own.
//!
//! What of the record could not be read -- a console left out, one in no
//! machine's or program's name -- is said, and its holder is not broken
//! within: compared whole, as a record whose consoles were not kept is.

use std::path::{Path, PathBuf};

use atomos_test_record::qemu::timeline::{self, Described};

/// The metadata event of where the test ran (`atomos_testkit::evidence`'s
/// `RECORD`, the one name, held so by a test).
pub(crate) const RECORD: &str = "record";

/// The metadata event of a console the record keeps
/// (`atomos_testkit::evidence`'s `CONSOLE`).
pub(crate) const CONSOLE: &str = "console";

/// The counter of how long the host's tasks waited
/// (`atomos_testkit::evidence`'s `HOST_WAITED`).
pub(crate) const HOST_WAITED: &str = "the host's tasks waited";

/// The counter of how long the test and its machines waited
/// (`atomos_testkit::evidence`'s `TEST_WAITED`).
pub(crate) const TEST_WAITED: &str = "the test's tasks waited";

/// The phase of the test's own work: a rest.
const OWN_WORK: &str = "other";

/// The phase a machine is asked in.
const ASKED: &str = "asked-inside";

/// The phases of a program the test ran to its end.
const PROGRAMS: [&str; 4] = ["build", "install", "atomos-test", "program"];

/// The line a machine's kernel says as it restarts: the next boot begins.
const RESTARTED: &str = "reboot: Restarting system";

/// The most a kept console decodes to: its first mebibyte and its last
/// fifteen, and the line between (`atomos_testkit::evidence::Bounds`), with
/// room to spare.
const CONSOLE_BYTES: u64 = 64 << 20;

/// Where the workspace's path stood in what a program's timeline says.
const WORKSPACE: &str = "<workspace>";

/// One part of a test's time.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Part {
    /// What it was.
    pub(crate) name: String,
    /// Its seconds.
    pub(crate) seconds: f64,
    /// Whether the record names what it was; else it is a rest.
    pub(crate) named: bool,
    /// What a holder of claims breaks into, where its consoles were read:
    /// each claim, then the rest beside them, adding up to its seconds;
    /// none where it is no holder or is not broken.
    pub(crate) within: Vec<Part>,
}

/// How long some task waited for each of the three over a test's time, in
/// seconds: where at least one reading said it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct Waited {
    /// For a processor.
    pub(crate) processors: Option<f64>,
    /// For the disks.
    pub(crate) disks: Option<f64>,
    /// For memory.
    pub(crate) memory: Option<f64>,
}

/// Where a test ran, and the load it met.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Ran {
    /// The host's name, where the record says it.
    pub(crate) host: Option<String>,
    /// The processors the test could run on.
    pub(crate) processors: Option<u64>,
    /// How long the host's tasks waited.
    pub(crate) host_waited: Waited,
    /// How long the test and its machines waited, where it ran in a run.
    pub(crate) test_waited: Option<Waited>,
}

/// A test's record, read.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Parts {
    /// The test's seconds, whole.
    pub(crate) took: f64,
    /// Its parts, each name once, in the order each first came; their
    /// seconds add up to [`Self::took`].
    pub(crate) parts: Vec<Part>,
    /// Where it ran.
    pub(crate) ran: Ran,
    /// What of the record could not be read, a line each.
    pub(crate) unread: Vec<String>,
}

/// Why a record could not be read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unread {
    /// Its timeline could not be read.
    #[error("{}", path.display())]
    File {
        /// The timeline.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Its timeline is no timeline.
    #[error("{}", path.display())]
    Timeline {
        /// The timeline.
        path: PathBuf,
        /// Why.
        #[source]
        source: timeline::Unread,
    },
    /// Its timeline says no test whole: its test never ended.
    #[error("{} says no test whole: its test did not end", path.display())]
    Unended {
        /// The timeline.
        path: PathBuf,
    },
}

/// Why a console the record keeps could not be read.
#[derive(Debug, thiserror::Error)]
enum Undecoded {
    /// Its file could not be read.
    #[error("it could not be read")]
    File(#[source] std::io::Error),
    /// It is no gzip, or holds more than a kept console can.
    #[error("it is no gzip of at most {CONSOLE_BYTES} bytes")]
    Gzip(#[source] atomos_archive_decoder::Error),
}

/// What holds the claims a console says: the time a machine was asked, or
/// a program's.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Holder {
    /// A machine the harness started, by what its events call it.
    Machine(String),
    /// A program the test ran, by its number among them.
    Program(u64),
}

/// The claims of one holder, each by its name and its seconds.
#[derive(Debug, Default)]
struct Claims {
    /// Each claim and its seconds, in the order first answered.
    each: Vec<(String, f64)>,
}

impl Claims {
    /// `seconds` more of the claim `name`.
    fn add(&mut self, name: String, seconds: f64) {
        match self.each.iter_mut().find(|(known, _)| *known == name) {
            Some((_, sum)) => *sum += seconds,
            None => self.each.push((name, seconds)),
        }
    }
}

/// A holder of claims as the record is read: what it is, the claims its
/// consoles say -- none where one of them could not be read -- and the
/// name of its part, once a span of it was read.
#[derive(Debug)]
struct Held {
    /// What holds them.
    holder: Holder,
    /// Its claims, where every console of it was read.
    claims: Option<Claims>,
    /// Its part's name.
    part: Option<String>,
}

impl Parts {
    /// `seconds` more of the part `name`, named or a rest.
    fn add(&mut self, name: String, seconds: f64, named: bool) {
        match self.parts.iter_mut().find(|part| part.name == name) {
            Some(part) => part.seconds += seconds,
            None => self.parts.push(Part {
                name,
                seconds,
                named,
                within: Vec::new(),
            }),
        }
    }
}

/// The record in the directory `record`, read into its parts ([`of`]).
///
/// # Errors
///
/// Its timeline cannot be read, is no timeline, or says no test whole.
pub(crate) fn read(record: &Path) -> Result<Parts, Unread> {
    let path = record.join(atomos_test_record::qemu::TIMELINE);
    let json = std::fs::read_to_string(&path).map_err(|source| Unread::File {
        path: path.clone(),
        source,
    })?;
    let whole = timeline::read_whole(&json).map_err(|source| Unread::Timeline {
        path: path.clone(),
        source,
    })?;
    of(&whole, &|file| std::fs::read(record.join(file))).ok_or(Unread::Unended { path })
}

/// The record whose timeline is `whole` read into its parts, its other
/// files -- consoles, programs' timelines -- read by `files`: none where
/// the timeline says no test whole.
#[must_use]
pub(crate) fn of(
    whole: &timeline::Whole,
    files: &dyn Fn(&str) -> Result<Vec<u8>, std::io::Error>,
) -> Option<Parts> {
    let test = whole.timed.iter().find(|event| event.phase == "route")?;
    let workspace = whole
        .described
        .iter()
        .find(|fact| fact.name == RECORD)
        .and_then(|fact| fact.text("workspace"))
        .filter(|workspace| !workspace.is_empty());
    let mut parts = Parts {
        took: test.took,
        parts: Vec::new(),
        ran: ran(whole),
        unread: whole.unread.clone(),
    };
    let mut held = holders(&whole.described, files, &mut parts.unread);
    let spans = whole
        .timed
        .iter()
        .filter(|event| event.route == test.name && event.phase != "route");
    let mut spanned = 0.0;
    for span in spans {
        spanned += span.took;
        let program = PROGRAMS
            .contains(&span.phase.as_str())
            .then(|| numbered(&span.name))
            .flatten();
        let name = match program {
            Some((number, rest)) => {
                program_part(files, (number, rest), workspace, &mut parts.unread)
            }
            None => span.name.clone(),
        };
        let holder = match program {
            Some((number, _)) => Some(Holder::Program(number)),
            None if span.phase == ASKED => machine_of(&span.name, &held),
            None => None,
        };
        let name = match held
            .iter_mut()
            .find(|held| Some(&held.holder) == holder.as_ref())
        {
            Some(held) => {
                let part = match &held.holder {
                    Holder::Machine(label) => format!("asked of {label}"),
                    Holder::Program(_) => name,
                };
                held.part = Some(part.clone());
                part
            }
            None => name,
        };
        parts.add(name, span.took, span.phase != OWN_WORK);
    }
    for held in held {
        let Some(claims) = held.claims else {
            continue;
        };
        let Some(name) = held.part else {
            // Answers no span of the test holds: none of their time is in
            // a part.
            let answered: f64 = claims.each.iter().map(|(_, took)| took).sum();
            if answered > 0.0 {
                let holder = match held.holder {
                    Holder::Machine(label) => format!("asked of {label}"),
                    Holder::Program(number) => format!("program {number}"),
                };
                parts.unread.push(format!(
                    "{holder}: its claims were answered in {answered:.1} s while no span of \
                     the test held it, which are in no part"
                ));
            }
            continue;
        };
        for part in parts.parts.iter_mut().filter(|part| part.name == name) {
            part.within = capped(&name, part.seconds, &claims.each, &mut parts.unread);
        }
    }
    let unspanned = test.took - spanned;
    if unspanned.abs() >= 1e-6 {
        parts.add("the test's time no span holds".to_owned(), unspanned, false);
    }
    Some(parts)
}

/// The part `holder` of `seconds` broken into its `claims`, held to its
/// seconds -- taken in order, each whole while they last, the one they end
/// in cut, those after it nought -- then the rest beside them; what the
/// claims took beyond its seconds said in `unread`. None where it holds no
/// claim.
fn capped(
    holder: &str,
    seconds: f64,
    claims: &[(String, f64)],
    unread: &mut Vec<String>,
) -> Vec<Part> {
    if claims.is_empty() {
        return Vec::new();
    }
    let mut left = seconds.max(0.0);
    let mut within = Vec::new();
    for (claim, took) in claims {
        let taken = took.min(left);
        left -= taken;
        within.push(Part {
            name: format!("{claim}, in {holder}"),
            seconds: taken,
            named: true,
            within: Vec::new(),
        });
    }
    let answered: f64 = claims.iter().map(|(_, took)| took).sum();
    if answered - seconds >= 1e-6 {
        unread.push(format!(
            "{holder}: its claims were answered in {answered:.1} s, {:.1} s beyond its \
             {seconds:.1} s -- while the test did something else -- which are in no part",
            answered - seconds
        ));
    }
    within.push(Part {
        name: format!("{holder}, beside its claims"),
        seconds: left,
        named: false,
        within: Vec::new(),
    });
    within
}

/// Where the test of `whole` ran and the load it met, as its record says.
fn ran(whole: &timeline::Whole) -> Ran {
    let fact = whole.described.iter().find(|fact| fact.name == RECORD);
    let waited = |name: &str| {
        let mut waited: Option<Waited> = None;
        for counted in whole.counted.iter().filter(|counted| counted.name == name) {
            let sum = waited.get_or_insert_with(Waited::default);
            for (key, micros) in &counted.values {
                let seconds = micros / 1e6;
                let into = match key.as_str() {
                    "processors" => &mut sum.processors,
                    "disks" => &mut sum.disks,
                    "memory" => &mut sum.memory,
                    _ => continue,
                };
                *into = Some(into.unwrap_or(0.0) + seconds);
            }
        }
        waited
    };
    Ran {
        host: fact
            .and_then(|fact| fact.text("host"))
            .filter(|host| !host.is_empty())
            .map(str::to_owned),
        processors: fact
            .and_then(|fact| fact.count("processors"))
            .filter(|processors| *processors > 0),
        host_waited: waited(HOST_WAITED).unwrap_or_default(),
        test_waited: waited(TEST_WAITED),
    }
}

/// A program's span's number and the rest of its name, `<n> <rest>`.
fn numbered(name: &str) -> Option<(u64, &str)> {
    let (number, rest) = name.split_once(' ')?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((number.parse().ok()?, rest))
}

/// The part a program's span is: `rest`, its program and command, and what
/// the routes of its own timeline, `programs/<number>.json` of the record
/// `files` reads, say they did, the workspace's path `workspace` written
/// [`WORKSPACE`]. A program that kept no timeline is its command alone; one
/// whose timeline cannot be read is too, and said in `unread`.
fn program_part(
    files: &dyn Fn(&str) -> Result<Vec<u8>, std::io::Error>,
    (number, rest): (u64, &str),
    workspace: Option<&str>,
    unread: &mut Vec<String>,
) -> String {
    let file = format!("programs/{number}.json");
    let read = match files(&file) {
        Ok(json) => timeline::read(&String::from_utf8_lossy(&json))
            .map_err(|error| atomos_error::said(&error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(atomos_error::said(&error)),
    };
    let timed = read.unwrap_or_else(|why| {
        unread.push(format!(
            "{file}: {why}, its program is named by its command alone"
        ));
        Vec::new()
    });
    let routes: Vec<String> = timed
        .into_iter()
        .filter(|event| event.phase == "route")
        .map(|event| match workspace {
            Some(workspace) => event.name.replace(workspace, WORKSPACE),
            None => event.name,
        })
        .collect();
    if routes.is_empty() {
        rest.to_owned()
    } else {
        format!("{rest}: {}", routes.join(", "))
    }
}

/// The machine of `held` a span named `name` asked, where one is: the one
/// whose name ends it, ` of <machine>`, the longest such.
fn machine_of(name: &str, held: &[Held]) -> Option<Holder> {
    held.iter()
        .filter_map(|held| match &held.holder {
            Holder::Machine(label) => name
                .strip_suffix(label.as_str())
                .is_some_and(|before| before.ends_with(" of "))
                .then_some(label),
            Holder::Program(_) => None,
        })
        .max_by_key(|label| label.len())
        .map(|label| Holder::Machine(label.clone()))
}

/// The holders of claims each console of `described` names, and the
/// claims each says, read by `files`: a holder one of whose consoles could
/// not be read holds none, and that is said in `unread`, as a console of no
/// holder is.
fn holders(
    described: &[Described],
    files: &dyn Fn(&str) -> Result<Vec<u8>, std::io::Error>,
    unread: &mut Vec<String>,
) -> Vec<Held> {
    let mut held: Vec<Held> = Vec::new();
    for console in described.iter().filter(|fact| fact.name == CONSOLE) {
        let Some(file) = console.text("file") else {
            unread.push("a console's fact names no file".to_owned());
            continue;
        };
        let (holder, place) = match (
            console.text("machine"),
            console.count("start"),
            console.count("program"),
        ) {
            (Some(label), Some(start), _) => (
                Holder::Machine(label.to_owned()),
                format!("on {label}, start {start}"),
            ),
            (_, _, Some(number)) => {
                let inside = console.text("inside").unwrap_or(file);
                let machine = inside
                    .split_once('/')
                    .and_then(|(_, rest)| rest.split_once('/'))
                    .map_or(inside, |(_, machine)| machine);
                (Holder::Program(number), format!("on {machine}"))
            }
            _ => {
                unread.push(format!(
                    "{file}: of no machine and no program, its claims are in no part"
                ));
                continue;
            }
        };
        let index = if let Some(index) = held.iter().position(|known| known.holder == holder) {
            index
        } else {
            held.push(Held {
                holder,
                claims: Some(Claims::default()),
                part: None,
            });
            held.len() - 1
        };
        let text = match decoded(files(file)) {
            Ok(text) => text,
            Err(why) => {
                unread.push(format!(
                    "{file}: {}, its claims are in no part: what holds them is compared whole",
                    atomos_error::said(&why)
                ));
                held[index].claims = None;
                continue;
            }
        };
        let Some(claims) = held[index].claims.as_mut() else {
            continue;
        };
        let mut boot = 1;
        for line in text.lines() {
            if line.contains(RESTARTED) {
                boot += 1;
                continue;
            }
            let Some(answer) = atomos_test_world::answer::Answer::read(line) else {
                continue;
            };
            let Some(took) = answer.took else {
                continue;
            };
            let speaker = match answer.speaker {
                atomos_test_world::answer::Speaker::Machine => "",
                atomos_test_world::answer::Speaker::Prober => " probed",
                atomos_test_world::answer::Speaker::Run => " run",
            };
            claims.add(
                format!("claim {}{speaker} {place}, boot {boot}", answer.id),
                std::time::Duration::from_millis(took).as_secs_f64(),
            );
        }
    }
    held
}

/// The text of a console kept, gzip, `packed` as it was read.
///
/// # Errors
///
/// It could not be read, or is no gzip within [`CONSOLE_BYTES`].
fn decoded(packed: Result<Vec<u8>, std::io::Error>) -> Result<String, Undecoded> {
    let packed = packed.map_err(Undecoded::File)?;
    let text = atomos_archive_decoder::decode(
        atomos_archive_decoder::Gzip,
        &packed,
        atomos_archive_decoder::Bounds {
            expanded_bytes: CONSOLE_BYTES,
            memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
        },
    )
    .map_err(Undecoded::Gzip)?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}
