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
//! - A **holder** is the time claims are answered in: for a machine the
//!   harness started -- one the record's `starts` name -- every span the
//!   test asked it in (phase `asked-inside`, named `... of <machine>`), one
//!   part, `asked of <machine>`; for a program whose consoles' answers the
//!   record's `claims` place into it (`program <n>`), that program's part.
//! - The record's one reader, `atomos_test_record::qemu::Kept`, hands each
//!   start of a machine the test daemons' answers said in it -- a line
//!   each, `TESTD ... took=<ms>` (`atomos_test_world::answer`) -- and the
//!   holder's part is broken within into a part a claim and the rest beside
//!   them ([`Part::within`]). A claim is a part by its id, who answered it,
//!   and the machine and its start it was answered in -- a restart of its
//!   own one start, a reset another, each where the harness began it --,
//!   its seconds those of every answer to it there; one a program's
//!   machines answered by its id and who answered it, the program's
//!   machines' answers to one id summed, which the record does not tell
//!   apart.
//! - A holder's claims are held to its spans: taken in the order first
//!   answered, each whole while the holder's time lasts, the one it ends in
//!   cut to what is left, those after it nought. What its claims were
//!   answered in beyond its spans -- while the test did something else --
//!   is said, and in no part, so that no second stands in two parts.
//! - What the test whole took beyond its spans -- a record cut short -- is
//!   a rest of its own.
//!
//! What the record's claims hold that no holder takes -- an answer said in
//! a console of the workspace's own, in no machine's start and no
//! program's -- is said, and in no part. A record whose `starts` and
//! `claims` its reader refuses -- of another version, the first form that
//! said none among them (decision 0082) -- is not read at all.

use std::path::{Path, PathBuf};

use atomos_test_record::qemu::{
    self, Activity, Claim, Evidence, HOST_WAITED, Place, RECORD, TEST_WAITED,
};
use atomos_test_world::answer::{Answer, Speaker};

use crate::bench::timeline;

/// The phases of a program the test ran to its end.
const PROGRAMS: [Activity; 4] = [
    Activity::Build,
    Activity::Install,
    Activity::Tested,
    Activity::Program,
];

/// Where the workspace's path stood in what a program's timeline says.
const WORKSPACE: &str = "<workspace>";

/// One part of a test's time.
#[derive(Debug, Clone, PartialEq)]
pub struct Part {
    /// What it was.
    pub name: String,
    /// Its seconds.
    pub seconds: f64,
    /// Whether the record names what it was; else it is a rest.
    pub named: bool,
    /// What a holder of claims breaks into, where the record places claims
    /// into it: each claim, then the rest beside them, adding up to its
    /// seconds; none where it is no holder or holds no claim.
    pub within: Vec<Part>,
}

/// How long some task waited for each of the three over a test's time, in
/// seconds: where at least one reading said it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Waited {
    /// For a processor.
    pub processors: Option<f64>,
    /// For the disks.
    pub disks: Option<f64>,
    /// For memory.
    pub memory: Option<f64>,
}

/// Where a test ran, and the load it met.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Ran {
    /// The host's name, where the record says it.
    pub host: Option<String>,
    /// The processors the test could run on.
    pub processors: Option<u64>,
    /// How long the host's tasks waited.
    pub host_waited: Waited,
    /// How long the test and its machines waited, where it ran in a run.
    pub test_waited: Option<Waited>,
}

/// A test's record, read.
#[derive(Debug, Clone, PartialEq)]
pub struct Parts {
    /// The test's seconds, whole.
    pub took: f64,
    /// Its parts, each name once, in the order each first came; their
    /// seconds add up to [`Self::took`].
    pub parts: Vec<Part>,
    /// Where it ran.
    pub ran: Ran,
    /// What of the record could not be read, a line each.
    pub unread: Vec<String>,
}

/// Why a record could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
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
    /// Its starts and claims could not be read by their one reader.
    #[error(transparent)]
    Kept(#[from] qemu::Unread),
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

/// A holder of claims as the record is read: what it is, the claims the
/// record places into it, and the name of its part, once a span of it was
/// read.
#[derive(Debug)]
struct Held {
    /// What holds them.
    holder: Holder,
    /// Its claims.
    claims: Claims,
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
/// Its timeline cannot be read, is no timeline, or says no test whole; its
/// starts and claims cannot be read by their one reader.
pub fn read(record: &Path) -> Result<Parts, Unread> {
    let evidence = Evidence::in_directory(record);
    let path = evidence.timeline();
    let json = std::fs::read_to_string(&path).map_err(|source| Unread::File {
        path: path.clone(),
        source,
    })?;
    let whole = timeline::read_whole(&json).map_err(|source| Unread::Timeline {
        path: path.clone(),
        source,
    })?;
    let kept = qemu::Kept::read(&evidence)?;
    of(&whole, &kept, &|number| {
        std::fs::read(evidence.program(number))
    })
    .ok_or(Unread::Unended { path })
}

/// The record whose timeline is `whole` and whose starts and claims are
/// `kept` read into its parts, the timeline of its `n`th program read by
/// `files`: none where the timeline says no test whole.
#[must_use]
pub fn of(
    whole: &timeline::Whole,
    kept: &qemu::Kept,
    files: &dyn Fn(usize) -> Result<Vec<u8>, std::io::Error>,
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
    let mut held = holders(kept, &mut parts.unread);
    let spans = whole
        .timed
        .iter()
        .filter(|event| event.route == test.name && event.phase != "route");
    let mut spanned = 0.0;
    for span in spans {
        spanned += span.took;
        let program = PROGRAMS
            .iter()
            .any(|activity| activity.word() == span.phase)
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
            None if span.phase == Activity::AskedInside.word() => machine_of(&span.name, &held),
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
        parts.add(name, span.took, span.phase != Activity::Other.word());
    }
    // Each part's claims, of every holder that is the part: two programs of
    // one command and routes are one part, which holds the claims of both.
    let mut broken: Vec<(String, Claims)> = Vec::new();
    for held in held {
        let claims = held.claims;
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
        let index = broken
            .iter()
            .position(|(known, _)| *known == name)
            .unwrap_or_else(|| {
                broken.push((name, Claims::default()));
                broken.len() - 1
            });
        for (claim, took) in claims.each {
            broken[index].1.add(claim, took);
        }
    }
    for (name, claims) in broken {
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
    files: &dyn Fn(usize) -> Result<Vec<u8>, std::io::Error>,
    (number, rest): (u64, &str),
    workspace: Option<&str>,
    unread: &mut Vec<String>,
) -> String {
    let file = format!("{}/{number}.json", qemu::PROGRAMS);
    let read = match files(usize::try_from(number).unwrap_or(usize::MAX)) {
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

/// The holders of claims the record `kept` names, and the claims it places
/// into each: each machine its starts name, the answers said in each of its
/// starts, and each program whose consoles' answers it places into it.
/// What no holder takes -- an answer of the workspace's own consoles, a
/// start that names no machine, a line that reads as no answer -- is said
/// in `unread`, and in no part.
fn holders(kept: &qemu::Kept, unread: &mut Vec<String>) -> Vec<Held> {
    let mut held: Vec<Held> = Vec::new();
    let mut index = |holder: Holder| {
        if let Some(index) = held.iter().position(|known| known.holder == holder) {
            index
        } else {
            held.push(Held {
                holder,
                claims: Claims::default(),
                part: None,
            });
            held.len() - 1
        }
    };
    let mut placed: Vec<(usize, String, &Claim)> = Vec::new();
    for (start, said) in kept.by_start() {
        if start.machine.is_empty() {
            unread.push(format!(
                "start {} names no machine: its claims are in no part",
                start.number
            ));
            continue;
        }
        let at = index(Holder::Machine(start.machine.clone()));
        for claim in said {
            placed.push((
                at,
                format!(" on {}, start {}", start.machine, start.start),
                claim,
            ));
        }
    }
    let mut outside = (0_usize, 0.0);
    for claim in kept.claims() {
        match claim.place {
            Place::Program(number) => {
                let at = index(Holder::Program(u64::from(number)));
                placed.push((at, String::new(), claim));
            }
            Place::Workspace => {
                if let Some(took) = Answer::read(&claim.answer).and_then(|answer| answer.took) {
                    outside.0 += 1;
                    outside.1 += std::time::Duration::from_millis(took).as_secs_f64();
                }
            }
            Place::Start(_) => {}
        }
    }
    if outside.0 > 0 {
        unread.push(format!(
            "answers of {:.1} s, {} of them, were placed into no start and no program -- said \
             on the workspace's own consoles, or in a transcript whose starts could not be \
             placed --, which are in no part",
            outside.1, outside.0
        ));
    }
    for (at, place, claim) in placed {
        let Some(answer) = Answer::read(&claim.answer) else {
            unread.push(format!(
                "an answer of transcript {} reads as none: it is in no part",
                claim.transcript
            ));
            continue;
        };
        let Some(took) = answer.took else {
            continue;
        };
        let speaker = match answer.speaker {
            Speaker::Machine => "",
            Speaker::Prober => " probed",
            Speaker::Run => " run",
        };
        held[at].claims.add(
            format!("claim {}{speaker}{place}", answer.id),
            std::time::Duration::from_millis(took).as_secs_f64(),
        );
    }
    held
}
