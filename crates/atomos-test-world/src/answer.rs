// SPDX-License-Identifier: Apache-2.0

//! The test daemon's answer to one claim, as a line (`docs/boot/testd.md`,
//! "What it says"): what the daemon inside a machine says of each claim it
//! answers, and what the prober says of each claim it asks from a network.
//!
//! ```text
//! TESTD failed tests:sysctl-forwarding [tests.sysctl:14:7]<TAB>/proc/sys/net/ipv4/ip_forward holds "1"<TAB>took=3<TAB>expected=0<TAB>found=1
//! ```
//!
//! (each `<TAB>` a tab)
//! The word after the prefix is the [`Verdict`]; the prober says `probed`
//! before it, and `atomos test`, of a claim it answers itself, `run`
//! ([`Speaker`]). Then the claim's id, its origin in brackets, and
//! -- after a tab, where there is anything to say -- the reason, then each
//! value the answer has, `key=value`, in the order of [`Key`]: the network
//! the claim was asked from, how long asking it took in milliseconds, what
//! the machine's host took from it meanwhile where it failed on a virtual
//! machine ([`Taken`]), the value the claim expects and the one the machine
//! was found to hold; and
//! the evidence of the answer, which a daemon says of every claim it
//! answers, held or not (roadmap M0.268): the claim's kind, what was asked
//! -- its fields --, the raw answer the verdict was drawn from, and when the
//! verdict was given, in milliseconds since the Unix epoch by the clock of
//! whoever answered. What was asked and the raw answer are each said whole
//! where they are a value of at most [`SHOWN`] bytes, and otherwise by their
//! length and SHA-256 ([`Said`]): a file's contents or a command's output
//! by those alone, since they may hold a secret beside what was sought.
//! The reason and every value are escaped as a field of the claims file is
//! ([`crate::escape`]), so that no output of the machine's -- a file's
//! contents, a page's body -- breaks the line or reads as a field of its own.
//!
//! ```text
//! TESTD ok system:hostname/live [hostname:4]<TAB><TAB>took=2<TAB>kind=file-equals<TAB>asked=/etc/hostname\tgw<TAB>raw=gw<TAB>at=1798134594000
//! ```
//!
//! The line stands anywhere on a line of a serial console, after what the
//! kernel or the journal put before it, and may end in the carriage return a
//! console adds; it is read from the first `TESTD ` on it. The daemon that
//! writes it and every reader -- `atomos test`, which builds its record of the
//! run from it -- hold it by this one definition (§5d rule 28).

use std::fmt::Write as _;

use crate::clock::decimal;

/// What every line of a test daemon's begins with.
pub const PREFIX: &str = "TESTD ";

/// The word the prober says after [`PREFIX`], before its verdict.
pub const PROBED: &str = "probed ";

/// The word `atomos test` says after [`PREFIX`], before the verdict of a
/// claim it answers itself.
pub const RUN: &str = "run ";

/// What another writer's line begins with where a serial console puts it
/// into an answer's: the kernel's time, `[    3.1]`, or systemd's status,
/// `[  OK  ]`.
pub const INTERRUPTED: char = '[';

/// The kind of a claim that freezes, kills or starves the workload to prove
/// the base keeps serving (decision 0152): the claims file's kind field, by
/// which the daemon asks it in the attack round alone.
pub const ATTACK: &str = "attack";

/// The longest the daemon waits before it takes this server's voter: the
/// other voters' quorum waited for as long as a start of k3s takes (240 s),
/// a pause between two looks (2 s) and one look past it (20 s: the
/// members asked of the member on the server, then its metrics). What the
/// harness adds to its own patience with a breaker that takes a voter, and
/// with the line's question whether the quorum is kept.
pub const VOTER_WAITED: std::time::Duration = std::time::Duration::from_secs(240 + 2 + 20);

/// What a claim's command or its breaker takes away from the machine for
/// the while it runs, beyond what it is about (decision 0148, amended
/// 2026-12-26): the claims file's first field of an [`ATTACK`], and the
/// breakers file's last field of a breaker that takes this server's voter.
/// Said by the claim that does it, never by a list of names, so that the
/// daemon asks before it takes, and the next claim of its sort is asked so
/// too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Takes {
    /// The workload alone: what it freezes, kills or starves is the
    /// workload's, held to its own bound.
    Workload,
    /// This server's voter of its cluster's etcd with it: k3s frozen,
    /// starved, stopped or killed (decision 0148) -- taken only while the
    /// other voters keep the cluster's quorum without it.
    Voter,
}

impl Takes {
    /// Every one there is.
    pub const ALL: [Self; 2] = [Self::Workload, Self::Voter];

    /// The word the claims and breakers files write it in.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Workload => "workload",
            Self::Voter => "voter",
        }
    }

    /// The one `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|takes| takes.word() == word)
    }
}

/// Why the daemon says an attack is asked elsewhere: the round that asks it
/// is a start's attack round, which this start or this round on the
/// daemon's line does not ask -- never where it held or failed, so that a
/// round on the line, which makes no attack, does not count one held before
/// as lost (decision 0152).
pub const THE_ATTACK_ROUND: &str =
    "the attack round's, which this start does not ask (decision 0152)";

/// Why the daemon says a claim of its cluster's is asked elsewhere at a
/// start whose cluster's other members are all gone (`alone` on its line;
/// decision 0148, amended 2026-12-27): asked on the line once a member is
/// back, which the harness holds it to -- never against no quorum at all,
/// and never left unsaid.
pub const THE_CLUSTER_AWAY: &str =
    "its cluster's, whose other members were gone at this start: asked once one is back";

/// What the daemon is told on its line to start the machine again with
/// every other member of its cluster gone (decision 0148, amended
/// 2026-12-27): the start marked so first, which then asks none of the
/// cluster's claims ([`THE_CLUSTER_AWAY`]).
pub const ALONE: &str = "alone";

/// The word the daemon is asked a unit's state on its line with, `state
/// <unit>`, and answers `TESTD state <unit>\t<ActiveState>` -- what the
/// harness reads of k3s while its cluster's other members are gone.
pub const STATE: &str = "state";

/// The word the daemon is asked on its line to wait for a unit's start
/// with, `ready <unit>`: systemd's word that the unit started, waited for
/// as long as a claim that takes the voter waits ([`VOTER_WAITED`]), and
/// answered `TESTD ready <unit>` -- or after a tab why not -- what the
/// harness waits for of k3s once a member of its cluster is back.
pub const READY: &str = "ready";

/// What a start alone says of the machine before it asks any claim, each
/// unit with the state it has to have (decision 0148, amended 2026-12-27):
/// the machine's own targets reached -- its login and services up, its
/// boot's assessment done -- k3s's authorities laid down, which need no
/// other member, and k3s waiting for a quorum, neither failed nor given up.
/// The daemon says each as it says `state <unit>` ([`STATE`]), each that
/// has to be `active` once systemd said it started -- so that k3s is read
/// once its own start runs, its authorities' done -- and the harness holds
/// each to its state.
pub const ALONE_STATES: [(&str, &str); 4] = [
    ("multi-user.target", "active"),
    ("boot-complete.target", "active"),
    ("atomos-k3s-authorities.service", "active"),
    ("k3s.service", "activating"),
];

/// The word the prober is told on its line to have its DHCP servers answer
/// with routes aimed at what the machine's tunnels carry, `lease <carrier>`,
/// and answers `TESTD probed lease <carrier>` once the machine renewed its
/// lease -- or after a tab why not (attack-r7-1, CVE-2024-3661).
pub const LEASE: &str = "lease";

/// The carriers of a hostile server's routes, by the words [`LEASE`] takes,
/// in the order the harness leases them: option 121 alone (RFC 3442),
/// option 249 alone (Microsoft's number of the same), and option 33 beside
/// the router of option 3 (RFC 2132 section 5.8).
pub const CARRIERS: [&str; 3] = ["classless", "microsoft", "classful"];

/// The word [`LEASE`] takes for the answer the servers gave at first: no
/// route at all on a way out, and on a network that is no way out the
/// hostile set by option 121 (finding acts-r5-1).
pub const PLAIN: &str = "plain";

/// The word [`LEASE`] takes for the answer of the server of a network that
/// is no way out with the routes of the site behind its router alone, by
/// option 121 -- routes a provider legitimately sends -- and of a way out's
/// with none.
pub const SITE: &str = "site";

/// Who answered: the daemon inside the machine, of what can be asked from
/// there; the prober, of what is asked from a network; or the run itself --
/// `atomos test` -- of what neither daemon sees: the image it was handed,
/// what crossed the wires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Speaker {
    /// The daemon inside the machine: `TESTD <verdict> ...`.
    Machine,
    /// The prober: `TESTD probed <verdict> ...`.
    Prober,
    /// The run: `TESTD run <verdict> ...`.
    Run,
}

impl Speaker {
    /// Every speaker.
    pub const ALL: [Self; 3] = [Self::Machine, Self::Prober, Self::Run];

    /// What a line of this speaker's begins with.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Machine => PREFIX,
            Self::Prober => "TESTD probed ",
            Self::Run => "TESTD run ",
        }
    }
}

/// What came of asking a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// The machine does what the claim says: `ok`.
    Ok,
    /// It does not: `failed`.
    Failed,
    /// Not a question for whoever said it; the reason names who asks it:
    /// `elsewhere`. Never a pass.
    Elsewhere,
    /// About something not built yet, and it does not hold: `unbuilt`.
    Unbuilt,
    /// Not judged, and why: what it needs was not there to be judged by --
    /// an attack after one whose units outlived their kill, not made -- so
    /// that it neither held nor failed: `unjudged`. Never a pass: a run with
    /// one is not passed (decision 0152).
    Unjudged,
    /// A case of a person's suite the suite itself did not run -- skipped,
    /// or a failure it expects -- and what it said: `skipped`. Neither a
    /// pass nor a failure (decision 0277 §5).
    Skipped,
}

impl Verdict {
    /// Every verdict.
    pub const ALL: [Self; 6] = [
        Self::Ok,
        Self::Failed,
        Self::Elsewhere,
        Self::Unbuilt,
        Self::Unjudged,
        Self::Skipped,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Elsewhere => "elsewhere",
            Self::Unbuilt => "unbuilt",
            Self::Unjudged => "unjudged",
            Self::Skipped => "skipped",
        }
    }

    /// The verdict a word says, where it is one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|verdict| verdict.word() == word)
    }
}

/// How a claim failed: what the one who asked it met in place of what the
/// claim says (M3.226). A breaker names the one its planted fault
/// makes of its claim, and a breaking run counts a claim shown able to fail
/// only where it failed so: a claim that failed in another way -- a
/// question that went unanswered beside a fault that changes an answer --
/// shows nothing of its breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Outcome {
    /// Another answer: what was asked answered, and said something other
    /// than the claim -- another value, another state, a file that is not
    /// there.
    Otherwise,
    /// A refusal: what was asked turned the asker away -- a connection reset
    /// or refused, an error said in place of an answer, access denied.
    Refused,
    /// No answer: nothing came back within the asker's patience -- a
    /// question dropped on its way, a program that never ended.
    Silent,
    /// A stopped unit: the service the claim is about is not running.
    Stopped,
}

impl Outcome {
    /// Every outcome.
    pub const ALL: [Self; 4] = [Self::Otherwise, Self::Refused, Self::Silent, Self::Stopped];

    /// The word the answer line, the breakers file and the daemon's line
    /// say it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Otherwise => "otherwise",
            Self::Refused => "refused",
            Self::Silent => "silent",
            Self::Stopped => "stopped",
        }
    }

    /// The outcome `word` names, where it names one.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|outcome| outcome.word() == word)
    }

    /// What it is, as a person reads it: `another answer`, `a refusal`,
    /// `no answer`, `a stopped unit`.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::Otherwise => "another answer",
            Self::Refused => "a refusal",
            Self::Silent => "no answer",
            Self::Stopped => "a stopped unit",
        }
    }
}

/// What the daemon's line says it did to a claim told to break it
/// (docs/boot/testd.md, "Asked on its line"; 2c3f263df1b): the one reading
/// of `TESTD broke`, which `atomos test` and the test kit's machines both
/// take ([`broken`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken<'a> {
    /// Broken.
    To {
        /// The outcome its breaker plans.
        outcome: Outcome,
        /// Whether the next `break` of it plants another fault.
        another: bool,
    },
    /// Said broken, and the word after the claim names no outcome: empty
    /// where there is none. A breaker said wrong: nothing tells what its
    /// fault makes of the claim.
    Unsaid(&'a str),
    /// Not broken: why, after a tab.
    Not(&'a str),
}

/// The daemon's line `line` read as its answer to breaking the claim `id`:
/// `TESTD broke <id> <outcome>`, ` another` after it where the claim has
/// another fault, or `TESTD broke <id>` and why it was not
/// after a tab -- wherever the console's own words before it end, a
/// carriage return or a line's end after it aside. None where the line is
/// no answer about `id`: another claim, one whose id `id` only begins.
#[must_use]
pub fn broken<'a>(line: &'a str, id: &str) -> Option<Broken<'a>> {
    const SAID: &str = "TESTD broke ";
    let rest = line
        .get(line.find(SAID)? + SAID.len()..)?
        .trim_end_matches(['\r', '\n'])
        .strip_prefix(id)?;
    if let Some(why) = rest.strip_prefix('\t') {
        return Some(Broken::Not(why));
    }
    let word = match rest.strip_prefix(' ') {
        Some(word) => word,
        None if rest.is_empty() => "",
        None => return None,
    };
    let (said, another) = match word.strip_suffix(" another") {
        Some(said) => (said, true),
        None => (word, false),
    };
    Some(
        Outcome::read(said).map_or(Broken::Unsaid(word), |outcome| Broken::To {
            outcome,
            another,
        }),
    )
}

/// What a breaking run makes of a claim asked while it is broken, by the
/// outcome its breaker's fault makes of it, `planted`, and the outcome it
/// was `seen` to have -- none where it held (M3.226): a decision table
/// with one way through for each pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// It held: the claim proves nothing.
    Held,
    /// It failed as the planted fault makes it fail: shown able to fail.
    Shown,
    /// It failed, but not for the planted fault: what was seen, which
    /// shows nothing of the breaker -- the claim stays unproven.
    Astray(Outcome),
}

impl Judged {
    /// The judgement of a claim whose planted fault makes `planted` of it,
    /// seen to fail with `seen`, or to hold where none.
    #[must_use]
    pub fn of(planted: Outcome, seen: Option<Outcome>) -> Self {
        match seen {
            None => Self::Held,
            Some(seen) if seen == planted => Self::Shown,
            Some(seen) => Self::Astray(seen),
        }
    }
}

/// Why a claim that failed while broken, but not as its fault makes it
/// fail -- `planted` -- stays unproven: what was `seen`, and `why` it failed
/// so. Said alike by the daemon's breaking run and by `atomos test`'s
/// window from the networks.
#[must_use]
pub fn astray(planted: Outcome, seen: Outcome, why: &str) -> String {
    format!(
        "failed, but not for this fault: {} where its fault makes {}: {why}",
        seen.said(),
        planted.said()
    )
}

/// A value an answer may carry after its reason, in the order they are
/// written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// `from=`: the network the prober asked the claim from.
    From,
    /// `took=`: how long asking it took, in whole milliseconds.
    Took,
    /// `steal=`: the steal time the machine's host took of its processors
    /// meanwhile, in whole milliseconds ([`Taken::steal`]).
    Steal,
    /// `unaccounted=`: the time every processor of the machine stood still
    /// meanwhile, accounted to nothing, in whole milliseconds
    /// ([`Taken::unaccounted`]); said with `steal=` alone, just after it.
    Unaccounted,
    /// `expected=`: the value the claim expects.
    Expected,
    /// `found=`: the value the machine was found to hold.
    Found,
    /// `kind=`: the claim's kind, as the claims file says it.
    Kind,
    /// `asked=`: what was asked, whole -- the claim's fields, a tab between
    /// two.
    Asked,
    /// `asked-digest=`: what was asked, by its length and SHA-256.
    AskedDigest,
    /// `raw=`: the raw answer the verdict was drawn from, whole.
    Raw,
    /// `raw-digest=`: the raw answer, by its length and SHA-256.
    RawDigest,
    /// `at=`: when the verdict was given, in milliseconds since the Unix
    /// epoch by the answerer's clock.
    At,
    /// `outcome=`: how a claim that failed failed ([`Outcome`]), on every
    /// `failed` line the daemon and the prober write.
    Outcome,
}

impl Key {
    /// Every key, in the order they are written.
    pub const ALL: [Self; 13] = [
        Self::From,
        Self::Took,
        Self::Steal,
        Self::Unaccounted,
        Self::Expected,
        Self::Found,
        Self::Kind,
        Self::Asked,
        Self::AskedDigest,
        Self::Raw,
        Self::RawDigest,
        Self::At,
        Self::Outcome,
    ];

    /// The word before its `=`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::From => "from",
            Self::Took => "took",
            Self::Steal => "steal",
            Self::Unaccounted => "unaccounted",
            Self::Expected => "expected",
            Self::Found => "found",
            Self::Kind => "kind",
            Self::Asked => "asked",
            Self::AskedDigest => "asked-digest",
            Self::Raw => "raw",
            Self::RawDigest => "raw-digest",
            Self::At => "at",
            Self::Outcome => "outcome",
        }
    }
}

/// The most bytes a value is said whole in: what was asked of a claim and
/// a raw answer longer than this are said by their length and digest alone,
/// so that a round of several hundred claims stays a few hundred kilobytes
/// on a serial line. A host name, an address, a mode, a symbolic link's
/// target or a measurement fits; a file or a page does not, and is not
/// meant to.
pub const SHOWN: usize = 256;

/// The length of a SHA-256 digest, in bytes.
pub const DIGEST: usize = 32;

/// The kind of a claim about what is not built, whose fields are its
/// reason and its claim's kind before that claim's own.
const UNBUILT: &str = "unbuilt";

/// The kinds of a page claim, whose fields hold a request's content
/// (`docs/boot/testd.md`, `http` and `http-node`).
const PAGES: [&str; 4] = ["http", "http-not", "http-node", "http-node-not"];

/// Where a page claim's request content stands among its fields:
/// `network, on, url, status, seconds, method, media type, file, content`
/// (`docs/boot/testd.md`, `http` and `http-node`).
const REQUEST_CONTENT: usize = 8;

/// What a daemon said of a value of an answer -- what was asked, or the raw
/// answer: the value whole, or its length and SHA-256 (FIPS 180-4), which
/// prove which bytes it was without holding them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Said {
    /// The value whole, at most [`SHOWN`] bytes of UTF-8.
    Whole(String),
    /// The value by its length in bytes and its digest.
    Digest {
        /// Its length, in bytes.
        length: u64,
        /// Its SHA-256.
        sha256: [u8; DIGEST],
    },
}

impl Said {
    /// A value, said whole where it is text of at most [`SHOWN`] bytes and
    /// otherwise by its length and the digest `sha256` makes of it: what a
    /// claim asked, a mode found, a link's target, a measurement.
    #[must_use]
    pub fn value(bytes: &[u8], sha256: impl FnOnce(&[u8]) -> [u8; DIGEST]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(text) if text.len() <= SHOWN => Self::Whole(text.to_owned()),
            _ => Self::content(bytes, sha256),
        }
    }

    /// Content -- a file's, a command's output, a page -- said by its
    /// length and the digest `sha256` makes of it alone, whatever its
    /// length: it may hold a secret beside what was sought (decision 0277
    /// §6, `file-contains`).
    #[must_use]
    pub fn content(bytes: &[u8], sha256: impl FnOnce(&[u8]) -> [u8; DIGEST]) -> Self {
        Self::Digest {
            length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: sha256(bytes),
        }
    }

    /// Its length in bytes.
    #[must_use]
    pub fn length(&self) -> u64 {
        match self {
            Self::Whole(text) => u64::try_from(text.len()).unwrap_or(u64::MAX),
            Self::Digest { length, .. } => *length,
        }
    }

    /// The value of its key: the text whole, or `<length> sha256:<digest>`
    /// in lower-case hexadecimal.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Whole(text) => text.clone(),
            Self::Digest { length, sha256 } => {
                format!("{length} sha256:{}", atomos_hexadecimal::encode(sha256))
            }
        }
    }

    /// What a claim of `kind` with `fields` -- the claims file's, after its
    /// kind, unescaped -- asked, as an answer line says it: its fields, a
    /// tab between two, said whole where that is short and by its digest
    /// otherwise ([`Said::value`]) -- and a page claim's request content
    /// among them by its length and the digest `sha256` makes of it alone,
    /// whatever its length, since it is content and may be a password
    /// (roadmap M0.268). An unbuilt claim's fields are its reason and its
    /// claim's kind before that claim's own, and a claim asked once a
    /// unit's start is over its unit, its seconds and its claim's kind. The
    /// one way both the test
    /// daemon and `atomos test` say what a claim asked, so that neither
    /// says a request's content the other keeps back.
    #[must_use]
    pub fn asked(kind: &str, fields: &[String], sha256: impl Fn(&[u8]) -> [u8; DIGEST]) -> Self {
        // The claim a wrapper holds, however deep: the kind at `at` past
        // the fields before it, and the wrapper's fields besides.
        let (mut kind, mut before) = (kind, 0);
        while let Some((at, wrapper)) = match kind {
            UNBUILT => Some((1, 2)),
            crate::patience::ONCE_STARTED => Some((2, 3)),
            _ => None,
        } {
            let Some(inner) = fields.get(before + at) else {
                break;
            };
            kind = inner;
            before += wrapper;
        }
        let content = PAGES.contains(&kind).then_some(before + REQUEST_CONTENT);
        let said: Vec<String> = fields
            .iter()
            .enumerate()
            .map(|(at, field)| {
                if Some(at) == content && field != "-" {
                    // Its digest's written form, never the bytes.
                    Self::content(field.as_bytes(), &sha256).written()
                } else {
                    field.clone()
                }
            })
            .collect();
        Self::value(said.join("\t").as_bytes(), &sha256)
    }

    /// The digest form `value` says, where it is one: a length in decimal
    /// digits, a space, `sha256:` and 64 lower-case hexadecimal digits.
    fn digest(value: &str) -> Option<Self> {
        let (length, hex) = value.split_once(" sha256:")?;
        // Lower case alone, the one form a digest is written in.
        let sha256: [u8; DIGEST] = atomos_hexadecimal::decode(hex).ok()?;
        Some(Self::Digest {
            length: decimal(length)?,
            sha256,
        })
    }
}

/// What a virtual machine's host took from it while a claim was asked, in
/// whole milliseconds, as its kernel accounts it (measurement 0520;
/// `atomos_hardware::taken`): the time the host's scheduler kept a runnable
/// processor of it waiting, and the time every processor of it stood still
/// with nothing accounted -- a QEMU stopped, a host that itself stood still
/// -- which no steal time shows. Said first in every failed answer of a
/// virtual machine's, and nowhere else: never by a machine of its own
/// hardware, never of a claim that held (`docs/boot/testd.md`, "What it
/// says").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// The steal time of every processor together.
    pub steal: u64,
    /// The time every processor stood still, steal not among it.
    pub unaccounted: u64,
}

/// The variable of its environment by which the test daemon tells each
/// command it runs whether its machine is a virtual one, which a host may
/// take from -- `1` -- or one of its own hardware -- `0`: the one judgement
/// of it, by every sign the machine gives (`atomos_hardware::hypervisor`),
/// which a claim's script reads rather than judge it again (decision 0152
/// as amended 2026-12-29 by hosttaken).
pub const HOSTED: &str = "ATOMOS_HOSTED";

impl Taken {
    /// How a person reads it, the one form it is said in.
    #[must_use]
    pub fn said(self) -> String {
        Self::said_of(&self.steal.to_string(), &self.unaccounted.to_string())
    }

    /// [`Self::said`], its two figures `steal` and `unaccounted` as written:
    /// the same words where a claim's script says them of its own reading,
    /// its figures shell variables.
    #[must_use]
    pub fn said_of(steal: &str, unaccounted: &str) -> String {
        format!(
            "the machine's host took {steal} ms of its processors as steal meanwhile, and every \
             processor stood still {unaccounted} ms beside, accounted to nothing"
        )
    }

    /// Its two values as a line carries them, a tab between:
    /// `steal=<ms>\tunaccounted=<ms>` -- an answer's among its values, and a
    /// breaking run's line's before its `took=`.
    #[must_use]
    pub fn written(self) -> String {
        format!(
            "{}={}\t{}={}",
            Key::Steal.word(),
            self.steal,
            Key::Unaccounted.word(),
            self.unaccounted
        )
    }

    /// `text` that ends in a tab and the two values ([`Self::written`]):
    /// what comes before them, and what they say. None where it does not
    /// end so.
    #[must_use]
    pub fn ending(text: &str) -> Option<(&str, Self)> {
        let (before, unaccounted) = text.rsplit_once(&format!("\t{}=", Key::Unaccounted.word()))?;
        let (before, steal) = before.rsplit_once(&format!("\t{}=", Key::Steal.word()))?;
        Some((
            before,
            Self {
                steal: decimal(steal)?,
                unaccounted: decimal(unaccounted)?,
            },
        ))
    }

    /// `reason`, after what was taken ([`Self::said`]): first in a failed
    /// answer, whatever its reason says or how long it is.
    #[must_use]
    pub fn before(self, reason: &str) -> String {
        if reason.is_empty() {
            self.said()
        } else {
            format!("{}; {reason}", self.said())
        }
    }
}

/// One answer to one claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Who said it.
    pub speaker: Speaker,
    /// What came of it.
    pub verdict: Verdict,
    /// The claim's id: `<area>:<facet>`, which holds no space.
    pub id: String,
    /// Where in the configuration the claim came from, as the claims file
    /// says it: `<field path>:<line>`, `<field path>:<line>:<column>`, or
    /// `<field path>:-` for a default.
    pub origin: String,
    /// Why, or what was measured; empty where there is nothing to say.
    pub reason: String,
    /// The network the prober asked it from.
    pub from: Option<String>,
    /// How long asking it took, in milliseconds.
    pub took: Option<u64>,
    /// What the machine's host took from it meanwhile, where it failed on a
    /// virtual machine.
    pub taken: Option<Taken>,
    /// The value the claim expects, where its kind has one.
    pub expected: Option<String>,
    /// The value the machine was found to hold, where its kind has one.
    pub found: Option<String>,
    /// The claim's kind, as the claims file says it.
    pub kind: Option<String>,
    /// What was asked: the claim's fields, a tab between two.
    pub asked: Option<Said>,
    /// The raw answer the verdict was drawn from, where there was one: a
    /// claim that held always has it; one that failed says what was found
    /// in its reason.
    pub raw: Option<Said>,
    /// When the verdict was given, in milliseconds since the Unix epoch by
    /// the clock of whoever answered.
    pub at: Option<u64>,
    /// How it failed, where it failed: said on every `failed` line the
    /// daemon writes, and none on a line that says no outcome.
    pub outcome: Option<Outcome>,
}

impl Answer {
    /// An answer of `speaker`'s with `verdict` to the claim `id` from
    /// `origin`, with nothing to say and no value.
    #[must_use]
    pub fn new(speaker: Speaker, verdict: Verdict, id: &str, origin: &str) -> Self {
        Self {
            speaker,
            verdict,
            id: id.to_owned(),
            origin: origin.to_owned(),
            reason: String::new(),
            from: None,
            took: None,
            taken: None,
            expected: None,
            found: None,
            kind: None,
            asked: None,
            raw: None,
            at: None,
            outcome: None,
        }
    }

    /// The line that says it, without its newline: the reason and each value
    /// there is after a tab, escaped; nothing after the origin where there is
    /// neither.
    ///
    /// An id must hold no space, tab or line break and an origin no `]`,
    /// tab or line break, as no claim's does (the claims file's own
    /// escaping keeps the two out of either): one that does is written all
    /// the same and does not read back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = format!(
            "{}{} {} [{}]",
            self.speaker.prefix(),
            self.verdict.word(),
            self.id,
            self.origin
        );
        let values = self.values();
        if self.reason.is_empty() && values.is_empty() {
            return out;
        }
        out.push('\t');
        out.push_str(&crate::escape(&self.reason));
        for (key, value) in values {
            // Into a string, which cannot fail to be written to.
            let _ = write!(out, "\t{}={}", key.word(), crate::escape(&value));
        }
        out
    }

    /// Each value the answer has, by its key, in the order they are written.
    #[must_use]
    pub fn values(&self) -> Vec<(Key, String)> {
        Key::ALL
            .into_iter()
            .filter_map(|key| {
                let whole = |said: &Option<Said>| match said {
                    Some(Said::Whole(text)) => Some(text.clone()),
                    Some(Said::Digest { .. }) | None => None,
                };
                let digest = |said: &Option<Said>| match said {
                    Some(digest @ Said::Digest { .. }) => Some(digest.written()),
                    Some(Said::Whole(_)) | None => None,
                };
                let value = match key {
                    Key::From => self.from.clone(),
                    Key::Took => self.took.map(|took| took.to_string()),
                    Key::Steal => self.taken.map(|taken| taken.steal.to_string()),
                    Key::Unaccounted => self.taken.map(|taken| taken.unaccounted.to_string()),
                    Key::Expected => self.expected.clone(),
                    Key::Found => self.found.clone(),
                    Key::Kind => self.kind.clone(),
                    Key::Asked => whole(&self.asked),
                    Key::AskedDigest => digest(&self.asked),
                    Key::Raw => whole(&self.raw),
                    Key::RawDigest => digest(&self.raw),
                    Key::At => self.at.map(|at| at.to_string()),
                    Key::Outcome => self.outcome.map(|outcome| outcome.word().to_owned()),
                };
                value.map(|value| (key, value))
            })
            .collect()
    }

    /// The answer `line` says, where it is one: from the first `TESTD ` on
    /// it, a verdict, an id and an origin in brackets, and after a tab the
    /// reason and each value -- once each, in the order of [`Key`], and
    /// `unaccounted=` just after `steal=`, the two of [`Taken`] said
    /// together or not at all. None for any other line: a summary, a round,
    /// a breaking run's line, or one cut short or garbled, which is no
    /// answer.
    ///
    /// A serial console puts what another writer says -- the kernel's
    /// messages, systemd's -- into a line where it comes, and that begins
    /// with [`INTERRUPTED`]: where it follows the origin, or stands in a
    /// field that is no field, the answer is what came before it -- without
    /// a [`Taken`] that was cut in two.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let line = line.trim_end_matches('\r');
        let rest = &line[line.find(PREFIX)? + PREFIX.len()..];
        let (speaker, rest) = if let Some(rest) = rest.strip_prefix(PROBED) {
            (Speaker::Prober, rest)
        } else if let Some(rest) = rest.strip_prefix(RUN) {
            (Speaker::Run, rest)
        } else {
            (Speaker::Machine, rest)
        };
        let (word, rest) = rest.split_once(' ')?;
        let verdict = Verdict::named(word)?;
        let (id, rest) = rest.split_once(" [")?;
        let (origin, after) = rest.split_once(']')?;
        // A line holds no control character but the tabs between its
        // fields: an id or an origin with one is garbled.
        if id.is_empty()
            || id.contains(' ')
            || id.chars().chain(origin.chars()).any(char::is_control)
        {
            return None;
        }
        let mut answer = Self::new(speaker, verdict, id, origin);
        let after = match after.strip_prefix('\t') {
            Some(fields) => fields,
            None if after.is_empty() || after.starts_with(INTERRUPTED) => return Some(answer),
            None => return None,
        };
        let mut fields = after.split('\t');
        answer.reason = crate::unescape(fields.next().unwrap_or_default());
        let mut keys = Key::ALL.into_iter();
        // The steal said, waiting for its unaccounted time just after it.
        let mut stolen = None;
        for field in fields {
            match answer.valued(&mut keys, field, &mut stolen) {
                Some(()) => {}
                // What another writer's line cut in two is not the
                // answer's: a steal without its unaccounted time among it.
                None if field.contains(INTERRUPTED) => return Some(answer),
                None => return None,
            }
        }
        // A steal whose unaccounted time did not follow it.
        stolen.is_none().then_some(answer)
    }

    /// `field`, `key=value`, taken in where its key is among `keys` -- the
    /// keys after the last one taken -- and its value is one: `stolen` holds
    /// a steal until its unaccounted time comes just after it.
    fn valued(
        &mut self,
        keys: &mut impl Iterator<Item = Key>,
        field: &str,
        stolen: &mut Option<u64>,
    ) -> Option<()> {
        let (word, value) = field.split_once('=')?;
        let key = keys.find(|key| key.word() == word)?;
        let value = crate::unescape(value);
        // Nothing but its unaccounted time comes between a steal and it.
        if stolen.is_some() && key != Key::Unaccounted {
            return None;
        }
        match key {
            Key::From => self.from = Some(value),
            Key::Took => self.took = Some(decimal(&value)?),
            Key::Steal => *stolen = Some(decimal(&value)?),
            Key::Unaccounted => {
                self.taken = Some(Taken {
                    steal: stolen.take()?,
                    unaccounted: decimal(&value)?,
                });
            }
            Key::Expected => self.expected = Some(value),
            Key::Found => self.found = Some(value),
            Key::Kind => self.kind = Some(value),
            Key::Asked => self.asked = Some(Said::Whole(value)),
            // Said whole or by its digest, never both.
            Key::AskedDigest if self.asked.is_none() => self.asked = Some(Said::digest(&value)?),
            Key::Raw => self.raw = Some(Said::Whole(value)),
            Key::RawDigest if self.raw.is_none() => self.raw = Some(Said::digest(&value)?),
            Key::AskedDigest | Key::RawDigest => return None,
            Key::At => self.at = Some(decimal(&value)?),
            Key::Outcome => self.outcome = Some(Outcome::read(&value)?),
        }
        Some(())
    }
}

/// The id of a case of a person's suite, which the claim `claim` ran and
/// whose report says it (decision 0277 §5): the claim's id, `/` and the
/// case's name as the suite says it -- each `%`, `#`, space and control
/// character in it written as `%` and its two hexadecimal digits, byte by
/// byte (RFC 3986, §2.1), so that the id holds no space, as every id does,
/// and reads back as the name -- and, for the `occurrence`th case of one
/// name from the second on, `#` and that number: a report may say one name
/// twice, and each case is a result of its own.
#[must_use]
pub fn case(claim: &str, name: &str, occurrence: usize) -> String {
    let mut id = format!("{claim}/");
    for character in name.chars() {
        if matches!(character, '%' | '#' | ' ') || character.is_control() {
            let mut bytes = [0; 4];
            for byte in character.encode_utf8(&mut bytes).bytes() {
                let _ = write!(id, "%{byte:02X}");
            }
        } else {
            id.push(character);
        }
    }
    if occurrence > 1 {
        let _ = write!(id, "#{occurrence}");
    }
    id
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Answer, Broken, DIGEST, Judged, Key, Outcome, SHOWN, Said, Speaker, Taken, Takes, Verdict,
        astray, broken,
    };

    #[test]
    fn the_daemon_s_broke_line_is_read_one_way_whatever_reads_it() {
        // Technique: equivalence partitioning over what follows the claim
        // on the line -- each outcome's word, a tab and why, nothing, a
        // word that is no outcome, another claim whose id this one begins
        // -- and over what stands around it: the console's words before
        // it, a carriage return and a line's end after it. Oracle:
        // docs/boot/testd.md, "Asked on its line" (2c3f263df1b).
        for outcome in Outcome::ALL {
            for line in [
                format!("TESTD broke a:b {}", outcome.word()),
                format!(
                    "[ 9.1] atomos-testd[7]: TESTD broke a:b {}\r\n",
                    outcome.word()
                ),
            ] {
                for (after, another) in [("", false), (" another", true)] {
                    let said = format!("{}{after}", outcome.word());
                    let line = line.replace(outcome.word(), &said);
                    assert_eq!(
                        broken(&line, "a:b"),
                        Some(Broken::To { outcome, another }),
                        "{line:?}"
                    );
                }
            }
        }
        assert_eq!(
            broken("TESTD broke a:b\tno breaker of its kind\n", "a:b"),
            Some(Broken::Not("no breaker of its kind"))
        );
        assert_eq!(broken("TESTD broke a:b", "a:b"), Some(Broken::Unsaid("")));
        assert_eq!(
            broken("TESTD broke a:b gone another", "a:b"),
            Some(Broken::Unsaid("gone another"))
        );
        assert_eq!(
            broken("TESTD broke a:b gone", "a:b"),
            Some(Broken::Unsaid("gone"))
        );
        assert_eq!(
            broken("TESTD broke a:b \r", "a:b"),
            Some(Broken::Unsaid(""))
        );
        assert_eq!(broken("TESTD broke a:bc refused", "a:b"), None);
        assert_eq!(broken("TESTD mended a:b", "a:b"), None);
        assert_eq!(broken("TESTD broken failed a:b [a:1]", "a:b"), None);
    }

    #[test]
    fn what_a_claim_takes_reads_back_from_its_word_and_from_no_other() {
        // Requirement: decision 0148, amended 2026-12-26 -- a claim says
        // what it takes in one word both files write. Technique: round trip
        // over every value, and equivalence partitioning of the words read:
        // each one's own, its case changed, empty, another field's.
        // Oracle: the specification's words, docs/boot/testd.md.
        assert_eq!(
            Takes::ALL.map(Takes::word),
            ["workload", "voter"],
            "the specification's words"
        );
        for takes in Takes::ALL {
            assert_eq!(Takes::read(takes.word()), Some(takes));
        }
        for word in ["Voter", "", "commands", "attack"] {
            assert_eq!(Takes::read(word), None, "{word:?}");
        }
    }

    #[test]
    fn an_outcome_reads_back_from_its_word_and_from_no_other() {
        // Requirement: M3.226 -- the four outcomes a fault makes of a
        // claim, one word each in the answer line, the breakers file and the
        // daemon's line. Technique: round trip over every value, and
        // equivalence partitioning of the words read. Oracle: the
        // specification's words, docs/boot/testd.md.
        assert_eq!(
            Outcome::ALL.map(Outcome::word),
            ["otherwise", "refused", "silent", "stopped"]
        );
        assert_eq!(
            Outcome::ALL.map(Outcome::said),
            ["another answer", "a refusal", "no answer", "a stopped unit"]
        );
        for outcome in Outcome::ALL {
            assert_eq!(Outcome::read(outcome.word()), Some(outcome));
        }
        for word in ["Silent", "", "timeout", "voter", "failed"] {
            assert_eq!(Outcome::read(word), None, "{word:?}");
        }
    }

    #[test]
    fn a_claim_broken_is_shown_only_by_the_outcome_its_fault_plants() {
        // Requirement: M3.226. Technique: decision table, every pair
        // of planted and seen outcome, and held. Oracle: the brief -- the
        // planted outcome alone counts, any other is what was seen, and a
        // claim that held proves nothing.
        for planted in Outcome::ALL {
            assert_eq!(Judged::of(planted, None), Judged::Held);
            for seen in Outcome::ALL {
                let expected = if seen == planted {
                    Judged::Shown
                } else {
                    Judged::Astray(seen)
                };
                assert_eq!(
                    Judged::of(planted, Some(seen)),
                    expected,
                    "{planted:?} {seen:?}"
                );
            }
        }
        assert_eq!(
            astray(Outcome::Otherwise, Outcome::Silent, "dig timed out"),
            "failed, but not for this fault: no answer where its fault makes another answer: \
             dig timed out"
        );
    }

    #[test]
    fn a_failed_answer_says_its_outcome_last_and_reads_it_back() {
        // Technique: specification-based, each outcome, and the boundary of
        // a word that names none. Oracle: docs/boot/testd.md's answer line,
        // `outcome=` after every other value.
        for outcome in Outcome::ALL {
            let answer = Answer {
                took: Some(4012),
                outcome: Some(outcome),
                ..Answer::new(Speaker::Prober, Verdict::Failed, "a:b", "x:1")
            };
            let line = answer.written();
            assert_eq!(
                line,
                format!(
                    "TESTD probed failed a:b [x:1]\t\ttook=4012\toutcome={}",
                    outcome.word()
                )
            );
            assert_eq!(Answer::read(&line), Some(answer));
        }
        assert_eq!(
            Answer::read("TESTD failed a:b [x:1]\twhy\toutcome=quiet"),
            None
        );
        assert_eq!(
            Answer::read("TESTD failed a:b [x:1]\twhy\toutcome=silent\tfound=1"),
            None,
            "an outcome is the last value"
        );
    }

    /// The answer lines of the specification, `docs/boot/testd.md`: the
    /// daemon's and the prober's examples, each line as it is written there.
    fn specified() -> Vec<&'static str> {
        include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with("TESTD "))
            .filter(|line| Answer::read(line).is_some())
            .collect()
    }

    #[test]
    fn every_answer_the_specification_shows_reads_as_it_says_and_writes_back_as_written() {
        // Technique: specification-based, over the document's own examples.
        // Oracle: the specification's literal lines -- each read as the
        // fields the document names, and written back character for
        // character.
        let shown = specified();
        assert!(shown.len() >= 9, "{shown:?}");
        for line in &shown {
            let answer = Answer::read(line).expect("an answer");
            assert_eq!(&answer.written(), line);
        }
        let failed = Answer::read(
            "TESTD failed dns:reaches/9.9.9.9 [dns.upstream:12]\tnothing in the output matched \
             \"198.41.0.4\"",
        )
        .expect("an answer");
        assert_eq!(
            failed,
            Answer {
                reason: "nothing in the output matched \"198.41.0.4\"".to_owned(),
                ..Answer::new(
                    Speaker::Machine,
                    Verdict::Failed,
                    "dns:reaches/9.9.9.9",
                    "dns.upstream:12"
                )
            }
        );
        let valued = shown
            .iter()
            .filter_map(|line| Answer::read(line))
            .find(|answer| answer.expected.is_some())
            .expect("the specification shows an answer with its values");
        assert_eq!(valued.verdict, Verdict::Failed);
        assert!(
            valued.found.is_some() && valued.took.is_some(),
            "{valued:?}"
        );
    }

    #[test]
    fn each_speaker_and_verdict_is_read_from_wherever_a_console_puts_it() {
        // Technique: partition -- the three speakers by the six verdicts --
        // with what a console puts around a line: the kernel's time and the
        // journal's prefix before it, a carriage return after it.
        // Oracle: the specification's grammar.
        for speaker in Speaker::ALL {
            for verdict in Verdict::ALL {
                let answer = Answer::new(speaker, verdict, "ssh:reachable/private", "ssh:20");
                let line = format!("[   12.0] atomos-testd[431]: {}\r", answer.written());
                assert_eq!(Answer::read(&line), Some(answer.clone()), "{line}");
                assert_eq!(Verdict::named(verdict.word()), Some(verdict));
            }
        }
        assert_eq!(Verdict::named("held"), None);
        // The run's word is no verdict, and none of the daemon's other
        // lines begins with it: each reads as no answer.
        for line in [
            "TESTD run summary 2 answered",
            "TESTD round 2",
            "TESTD rebooting",
            "TESTD run",
        ] {
            assert_eq!(Answer::read(line), None, "{line}");
        }
        assert_eq!(
            Answer::read("TESTD run ok uki:built [-]").map(|answer| answer.speaker),
            Some(Speaker::Run)
        );
    }

    #[test]
    fn what_is_no_answer_is_read_as_none() {
        // Technique: partition of the lines that are not answers -- the
        // daemon's other lines, and answers cut short or garbled.
        // Oracle: the specification's grammar: a verdict, an id, an origin
        // in brackets, then the keys once each, in their order.
        for none in [
            "TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt",
            "TESTD probed summary 45 answered, 1 failed",
            "TESTD round 2",
            "TESTD probing: on every wire, waiting for the machine",
            "TESTD broken failed system:hostname/live [hostname:4]",
            "TESTD broke ssh:reachable/private",
            "TESTD nothing /usr/lib/atomos/expectations could not be read",
            "TESTD failed <line 7>\twhy",
            "TESTD ok system:hostname/live",
            "TESTD ok system:hostname/live [hostname:4",
            "TESTD ok  [hostname:4]",
            "TESTD ok a:b [x]y]",
            "TESTD ok a:b [x]\twhy\tcolour=red",
            "TESTD ok a:b [x]\twhy\tfound=1\texpected=2",
            "TESTD ok a:b [x]\twhy\ttook=1\ttook=2",
            "TESTD ok a:b [x]\twhy\ttook=-1",
            "TESTD ok a:b [x]\twhy\ttook=",
            "TESTD ok a:b [x]\twhy\ttook=99999999999999999999",
            "TESTD ok a:b [x]\twhy\tfound",
            "TESTD ok a:\u{1b}b [x]",
            "TESTD ok a:b [x\ny]",
            "Welcome to gw!",
            "",
        ] {
            assert_eq!(Answer::read(none), None, "{none:?}");
        }
    }

    #[test]
    fn an_answer_a_console_put_another_line_into_is_read_up_to_that_line() {
        // Technique: fault injection -- the serial console of a run, where
        // the kernel's message came in the middle of the daemon's line (the
        // project's acceptance test, 2026-12-22). Oracle: the answer as the
        // daemon wrote it, up to where the other line begins.
        let cut = Answer::read(
            "[  117.2] atomos-testd[681]: TESTD ok hardening:modules/needs_met \
             [hardening:-][  116.571905] loop0: detected capacity change from 0 to 10486808",
        )
        .expect("an answer");
        assert_eq!(
            cut,
            Answer::new(
                Speaker::Machine,
                Verdict::Ok,
                "hardening:modules/needs_met",
                "hardening:-"
            )
        );
        let mut values = Answer::read(
            "TESTD failed a:b [x:1]\twhy\tfrom=lan\ttook=3315[  116.5] loop0: detected\tfound=1",
        )
        .expect("an answer");
        assert_eq!(
            (values.reason.as_str(), values.from.as_deref(), values.took),
            ("why", Some("lan"), None)
        );
        assert_eq!(
            values.found, None,
            "what came after the other line is not the answer's"
        );
        // What is read is written back as an answer of its own.
        values.verdict = Verdict::Failed;
        assert_eq!(Answer::read(&values.written()), Some(values));
        // Text that is not another line is no answer.
        assert_eq!(Answer::read("TESTD ok a:b [x]tail"), None);
        assert_eq!(Answer::read("TESTD ok a:b [x]\twhy\ttook=3x"), None);
    }

    #[test]
    fn a_reason_and_values_hold_any_text_and_nothing_after_the_origin_where_there_is_none() {
        // Technique: boundary -- an empty reason beside values, and values
        // holding the four characters a field escapes.
        // Oracle: the specification: a tab before the reason wherever
        // anything follows the origin, every field escaped.
        let bare = Answer::new(Speaker::Machine, Verdict::Ok, "a:b", "x:1");
        assert_eq!(bare.written(), "TESTD ok a:b [x:1]");
        let valued = Answer {
            took: Some(12),
            found: Some("line one\nline\ttwo\\ \r".to_owned()),
            ..bare.clone()
        };
        let line = valued.written();
        assert_eq!(
            line,
            "TESTD ok a:b [x:1]\t\ttook=12\tfound=line one\\nline\\ttwo\\\\ \\r"
        );
        assert!(!line.contains('\n'));
        assert_eq!(Answer::read(&line), Some(valued));
        assert_eq!(
            valued_keys(&Answer {
                from: Some("lan".to_owned()),
                expected: Some(String::new()),
                ..bare
            }),
            [Key::From, Key::Expected]
        );
    }

    fn valued_keys(answer: &Answer) -> Vec<Key> {
        answer.values().into_iter().map(|(key, _)| key).collect()
    }

    /// A stand-in digest for the tests: the length's bytes, repeated. The
    /// daemon's own is SHA-256 (atomos-testd's answer module, tested there
    /// against FIPS 180-2's example "abc" and the empty input's digest).
    fn stand_in(bytes: &[u8]) -> [u8; DIGEST] {
        [u8::try_from(bytes.len() % 256).unwrap_or_default(); DIGEST]
    }

    #[test]
    fn a_page_claim_s_request_content_is_said_asked_by_its_digest_alone() {
        // Technique: breaker -- a password planted in a request's content
        // short enough that a value would be said whole -- and partition
        // by the claim's kind: each page kind, the same claim unbuilt, one
        // with no content (`-`), and a kind whose ninth field is no
        // content. Oracle: the specification's rule that content is said
        // by its length and digest alone, however short
        // (docs/boot/testd.md, "What it says").
        let secret = "password=dummy-planted-2";
        let fields = |content: &str| -> Vec<String> {
            [
                "lan",
                "lan",
                "https://gw/login",
                "200",
                "5",
                "POST",
                "application/x-www-form-urlencoded",
                "login.form",
                content,
            ]
            .map(str::to_owned)
            .to_vec()
        };
        let digest = Said::content(secret.as_bytes(), stand_in).written();
        let said = |kind: &str, fields: &[String]| Said::asked(kind, fields, stand_in).written();
        for kind in ["http", "http-not", "http-node", "http-node-not"] {
            let asked = said(kind, &fields(secret));
            assert!(!asked.contains(secret), "{kind}: {asked}");
            assert_eq!(asked, fields(&digest).join("\t"), "{kind}");
        }
        let mut unbuilt = vec!["the pages module".to_owned(), "http".to_owned()];
        unbuilt.extend(fields(secret));
        let asked = said("unbuilt", &unbuilt);
        assert!(
            !asked.contains(secret) && asked.ends_with(&digest),
            "{asked}"
        );
        // Asked once a unit's start is over, around an unbuilt claim too.
        for (kind, inside) in [("http", fields(secret)), ("unbuilt", unbuilt.clone())] {
            let mut started = vec!["pages.service".to_owned(), "60".to_owned(), kind.to_owned()];
            started.extend(inside);
            let asked = said("once-started", &started);
            assert!(
                !asked.contains(secret) && asked.ends_with(&digest),
                "{asked}"
            );
        }
        assert_eq!(said("http", &fields("-")), fields("-").join("\t"));
        // Another kind's fields are what was asked, whole.
        assert_eq!(
            said("command-succeeds", &fields(secret)),
            fields(secret).join("\t")
        );
    }

    #[test]
    fn a_value_is_said_whole_up_to_its_bound_and_content_only_by_its_digest() {
        // Technique: boundary value analysis at SHOWN, and partition by
        // what a value is -- text, bytes that are no UTF-8, content.
        // Oracle: the specification: whole where text of at most SHOWN
        // bytes, else by length and digest; content always by its digest.
        let at_bound = "a".repeat(SHOWN);
        assert_eq!(
            Said::value(at_bound.as_bytes(), stand_in),
            Said::Whole(at_bound.clone())
        );
        let past = "a".repeat(SHOWN + 1);
        let digested = Said::value(past.as_bytes(), stand_in);
        assert_eq!(
            digested,
            Said::Digest {
                length: 257,
                sha256: [1; DIGEST]
            }
        );
        assert_eq!(digested.length(), 257);
        assert_eq!(Said::value(b"", stand_in), Said::Whole(String::new()));
        assert!(matches!(
            Said::value(&[0xff, 0xfe], stand_in),
            Said::Digest { length: 2, .. }
        ));
        assert_eq!(
            Said::content(b"gw", stand_in),
            Said::Digest {
                length: 2,
                sha256: [2; DIGEST]
            }
        );
        assert_eq!(Said::Whole("gw".to_owned()).length(), 2);
    }

    #[test]
    fn the_evidence_of_an_answer_is_written_after_its_values_and_read_back() {
        // Technique: specification-based, one line with every value, and
        // partition of the digest's malformations. Oracle: the
        // specification's order of keys and its digest form, `<length>
        // sha256:<64 lower-case hexadecimal digits>`.
        let answer = Answer {
            took: Some(2),
            kind: Some("file-equals".to_owned()),
            asked: Some(Said::Whole("/etc/hostname\tgw".to_owned())),
            raw: Some(Said::Digest {
                length: 3,
                sha256: [0xab; DIGEST],
            }),
            at: Some(1_798_134_594_000),
            ..Answer::new(
                Speaker::Machine,
                Verdict::Ok,
                "system:hostname/live",
                "hostname:4",
            )
        };
        let line = answer.written();
        assert_eq!(
            line,
            format!(
                "TESTD ok system:hostname/live [hostname:4]\t\ttook=2\tkind=file-equals\t\
                 asked=/etc/hostname\\tgw\traw-digest=3 sha256:{}\tat=1798134594000",
                "ab".repeat(DIGEST)
            )
        );
        assert_eq!(Answer::read(&line), Some(answer));
        for refused in [
            // Both forms of one value.
            "TESTD ok a:b [x]\t\traw=gw\traw-digest=2 sha256:".to_owned() + &"00".repeat(DIGEST),
            "TESTD ok a:b [x]\t\tasked=x\tasked-digest=1 sha256:".to_owned() + &"00".repeat(DIGEST),
            // A digest too short, upper-case, without its length or its name.
            "TESTD ok a:b [x]\t\traw-digest=2 sha256:00".to_owned(),
            "TESTD ok a:b [x]\t\traw-digest=2 sha256:".to_owned() + &"AB".repeat(DIGEST),
            "TESTD ok a:b [x]\t\traw-digest= sha256:".to_owned() + &"00".repeat(DIGEST),
            "TESTD ok a:b [x]\t\traw-digest=2 ".to_owned() + &"00".repeat(DIGEST),
            // A time that is no whole number.
            "TESTD ok a:b [x]\t\tat=soon".to_owned(),
            // The evidence before the values it follows.
            "TESTD ok a:b [x]\t\tkind=k\ttook=1".to_owned(),
        ] {
            assert_eq!(Answer::read(&refused), None, "{refused:?}");
        }
    }

    /// Requirement: REQ-TEST-894 -- what the machine's host took is said
    /// first, in one form, and carried as two values read back as one.
    /// Technique: specification-based, a failed answer with its reason and
    /// one without, and partition of the two values' malformations: one
    /// without the other, another between them, out of their order, no
    /// number. Oracle: the specification's grammar (docs/boot/testd.md,
    /// "What it says").
    #[test]
    fn what_the_host_took_is_said_first_and_read_back_as_one_value() {
        let taken = Taken {
            steal: 1200,
            unaccounted: 25_100,
        };
        let said = "the machine's host took 1200 ms of its processors as steal meanwhile, and \
                    every processor stood still 25100 ms beside, accounted to nothing";
        assert_eq!(taken.said(), said);
        assert_eq!(taken.before(""), said);
        assert_eq!(
            taken.before("exited with exit status: 1: the base stalled"),
            format!("{said}; exited with exit status: 1: the base stalled")
        );
        let answer = Answer {
            reason: taken.before("why"),
            took: Some(61_234),
            taken: Some(taken),
            kind: Some("command-succeeds".to_owned()),
            ..Answer::new(
                Speaker::Machine,
                Verdict::Failed,
                "exhaustion:memory_bomb",
                "-",
            )
        };
        let line = answer.written();
        assert!(
            line.ends_with(
                "; why\ttook=61234\tsteal=1200\tunaccounted=25100\tkind=command-succeeds"
            ),
            "{line}"
        );
        assert_eq!(Answer::read(&line), Some(answer));
        assert_eq!(
            valued_keys(
                &Answer::read("TESTD failed a:b [x]\twhy\tsteal=0\tunaccounted=0")
                    .expect("an answer")
            ),
            [Key::Steal, Key::Unaccounted]
        );
        for refused in [
            "TESTD failed a:b [x]\twhy\tsteal=1",
            "TESTD failed a:b [x]\twhy\tunaccounted=1",
            "TESTD failed a:b [x]\twhy\tsteal=1\tkind=k\tunaccounted=1",
            "TESTD failed a:b [x]\twhy\tsteal=1\tkind=k",
            "TESTD failed a:b [x]\twhy\tunaccounted=1\tsteal=1",
            "TESTD failed a:b [x]\twhy\tsteal=1\tunaccounted=1\ttook=1",
            "TESTD failed a:b [x]\twhy\tsteal=x\tunaccounted=1",
            "TESTD failed a:b [x]\twhy\tsteal=1\tunaccounted=-1",
        ] {
            assert_eq!(Answer::read(refused), None, "{refused:?}");
        }
        // Another writer's line between the two: the answer up to it, and
        // no half of what was taken.
        let cut = Answer::read(
            "TESTD failed a:b [x]\twhy\ttook=3\tsteal=1[  116.5] loop0: detected\tunaccounted=2",
        )
        .expect("an answer");
        assert_eq!((cut.took, cut.taken), (Some(3), None));
        // The two values as a breaking run's line carries them, read back.
        assert_eq!(taken.written(), "steal=1200\tunaccounted=25100");
        assert_eq!(
            Taken::ending(&format!("why\t{}", taken.written())),
            Some(("why", taken))
        );
        for none in [
            "why",
            "why\tunaccounted=1",
            "why\tsteal=1",
            "why\tsteal=x\tunaccounted=1",
            "why\tsteal=1\tunaccounted=",
        ] {
            assert_eq!(Taken::ending(none), None, "{none:?}");
        }
    }

    fn an_answer() -> impl Strategy<Value = Answer> {
        // A reason and a value hold any text: a tab, a line break and every
        // other control character among it, which the line escapes.
        let text = "(?s).{0,32}";
        let field = proptest::option::of(text);
        (
            (
                proptest::sample::select(Speaker::ALL.to_vec()),
                proptest::sample::select(Verdict::ALL.to_vec()),
                // An id and an origin as a claims file holds them: no
                // control character, and no space in an id.
                "[a-z]{1,8}:[^ \\p{Cc}]{0,16}",
                "[^\\]\\p{Cc}]{0,24}",
            ),
            (
                text,
                field.clone(),
                proptest::option::of(any::<u64>()),
                proptest::option::of(
                    (any::<u64>(), any::<u64>())
                        .prop_map(|(steal, unaccounted)| Taken { steal, unaccounted }),
                ),
                field.clone(),
                field.clone(),
            ),
            (
                field,
                proptest::option::of(a_said()),
                proptest::option::of(a_said()),
                proptest::option::of(any::<u64>()),
                proptest::option::of(proptest::sample::select(Outcome::ALL.to_vec())),
            ),
        )
            .prop_map(
                |(
                    (speaker, verdict, id, origin),
                    (reason, from, took, taken, expected, found),
                    (kind, asked, raw, at, outcome),
                )| Answer {
                    speaker,
                    verdict,
                    id,
                    origin,
                    reason,
                    from,
                    took,
                    taken,
                    expected,
                    found,
                    kind,
                    asked,
                    raw,
                    at,
                    outcome,
                },
            )
    }

    /// A value said whole, any text, or by any length and digest.
    fn a_said() -> impl Strategy<Value = Said> {
        prop_oneof![
            "(?s).{0,32}".prop_map(Said::Whole),
            (any::<u64>(), any::<[u8; DIGEST]>())
                .prop_map(|(length, sha256)| Said::Digest { length, sha256 }),
        ]
    }

    #[test]
    fn a_case_s_id_is_its_claim_s_and_its_name_with_what_would_break_the_line_encoded() {
        // Technique: partition over the characters a name holds -- plain,
        // the three the id reserves, a control character, one beyond ASCII
        // -- and over a name said once and again. Oracle: RFC 3986 §2.1's
        // percent-encoding of each byte, upper-case hexadecimal; decision
        // 0277 §5's `tests:<name>/<case>`.
        assert_eq!(
            super::case("tests:suite", "test_api.test_health[1-2]", 1),
            "tests:suite/test_api.test_health[1-2]"
        );
        assert_eq!(
            super::case("tests:suite", "login page 100% #3", 1),
            "tests:suite/login%20page%20100%25%20%233"
        );
        assert_eq!(
            super::case("tests:suite", "a\tb\u{7f}", 1),
            "tests:suite/a%09b%7F"
        );
        assert_eq!(
            super::case("tests:suite", "\u{85}", 1),
            "tests:suite/%C2%85"
        );
        assert_eq!(
            super::case("tests:suite", "Gr\u{fc}\u{df}e \u{203a} x", 1),
            "tests:suite/Gr\u{fc}\u{df}e%20\u{203a}%20x"
        );
        assert_eq!(
            super::case("tests:suite", "again", 2),
            "tests:suite/again#2"
        );
        assert_eq!(super::case("tests:suite", "", 1), "tests:suite/");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Technique: property over any name and occurrence. Oracle: the
        /// invariant that a case's id is an id the line carries -- no space
        /// or control character -- and that no two (name, occurrence) pairs
        /// give one id: the encoding decodes back to the name, and `#` is
        /// never the name's own.
        #[test]
        fn a_case_s_id_is_one_the_line_carries_and_names_one_case(
            name in "(?s).{0,24}",
            other in "(?s).{0,24}",
            occurrence in 1_usize..4,
            again in 1_usize..4,
        ) {
            let id = super::case("tests:suite", &name, occurrence);
            prop_assert!(!id.contains(' ') && !id.chars().any(char::is_control));
            let line = Answer::new(Speaker::Machine, Verdict::Ok, &id, "tests.command:1:1").written();
            prop_assert_eq!(Answer::read(&line).map(|answer| answer.id), Some(id.clone()));
            if (name.as_str(), occurrence) != (other.as_str(), again) {
                prop_assert_ne!(id, super::case("tests:suite", &other, again));
            }
        }

        /// Technique: property over generated answers. Oracle: the
        /// invariant that a line is one line, and says what it was written
        /// from.
        #[test]
        fn every_answer_is_one_line_that_reads_back_as_itself(answer in an_answer()) {
            let line = answer.written();
            prop_assert!(!line.contains('\n'));
            prop_assert_eq!(Answer::read(&line), Some(answer));
        }

        /// Technique: property over any text, the reader's totality.
        /// Oracle: the invariant that what is read is written as a line that
        /// reads the same.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_writes_back_the_same(line in "\\PC*\t?\\PC*") {
            if let Some(answer) = Answer::read(&line) {
                prop_assert_eq!(Answer::read(&answer.written()), Some(answer));
            }
        }
    }
}
