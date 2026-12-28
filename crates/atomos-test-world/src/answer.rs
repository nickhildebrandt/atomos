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
//! the claim was asked from, how long asking it took in milliseconds, the
//! value the claim expects and the one the machine was found to hold; and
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
//! The line travels whole, a record of its own on the daemon's line
//! ([`crate::record`]), never on a serial console other writers break into:
//! it begins with `TESTD ` and ends where the record does. The daemon that
//! writes it and every reader -- `atomos test`, which builds its record of the
//! run from it -- hold it by this one definition (§5d rule 28).

use std::fmt::Write as _;

// The one decimal rule, the clock's, which a breaking run's line reads
// `took` by too (`crate::broken`).
pub(crate) use crate::clock::decimal;

/// What every line of a test daemon's begins with.
pub const PREFIX: &str = "TESTD ";

/// The word the prober says after [`PREFIX`], before its verdict.
pub const PROBED: &str = "probed ";

/// The word `atomos test` says after [`PREFIX`], before the verdict of a
/// claim it answers itself.
pub const RUN: &str = "run ";

/// What the daemon's first line each time it starts begins with: `TESTD
/// booted <boot id>`, the kernel's ID of the boot it runs in
/// (`/proc/sys/kernel/random/boot_id`), said before anything else -- so
/// that a reader of everything a machine's daemon said parts it by the boot
/// it was said in ([`boots`]), never by when it happened to read it. No
/// answer ([`Answer::read`]).
pub const BOOTED: &str = "TESTD booted ";

/// What the daemon said in each boot of its machine, in order, out of
/// `said`, its lines each ended by a line feed
/// ([`crate::record::Reading::said`]):
/// each stretch from a line `TESTD booted <id>` ([`BOOTED`]) whose ID is
/// not the one the booted line before it said, up to the next such line.
///
/// A booted line with the ID the one before said is the daemon started
/// again within one boot -- its unit restarted -- and goes on its boot's
/// stretch. What comes before the first booted line was said by no daemon
/// that said when it started, and is in none. A booted line is one that
/// begins with [`BOOTED`]: the words quoted within another line -- a
/// reason that quotes a command's output -- are none.
#[must_use]
pub fn boots(said: &str) -> Vec<&str> {
    let mut stretches = Vec::new();
    // Where the boot read so far began, and the ID it said.
    let mut boot: Option<(usize, &str)> = None;
    let mut at = 0;
    for line in said.split_inclusive('\n') {
        if let Some(id) = line.strip_prefix(BOOTED) {
            let id = id.strip_suffix('\n').unwrap_or(id);
            match boot {
                Some((_, said_before)) if said_before == id => {}
                Some((from, _)) => {
                    stretches.push(&said[from..at]);
                    boot = Some((at, id));
                }
                None => boot = Some((at, id)),
            }
        }
        at += line.len();
    }
    if let Some((from, _)) = boot {
        stretches.push(&said[from..]);
    }
    stretches
}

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
    /// A case of a person's suite the suite itself did not run -- skipped,
    /// or a failure it expects -- and what it said: `skipped`. Neither a
    /// pass nor a failure (decision 0277 §5).
    Skipped,
    /// Not judged, and why: what it needs was not there to be judged by --
    /// an attack after one whose units outlived their kill, not made -- so
    /// that it neither held nor failed: `unjudged`. Never a pass: a run with
    /// one is not passed (decision 0152).
    Unjudged,
}

impl Verdict {
    /// Every verdict.
    pub const ALL: [Self; 6] = [
        Self::Ok,
        Self::Failed,
        Self::Elsewhere,
        Self::Unbuilt,
        Self::Skipped,
        Self::Unjudged,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Elsewhere => "elsewhere",
            Self::Unbuilt => "unbuilt",
            Self::Skipped => "skipped",
            Self::Unjudged => "unjudged",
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
    pub const ALL: [Self; 11] = [
        Self::From,
        Self::Took,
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
                format!("{length} sha256:{}", hex::encode(sha256))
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
    /// claim's kind before that claim's own. The one way both the test
    /// daemon and `atomos test` say what a claim asked, so that neither
    /// says a request's content the other keeps back.
    #[must_use]
    pub fn asked(kind: &str, fields: &[String], sha256: impl Fn(&[u8]) -> [u8; DIGEST]) -> Self {
        let (kind, before) = match (kind, fields.get(1)) {
            (UNBUILT, Some(inner)) => (inner.as_str(), 2),
            (kind, _) => (kind, 0),
        };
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
        if hex.len() != DIGEST * 2 {
            return None;
        }
        // Lower case alone, the one form a digest is written in: the hex
        // crate reads upper case too.
        if !hex
            .bytes()
            .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let mut sha256 = [0; DIGEST];
        hex::decode_to_slice(hex, &mut sha256).ok()?;
        Some(Self::Digest {
            length: decimal(length)?,
            sha256,
        })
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

    /// The answer `line` says, where it is one: `TESTD `, a verdict, an id
    /// and an origin in brackets, and after a tab the reason and each value
    /// -- once each, in the order of [`Key`]. None for any other line: a
    /// summary, a round, a breaking run's line, or one garbled, which is no
    /// answer.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = line.strip_prefix(PREFIX)?;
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
            None if after.is_empty() => return Some(answer),
            None => return None,
        };
        let mut fields = after.split('\t');
        answer.reason = crate::unescape(fields.next().unwrap_or_default());
        let mut keys = Key::ALL.into_iter();
        for field in fields {
            answer.valued(&mut keys, field)?;
        }
        Some(answer)
    }

    /// `field`, `key=value`, taken in where its key is among `keys` -- the
    /// keys after the last one taken -- and its value is one.
    fn valued(&mut self, keys: &mut impl Iterator<Item = Key>, field: &str) -> Option<()> {
        let (word, value) = field.split_once('=')?;
        let key = keys.find(|key| key.word() == word)?;
        let value = crate::unescape(value);
        match key {
            Key::From => self.from = Some(value),
            Key::Took => self.took = Some(decimal(&value)?),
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

/// What the daemon's line for a line of its claims file it could not read
/// says after its verdict (`TESTD failed <line <n>>`, and why after a tab):
/// no claim's id.
const UNREAD_LINE: &str = "<line ";

/// Whether `line` begins as an answer -- [`PREFIX`], a speaker's word where
/// one stands, and a verdict -- and does not read as one
/// ([`Answer::read`]): an answer its writer tore. A speaker's own line --
/// the daemon's records, `atomos test`'s own console -- is written whole by
/// its one writer, so that a torn answer there is a defect of that writer,
/// never a line that is merely no answer. The daemon's line for a line of
/// its claims file it could not read names no claim, and is none.
#[must_use]
pub fn torn(line: &str) -> bool {
    let Some(rest) = line.strip_prefix(PREFIX) else {
        return false;
    };
    let rest = rest
        .strip_prefix(PROBED)
        .or_else(|| rest.strip_prefix(RUN))
        .unwrap_or(rest);
    let (word, after) = rest.split_once(' ').unwrap_or((rest, ""));
    Verdict::named(word).is_some()
        && !after.starts_with(UNREAD_LINE)
        && Answer::read(line).is_none()
}

/// How the id of each of the operator's own tests begins (Q-186):
/// `tests:<name>`, a name that holds no `/`.
pub const OPERATORS_TEST: &str = "tests:";

/// The claim whose suite the case `id` is of, where it is a case of one
/// ([`case`]): `tests:<name>/<case>` (decision 0277 §5), a test's name
/// holding no `/`.
#[must_use]
pub fn suite_of(id: &str) -> Option<&str> {
    let rest = id.strip_prefix(OPERATORS_TEST)?;
    let (name, _) = rest.split_once('/')?;
    Some(&id[..OPERATORS_TEST.len() + name.len()])
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Answer, BOOTED, DIGEST, Judged, Key, Outcome, SHOWN, Said, Speaker, Takes, Verdict, astray,
        boots, torn,
    };

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (an answer begun -- the prefix, a speaker's word, a verdict -- that does not read is torn; whole answers and the daemon's other lines are not).
    #[test]
    fn an_answer_begun_and_not_read_is_torn_and_no_other_line_is() {
        for line in [
            "TESTD ok system:hostname/live [hostname:4",
            "TESTD ok system:hostname/live",
            "TESTD ok",
            "TESTD failed a:b [x]\twhy\ttook=3x",
            "TESTD probed ok ssh:reachable/lan [ssh:2]\t\tfrom=lan\tat=",
            "TESTD run failed uki:built [-]tail",
            "TESTD unjudged a:b [x]\r",
        ] {
            assert!(torn(line), "{line:?}");
        }
        for line in [
            "TESTD ok system:hostname/live [hostname:4]",
            "TESTD probed ok ssh:reachable/lan [ssh:2]\t\tfrom=lan\tat=7",
            "TESTD run ok uki:built [-]",
            "TESTD failed <line 7>\twhy",
            "TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged",
            "TESTD probed summary 45 answered, 1 failed",
            "TESTD round 2",
            "TESTD booted 0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d",
            "TESTD broken failed system:hostname/live [hostname:4]",
            "TESTD unsent 3",
            "[   12.0] atomos-testd[431]: TESTD ok a:b [x",
            "Welcome to gw!",
            "",
        ] {
            assert!(!torn(line), "{line:?}");
        }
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

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (the answer's grammar, each speaker by each verdict).
    #[test]
    fn each_speaker_and_verdict_is_read_from_its_line() {
        // Technique: partition -- the three speakers by the six verdicts.
        // Oracle: the specification's grammar.
        for speaker in Speaker::ALL {
            for verdict in Verdict::ALL {
                let answer = Answer::new(speaker, verdict, "ssh:reachable/private", "ssh:20");
                let line = answer.written();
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

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (the answer's grammar; a booted line is none).
    #[test]
    fn what_is_no_answer_is_read_as_none() {
        // Technique: partition of the lines that are not answers -- the
        // daemon's other lines, and answers cut short or garbled.
        // Oracle: the specification's grammar: a verdict, an id, an origin
        // in brackets, then the keys once each, in their order.
        for none in [
            "TESTD summary 41 answered, 1 failed, 45 elsewhere, 1 unbuilt, 0 unjudged",
            "TESTD probed summary 45 answered, 1 failed",
            "TESTD round 2",
            "TESTD booted 0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d",
            "TESTD booted ok a:b [x]",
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
            "TESTD ok a:b [x]tail",
            "TESTD ok a:b [x]\twhy\ttook=3x",
            "TESTD ok a:b [x]\r",
            "[   12.0] atomos-testd[431]: TESTD ok a:b [x]",
            "Welcome to gw!",
            "",
        ] {
            assert_eq!(Answer::read(none), None, "{none:?}");
        }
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

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a boot begins where a new ID is said).
    /// The kinds of booted line: the first, one of a new boot, one of the
    /// daemon started again within its boot, one of a boot whose ID was
    /// said two boots before; what came before the first; and the words
    /// quoted within another line.
    #[test]
    fn what_the_daemon_said_is_parted_where_it_says_a_new_boot() {
        assert_eq!(boots(""), Vec::<&str>::new());
        assert_eq!(
            boots("TESTD ok a [b:1]\nTESTD summary 1 answered\n"),
            Vec::<&str>::new(),
            "no booted line: said by no boot that said so"
        );
        let said = "TESTD ok before [x:1]\n\
                    TESTD booted one\n\
                    TESTD ok a [b:1]\tit printed TESTD booted two\n\
                    TESTD booted one\n\
                    TESTD summary 1 answered\n\
                    TESTD booted two\n\
                    TESTD round 2\n\
                    TESTD booted one\n\
                    TESTD booted onetwo";
        assert_eq!(
            boots(said),
            [
                "TESTD booted one\nTESTD ok a [b:1]\tit printed TESTD booted two\nTESTD booted \
                 one\nTESTD summary 1 answered\n",
                "TESTD booted two\nTESTD round 2\n",
                "TESTD booted one\n",
                "TESTD booted onetwo",
            ]
        );
        assert!(BOOTED.starts_with(super::PREFIX));
    }

    fn valued_keys(answer: &Answer) -> Vec<Key> {
        answer.values().into_iter().map(|(key, _)| key).collect()
    }

    /// A stand-in digest for the tests: the length's bytes, repeated. The
    /// daemon's own is SHA-256 (atomos-testd's answer module, tested there
    /// against FIPS 180-4's vectors).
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

    /// A line of the daemon's that is no booted line, though it may quote
    /// one: never beginning with `T`.
    const NOT_BOOTED: &str = "[a-z\t ]{1,12}(TESTD booted [0-9a-f]{0,4})?";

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
                    (reason, from, took, expected, found),
                    (kind, asked, raw, at, outcome),
                )| Answer {
                    speaker,
                    verdict,
                    id,
                    origin,
                    reason,
                    from,
                    took,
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
        // And back to its claim: a case's, by the test's name, which holds
        // no `/`; no other claim's, a `/` in its id or not.
        assert_eq!(
            super::suite_of(&super::case("tests:suite", "a/b", 1)),
            Some("tests:suite")
        );
        assert_eq!(super::suite_of("tests:suite/a/b"), Some("tests:suite"));
        assert_eq!(super::suite_of("dns:reaches/9.9.9.9"), None);
        assert_eq!(super::suite_of("tests:suite"), None);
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

        /// Verifies: REQ-TEST-3. Technique: property. Oracle: relation (the boots written read back).
        /// Boots written one after another -- each its booted line, what
        /// its daemon said, some started again within it, every line maybe
        /// quoting a booted line within it -- after lines of no boot, are
        /// read back as the boots written, each whole and in order.
        #[test]
        fn each_boot_written_is_read_back_as_its_own_stretch(
            before in proptest::collection::vec(NOT_BOOTED, 0..3),
            written in proptest::collection::vec(
                (
                    proptest::collection::vec(NOT_BOOTED, 0..4),
                    proptest::option::of(proptest::collection::vec(NOT_BOOTED, 0..3)),
                ),
                0..6,
            ),
        ) {
            // Lines each ended by a line feed, as the daemon's are read.
            let ended = |lines: &[String]| {
                lines.iter().map(|line| [line.as_str(), "\n"].concat()).collect::<Vec<_>>().concat()
            };
            let mut said = ended(&before);
            let mut expected = Vec::new();
            for (index, (lines, again)) in written.iter().enumerate() {
                // A new ID each boot, which the next boot's never is.
                let booted = format!("{BOOTED}{index:x}-0d5f\n");
                let mut boot = booted.clone();
                boot.push_str(&ended(lines));
                if let Some(again) = again {
                    boot.push_str(&booted);
                    boot.push_str(&ended(again));
                }
                said.push_str(&boot);
                expected.push(boot);
            }
            prop_assert_eq!(boots(&said), expected);
        }
    }
}
