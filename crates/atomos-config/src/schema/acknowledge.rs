// SPDX-License-Identifier: Apache-2.0

//! `acknowledge`: the held findings the configuration knows it raises, each
//! by its identifier -- and its subject, where its entry raises once per
//! subject -- with the reason it builds anyway (Q-225,
//! [decision 0154](../../../../docs/decisions/0154-one-taxonomy-of-findings.md)).
//!
//! The one acknowledgement of atomos (roadmap M3.114/M4.83; the owner's
//! answer to evening item 3.4 of 2026-12-22, (a)): what a person accepts is
//! bound to the facts it was accepted for, by their digest, and lapses at
//! either end -- when the facts change, or at its `expires`. Every producer
//! of findings acknowledges through it: the configuration's findings, the
//! conflict detection's, a vulnerability's statement; a supplier's signed
//! statement only proposes one ([`Proposal`]), which a person confirms.

use atomos_vault::administrator::Day;
use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One finding acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    /// The finding's identifier, as its page is named.
    pub warning: Spanned<String>,
    /// Which of the entry's findings it answers -- the pool, the network,
    /// the account its entry names as its subject: required where the
    /// entry has one, refused where it has none.
    #[serde(default)]
    pub subject: Option<Spanned<String>>,
    /// The digest of the facts it was given for
    /// ([`crate::warnings::Warning::digest`]), as the refusal of the finding
    /// says it to copy: where written, it answers those facts alone, and
    /// lapses the day they change.
    #[serde(default)]
    pub digest: Option<Spanned<String>>,
    /// Why the configuration is right anyway: a sentence, required.
    pub because: Spanned<String>,
    /// The last day it answers, `YYYY-MM-DD`, where it is given for a
    /// while: from the day after, the finding holds again.
    #[serde(default)]
    pub expires: Option<Spanned<String>>,
    /// The administrators who signed it, by name: none in a file, whose
    /// acknowledgements are unsigned until the project's ledger holds them as
    /// signed acts (evening item 3.4 (a)); a second only where Q-480 lists
    /// the act as a weakening.
    #[serde(skip)]
    pub signers: Vec<String>,
    /// The signed statement that proposed it, where a supplier's did -- a
    /// person's one line confirms it (the owner, 2026-12-22 20:27).
    #[serde(skip)]
    pub proposed_by: Option<Proposal>,
}

/// A supplier's signed statement that proposes an acknowledgement -- "not
/// affected", say -- which a person confirms (the owner, 2026-12-22 20:27):
/// it proposes only while it is younger than [`Proposal::VALID_DAYS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// Who signed it: the supplier, as its key names it.
    pub signer: String,
    /// The day it was signed.
    pub signed: Day,
}

impl Proposal {
    /// How many days a supplier's statement proposes for (the owner,
    /// 2026-12-22 20:27: "younger than 90 days").
    pub const VALID_DAYS: i64 = 90;
}

/// Why an acknowledgement that names a finding answers it no more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lapse {
    /// It names no digest of the facts it answers: required of every
    /// acknowledgement of a held finding of the configuration (evening item
    /// 3.4 (a)), so that it binds facts rather than a name.
    Undigested {
        /// The digest of the facts now, to write.
        now: String,
    },
    /// It names for the digest of its facts what is no digest: not the 64
    /// lower-case hexadecimal digits of SHA-256 ([`is_digest`]) -- a digest
    /// shortened, or an example's copied.
    Undigestible {
        /// What it names.
        written: String,
        /// The digest of the facts now, to write.
        now: String,
    },
    /// The finding's facts are no longer the ones it was given for.
    FactsChanged {
        /// The digest it names.
        written: String,
        /// The digest of the facts now.
        now: String,
    },
    /// Its last day has passed.
    Expired {
        /// Its last day.
        on: Day,
    },
    /// It names no last day, where its finding is answered only for a
    /// while ([`Acknowledgement::reviewed`]).
    Unbounded {
        /// The latest last day it may name.
        latest: Day,
    },
    /// Its last day lies further ahead than its finding may be answered
    /// for ([`Acknowledgement::reviewed`]).
    TooLate {
        /// Its last day.
        on: Day,
        /// The latest last day it may name.
        latest: Day,
    },
    /// The supplier's statement that proposed it is older than
    /// [`Proposal::VALID_DAYS`].
    ProposalAged {
        /// The day the statement was signed.
        signed: Day,
    },
}

impl std::fmt::Display for Lapse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Undigested { now } => write!(
                formatter,
                "it names no digest of the facts it answers, which every acknowledgement of a \
                 finding of the configuration does: theirs is {now}"
            ),
            Self::Undigestible { written, now } => write!(
                formatter,
                "it names {written:?} for the digest of its facts, which is no digest -- 64 \
                 lower-case hexadecimal digits: theirs is {now}"
            ),
            Self::FactsChanged { written, now } => write!(
                formatter,
                "the facts it was given for have changed: it names the digest {written}, and \
                 theirs is now {now}"
            ),
            Self::Expired { on } => write!(formatter, "it expired on {on}"),
            Self::Unbounded { latest } => write!(
                formatter,
                "it names no last day, which an acknowledgement of this finding must, a year \
                 ahead at the most: write `expires: {latest}`, or an earlier day"
            ),
            Self::TooLate { on, latest } => write!(
                formatter,
                "its last day, {on}, lies more than a year ahead, further than this finding is \
                 answered for: write `expires: {latest}`, or an earlier day"
            ),
            Self::ProposalAged { signed } => write!(
                formatter,
                "the supplier's statement that proposed it was signed on {signed}, more than {} \
                 days ago",
                Proposal::VALID_DAYS
            ),
        }
    }
}

impl Acknowledgement {
    /// Whether it names the finding of `id` about `subject`: its identity,
    /// whatever its lapse.
    #[must_use]
    pub fn names(&self, id: &str, subject: Option<&str>) -> bool {
        self.warning.value == id
            && self.subject.as_ref().map(|written| written.value.as_str()) == subject
    }

    /// Why it answers the finding whose facts' digest is `digest` no more on
    /// `today`, if it does not: its last day passed -- said first, as a
    /// renewal names a new one whatever else changed -- it names no digest,
    /// one that is none, or another -- the facts changed -- or the statement
    /// that proposed it aged. None while it answers. A finding acknowledged
    /// for no facts, the hardware's, has no `digest` to bind. Its `expires`
    /// is read as the check of the file let it through (`YYYY-MM-DD`).
    #[must_use]
    pub fn lapse(&self, digest: Option<&str>, today: Day) -> Option<Lapse> {
        if let Some(on) = self.last_day()
            && today > on
        {
            return Some(Lapse::Expired { on });
        }
        if let Some(now) = digest {
            let now = now.to_owned();
            match &self.digest {
                None => return Some(Lapse::Undigested { now }),
                Some(written) if written.value == now => {}
                Some(written) if is_digest(&written.value) => {
                    return Some(Lapse::FactsChanged {
                        written: written.value.clone(),
                        now,
                    });
                }
                Some(written) => {
                    return Some(Lapse::Undigestible {
                        written: written.value.clone(),
                        now,
                    });
                }
            }
        }
        self.proposed_by
            .as_ref()
            .filter(|proposal| today > proposal.signed.days_later(Proposal::VALID_DAYS))
            .map(|proposal| Lapse::ProposalAged {
                signed: proposal.signed,
            })
    }

    /// Why it answers, on `today`, a finding that is answered for `within`
    /// days at the most -- reviewed at least that often, as an exception
    /// is (Q-412) -- no more: it names no last day, or one further ahead.
    /// None where its last day is within them.
    #[must_use]
    pub fn reviewed(&self, today: Day, within: i64) -> Option<Lapse> {
        let latest = today.days_later(within);
        match self.last_day() {
            None => Some(Lapse::Unbounded { latest }),
            Some(on) if on > latest => Some(Lapse::TooLate { on, latest }),
            Some(_) => None,
        }
    }

    /// Its last day, where it names one that reads as a day.
    #[must_use]
    pub fn last_day(&self) -> Option<Day> {
        self.expires
            .as_ref()
            .and_then(|written| written.value.parse().ok())
    }
}

/// How many hexadecimal digits a digest of a finding's facts is: SHA-256's.
pub const DIGEST_DIGITS: usize = 64;

/// Whether `written` is a digest of a finding's facts as a refusal says it
/// ([`crate::warnings::Warning::digest`]): [`DIGEST_DIGITS`] lower-case
/// hexadecimal digits.
#[must_use]
pub fn is_digest(written: &str) -> bool {
    written.len() == DIGEST_DIGITS
        && written
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// How a file writes its `acknowledge:`, where it does: the lines it takes,
/// from its key's to its value's last, and whether its list is written one
/// item a line -- a block, which an item is added to -- or otherwise, in
/// brackets, which only a list written anew in its place takes an item
/// into. Written with nothing in it (`acknowledge: []`, or nothing after
/// its key), the reader refuses the file before any item is proposed. Read
/// with the file (`project::image`, `project::read`); never in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// The line of its key, and the line its value ends on.
    pub lines: (u64, u64),
    /// Whether its list is a block: an item a line, each after a `- `.
    pub block: bool,
}

/// How `source`, a file's text, writes its top-level `acknowledge:`, by its
/// events: none where it writes no such key, or is no YAML.
#[must_use]
pub fn key_written(source: &str) -> Option<Written> {
    use atomos_yaml::events::{Event, Notation};
    let events = atomos_yaml::events::read(source).ok()?;
    let lines = atomos_text_location::Lines::of(source);
    // The root table's keys: each node that starts at its depth, every
    // other one, the first a key.
    let (mut depth, mut key_next) = (0_usize, true);
    let mut key = None;
    for (index, (event, _)) in events.iter().enumerate() {
        match event {
            Event::Comment(_) => continue,
            Event::SequenceEnd | Event::MappingEnd => {
                depth = depth.saturating_sub(1);
                continue;
            }
            Event::Scalar { .. } | Event::SequenceStart(_) | Event::MappingStart(_) => {}
        }
        if depth == 1 {
            if key_next && matches!(event, Event::Scalar { text, .. } if text == "acknowledge") {
                key = Some(index);
                break;
            }
            key_next = !key_next;
        }
        if matches!(event, Event::SequenceStart(_) | Event::MappingStart(_)) {
            depth += 1;
        }
    }
    let key = key?;
    let mut value = events[key + 1..]
        .iter()
        .filter(|(event, _)| !matches!(event, Event::Comment(_)));
    let (first, _) = value.clone().next()?;
    let block = matches!(first, Event::SequenceStart(Notation::Block));
    // Its value's end: where the node that starts it ends -- for a block,
    // where its last scalar ends, as a block's end is read at what follows
    // it.
    let (mut depth, mut last) = (0_usize, 0_usize);
    let end = value.find_map(|(event, span)| {
        if let Event::Scalar { .. } = event {
            last = span.end;
        }
        depth = match event {
            Event::SequenceStart(_) | Event::MappingStart(_) => depth + 1,
            Event::SequenceEnd | Event::MappingEnd => depth.saturating_sub(1),
            Event::Scalar { .. } | Event::Comment(_) => depth,
        };
        (depth == 0).then_some(if block { last } else { span.end })
    })?;
    let line = lines.location(events[key].1.start).line();
    Some(Written {
        lines: (line, line.max(lines.location(end.saturating_sub(1)).line())),
        block,
    })
}

impl Described for Acknowledgement {
    const BLOCK: &'static Block = {
        let (warning, subject, digest, because, expires) = match None::<&Self> {
            Some(Self {
                warning,
                subject,
                digest,
                because,
                expires,
                signers: _,
                proposed_by: _,
            }) => (
                Some(warning),
                Some(subject),
                Some(digest),
                Some(because),
                Some(expires),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "Acknowledgement",
            help: "One finding acknowledged.",
            closed: true,
            fields: &[
                Field::of(
                    warning,
                    "warning",
                    Kind::Identity,
                    Absence::Refused(
                        "the warning acknowledged; an acknowledgement of nothing says nothing",
                    ),
                    "The finding's identifier, as its page is named.",
                ),
                Field::of(
                    subject,
                    "subject",
                    Kind::Fact,
                    Absence::Nothing(
                        "none, where its warning is raised once at most, and refused there; \
                            refused where its warning is raised once for each pool, network, \
                            account, administrator, limit or thing the internet reaches: which of \
                            its findings the acknowledgement answers, as the warning's page names \
                            it (decision 0154)",
                    ),
                    "Which of the entry's findings it answers -- the pool, the network, the \
                        account its entry names as its subject: required where the entry has one, \
                        refused where it has none.",
                ),
                Field::of(
                    digest,
                    "digest",
                    Kind::Fact,
                    Absence::Nothing(
                        "required of every finding of the configuration, as the refusal of the \
                            finding says it to copy: it answers the facts of that digest \
                            alone; without it the acknowledgement answers nothing, and the refusal \
                            names the digest. A finding of the hardware takes none",
                    ),
                    "The digest of the facts it was given for, as the refusal of the finding says \
                        it to copy: where written, it answers those facts alone, and lapses the \
                        day they change.",
                ),
                Field::of(
                    because,
                    "because",
                    Kind::Fact,
                    Absence::Refused(
                        "why the machine is right anyway; an acknowledgement without a reason is a \
                            dismissal",
                    ),
                    "Why the configuration is right anyway: a sentence, required.",
                ),
                Field::of(
                    expires,
                    "expires",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the acknowledgement answers until it is taken out; written, until \
                            that day, YYYY-MM-DD; required of an acknowledgement of \
                            `older-cryptography-excepted`, a year ahead at the most (Q-412)",
                    ),
                    "The last day it answers, `YYYY-MM-DD`, where it is given for a while: from \
                        the day after, the finding holds again.",
                ),
            ],
        }
    };
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::Day;
    use atomos_yaml::Spanned;

    use super::{Acknowledgement, Lapse, Proposal, Written, key_written};

    /// Verifies: how a file writes its `acknowledge:` is read with it -- the
    /// lines from its key to its value's last, and whether a block -- so
    /// that a stop says to add to a block and to replace anything else.
    /// Technique: equivalence partitioning -- a block, a block with a
    /// comment and a key after it, brackets empty and over two lines,
    /// nothing after the key, a nested key of the same name, none.
    /// Oracle: the lines as written.
    #[test]
    fn how_a_file_writes_its_acknowledge_is_read_with_it() {
        let block = "vault:\n  unlock: tpm\nacknowledge:\n  - warning: a\n    because: one two \
                     three\n  # kept\nkeyboard: us\n";
        for (source, expected) in [
            (
                block,
                Some(Written {
                    lines: (3, 5),
                    block: true,
                }),
            ),
            (
                "acknowledge: []\nkeyboard: us\n",
                Some(Written {
                    lines: (1, 1),
                    block: false,
                }),
            ),
            (
                "keyboard: us\nacknowledge: [{warning: a,\n  because: one two three}]\n",
                Some(Written {
                    lines: (2, 3),
                    block: false,
                }),
            ),
            (
                "acknowledge:\nkeyboard: us\n",
                Some(Written {
                    lines: (1, 1),
                    block: false,
                }),
            ),
            ("services:\n  - acknowledge: []\n", None),
            ("keyboard: us\n", None),
        ] {
            assert_eq!(key_written(source), expected, "{source}");
        }
    }

    /// 2026-12-23, as a day.
    fn today() -> Day {
        "2026-12-23".parse().expect("a day")
    }

    fn written(value: &str) -> Spanned<String> {
        Spanned::new(
            value.to_owned(),
            atomos_text_location::Location::new(1, 1, 0),
        )
    }

    /// A digest, as a refusal says it: 64 lower-case hexadecimal digits.
    static AB12: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "ab12".repeat(16));

    /// Another.
    static CD34: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| "cd34".repeat(16));

    fn acknowledgement() -> Acknowledgement {
        Acknowledgement {
            warning: written("reached-from-the-internet"),
            subject: Some(written("web")),
            digest: Some(written(&AB12)),
            because: written("the cache is the public mirror's, read-only"),
            expires: Some(written("2026-12-31")),
            signers: Vec::new(),
            proposed_by: None,
        }
    }

    /// Partition of identity (decision 0154): an acknowledgement names one
    /// identifier and one subject, never another's.
    #[test]
    fn it_names_its_own_finding_and_subject_alone() {
        let acknowledged = acknowledgement();
        assert!(acknowledged.names("reached-from-the-internet", Some("web")));
        assert!(!acknowledged.names("reached-from-the-internet", Some("ssh")));
        assert!(!acknowledged.names("reached-from-the-internet", None));
        assert!(!acknowledged.names("root-over-ssh", Some("web")));
    }

    /// State transition at both ends (evening item 3.4 (a), STD-SEC-03 as
    /// the briefs cite it): it answers while the facts are the same and its
    /// last day has not passed -- that day included -- and lapses at either.
    #[test]
    fn it_lapses_when_the_facts_change_or_after_its_last_day() {
        let acknowledged = acknowledgement();
        assert_eq!(acknowledged.lapse(Some(&AB12), today()), None);
        assert_eq!(
            acknowledged.lapse(Some(&AB12), "2026-12-31".parse().expect("a day")),
            None
        );
        assert_eq!(
            acknowledged.lapse(Some(&AB12), "2027-01-01".parse().expect("a day")),
            Some(Lapse::Expired {
                on: "2026-12-31".parse().expect("a day")
            })
        );
        let changed = acknowledged.lapse(Some(&CD34), today());
        assert_eq!(
            changed,
            Some(Lapse::FactsChanged {
                written: AB12.clone(),
                now: CD34.clone()
            })
        );
        assert_eq!(
            changed.map(|lapse| lapse.to_string()),
            Some(format!(
                "the facts it was given for have changed: it names the digest {}, and theirs is \
                 now {}",
                *AB12, *CD34
            ))
        );
        // Past its last day, it is said expired whatever else changed: the
        // renewal names a new last day and the facts' digest at once.
        assert_eq!(
            acknowledged.lapse(Some(&CD34), "2027-01-01".parse().expect("a day")),
            Some(Lapse::Expired {
                on: "2026-12-31".parse().expect("a day")
            })
        );
        // What is no digest -- an example's shortened one -- answers nothing,
        // and is said with the digest to write (clarity round 51, A51-12).
        let shortened = Acknowledgement {
            digest: Some(written("3f9a...c1")),
            ..acknowledgement()
        };
        let unread = shortened.lapse(Some(&AB12), today());
        assert_eq!(
            unread,
            Some(Lapse::Undigestible {
                written: "3f9a...c1".to_owned(),
                now: AB12.clone()
            })
        );
        assert_eq!(
            unread.map(|lapse| lapse.to_string()),
            Some(format!(
                "it names \"3f9a...c1\" for the digest of its facts, which is no digest -- 64 \
                 lower-case hexadecimal digits: theirs is {}",
                *AB12
            ))
        );
        assert!(super::is_digest(&AB12) && !super::is_digest(&AB12.to_uppercase()));
        assert!(!super::is_digest(&AB12[1..]) && !super::is_digest(&format!("{}0", *AB12)));
        // Without a digest it answers no finding of the configuration, and
        // says the digest to write (the review's finding 3, evening item 3.4
        // (a)); without a last day it is bound to no time.
        let undigested = Acknowledgement {
            digest: None,
            expires: None,
            ..acknowledgement()
        };
        let lapse = undigested.lapse(Some(&AB12), "2099-01-01".parse().expect("a day"));
        assert_eq!(lapse, Some(Lapse::Undigested { now: AB12.clone() }));
        assert_eq!(
            lapse.map(|lapse| lapse.to_string()),
            Some(format!(
                "it names no digest of the facts it answers, which every acknowledgement of a \
                 finding of the configuration does: theirs is {}",
                *AB12
            ))
        );
        assert_eq!(undigested.last_day(), None);
        // A finding of the hardware is acknowledged for no facts: no digest
        // binds it, written or not.
        assert_eq!(
            undigested.lapse(None, "2099-01-01".parse().expect("a day")),
            None
        );
    }

    /// Boundary of a finding answered for a year at the most (Q-412): a
    /// last day 365 days ahead answers, one a day later does not, and none
    /// does not either -- each said with the latest day to write.
    #[test]
    fn a_finding_answered_for_a_while_needs_a_last_day_within_it() {
        let today = today();
        let until = |expires: Option<&str>| Acknowledgement {
            expires: expires.map(written),
            ..acknowledgement()
        };
        let latest: Day = "2027-12-23".parse().expect("a day");
        assert_eq!(until(Some("2027-12-23")).reviewed(today, 365), None);
        assert_eq!(until(Some("2026-12-24")).reviewed(today, 365), None);
        let late = until(Some("2027-12-24")).reviewed(today, 365);
        assert_eq!(
            late,
            Some(Lapse::TooLate {
                on: "2027-12-24".parse().expect("a day"),
                latest
            })
        );
        assert_eq!(
            late.map(|lapse| lapse.to_string()).as_deref(),
            Some(
                "its last day, 2027-12-24, lies more than a year ahead, further than this \
                 finding is answered for: write `expires: 2027-12-23`, or an earlier day"
            )
        );
        let unbounded = until(None).reviewed(today, 365);
        assert_eq!(unbounded, Some(Lapse::Unbounded { latest }));
        assert_eq!(
            unbounded.map(|lapse| lapse.to_string()).as_deref(),
            Some(
                "it names no last day, which an acknowledgement of this finding must, a year \
                 ahead at the most: write `expires: 2027-12-23`, or an earlier day"
            )
        );
    }

    /// Boundary of a supplier's proposal (the owner, 2026-12-22 20:27): it
    /// proposes on its ninetieth day and not on the ninety-first.
    #[test]
    fn a_supplier_s_proposal_ages_after_ninety_days() {
        let signed: Day = "2026-10-01".parse().expect("a day");
        let proposed = Acknowledgement {
            expires: None,
            proposed_by: Some(Proposal {
                signer: "vendor".to_owned(),
                signed,
            }),
            ..acknowledgement()
        };
        assert_eq!(proposed.lapse(Some(&AB12), signed.days_later(90)), None);
        let aged = proposed.lapse(Some(&AB12), signed.days_later(91));
        assert_eq!(aged, Some(Lapse::ProposalAged { signed }));
        assert_eq!(
            aged.map(|lapse| lapse.to_string()).as_deref(),
            Some(
                "the supplier's statement that proposed it was signed on 2026-10-01, more than \
                 90 days ago"
            )
        );
        assert_eq!(
            Lapse::Expired { on: signed }.to_string(),
            "it expired on 2026-10-01"
        );
    }
}
